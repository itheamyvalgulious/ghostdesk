"""OpenAI-compatible Multimodal VLM + MCP Autonomous Agent Runner for GhostDesk.

Connects to a live GhostDesk Unified Gateway solely through public standards:
1. OAuth 2.1 `POST /oauth/token` (`grant_type=client_credentials`) -> `Bearer` access token.
2. Streamable HTTP MCP `POST /mcp` (`initialize` -> `tools/list` -> `tools/call`).
3. Dynamic MCP `inputSchema` -> OpenAI Function-Calling `tools` schema translation.
4. Multi-step VLM perception-action loop injecting live MCP `image` blocks (`screenshot`,
   `crop_zoom`, `observe(include_screenshot=True)`) as `data:<mime>;base64,...` `image_url`
   frames while pruning older screenshots beyond `max_images_in_context` (default: 2).
5. Structured step-by-step JSON transcript logging (reasoning, tool calls, tool outputs,
   image frame digests, token usage, and wall-clock latencies).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import copy
from dataclasses import dataclass, field
import hashlib
import json
import logging
import os
from pathlib import Path
import time
from typing import Any, Callable

import httpx

logger = logging.getLogger(__name__)

GOOGLE_AGENT_USER_AGENT = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)

DEFAULT_SYSTEM_PROMPT = (
    "You are an autonomous multimodal AI desktop & browser operator controlling a live GhostDesk "
    "Wayland desktop environment via MCP tools.\n"
    "Operating discipline:\n"
    "1. Follow GhostDesk's Perceive -> Ground (@eN) -> Act -> Verify loop: after opening or "
    "changing a page, call `observe` to inspect current URL, title, and `@e1..@eN` element handles.\n"
    "2. Prefer grounded `@eN` handles from the latest `observe` when calling `click`, `type`, "
    "`hover`, or `scroll`. When replacing pre-filled input/textarea text, pass `clear_first=True` "
    "to `type`.\n"
    "3. Whenever visual layout, canvas rendering, or preview confirmation matters, call `screenshot` "
    "(or `observe` with `include_screenshot=True`) and inspect the returned live image pixels.\n"
    "4. Verify file downloads with `browser_downloads` (using `wait_for_new=True` if needed) before "
    "reporting completion. Never fabricate URLs, headlines, or filenames."
)


def mcp_tool_to_openai_tool(mcp_tool: dict[str, Any]) -> dict[str, Any]:
    """Convert a single MCP `tools/list` entry into an OpenAI Chat Completions `tools` item."""
    name = str(mcp_tool.get("name") or "").strip()
    if not name:
        raise ValueError(f"MCP tool missing 'name': {mcp_tool!r}")
    description = str(mcp_tool.get("description") or "")
    raw_schema = copy.deepcopy(mcp_tool.get("inputSchema") or {"type": "object", "properties": {}})
    if not isinstance(raw_schema, dict):
        raw_schema = {"type": "object", "properties": {}}
    raw_schema.setdefault("type", "object")
    raw_schema.setdefault("properties", {})
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": raw_schema,
        },
    }


def prune_multimodal_messages(
    messages: list[dict[str, Any]],
    max_images_in_context: int = 2,
) -> list[dict[str, Any]]:
    """Return OpenAI-clean messages keeping at most the newest `max_images_in_context` image frames."""
    image_locations: list[tuple[int, int]] = []
    for m_idx, msg in enumerate(messages):
        content = msg.get("content")
        if isinstance(content, list):
            for p_idx, part in enumerate(content):
                if isinstance(part, dict) and part.get("type") == "image_url":
                    image_locations.append((m_idx, p_idx))

    keep_set = (
        set(image_locations[-max_images_in_context:])
        if max_images_in_context > 0
        else set()
    )

    cleaned: list[dict[str, Any]] = []
    for m_idx, msg in enumerate(messages):
        role = str(msg.get("role") or "user")
        out_msg: dict[str, Any] = {"role": role}

        content = msg.get("content")
        if isinstance(content, list):
            new_parts: list[dict[str, Any]] = []
            for p_idx, part in enumerate(content):
                if (
                    isinstance(part, dict)
                    and part.get("type") == "image_url"
                    and (m_idx, p_idx) not in keep_set
                ):
                    new_parts.append(
                        {
                            "type": "text",
                            "text": "[Earlier screenshot omitted from active VLM window to save tokens]",
                        }
                    )
                else:
                    new_parts.append(part)
            out_msg["content"] = new_parts
        else:
            out_msg["content"] = content

        if "tool_calls" in msg and msg["tool_calls"]:
            out_msg["tool_calls"] = msg["tool_calls"]
        if role == "tool":
            out_msg["tool_call_id"] = str(msg.get("tool_call_id") or "")
            if msg.get("name"):
                out_msg["name"] = str(msg["name"])

        cleaned.append(out_msg)
    return cleaned


class GhostDeskMCPClient:
    """OAuth 2.1 + Streamable HTTP JSON-RPC 2.0 MCP Client for GhostDesk Gateway."""

    def __init__(
        self,
        gateway_url: str,
        client_id: str,
        client_secret: str,
        timeout_sec: float = 90.0,
        user_agent: str = GOOGLE_AGENT_USER_AGENT,
    ) -> None:
        self.gateway_url = gateway_url.rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self.timeout_sec = timeout_sec
        self.user_agent = user_agent

        self.access_token: str = ""
        self.token_expires_at: float = 0.0
        self.server_info: dict[str, Any] = {}
        self.protocol_version: str = "2025-06-18"
        self._rpc_id: int = 0
        self._http: httpx.AsyncClient | None = None

    async def __aenter__(self) -> GhostDeskMCPClient:
        await self._ensure_http()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    async def _ensure_http(self) -> httpx.AsyncClient:
        if self._http is None or self._http.is_closed:
            self._http = httpx.AsyncClient(
                timeout=self.timeout_sec,
                headers={"User-Agent": self.user_agent},
            )
        return self._http

    async def aclose(self) -> None:
        if self._http is not None and not self._http.is_closed:
            await self._http.aclose()
        self._http = None

    async def authenticate(self) -> dict[str, Any]:
        """Obtain OAuth 2.1 Bearer access token via `POST /oauth/token` (`client_credentials`)."""
        http = await self._ensure_http()
        resp = await http.post(
            f"{self.gateway_url}/oauth/token",
            data={
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "scope": "mcp",
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if resp.status_code != 200:
            raise RuntimeError(
                f"OAuth 2.1 token exchange failed (HTTP {resp.status_code}): {resp.text[:400]}"
            )
        data = resp.json()
        token = str(data.get("access_token") or "").strip()
        if not token:
            raise RuntimeError(f"OAuth 2.1 token response missing access_token: {data!r}")
        ttl = int(data.get("expires_in") or 3600)
        self.access_token = token
        self.token_expires_at = time.time() + max(30, ttl - 30)
        return data

    async def _ensure_token(self) -> str:
        if not self.access_token or time.time() >= self.token_expires_at:
            await self.authenticate()
        return self.access_token

    async def _rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        notification: bool = False,
    ) -> dict[str, Any]:
        http = await self._ensure_http()
        token = await self._ensure_token()

        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        if not notification:
            self._rpc_id += 1
            payload["id"] = self._rpc_id

        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        resp = await http.post(f"{self.gateway_url}/mcp", json=payload, headers=headers)
        if resp.status_code == 401:
            # Refresh expired/rotated Bearer token once
            await self.authenticate()
            headers["Authorization"] = f"Bearer {self.access_token}"
            resp = await http.post(f"{self.gateway_url}/mcp", json=payload, headers=headers)

        if notification and resp.status_code in (200, 202, 204):
            return {}
        if resp.status_code >= 400:
            raise RuntimeError(
                f"MCP {method} HTTP {resp.status_code}: {resp.text[:500]}"
            )
        body = resp.json()
        if isinstance(body, dict) and "error" in body and body["error"]:
            raise RuntimeError(f"MCP JSON-RPC error in {method}: {body['error']}")
        return body.get("result") if isinstance(body, dict) else {"result": body}

    async def initialize(self) -> dict[str, Any]:
        """Run MCP `initialize` handshake + `notifications/initialized`."""
        res = await self._rpc(
            "initialize",
            {
                "protocolVersion": self.protocol_version,
                "capabilities": {},
                "clientInfo": {"name": "ghostdesk-agent-runner", "version": "0.1.0"},
            },
        )
        self.server_info = dict(res or {})
        await self._rpc("notifications/initialized", {}, notification=True)
        return self.server_info

    async def list_tools(self) -> list[dict[str, Any]]:
        """Fetch MCP tool definitions via `tools/list`."""
        res = await self._rpc("tools/list", {})
        tools = (res or {}).get("tools") or []
        return list(tools)

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Invoke an MCP tool via `POST /mcp` (`method='tools/call'`)."""
        return await self._rpc(
            "tools/call",
            {"name": name, "arguments": arguments or {}},
        )


@dataclass
class AgentRunResult:
    """Structured outcome and full audit transcript of a GhostDesk autonomous agent run."""

    ok: bool
    model: str
    final_answer: str
    steps_executed: int
    stop_reason: str
    oauth_metadata: dict[str, Any] = field(default_factory=dict)
    mcp_server_info: dict[str, Any] = field(default_factory=dict)
    discovered_tools: list[str] = field(default_factory=list)
    transcript: list[dict[str, Any]] = field(default_factory=list)
    total_prompt_tokens: int = 0
    total_completion_tokens: int = 0
    started_at: float = 0.0
    finished_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "model": self.model,
            "final_answer": self.final_answer,
            "steps_executed": self.steps_executed,
            "stop_reason": self.stop_reason,
            "elapsed_sec": round(max(0.0, self.finished_at - self.started_at), 2),
            "total_prompt_tokens": self.total_prompt_tokens,
            "total_completion_tokens": self.total_completion_tokens,
            "oauth_metadata": self.oauth_metadata,
            "mcp_server_info": self.mcp_server_info,
            "discovered_tools": self.discovered_tools,
            "transcript": self.transcript,
        }


ImageHook = Callable[[int, str, str, bytes, str], None]


class GhostDeskAgentRunner:
    """Autonomous OpenAI-compatible Multimodal VLM Agent Runner operating GhostDesk over MCP."""

    def __init__(
        self,
        gateway_url: str,
        client_id: str,
        client_secret: str,
        llm_base_url: str = "https://models.sjtu.edu.cn/api/v1",
        llm_api_key: str = "",
        model: str = "qwen",
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
        max_steps: int = 28,
        max_images_in_context: int = 2,
        max_tool_text_chars: int = 16000,
        temperature: float = 0.2,
        llm_timeout_sec: float = 180.0,
        mcp_timeout_sec: float = 90.0,
        user_agent: str = GOOGLE_AGENT_USER_AGENT,
        transcript_path: str | Path | None = None,
        image_output_dir: str | Path | None = None,
        on_image: ImageHook | None = None,
    ) -> None:
        self.gateway_url = gateway_url.rstrip("/")
        self.llm_base_url = llm_base_url.rstrip("/")
        self.llm_api_key = llm_api_key or os.environ.get("OPENAI_API_KEY", "")
        self.model = model
        self.system_prompt = system_prompt
        self.max_steps = max_steps
        self.max_images_in_context = max_images_in_context
        self.max_tool_text_chars = max_tool_text_chars
        self.temperature = temperature
        self.llm_timeout_sec = llm_timeout_sec
        self.user_agent = user_agent
        self.transcript_path = Path(transcript_path) if transcript_path else None
        self.image_output_dir = Path(image_output_dir) if image_output_dir else None
        self.on_image = on_image

        self.mcp = GhostDeskMCPClient(
            gateway_url=self.gateway_url,
            client_id=client_id,
            client_secret=client_secret,
            timeout_sec=mcp_timeout_sec,
            user_agent=self.user_agent,
        )

    async def aclose(self) -> None:
        await self.mcp.aclose()

    async def _call_chat_completions(
        self,
        http: httpx.AsyncClient,
        messages: list[dict[str, Any]],
        openai_tools: list[dict[str, Any]],
        max_retries: int = 8,
    ) -> dict[str, Any]:
        headers: dict[str, str] = {
            "User-Agent": self.user_agent,
            "Content-Type": "application/json",
        }
        if self.llm_api_key:
            headers["Authorization"] = f"Bearer {self.llm_api_key}"

        payload: dict[str, Any] = {
            "model": self.model,
            "messages": prune_multimodal_messages(
                messages,
                max_images_in_context=self.max_images_in_context,
            ),
            "tools": openai_tools,
            "tool_choice": "auto",
            "temperature": self.temperature,
        }

        url = f"{self.llm_base_url}/chat/completions"
        last_err: Exception | None = None
        for attempt in range(max_retries):
            try:
                resp = await http.post(url, headers=headers, json=payload)
                if resp.status_code == 200:
                    return resp.json()
                if resp.status_code in (429, 500, 502, 503, 504) and attempt < max_retries - 1:
                    delay = min(20.0, 2.5 * (2**attempt))
                    if resp.status_code == 429:
                        import datetime as _dt, re as _re
                        m_rst = _re.search(r"Limit resets at:\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s*UTC", resp.text)
                        if m_rst:
                            try:
                                rst_dt = _dt.datetime.strptime(m_rst.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=_dt.timezone.utc)
                                wait_s = (rst_dt - _dt.datetime.now(_dt.timezone.utc)).total_seconds() + 1.5
                                if 0.5 < wait_s <= 65.0:
                                    delay = wait_s
                            except Exception:
                                delay = max(delay, 18.0)
                        else:
                            delay = max(delay, 15.0)
                    logger.warning(
                        "Transient LLM HTTP %d on attempt %d/%d; retrying in %.1fs",
                        resp.status_code,
                        attempt + 1,
                        max_retries,
                        delay,
                    )
                    await asyncio.sleep(delay)
                    continue
                raise RuntimeError(
                    f"LLM API HTTP {resp.status_code}: {resp.text[:800]}"
                )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_err = exc
                if attempt < max_retries - 1:
                    delay = min(15.0, 2.0 * (2**attempt))
                    logger.warning(
                        "LLM network error (%s) on attempt %d/%d; retrying in %.1fs",
                        exc,
                        attempt + 1,
                        max_retries,
                        delay,
                    )
                    await asyncio.sleep(delay)
                    continue
                raise RuntimeError(f"LLM API request failed after {max_retries} attempts: {exc}") from exc

        raise RuntimeError(f"LLM API request failed: {last_err}")

    def _flush_transcript(self, result: AgentRunResult) -> None:
        if self.transcript_path is None:
            return
        self.transcript_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.transcript_path.with_suffix(self.transcript_path.suffix + ".tmp")
        tmp.write_text(
            json.dumps(result.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        tmp.replace(self.transcript_path)

    async def run(self, task_prompt: str) -> AgentRunResult:
        """Authenticate via OAuth 2.1, discover MCP tools, and execute the autonomous VLM loop."""
        t_start = time.time()
        if self.image_output_dir is not None:
            self.image_output_dir.mkdir(parents=True, exist_ok=True)

        oauth_resp = await self.mcp.authenticate()
        server_info = await self.mcp.initialize()
        mcp_tools = await self.mcp.list_tools()
        openai_tools = [mcp_tool_to_openai_tool(t) for t in mcp_tools]

        result = AgentRunResult(
            ok=False,
            model=self.model,
            final_answer="",
            steps_executed=0,
            stop_reason="max_steps_reached",
            oauth_metadata={
                "token_type": oauth_resp.get("token_type", "Bearer"),
                "expires_in": oauth_resp.get("expires_in"),
                "scope": oauth_resp.get("scope"),
                "access_token_sha256_prefix": hashlib.sha256(
                    self.mcp.access_token.encode("utf-8")
                ).hexdigest()[:16],
            },
            mcp_server_info=server_info,
            discovered_tools=[t["function"]["name"] for t in openai_tools],
            started_at=t_start,
        )

        messages: list[dict[str, Any]] = []
        if self.system_prompt:
            messages.append({"role": "system", "content": self.system_prompt})
        messages.append({"role": "user", "content": task_prompt})

        frame_counter = 0

        async with httpx.AsyncClient(
            timeout=self.llm_timeout_sec,
            headers={"User-Agent": self.user_agent},
        ) as llm_http:
            for step_idx in range(1, self.max_steps + 1):
                step_t0 = time.time()
                llm_data = await self._call_chat_completions(
                    http=llm_http,
                    messages=messages,
                    openai_tools=openai_tools,
                )
                llm_elapsed_ms = round((time.time() - step_t0) * 1000.0, 1)

                usage = llm_data.get("usage") or {}
                result.total_prompt_tokens += int(usage.get("prompt_tokens") or 0)
                result.total_completion_tokens += int(usage.get("completion_tokens") or 0)

                choices = llm_data.get("choices") or []
                if not choices:
                    result.stop_reason = "empty_choices"
                    break

                choice = choices[0]
                finish_reason = str(choice.get("finish_reason") or "")
                assistant_msg = choice.get("message") or {}
                content_text = assistant_msg.get("content")
                reasoning = (
                    assistant_msg.get("reasoning_content")
                    or (assistant_msg.get("provider_specific_fields") or {}).get("reasoning")
                )
                raw_tool_calls = assistant_msg.get("tool_calls") or []

                # Canonicalize assistant message for OpenAI history
                history_assistant: dict[str, Any] = {
                    "role": "assistant",
                    "content": content_text if content_text is not None else ("" if not raw_tool_calls else None),
                }
                if raw_tool_calls:
                    history_assistant["tool_calls"] = [
                        {
                            "id": str(tc.get("id") or f"call_{step_idx}_{i}"),
                            "type": "function",
                            "function": {
                                "name": str((tc.get("function") or {}).get("name") or ""),
                                "arguments": str((tc.get("function") or {}).get("arguments") or "{}"),
                            },
                        }
                        for i, tc in enumerate(raw_tool_calls)
                    ]
                messages.append(history_assistant)

                step_record: dict[str, Any] = {
                    "step": step_idx,
                    "timestamp": round(step_t0, 3),
                    "llm_elapsed_ms": llm_elapsed_ms,
                    "finish_reason": finish_reason,
                    "usage": usage,
                    "assistant_reasoning": reasoning,
                    "assistant_content": content_text,
                    "tool_calls": [],
                }

                if not raw_tool_calls:
                    result.steps_executed = step_idx
                    result.final_answer = str(content_text or "").strip()
                    result.ok = True
                    result.stop_reason = finish_reason or "stop"
                    result.finished_at = time.time()
                    result.transcript.append(step_record)
                    self._flush_transcript(result)
                    return result

                turn_images: list[dict[str, str]] = []

                for i, tc in enumerate(history_assistant["tool_calls"]):
                    tc_id = tc["id"]
                    fn = tc["function"]
                    t_name = fn["name"]
                    raw_args_str = fn["arguments"]

                    parse_err: str | None = None
                    t_args: dict[str, Any] = {}
                    if raw_args_str and raw_args_str.strip():
                        try:
                            parsed = json.loads(raw_args_str)
                            if isinstance(parsed, dict):
                                t_args = parsed
                            else:
                                parse_err = f"Tool arguments must be a JSON object, got {type(parsed).__name__}"
                        except json.JSONDecodeError as exc:
                            parse_err = f"Invalid JSON tool arguments: {exc}"

                    call_t0 = time.time()
                    is_error = False
                    text_parts: list[str] = []
                    image_records: list[dict[str, Any]] = []

                    if parse_err is not None:
                        is_error = True
                        text_parts.append(json.dumps({"error": parse_err}, ensure_ascii=False))
                    else:
                        try:
                            mcp_res = await self.mcp.call_tool(t_name, t_args)
                            is_error = bool(mcp_res.get("isError", False))
                            for block in mcp_res.get("content") or []:
                                if not isinstance(block, dict):
                                    continue
                                btype = block.get("type")
                                if btype == "text":
                                    text_parts.append(str(block.get("text") or ""))
                                elif btype == "image" and block.get("data"):
                                    b64_data = str(block["data"])
                                    mime = str(block.get("mimeType") or "image/png")
                                    raw_img = base64.b64decode(b64_data)
                                    sha = hashlib.sha256(raw_img).hexdigest()[:16]
                                    frame_counter += 1
                                    saved_file: str | None = None
                                    if self.image_output_dir is not None:
                                        ext = "jpg" if "jpeg" in mime else "png"
                                        fpath = (
                                            self.image_output_dir
                                            / f"step_{step_idx:02d}_{frame_counter:02d}_{t_name}.{ext}"
                                        )
                                        fpath.write_bytes(raw_img)
                                        saved_file = str(fpath)

                                    joined_meta = "\n".join(text_parts)
                                    if self.on_image is not None:
                                        try:
                                            self.on_image(step_idx, t_name, mime, raw_img, joined_meta)
                                        except Exception as hook_exc:
                                            logger.debug("on_image hook warning: %s", hook_exc)

                                    turn_images.append(
                                        {
                                            "tool": t_name,
                                            "mime": mime,
                                            "b64": b64_data,
                                        }
                                    )
                                    image_records.append(
                                        {
                                            "mimeType": mime,
                                            "bytes": len(raw_img),
                                            "sha256_prefix": sha,
                                            "saved_path": saved_file,
                                        }
                                    )
                        except Exception as exc:
                            is_error = True
                            text_parts.append(
                                json.dumps({"error": f"MCP tools/call exception: {exc}"}, ensure_ascii=False)
                            )

                    call_elapsed_ms = round((time.time() - call_t0) * 1000.0, 1)
                    combined_text = "\n".join(p for p in text_parts if p).strip() or "{}"
                    if len(combined_text) > self.max_tool_text_chars:
                        combined_text = (
                            combined_text[: self.max_tool_text_chars]
                            + f"\n... [truncated {len(combined_text) - self.max_tool_text_chars} chars]"
                        )

                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc_id,
                            "name": t_name,
                            "content": combined_text,
                        }
                    )

                    step_record["tool_calls"].append(
                        {
                            "id": tc_id,
                            "name": t_name,
                            "arguments": t_args if parse_err is None else raw_args_str,
                            "elapsed_ms": call_elapsed_ms,
                            "is_error": is_error,
                            "response_text": combined_text,
                            "images": image_records,
                        }
                    )
                    _ = i

                if turn_images:
                    src_names = ", ".join(img["tool"] for img in turn_images)
                    multimodal_parts: list[dict[str, Any]] = [
                        {
                            "type": "text",
                            "text": (
                                f"[Live visual frame(s) returned by MCP tool ({src_names}). "
                                "Examine the actual rendered pixels to verify UI state before continuing.]"
                            ),
                        }
                    ]
                    for img in turn_images:
                        multimodal_parts.append(
                            {
                                "type": "image_url",
                                "image_url": {
                                    "url": f"data:{img['mime']};base64,{img['b64']}",
                                },
                            }
                        )
                    messages.append({"role": "user", "content": multimodal_parts})

                result.steps_executed = step_idx
                result.finished_at = time.time()
                result.transcript.append(step_record)
                self._flush_transcript(result)

        result.finished_at = time.time()
        self._flush_transcript(result)
        return result


async def _cli_async(args: argparse.Namespace) -> int:
    runner = GhostDeskAgentRunner(
        gateway_url=args.gateway_url,
        client_id=args.client_id,
        client_secret=args.client_secret,
        llm_base_url=args.llm_base_url,
        llm_api_key=args.llm_api_key,
        model=args.model,
        max_steps=args.max_steps,
        max_images_in_context=args.max_images,
        transcript_path=args.transcript,
        image_output_dir=args.image_dir,
    )
    try:
        res = await runner.run(args.prompt)
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
        return 0 if res.ok else 1
    finally:
        await runner.aclose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run an autonomous OpenAI-compatible Multimodal VLM Agent against GhostDesk MCP."
    )
    parser.add_argument("--gateway-url", default="http://127.0.0.1:18080", help="GhostDesk Gateway base URL")
    parser.add_argument("--client-id", required=True, help="OAuth 2.1 MCP client_id")
    parser.add_argument("--client-secret", required=True, help="OAuth 2.1 MCP client_secret")
    parser.add_argument("--llm-base-url", default="https://models.sjtu.edu.cn/api/v1", help="OpenAI-compatible base URL")
    parser.add_argument("--llm-api-key", default=os.environ.get("OPENAI_API_KEY", ""), help="LLM Bearer API key")
    parser.add_argument("--model", default="qwen", help="Multimodal VLM model ID (default: qwen)")
    parser.add_argument("--max-steps", type=int, default=28, help="Max autonomous tool-calling turns")
    parser.add_argument("--max-images", type=int, default=2, help="Max recent screenshots kept in VLM context")
    parser.add_argument("--transcript", default=None, help="Optional output path for JSON execution transcript")
    parser.add_argument("--image-dir", default=None, help="Optional directory to archive captured PNG screenshots")
    parser.add_argument("--prompt", required=True, help="User task prompt for the agent")
    parsed = parser.parse_args(argv)
    return asyncio.run(_cli_async(parsed))


if __name__ == "__main__":
    raise SystemExit(main())
