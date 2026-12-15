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
import re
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
    "changing a page/window, call `observe` to inspect current URL/window, title, and `@e1..@eN` handles.\n"
    "2. Choose the right perception & search tool: use `observe(mode=\"markdown\")` with `offset`/`max_chars` "
    "to read long pages or native text end-to-end; use `ui_find` (with `text`/`pattern`/`role`/`selector`/`checked`/`near_text`) "
    "to locate offscreen targets across the whole page/window without scrolling blindly.\n"
    "3. Prefer grounded `@eN` handles from the latest `observe` or `ui_find` when calling `click`, `type`, "
    "`hover`, `scroll`, `scroll_to`, or native `ui_action` (`invoke`/`set_value`). For repetitive multi-step "
    "sequences, use `batch_actions` (`verify=\"end\"` default, up to 80 steps). For direct page inspection/automation "
    "in browser sessions, `browser_eval` runs in an isolated world.\n"
    "4. Coordinate spaces: `coord_space` defaults to `'screen'` (physical pixels); when estimating coordinates from "
    "screenshots, prefer `coord_space='norm1000'` (0-999) so image rescaling never shifts targets. When replacing "
    "pre-filled input/textarea text, pass `clear_first=True` to `type`.\n"
    "5. Whenever visual layout, canvas rendering, or preview confirmation matters, call `screenshot` "
    "(or `observe` with `include_screenshot=True`) and inspect the returned live image pixels.\n"
    "6. Error recovery & completion: on `503 env_offline`, call `env_select(..., start_if_down=True)` once and retry; "
    "on `504 action_timeout`, call `observe`/`screenshot` first and do NOT restart the environment; on `needs_human`, "
    "wait for human takeover/handback on `/ui`. Verify downloads with `browser_downloads` before reporting completion, "
    "and never fabricate URLs, headlines, or filenames."
)


def mcp_tool_to_openai_tool(mcp_tool: dict[str, Any]) -> dict[str, Any]:
    """Convert a single MCP `tools/list` entry into an OpenAI Chat Completions `tools` item."""
    name = str(mcp_tool.get("name") or "").strip()
    if not name:
        # R28: tool entries are server response bodies -- never repr the
        # raw entry (it can carry credential-shaped fields) into logs.
        raise ValueError(f"MCP tool missing 'name': {redact_sensitive_data(mcp_tool)!r}")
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


_SENSITIVE_TRANSCRIPT_KEYS = frozenset(
    {
        "lock_token",
        "access_token",
        "claim_token",
        "refresh_token",
        "client_secret",
        "daemon_token",
        "id_token",
        "token",
        "bearer_token",
        "api_key",
    }
)

# R19 diagnostic whitelist: env_locked/lock diagnostics an operator
# needs in transcripts (`locked_by` view incl. `purpose`/`expires_at`,
# plus `error_code`/`hint`) are never credential keys and must survive
# redaction intact; only token-class key values are redacted. Guarded
# explicitly in both the dict branch and the string sweep below so a
# diagnostic key can never be swallowed by the generic `token` shapes.
_DIAGNOSTIC_TRANSCRIPT_KEYS = frozenset(
    {"locked_by", "purpose", "expires_at", "error_code", "hint"}
)

# Aligned with `mcp_tools._TOKEN_SHAPE_RE` (plus this module's extra
# transcript keys): one pattern covering the three string shapes a
# credential can take in recorded text -- double-quoted JSON keys
# (``"lock_token":"v"``), single-quoted Python-repr keys
# (``'lock_token': 'v'``), and bare ``key=value`` / ``key="v"`` pairs.
_SENSITIVE_STRING_RE = re.compile(
    r"(?i)\b(lock_token|access_token|claim_token|refresh_token|client_secret"
    r"|daemon_token|id_token|bearer_token|api_key|token)"
    r"\b[\"']?\s*[:=]\s*(\"[^\"]*\"|'[^']*'|[^\s\"',}\]]+)"
)


def _collect_sensitive_values(value: Any) -> set[str]:
    """Collect known credential plaintext values present in a structure.

    Mirrors `mcp_tools._sensitive_arg_values` scope: values stored
    under sensitive dict keys anywhere in the (possibly nested /
    JSON-string-embedded) structure. Used so a bare occurrence of a
    known token value in an unrelated string field (no `key=` prefix
    for the shape sweep to match) is still scrubbed. Very short
    values (<4 chars) are skipped so a placeholder-ish value cannot
    mangle ordinary prose one character at a time; keyed shapes are
    swept by `_SENSITIVE_STRING_RE` regardless of value length.
    """
    out: set[str] = set()
    if isinstance(value, dict):
        for k, v in value.items():
            if (
                isinstance(k, str)
                and k.lower() in _SENSITIVE_TRANSCRIPT_KEYS
                and isinstance(v, str)
                and len(v) >= 4
                and v != "***"
            ):
                out.add(v)
            out |= _collect_sensitive_values(v)
    elif isinstance(value, (list, tuple)):
        for item in value:
            out |= _collect_sensitive_values(item)
    elif isinstance(value, str):
        stripped = value.strip()
        if stripped[:1] in ("{", "["):
            try:
                parsed = json.loads(stripped)
            except Exception:
                parsed = None
            if isinstance(parsed, (dict, list)):
                out |= _collect_sensitive_values(parsed)
    return out


def redact_sensitive_data(value: Any, _known_values: Any = None) -> Any:
    """Recursively redact credential values for transcript persistence (R16/R18).

    Dict keys naming a credential (`lock_token`, `access_token`,
    `claim_token`, `refresh_token`, `daemon_token`, ...) get ``***``
    regardless of nesting depth; string values that are themselves
    JSON documents are parsed, redacted and re-serialized so a tool
    response recorded as text (e.g. an `env_select` success payload
    carrying `lock_token`/`access_token`) cannot leak plaintext
    tokens into a transcript file either, and plain strings get a
    three-shape key-pattern sweep aligned with `mcp_tools` (double-
    quoted ``"lock_token":"..."``, single-quoted repr
    ``'lock_token': '...'``, bare ``lock_token=...`` /
    ``lock_token="..."``), plus an exact-value sweep for bare
    occurrences of credential values known in scope from sensitive
    dict keys elsewhere in the same structure. All other fields pass
    through untouched. Returns a redacted deep copy; the input is
    never mutated. R29: values matched by the shape sweep itself are
    recycled into the same string's bare exact-value sweep (len >= 4
    only), so a bare repeat of a keyed value in the same payload is
    scrubbed even under an explicitly supplied known set.

    R19 diagnostic whitelist: `locked_by`/`purpose`/`expires_at`/
    `error_code`/`hint` values are diagnostics, not credentials --
    they are preserved (the bare known-value sweep is skipped inside
    them) so an `env_locked` transcript retains its lock-owner/purpose/
    expiry diagnosis, while token-class keys nested anywhere still
    redact by key and `key=value` shapes still sweep.
    """
    if _known_values is None:
        _known_values = frozenset(_collect_sensitive_values(value))
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and k.lower() in _DIAGNOSTIC_TRANSCRIPT_KEYS:
                # R19: diagnostic keys (`locked_by`/`purpose`/`expires_at`/
                # `error_code`/`hint`) are preserved verbatim -- skip the
                # bare known-value sweep inside them so env_locked
                # diagnostics survive; token-class keys nested inside
                # still redact by key, and `key=value` shapes still sweep.
                out[k] = redact_sensitive_data(v, frozenset())
            elif isinstance(k, str) and k.lower() in _SENSITIVE_TRANSCRIPT_KEYS:
                out[k] = "***"
            else:
                out[k] = redact_sensitive_data(v, _known_values)
        return out
    if isinstance(value, (list, tuple)):
        return [redact_sensitive_data(v, _known_values) for v in value]
    if isinstance(value, str):
        stripped = value.strip()
        if stripped[:1] in ("{", "["):
            try:
                parsed = json.loads(stripped)
            except Exception:
                parsed = None
            if isinstance(parsed, (dict, list)):
                return json.dumps(
                    redact_sensitive_data(parsed, _known_values),
                    ensure_ascii=False,
                )
        # R29 sibling-bare: recycle every credential value the shape
        # sweep matches (len >= 4, mirroring `_collect_sensitive_values`)
        # into this string's bare exact-value sweep, so a bare repeat
        # of a value first seen keyed (`"lock_token":"v" ... v ...`)
        # is scrubbed even when `_known_values` was explicitly given
        # and therefore never structurally collected it.
        recycled: set[str] = set()

        def _shape_repl(m: re.Match[str]) -> str:
            raw = m.group(2) or ""
            matched = (
                raw[1:-1]
                if len(raw) >= 2 and raw[0] in "\"'" and raw[-1] == raw[0]
                else raw
            )
            if len(matched) >= 4 and matched != "***":
                recycled.add(matched)
            return f"{m.group(1)}=***"

        scrubbed = _SENSITIVE_STRING_RE.sub(_shape_repl, value)
        for known in sorted(
            set(_known_values or ()) | recycled, key=len, reverse=True
        ):
            if known:
                scrubbed = scrubbed.replace(known, "***")
        return scrubbed
    return value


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
        # Env-scoped re-auth: when a target env was selected via env_select,
        # an expired Bearer must be renewed by re-running env_select for
        # that env (runner-supplied callback), never by silently falling
        # back to the home-env token `authenticate()` returns.
        self.target_env: str = ""
        self._reauth_callback: Callable[[], Any] | None = None
        self._reauth_in_progress: bool = False

    def _secret_values(self) -> frozenset[str]:
        """Known credential literals for the exact-value scrub in `redact_sensitive_data`."""
        return frozenset(
            v for v in (self.client_secret, self.access_token) if isinstance(v, str) and v
        )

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
            # Scrub the error body before it enters an exception: an OAuth
            # error payload can echo `client_secret` / a rotated
            # `access_token` / `refresh_token`, and callers log exceptions.
            raise RuntimeError(
                "OAuth 2.1 token exchange failed (HTTP "
                f"{resp.status_code}): "
                f"{redact_sensitive_data(resp.text[:400], self._secret_values())[:400]}"
            )
        data = resp.json()
        token = str(data.get("access_token") or "").strip()
        if not token:
            # R18: field-level error only -- never repr the whole data
            # object, whose single-quoted repr shape would carry any
            # other credential fields (e.g. a stray refresh token) in
            # plaintext into caller logs/transcripts.
            raise RuntimeError("OAuth 2.1 token response missing access_token field")
        ttl = int(data.get("expires_in") or 3600)
        self.access_token = token
        self.token_expires_at = time.time() + max(30, ttl - 30)
        return data

    async def _refresh_token(self) -> str:
        """Renew the Bearer, preserving target-env scoping when one was selected."""
        if self._reauth_callback is not None and self.target_env and not self._reauth_in_progress:
            await self._reauth_callback()
        else:
            await self.authenticate()
        return self.access_token

    async def _ensure_token(self) -> str:
        if not self.access_token or time.time() >= self.token_expires_at:
            await self._refresh_token()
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
            # Refresh expired/rotated Bearer token once (env-scoped if a
            # target env lock was engaged; never silently drift to home env)
            await self._refresh_token()
            headers["Authorization"] = f"Bearer {self.access_token}"
            resp = await http.post(f"{self.gateway_url}/mcp", json=payload, headers=headers)

        if notification and resp.status_code in (200, 202, 204):
            return {}
        if resp.status_code >= 400:
            raise RuntimeError(
                f"MCP {method} HTTP {resp.status_code}: "
                f"{redact_sensitive_data(resp.text[:500], self._secret_values())[:500]}"
            )
        body = resp.json()
        if isinstance(body, dict) and "error" in body and body["error"]:
            # R28: a 200 JSON-RPC error can echo credentials inside
            # `error.message` in every recorded shape (double-quoted,
            # single-quoted repr, bare `key=value`) plus bare known
            # literals; scrub with the same known-secret set as the
            # OAuth/HTTP branches above before it enters an exception.
            # Keep the method and the redacted error (code/category
            # wording) for diagnosis.
            # R29: also merge credential values structurally present
            # in the error payload itself, so a dict sibling field
            # (`{"lock_token": v, "message": "... v ..."}`) cannot
            # leak its bare repeat past the explicit known set.
            _rpc_error = redact_sensitive_data(
                body["error"],
                self._secret_values() | _collect_sensitive_values(body["error"]),
            )
            raise RuntimeError(
                f"MCP JSON-RPC error in {method}: "
                f"{_rpc_error if isinstance(_rpc_error, str) else str(_rpc_error)}"
            )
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
        env_name: str = "default",
        agent_name: str = "ghostdesk-agent-runner",
        purpose: str = "",
        lock_ttl: int = 86400,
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
        self.env_name = env_name
        self.agent_name = agent_name
        self.purpose = purpose
        self.lock_ttl = int(lock_ttl)
        self._active_lock_token: str = ""

        self.mcp = GhostDeskMCPClient(
            gateway_url=self.gateway_url,
            client_id=client_id,
            client_secret=client_secret,
            timeout_sec=mcp_timeout_sec,
            user_agent=self.user_agent,
        )
        self._last_purpose: str = ""
        # Token expiry must re-run env_select for the target env (renewing
        # the lock) instead of drifting back to the home-env Bearer token.
        self.mcp.target_env = self.env_name
        self.mcp._reauth_callback = self._reauth_target_env

    def _known_secret_values(self, extra: Any = None) -> frozenset[str]:
        """Known credential literals for the exact-value scrub (R28).

        The runner-side counterpart of `GhostDeskMCPClient._secret_values`:
        the LLM API key, the MCP client secret / current access token,
        and the active env lock token. `extra` (e.g. in-flight tool
        arguments or a transcript dict) contributes any credential
        values it carries under sensitive keys. Values shorter than 4
        chars are skipped, mirroring `_collect_sensitive_values`, so a
        placeholder-ish secret cannot mangle ordinary prose; keyed
        shapes are swept by the string pattern regardless of length.
        """
        values = {getattr(self, "llm_api_key", ""), getattr(self, "_active_lock_token", "")}
        mcp = getattr(self, "mcp", None)
        if mcp is not None:
            values.add(getattr(mcp, "client_secret", ""))
            values.add(getattr(mcp, "access_token", ""))
        known = {v for v in values if isinstance(v, str) and len(v) >= 4}
        if extra is not None:
            known |= _collect_sensitive_values(extra)
        return frozenset(known)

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
                _known_secrets = self._known_secret_values()
                raise RuntimeError(
                    f"LLM API HTTP {resp.status_code}: "
                    f"{redact_sensitive_data(resp.text[:800], _known_secrets)[:800]}"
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
                # R28: scrub transport-exception text (and drop the
                # raw chain) so a bare known secret can never ride
                # the exception into caller logs/transcripts.
                raise RuntimeError(
                    f"LLM API request failed after {max_retries} attempts: "
                    f"{redact_sensitive_data(str(exc), self._known_secret_values())}"
                ) from None

        raise RuntimeError(
            f"LLM API request failed: "
            f"{redact_sensitive_data(str(last_err), self._known_secret_values())}"
        )

    def _flush_transcript(self, result: AgentRunResult) -> None:
        if self.transcript_path is None:
            return
        self.transcript_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.transcript_path.with_suffix(self.transcript_path.suffix + ".tmp")
        # R16: transcripts are persisted audit files shared for debugging;
        # credential values (lock/access/claim/refresh tokens in tool
        # arguments and in recorded tool-response text, including
        # successful env_select responses) are redacted recursively
        # before landing on disk. In-memory state is untouched.
        # R28: merge the runner's known secrets (client secret, current
        # access token, LLM key, active lock token) into the scrub set
        # so a bare known literal with no `key=` shape anywhere in the
        # recorded text is still swept on disk.
        _result_dict = result.to_dict()
        tmp.write_text(
            json.dumps(
                redact_sensitive_data(
                    _result_dict, self._known_secret_values(_result_dict)
                ),
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        tmp.replace(self.transcript_path)

    async def _reauth_target_env(self) -> None:
        """Renew an expired env-scoped Bearer by re-running env_select(target).

        `client_credentials` only yields the client's home-env token, which
        passes the gateway auth gate but operates on the wrong env; so fetch
        that first purely as a gate pass, then immediately env_select the
        target env (renewing the lock with the known lock_token) to obtain
        the correctly scoped Bearer. Any failure (e.g. lock taken over)
        raises instead of silently continuing on the home-env token.
        """
        if getattr(self.mcp, "_reauth_in_progress", False):
            raise RuntimeError("env token re-authentication already in progress")
        self.mcp._reauth_in_progress = True
        try:
            authenticate = getattr(self.mcp, "authenticate", None)
            if callable(authenticate):
                await authenticate()
            await self._engage_env_lock(
                self._last_purpose or self.purpose or "agent-run: re-auth",
                _lock_token=self._active_lock_token or None,
            )
        except RuntimeError as exc:
            # R16: never propagate the raw env_select response/transport
            # body in the exception text -- error bodies and malformed
            # success payloads can carry lock/access token plaintext.
            # Surface only the target env name and, when the underlying
            # error named one, its HTTP status code.
            status_match = re.search(r"\bHTTP\s+(\d{3})\b", str(exc))
            detail = (
                f"env_select re-authentication failed for env {self.env_name!r}"
                + (f" (HTTP {status_match.group(1)})" if status_match else "")
            )
            # Preserve only the fixed failure *category* wording from
            # the sanitized `_engage_env_lock` messages -- never any
            # response text the underlying error may have carried.
            for _category in (
                "refusing silent env drift",
                "unparsable payload",
                "did not return access/lock tokens",
            ):
                if _category in str(exc):
                    detail += f"; {_category}"
                    break
            raise RuntimeError(detail) from None
        finally:
            self.mcp._reauth_in_progress = False

    async def _engage_env_lock(
        self, task_prompt: str, *, _lock_token: str | None = None
    ) -> None:
        """Take the exclusive env lock via MCP `env_select` before any agent action."""
        purpose = (self.purpose or f"agent-run: {task_prompt}").strip()[:300]
        self._last_purpose = purpose
        select_args: dict[str, Any] = {
            "env": self.env_name,
            "agent_name": self.agent_name[:120],
            "purpose": purpose,
            "lock_ttl": int(self.lock_ttl),
            "start_if_down": True,
        }
        if _lock_token:
            select_args["lock_token"] = _lock_token
        try:
            res = await self.mcp.call_tool("env_select", select_args)
        except RuntimeError as exc:
            # Transport-layer RuntimeErrors from the MCP client embed the
            # raw response body; re-raise with only status/env (R16).
            status_match = re.search(r"\bHTTP\s+(\d{3})\b", str(exc))
            suffix = f" (HTTP {status_match.group(1)})" if status_match else ""
            raise RuntimeError(
                f"env_select failed to acquire env lock for env {self.env_name!r}{suffix}"
            ) from None
        text = "\n".join(
            str(block.get("text") or "")
            for block in (res.get("content") or [])
            if isinstance(block, dict) and block.get("type") == "text"
        )
        # R16: the raw env_select response text must never be spliced
        # into exception messages -- error payloads may echo credentials
        # and malformed "success" payloads literally contain the freshly
        # issued access/lock tokens. Errors carry only the env name
        # (and, at the `_reauth_target_env` layer, an HTTP status code).
        if res.get("isError"):
            status = res.get("status_code") or res.get("status") or res.get("_http_status")
            suffix = f" (HTTP {status})" if isinstance(status, int) and status else ""
            raise RuntimeError(
                f"env_select failed to acquire env lock for env {self.env_name!r}{suffix}"
            )
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            raise RuntimeError(
                f"env_select returned unparsable payload for env {self.env_name!r}"
            ) from None
        if not isinstance(data, dict):
            raise RuntimeError(
                f"env_select returned unparsable payload for env {self.env_name!r}"
            )
        payload_env = str(data.get("env") or "")
        if payload_env and payload_env != self.env_name:
            raise RuntimeError(
                f"env_select returned a token scoped to env {payload_env!r}, expected "
                f"target env {self.env_name!r}; refusing silent env drift"
            )
        token = str(data.get("access_token") or "")
        lock_token = str(data.get("lock_token") or "")
        # Record the lock as soon as it is known so a malformed success payload still unlocks.
        self._active_lock_token = lock_token
        if not token or not lock_token:
            raise RuntimeError(
                f"env_select did not return access/lock tokens for env {self.env_name!r}"
            )
        self.mcp.access_token = token
        self.mcp.token_expires_at = time.time() + max(
            30, int(data.get("expires_in") or 3600) - 30
        )

    async def _ensure_target_token_fresh(self) -> None:
        """Re-engage the target env when the env-scoped Bearer has expired.

        Runner-level belt-and-suspenders alongside the MCP client's own
        `_refresh_token` callback (which a replaced/stub client may bypass):
        never let a tool call silently fall back to a home-env token.
        """
        if not self._active_lock_token or not self.env_name:
            return
        token = str(getattr(self.mcp, "access_token", "") or "")
        expires_at = float(getattr(self.mcp, "token_expires_at", 0) or 0)
        if not token or time.time() >= expires_at:
            await self._reauth_target_env()

    async def _release_env_lock(self) -> None:
        """Best-effort unlock: never mask the primary run result/error.

        The active lock token is cleared ONLY after `env_unlock` succeeds:
        if the Bearer has expired, the unlock call's 401 re-auth path
        (`_reauth_target_env` -> `env_select` renewal) still needs the
        current `_active_lock_token` to renew instead of deadlocking on
        our own lock. On failure/exception the token is retained (with a
        warning) so a later retry can release the lock.
        """
        token = self._active_lock_token
        if not token:
            return
        try:
            res = await self.mcp.call_tool(
                "env_unlock", {"env": self.env_name, "lock_token": token}
            )
        except Exception as exc:  # noqa: BLE001 - best effort only
            logger.warning(
                "Failed to release env lock for %s: %s; retaining lock token for retry",
                self.env_name,
                exc,
            )
            return
        if isinstance(res, dict) and res.get("isError"):
            logger.warning(
                "env_unlock for %s returned an error response; retaining lock token for retry",
                self.env_name,
            )
            return
        self._active_lock_token = ""

    async def run(self, task_prompt: str) -> AgentRunResult:
        """Acquire the env lock, run the loop, and always attempt to release it."""
        self._active_lock_token = ""
        try:
            return await self._run_impl(task_prompt)
        finally:
            await self._release_env_lock()

    async def _run_impl(self, task_prompt: str) -> AgentRunResult:
        """Authenticate via OAuth 2.1, discover MCP tools, and execute the autonomous VLM loop."""
        t_start = time.time()
        if self.image_output_dir is not None:
            self.image_output_dir.mkdir(parents=True, exist_ok=True)

        oauth_resp = await self.mcp.authenticate()
        server_info = await self.mcp.initialize()
        mcp_tools = await self.mcp.list_tools()
        await self._engage_env_lock(task_prompt)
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
                            # R28: this text lands in the transcript
                            # step; scrub it with the known-secret set.
                            parse_err = (
                                "Invalid JSON tool arguments: "
                                + redact_sensitive_data(
                                    str(exc), self._known_secret_values(raw_args_str)
                                )
                            )

                    call_t0 = time.time()
                    is_error = False
                    text_parts: list[str] = []
                    image_records: list[dict[str, Any]] = []

                    if parse_err is not None:
                        is_error = True
                        text_parts.append(json.dumps({"error": parse_err}, ensure_ascii=False))
                    else:
                        try:
                            await self._ensure_target_token_fresh()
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
                            # R28: this text is recorded verbatim in the
                            # transcript step (and fed back to the LLM);
                            # scrub exception text with the known-secret
                            # set plus any credential values carried by
                            # the in-flight tool arguments, so even a
                            # bare known literal cannot reach disk.
                            text_parts.append(
                                json.dumps(
                                    {
                                        "error": "MCP tools/call exception: "
                                        + redact_sensitive_data(
                                            str(exc),
                                            self._known_secret_values(t_args),
                                        )
                                    },
                                    ensure_ascii=False,
                                )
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
    # Pure-whitespace values count as omitted (strip before judging), matching
    # the main CLI (host/cli.py agent-run). Fallbacks keep this standalone
    # entry point's existing defaults so omitted and whitespace-only behave
    # identically: env -> "default", agent_name -> "ghostdesk-agent-runner"
    # (parser/runner default; the main CLI uses its "cli-agent-run" label),
    # purpose -> "" (the runner then derives "agent-run: <prompt>" at lock
    # time in `_engage_env_lock`).
    env_name = str(getattr(args, "env", "default") or "").strip() or "default"
    agent_name = (
        str(getattr(args, "agent_name", "ghostdesk-agent-runner") or "").strip()
        or "ghostdesk-agent-runner"
    )
    purpose = str(getattr(args, "purpose", "") or "").strip()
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
        env_name=env_name,
        agent_name=agent_name,
        purpose=purpose,
        lock_ttl=int(getattr(args, "lock_ttl", 86400) or 86400),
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
    parser.add_argument("--env", default="default", help="Target sandbox environment to lock and operate on (default: default)")
    parser.add_argument("--agent-name", default="ghostdesk-agent-runner", help="Stable agent identity recorded on the env lock")
    parser.add_argument("--purpose", default="", help="Human-readable lock purpose (defaults to the task prompt)")
    parser.add_argument("--lock-ttl", type=int, default=86400, help="Env lock lifetime in seconds (default: 86400)")
    parser.add_argument("--transcript", default=None, help="Optional output path for JSON execution transcript")
    parser.add_argument("--image-dir", default=None, help="Optional directory to archive captured PNG screenshots")
    parser.add_argument("--prompt", required=True, help="User task prompt for the agent")
    parsed = parser.parse_args(argv)
    return asyncio.run(_cli_async(parsed))


if __name__ == "__main__":
    raise SystemExit(main())
