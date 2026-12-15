"""Streamable HTTP MCP routes (`/mcp`) for GhostDesk Gateway."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

router = APIRouter()

_EXEMPT_TOOLS = ("env_list", "env_select", "env_unlock")


def _peek_tool_names(payload: Any) -> list[str]:
    items = payload if isinstance(payload, list) else [payload]
    names: list[str] = []
    for item in items:
        if isinstance(item, dict) and str(item.get("method") or "") == "tools/call":
            params = item.get("params") if isinstance(item.get("params"), dict) else {}
            names.append(str(params.get("name") or ""))
    return names


@router.get("/mcp")
async def mcp_get() -> Response:
    """Reject GET `/mcp` per Streamable HTTP transport specification."""
    return Response(status_code=405)


@router.post("/mcp")
async def mcp_post(request: Request) -> Response:
    """Authenticate Bearer token, reload disk config, and dispatch MCP JSON-RPC calls."""
    from . import gateway as _gw

    c = request.app.state.cfg
    bearer = _gw._extract_bearer(request)
    if not bearer:
        return _gw._mcp_unauthorized(request, "invalid_token")

    tok_info = _gw.oauth.verify_token(c, bearer)
    if tok_info is None:
        return _gw._mcp_unauthorized(request, "invalid_token")

    env_name = str(tok_info["env"])
    # R19 bound-env-deadlock escape: `env_list` / `env_select` / `env_unlock`
    # must stay reachable when the bound env was deleted or disabled.
    body = await request.body()
    parse_failed = object()
    try:
        msg_peek: Any = json.loads(body)
    except Exception:
        msg_peek = parse_failed

    peeked_names = _peek_tool_names(msg_peek)
    bound_env_exempt = bool(peeked_names) and all(n in _EXEMPT_TOOLS for n in peeked_names)

    try:
        await asyncio.to_thread(c.reload)
        _gw._sync_reviewers_after_reload(request.app, c)
    except Exception:
        if not bound_env_exempt:
            return _gw._mcp_unauthorized(request, "invalid_token")

    env = c.get_env(env_name)
    if env is None or not env.enabled:
        if not bound_env_exempt:
            return _gw._mcp_unauthorized(request, "invalid_token")

    if msg_peek is parse_failed:
        return JSONResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
            status_code=400,
        )
    msg = msg_peek

    reviewer = _gw._get_reviewer(request.app, env_name)
    daemon_client = getattr(request.app.state, "daemon_client", None)
    client_id = str(tok_info["client_id"])

    async def _dispatch_one(item: dict[str, Any]) -> dict[str, Any] | None:
        resp = await _gw.handle_jsonrpc_message(
            c,
            env_name,
            item,
            reviewer,
            daemon_client=daemon_client,
            client_id=client_id,
        )
        _gw._evict_reviewer_on_env_delete(request.app, item, resp)
        params = item.get("params") if isinstance(item.get("params"), dict) else {}
        if str(item.get("method") or "") == "tools/call" and str(params.get("name") or "") in (
            "env_create",
            "env_select",
            "env_delete",
        ):
            _gw._sync_reviewers_after_reload(request.app, c)
        return resp

    if isinstance(msg, list):
        responses: list[dict[str, Any]] = []
        for item in msg:
            if isinstance(item, dict):
                r = await _dispatch_one(item)
                if r is not None:
                    responses.append(r)
        if not responses:
            return Response(status_code=202)
        return JSONResponse(responses)

    if not isinstance(msg, dict):
        return JSONResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}},
            status_code=400,
        )

    method = str(msg.get("method") or "")
    if method.startswith("notifications/") or (msg.get("id") is None and method):
        return Response(status_code=202)

    resp_obj = await _dispatch_one(msg)
    if resp_obj is None:
        return Response(status_code=202)
    return JSONResponse(resp_obj)
