"""Streamable HTTP MCP routes (`/mcp`) for GhostDesk Gateway."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

router = APIRouter()

logger = logging.getLogger(__name__)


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

    client_id = str(tok_info["client_id"])
    token_env = str(tok_info.get("env") or "")
    body = await request.body()
    parse_failed = object()
    try:
        msg_peek: Any = json.loads(body)
    except Exception:
        msg_peek = parse_failed

    try:
        await asyncio.to_thread(c.reload)
        _gw._sync_reviewers_after_reload(request.app, c)
    except Exception:
        # Refreshing config from disk is a freshness step, not part of
        # authentication: the Bearer token is already verified here and the
        # process still holds a valid in-memory config (it booted from one).
        # An unreadable or corrupt config.toml must therefore degrade to that
        # in-memory snapshot instead of surfacing as `401 invalid_token` --
        # otherwise a local file-permission problem looks like a rejected
        # OAuth token and the MCP client aborts the whole connection.
        logger.warning(
            "config reload failed for /mcp; serving from in-memory config", exc_info=True
        )

    if msg_peek is parse_failed:
        return JSONResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
            status_code=400,
        )
    msg = msg_peek

    # Global clients issue tokens with `env == ""`; resolve them to an env the
    # client can actually reach (configured default first, else its allow-list)
    # so an operational call never silently targets a denied env.
    env_name = token_env
    if not env_name:
        env_name = str(c.default_env or "")
        allowed = _gw.oauth.client_allowed_envs(c, client_id)
        if allowed and _gw.oauth.ALL_ENVS not in allowed and env_name not in allowed:
            env_name = next(
                (name for name in allowed if c.get_env(name) is not None), env_name
            )

    reviewer = _gw._get_reviewer(request.app, env_name)
    daemon_client = getattr(request.app.state, "daemon_client", None)

    async def _dispatch_one(item: dict[str, Any]) -> dict[str, Any] | None:
        resp = await _gw.handle_jsonrpc_message(
            c,
            env_name,
            item,
            reviewer,
            daemon_client=daemon_client,
            client_id=client_id,
            reviewer_for_env=lambda target_env: _gw._get_reviewer(request.app, target_env),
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
