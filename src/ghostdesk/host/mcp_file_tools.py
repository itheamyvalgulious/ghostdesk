"""`file_transfer_token` MCP tool: mint short-lived, `/files/*`-only transfer tokens.

The master OAuth bearer token must never be pasted into a download accelerator
(`aria2c`, `axel`, IDM) or a shell script: it also opens `/mcp` and the WebUI
API and lives for an hour. This tool mints a `gdf_...` token that is accepted
ONLY by `/files/*`, carries an explicit capability scope and optional
box/path restriction, and expires in at most an hour.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote, urlencode

from .config import ENV_NAME_RE, GhostDeskConfig
from . import oauth as _oauth
from .mcp_format import _text_block

DEFAULT_TTL_SECONDS = _oauth.FILE_TOKEN_TTL
MIN_TTL_SECONDS = _oauth.FILE_TOKEN_TTL_MIN
MAX_TTL_SECONDS = _oauth.FILE_TOKEN_TTL_MAX
DOWNLOAD_SCOPES = ("download", "read_write")


def _caller_id(client_id: str | None) -> str:
    return str(client_id or "local-stdio")


def _int_arg(args: dict[str, Any], key: str, default: int) -> int:
    value = args.get(key)
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{key} must be an integer") from None


def _base_url(cfg: GhostDeskConfig) -> str:
    tunnel = str(getattr(cfg, "tunnel_hostname", "") or "").strip().rstrip(".")
    if tunnel:
        return f"https://{tunnel}"
    return f"http://{cfg.gateway_host}:{int(cfg.gateway_port)}"


def _normalize_path(raw_path: str) -> str:
    """Normalize a token path restriction; raise ValueError on traversal."""
    raw = str(raw_path or "").strip().replace("\\", "/")
    if raw.startswith("/"):
        raise ValueError("path must be relative to the box (no leading '/')")
    while raw.startswith("./"):
        raw = raw[2:]
    raw = raw.strip("/")
    if not raw:
        return ""
    if ".." in raw.split("/"):
        raise ValueError("path must not contain '..' segments")
    return raw


async def handle_file_transfer_token(
    cfg: GhostDeskConfig,
    args: dict[str, Any],
    *,
    env_name: str = "",
    client_id: str | None = None,
) -> dict[str, Any]:
    """Mint a scoped `gdf_` transfer token and return ready-to-run client recipes."""
    try:
        ttl = _int_arg(args, "ttl_seconds", DEFAULT_TTL_SECONDS)
    except ValueError as exc:
        return _text_block({"ok": False, "error": str(exc)}, is_error=True)
    ttl = max(MIN_TTL_SECONDS, min(MAX_TTL_SECONDS, ttl))
    scope = str(args.get("scope") or "read_write").strip().lower()
    if scope not in _oauth.FILE_TOKEN_SCOPES:
        return _text_block(
            {
                "ok": False,
                "error": "invalid_scope",
                "scope": scope,
                "allowed": list(_oauth.FILE_TOKEN_SCOPES),
            },
            is_error=True,
        )

    box = str(args.get("box") or "").strip().lower()
    if box not in _oauth.FILE_TOKEN_BOXES:
        return _text_block(
            {
                "ok": False,
                "error": "invalid_box",
                "box": box,
                "allowed": [name for name in _oauth.FILE_TOKEN_BOXES if name],
            },
            is_error=True,
        )

    raw_path = str(args.get("path") or "").strip()
    try:
        path = _normalize_path(raw_path)
    except ValueError as exc:
        return _text_block(
            {"ok": False, "error": "invalid_path", "detail": str(exc)}, is_error=True
        )

    target_env_name = str(args.get("env") or env_name or cfg.default_env or "").strip()
    if not target_env_name or not ENV_NAME_RE.fullmatch(target_env_name):
        return _text_block(
            {
                "ok": False,
                "error": "invalid_env",
                "env": target_env_name,
                "hint": "Pass an existing environment name, or select/lock one first.",
            },
            is_error=True,
        )
    env = cfg.get_env(target_env_name)
    if env is None or not env.enabled:
        return _text_block(
            {
                "ok": False,
                "error": "unknown_env",
                "env": target_env_name,
                "hint": "Create it first with `env_create`, then retry.",
            },
            is_error=True,
        )
    if not _oauth.client_can_access_env(cfg, client_id, target_env_name):
        return _text_block(
            {
                "ok": False,
                "error": "env_forbidden",
                "env": target_env_name,
                "hint": "This OAuth client is not allowed to access that environment.",
            },
            is_error=True,
        )

    try:
        minted = _oauth.issue_file_token(
            cfg,
            client_id=_caller_id(client_id),
            env_name=target_env_name,
            scope=scope,
            box=box,
            path=path,
            ttl=ttl,
        )
    except ValueError as exc:
        return _text_block({"ok": False, "error": str(exc)}, is_error=True)

    token = str(minted["token"])
    base_url = _base_url(cfg)
    download_box = box or "uploads"
    endpoints = {
        "list": f"{base_url}/files",
        "info": f"{base_url}/files/info",
        "download": f"{base_url}/files/download",
        "upload": f"{base_url}/files/upload",
        "multipart_init": f"{base_url}/files/uploads/init",
        "multipart_part": f"{base_url}/files/uploads/{{upload_id}}/part",
        "multipart_status": f"{base_url}/files/uploads/{{upload_id}}",
        "multipart_complete": f"{base_url}/files/uploads/{{upload_id}}/complete",
        "multipart_abort": f"{base_url}/files/uploads/{{upload_id}}",
    }

    query = {"box": download_box}
    if path:
        query["path"] = path
    download_url = f"{endpoints['download']}?{urlencode(query)}"
    init_url = endpoints["multipart_init"]
    part_url = endpoints["multipart_part"]
    status_url = endpoints["multipart_status"]
    complete_url = endpoints["multipart_complete"]
    auth_header = f'-H "Authorization: Bearer {token}"'
    init_body = json.dumps(
        {"box": download_box, "path": path or "big.bin", "total_size": 0, "chunk_size": 8388608}
    )

    examples: dict[str, str] = {
        "head": f'curl -sI {auth_header} "{download_url}"',
        "aria2c_parallel": (
            f'aria2c -x 16 -s 16 -k 1M --header="Authorization: Bearer {token}" '
            f'"{download_url}" -d . -o output.bin'
        ),
        "multipart_init": (
            f"curl -sX POST {auth_header} -H 'Content-Type: application/json' "
            f"\"{init_url}\" -d '{init_body}'"
        ),
        "multipart_part": (
            f'curl -sX PUT {auth_header} -H "Content-Type: application/octet-stream" '
            f'--data-binary @part-1.bin "{part_url}?part_number=1"'
        ),
        "multipart_status": f'curl -s {auth_header} "{status_url}"',
        "multipart_complete": (
            f"curl -sX POST {auth_header} -H 'Content-Type: application/json' "
            f"\"{complete_url}\" -d '{{}}'"
        ),
    }
    if scope in DOWNLOAD_SCOPES:
        examples["curl_download"] = f'curl -fL {auth_header} -o output.bin "{download_url}"'

    payload: dict[str, Any] = {
        "ok": True,
        "token": token,
        "token_type": "Bearer",
        "env": minted["env"],
        "scope": minted["scope"],
        "box": minted["box"] or None,
        "path": minted["path"] or None,
        "ttl_seconds": minted["ttl_seconds"],
        "expires_at": minted["expires_at"],
        "base_url": base_url,
        "endpoints": endpoints,
        "protocols": {
            "download": "http-range-parallel",
            "upload": "multipart-chunk-parallel",
        },
        "max_concurrency": 8,
        "notes": [
            "This token works ONLY on /files/*; /mcp and /api/ui/* reject it (401).",
            "Downloads support Accept-Ranges/ETag/If-Range: use aria2c -x 16 -s 16, axel -n 16 or curl --parallel.",
            "Uploads: POST /files/uploads/init, PUT parts concurrently, GET status to resume, POST complete.",
            "Keep the token out of logs; it expires automatically (max 3600s).",
        ],
        "examples": examples,
    }
    if scope in DOWNLOAD_SCOPES and path:
        # A single self-authenticating URL (accepted only by GET/HEAD download
        # and GET /files/info) for tools that cannot set headers.
        payload["direct_url"] = (
            f"{download_url}&token={quote(token, safe='')}"
        )
    return _text_block(payload)
