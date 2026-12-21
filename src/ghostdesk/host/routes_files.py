"""HTTPS streaming file transfer API (`/files`) for the GhostDesk Gateway.

Raw bytes in / raw bytes out (never base64) so multi-GiB artifacts move at wire
speed over Tailscale Funnel / Cloudflare Tunnel. Every request is authenticated
by an Ed25519-signed API key (streaming bodies verified against
`X-Content-SHA256`), a `gdf_` transfer token, an OAuth 2.1 Bearer token
(honouring `allowed_envs`) or a WebUI session cookie, and every path is confined
to the env workspace.

The transfer size cap is **off by default**: `MAX_FILE_TRANSFER_BYTES <= 0`
means unlimited, so arbitrarily large files stream through. A positive value
(set via `GHOSTDESK_MAX_FILE_TRANSFER_BYTES`) restores the `413 file_too_large`
guard on every path (download, raw/multipart upload, `uploads/init` `total_size`,
and each `uploads/{id}/part`).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
from email.utils import formatdate, parsedate_to_datetime
from pathlib import Path
import re
import secrets
import shutil
import time
from typing import Any
from urllib.parse import quote, unquote

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from ..text_sanitize import resolve_confined_workspace_path
from .api_keys import (
    HEADER_CONTENT_SHA256,
    has_ed25519_headers,
    key_can_access_env,
    verify_ed25519_request,
    write_audit_event,
)
from .config import ENV_NAME_RE, GhostDeskConfig, SandboxEnvConfig
from .mcp_format import _scrub_token_text

router = APIRouter()

#: Optional hard cap for a single transfer. `<= 0` (the default) means
#: **unlimited**: multi-GB uploads/downloads stream end-to-end with no
#: buffering. Set `GHOSTDESK_MAX_FILE_TRANSFER_BYTES` to a positive byte count
#: to restore the `413 file_too_large` guard.
MAX_FILE_TRANSFER_BYTES = int(
    os.environ.get("GHOSTDESK_MAX_FILE_TRANSFER_BYTES", "0")
)
#: Streaming chunk size for both directions (256 KiB: one syscall-friendly
#: block per iteration, ~4x fewer round trips than the old 64 KiB slice).
TRANSFER_CHUNK_BYTES = 256 * 1024
#: Multipart envelope slack allowed on top of the payload cap.
MULTIPART_OVERHEAD_BYTES = 1024 * 1024
VALID_BOXES = ("uploads", "downloads", "workspace")
DEFAULT_LIST_BOX = "workspace"
DEFAULT_UPLOAD_BOX = "uploads"

# --- Parallel multipart upload sessions ------------------------------------
#: Hidden staging root inside every workspace (dot-prefixed so `/files/list`
#: never shows in-flight sessions).
MULTIPART_STAGING_DIR = ".ghostdesk_uploads"
#: Idle lifetime of an upload session before it is garbage-collected.
MULTIPART_UPLOAD_TTL = 3600.0
DEFAULT_MULTIPART_CHUNK_BYTES = 8 * 1024 * 1024
MIN_MULTIPART_CHUNK_BYTES = 64 * 1024
MAX_MULTIPART_CHUNK_BYTES = 64 * 1024 * 1024
MAX_MULTIPART_PARTS = 10000
#: Advisory concurrency hint handed to clients (`aria2c -x`, `curl --parallel`).
MULTIPART_MAX_CONCURRENCY = 8
#: Body cap for the tiny JSON control requests (`init` / `complete`).
MULTIPART_CONTROL_BODY_LIMIT = 64 * 1024
_UPLOAD_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

#: Per-operation capabilities granted by a `gdf_` transfer token's scope.
_SCOPE_ACTIONS: dict[str, frozenset[str]] = {
    "download": frozenset({"list", "info", "download"}),
    "upload": frozenset({"upload", "init", "part", "status", "complete", "abort"}),
    "read_write": frozenset(
        {
            "list",
            "info",
            "download",
            "upload",
            "delete",
            "init",
            "part",
            "status",
            "complete",
            "abort",
        }
    ),
}



class _FileCaller:
    """Resolved caller identity + workspace root for one `/files` request.

    `scope` is `"read_write"` for master OAuth bearers and WebUI sessions, and
    the minted scope (`download` / `upload` / `read_write`) for a `gdf_` file
    transfer token. `box` / `path` carry an optional transfer-token restriction
    (`""` = unrestricted).

    `expected_content_sha256` is set only for Ed25519-signed streaming uploads
    that declared a real digest in `X-Content-SHA256`; the handler must prove
    the bytes it streamed hash to that value before committing the file.
    `ed_client_id` carries the signing key id so mismatch audit events can name
    the caller.
    """

    __slots__ = (
        "env",
        "client_id",
        "workspace_root",
        "scope",
        "box",
        "path",
        "is_file_token",
        "expected_content_sha256",
        "ed_client_id",
    )

    def __init__(
        self,
        env: SandboxEnvConfig,
        client_id: str | None,
        workspace_root: Path,
        *,
        scope: str = "read_write",
        box: str = "",
        path: str = "",
        is_file_token: bool = False,
        expected_content_sha256: str | None = None,
        ed_client_id: str = "",
    ) -> None:
        self.env = env
        self.client_id = client_id
        self.workspace_root = workspace_root
        self.scope = scope
        self.box = box or ""
        self.path = path or ""
        self.is_file_token = is_file_token
        self.expected_content_sha256 = expected_content_sha256 or None
        self.ed_client_id = ed_client_id or ""


def _unauthorized(request: Request) -> JSONResponse:
    """401 with the RFC 9728 resource metadata pointer for MCP/HTTP clients."""
    from . import gateway as _gw

    metadata = f"{_gw._origin(request)}/.well-known/oauth-protected-resource"
    return JSONResponse(
        {
            "ok": False,
            "error": "unauthorized",
            "error_description": "a valid OAuth 2.1 bearer token or WebUI session is required",
        },
        status_code=401,
        headers={"WWW-Authenticate": f'Bearer resource_metadata="{metadata}"'},
    )


def _scope_forbidden(caller: _FileCaller, action: str) -> JSONResponse:
    return JSONResponse(
        {
            "ok": False,
            "error": "scope_forbidden",
            "scope": caller.scope,
            "action": action,
            "hint": (
                "This file transfer token is scope-limited; mint a wider one with "
                "the `file_transfer_token` MCP tool (scope=download|upload|read_write)."
            ),
        },
        status_code=403,
    )


def _action_allowed(scope: str, action: str) -> bool:
    if not action:
        return True
    # Unknown scopes fail closed (empty capability set).
    return action in _SCOPE_ACTIONS.get(scope, frozenset())


def _path_within_restriction(rel_path: str, restriction: str) -> bool:
    """True when `rel_path` is the restricted path itself or a descendant of it."""
    rel = str(rel_path or "").strip().strip("/")
    bound = str(restriction or "").strip().strip("/")
    if not bound:
        return True
    if rel == bound:
        return True
    return rel.startswith(bound + "/")


def _token_restriction_error(
    caller: _FileCaller, box: str, rel_path: str
) -> JSONResponse | None:
    """Enforce a transfer token's optional box / path restriction (403 otherwise)."""
    if not caller.is_file_token:
        return None
    if caller.box and box != caller.box:
        return JSONResponse(
            {
                "ok": False,
                "error": "token_box_forbidden",
                "token_box": caller.box,
                "box": box,
            },
            status_code=403,
        )
    if caller.path and not _path_within_restriction(rel_path, caller.path):
        return JSONResponse(
            {
                "ok": False,
                "error": "token_path_forbidden",
                "token_path": caller.path,
                "path": rel_path,
            },
            status_code=403,
        )
    return None


def _requested_env(request: Request) -> str:
    return (
        request.query_params.get("env")
        or request.headers.get("X-GhostDesk-Env")
        or ""
    ).strip()


def _unknown_env(env_name: str) -> JSONResponse:
    return JSONResponse({"ok": False, "error": "unknown_env", "env": env_name}, status_code=404)


def _forbidden_env(env_name: str) -> JSONResponse:
    return JSONResponse({"ok": False, "error": "env_forbidden", "env": env_name}, status_code=403)


def _workspace_root(cfg: GhostDeskConfig, env: SandboxEnvConfig) -> Path | None:
    root = env.workspace_dir or cfg.workspace_dir
    return Path(root).resolve() if root is not None else None


def _env_access_denied(env_name: str) -> JSONResponse:
    return JSONResponse(
        {"ok": False, "error": "env_access_denied", "env": env_name}, status_code=403
    )


def _ed25519_upload_action(action: str) -> bool:
    """True for the routes whose body is streamed straight to disk."""
    return action in {"upload", "part"}


async def _authenticate_ed25519(
    request: Request,
    cfg: GhostDeskConfig,
    *,
    action: str,
    env_hint: str,
) -> tuple[_FileCaller | None, JSONResponse | None]:
    """Verify an Ed25519-signed `/files` request without buffering big bodies.

    For streaming uploads (`upload` / `part`) that carry `X-Content-SHA256`,
    the declared digest is part of the signature and the body is **never**
    read here (`body_bytes=b""`, `allow_streaming_hash=True`): the handler
    streams it to disk and proves the digest before committing. Everything
    else (GET/HEAD/DELETE, `init`, `complete`, `abort`, or a small upload with
    no hash header) reads the body and hashes it for the signature.
    """
    declared_hash = (request.headers.get(HEADER_CONTENT_SHA256) or "").strip()
    streaming = _ed25519_upload_action(action) and bool(declared_hash)
    if streaming:
        ed_result = verify_ed25519_request(
            request, cfg.state_dir, body_bytes=b"", allow_streaming_hash=True
        )
    else:
        body_bytes = await request.body()
        ed_result = verify_ed25519_request(
            request, cfg.state_dir, body_bytes=body_bytes, allow_streaming_hash=False
        )
    if not ed_result.ok or ed_result.key is None:
        return None, _unauthorized(request)

    env_name = (env_hint or _requested_env(request) or cfg.default_env).strip()
    if not ENV_NAME_RE.fullmatch(env_name):
        return None, _unknown_env(env_name)
    if not key_can_access_env(ed_result.key, env_name):
        return None, _env_access_denied(env_name)
    env = cfg.get_env(env_name)
    if env is None or not env.enabled:
        return None, _unknown_env(env_name)
    root = _workspace_root(cfg, env)
    if root is None:
        return None, JSONResponse(
            {"ok": False, "error": "workspace_unavailable"}, status_code=503
        )
    return (
        _FileCaller(
            env,
            ed_result.key.id,
            root,
            scope="read_write",
            box="",
            path="",
            expected_content_sha256=ed_result.expected_content_sha256,
            ed_client_id=ed_result.key.id,
        ),
        None,
    )


async def _authenticate(
    request: Request,
    *,
    action: str = "",
    env_hint: str = "",
    allow_query_token: bool = False,
) -> tuple[_FileCaller | None, JSONResponse | None]:
    """Resolve the caller via an Ed25519 key, `gdf_` token, OAuth bearer, or WebUI session.

    `action` is the capability required by the route (`list` / `info` /
    `download` / `upload` / `delete` / `init` / `part` / `status` /
    `complete` / `abort`): transfer tokens are scope-checked against it, while
    master bearers, WebUI sessions and Ed25519 keys are always `read_write`.

    `allow_query_token` admits `?token=gdf_...` (some download accelerators can
    only set a URL). Master OAuth tokens are never accepted from the query
    string.
    """
    from . import gateway as _gw

    cfg: GhostDeskConfig = request.app.state.cfg
    if has_ed25519_headers(request):
        return await _authenticate_ed25519(
            request, cfg, action=action, env_hint=env_hint
        )
    bearer = _gw._extract_bearer(request)
    if not bearer and allow_query_token:
        query_token = (request.query_params.get("token") or "").strip()
        if query_token.startswith("gdf_"):
            bearer = query_token
    if bearer:
        if not await _gw._reload_cfg_or_false(request.app):
            return None, _unauthorized(request)
        if bearer.startswith("gdf_"):
            file_info = _gw.oauth.verify_file_token(cfg, bearer)
            if file_info is None:
                return None, _unauthorized(request)
            token_env = str(file_info["env"])
            requested = env_hint or _requested_env(request)
            if requested and requested != token_env:
                return None, _forbidden_env(requested)
            env_name = token_env
            if not ENV_NAME_RE.fullmatch(env_name):
                return None, _unknown_env(env_name)
            env = cfg.get_env(env_name)
            if env is None or not env.enabled:
                return None, _unknown_env(env_name)
            root = _workspace_root(cfg, env)
            if root is None:
                return None, JSONResponse(
                    {"ok": False, "error": "workspace_unavailable"}, status_code=503
                )
            caller = _FileCaller(
                env,
                str(file_info["client_id"]) or None,
                root,
                scope=str(file_info["scope"]),
                box=str(file_info.get("box") or ""),
                path=str(file_info.get("path") or ""),
                is_file_token=True,
            )
            if not _action_allowed(caller.scope, action):
                return None, _scope_forbidden(caller, action)
            return caller, None
        token_info = _gw.oauth.verify_token(cfg, bearer)
        if token_info is None:
            return None, _unauthorized(request)
        client_id = str(token_info["client_id"])
        env_name = (
            env_hint
            or _requested_env(request)
            or str(token_info.get("env") or "")
            or cfg.default_env
        )
        if not ENV_NAME_RE.fullmatch(env_name):
            return None, _unknown_env(env_name)
        if not _gw.oauth.client_can_access_env(cfg, client_id, env_name):
            return None, _forbidden_env(env_name)
        env = cfg.get_env(env_name)
        if env is None or not env.enabled:
            return None, _unknown_env(env_name)
        root = _workspace_root(cfg, env)
        if root is None:
            return None, JSONResponse(
                {"ok": False, "error": "workspace_unavailable"}, status_code=503
            )
        return _FileCaller(env, client_id, root), None

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        if err_resp is not None and err_resp.status_code == 401:
            return None, _unauthorized(request)
        return None, err_resp or _unauthorized(request)
    root = _workspace_root(cfg, env)
    if root is None:
        return None, JSONResponse(
            {"ok": False, "error": "workspace_unavailable"}, status_code=503
        )
    return _FileCaller(env, None, root), None



def _box(request: Request, default: str) -> str:
    return (request.query_params.get("box") or default).strip().lower()


def _box_dir(workspace_root: Path, box: str) -> Path:
    if box == "workspace":
        return workspace_root
    if box in ("uploads", "downloads"):
        return workspace_root / box
    raise ValueError(f"Unsupported box: {box!r}")


def _rel_posix(target: Path, base: Path) -> str:
    try:
        return target.relative_to(base).as_posix()
    except ValueError:
        return target.name


def _container_path(workspace_root: Path, target: Path) -> str:
    return f"/workspace/{_rel_posix(target, workspace_root)}"


def _resolve(workspace_root: Path, box: str, raw_path: str) -> Path:
    return resolve_confined_workspace_path(
        workspace_root, raw_path, box=box, allow_subdirs=True
    )


def _entry(target: Path, workspace_root: Path, box_dir: Path) -> dict[str, Any]:
    stat = target.stat()
    is_dir = target.is_dir()
    return {
        "name": target.name,
        "path": _rel_posix(target, box_dir),
        "container_path": _container_path(workspace_root, target),
        "size": 0 if is_dir else int(stat.st_size),
        "is_dir": is_dir,
        "mtime": float(stat.st_mtime),
    }


def _content_disposition(name: str) -> str:
    """Attachment header with an ASCII fallback plus RFC 5987 UTF-8 filename."""
    ascii_name = name.encode("ascii", "replace").decode("ascii").replace('"', "_")
    return (
        f'attachment; filename="{ascii_name}"; '
        f"filename*=UTF-8''{quote(name, safe='')}"
    )


async def _review(
    request: Request,
    caller: _FileCaller,
    action: str,
    box: str,
    rel_path: str,
) -> JSONResponse | None:
    """Run the host SafetyReviewer's `file_stage` rules; 403 when blocked."""
    from . import gateway as _gw

    decision = await _gw._get_reviewer(request.app, caller.env.name).review(
        "file_stage",
        {"action": action, "box": box, "filename": rel_path, "path": rel_path},
    )
    if decision.verdict == "block":
        return JSONResponse(
            {
                "ok": False,
                "error": decision.reason,
                "rule_id": decision.rule_id,
                "steering_prompt": decision.steering_prompt,
            },
            status_code=403,
        )
    return None


def _bad_request(exc: Exception) -> JSONResponse:
    return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)


# ---------------------------------------------------------------------------
# Listing & metadata
# ---------------------------------------------------------------------------


@router.get("/files")
@router.get("/files/list")
async def list_files(request: Request) -> JSONResponse:
    """List entries inside a workspace box (`uploads` / `downloads` / `workspace`)."""
    caller, err_resp = await _authenticate(request, action="list")
    if caller is None:
        assert err_resp is not None
        return err_resp

    box = _box(request, DEFAULT_LIST_BOX)
    if box not in VALID_BOXES:
        return JSONResponse(
            {"ok": False, "error": "invalid_box", "boxes": list(VALID_BOXES)}, status_code=400
        )
    box_dir = _box_dir(caller.workspace_root, box)
    raw_path = (request.query_params.get("path") or "").strip()
    try:
        target = _resolve(caller.workspace_root, box, raw_path) if raw_path else box_dir
    except ValueError as exc:
        return _bad_request(exc)
    rel_dir = _rel_posix(target, box_dir) if target != box_dir else ""
    restricted = _token_restriction_error(caller, box, rel_dir)
    if restricted is not None:
        return restricted

    if not target.is_dir():
        return JSONResponse(
            {"ok": False, "error": "not_a_directory", "path": _rel_posix(target, box_dir)},
            status_code=404,
        )

    entries: list[dict[str, Any]] = []
    try:
        for child in sorted(target.iterdir(), key=lambda p: p.name):
            if child.name.startswith("."):
                continue
            try:
                entries.append(_entry(child, caller.workspace_root, box_dir))
            except OSError:
                continue
    except OSError as exc:
        return _bad_request(exc)
    return JSONResponse(entries, headers={"X-GhostDesk-Env": caller.env.name})


@router.get("/files/info")
async def file_info(request: Request) -> JSONResponse:
    """Return metadata for a single confined workspace path."""
    caller, err_resp = await _authenticate(
        request, action="info", allow_query_token=True
    )
    if caller is None:
        assert err_resp is not None
        return err_resp

    box = _box(request, DEFAULT_LIST_BOX)
    if box not in VALID_BOXES:
        return JSONResponse(
            {"ok": False, "error": "invalid_box", "boxes": list(VALID_BOXES)}, status_code=400
        )
    raw_path = (request.query_params.get("path") or "").strip()
    if not raw_path:
        return JSONResponse({"ok": False, "error": "path is required"}, status_code=400)
    box_dir = _box_dir(caller.workspace_root, box)
    try:
        target = _resolve(caller.workspace_root, box, raw_path)
    except ValueError as exc:
        return _bad_request(exc)
    restricted = _token_restriction_error(caller, box, _rel_posix(target, box_dir))
    if restricted is not None:
        return restricted
    if not target.exists():
        return JSONResponse(
            {"ok": False, "error": "not_found", "path": _rel_posix(target, box_dir)},
            status_code=404,
        )
    try:
        entry = _entry(target, caller.workspace_root, box_dir)
    except OSError:
        return JSONResponse(
            {"ok": False, "error": "not_found", "path": _rel_posix(target, box_dir)},
            status_code=404,
        )
    return JSONResponse({"ok": True, "env": caller.env.name, "box": box, **entry})


# ---------------------------------------------------------------------------
# Download (streamed raw bytes, RFC 9110 range / ETag / If-Range)
# ---------------------------------------------------------------------------


def _iter_file(path: Path, chunk_size: int = TRANSFER_CHUNK_BYTES):
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            yield chunk


def _iter_file_range(
    path: Path, start: int, length: int, chunk_size: int = TRANSFER_CHUNK_BYTES
):
    """Yield exactly `length` bytes of `path` starting at `start`."""
    remaining = max(int(length), 0)
    with path.open("rb") as handle:
        handle.seek(max(int(start), 0))
        while remaining > 0:
            chunk = handle.read(min(chunk_size, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
            yield chunk


def _etag_for(stat_result: os.stat_result) -> str:
    """Strong ETag from inode + size + mtime (changes whenever bytes change).

    Inode and nanosecond mtime together survive the classic
    "same size, same second" collision that a plain `size-mtime` ETag misses
    when a file is replaced twice within one timestamp tick.
    """
    return (
        f'"{int(stat_result.st_ino):x}-{int(stat_result.st_size):x}'
        f'-{int(stat_result.st_mtime_ns):x}"'
    )


def _parse_range_header(header_value: str, size: int) -> tuple[str, int, int]:
    """Parse one `bytes=` range spec into `(status, start, end_inclusive)`.

    `status` is one of:
    - `"ok"`: a satisfiable single range (inclusive `start`/`end`).
    - `"unsatisfiable"`: syntactically valid but outside the representation
      (`start >= size`, `bytes=-0`, or any range on an empty file) -> 416.
    - `"ignore"`: unsupported/ambiguous (multiple ranges, invalid syntax,
      wrong unit, `last < first`) -> the route serves the full 200 body,
      which RFC 9110 §14.2 explicitly permits.
    """
    raw = str(header_value or "").strip()
    match = re.fullmatch(r"bytes\s*=\s*(.*)", raw, re.I | re.S)
    if not match:
        return ("ignore", 0, 0)
    spec = match.group(1).strip()
    if not spec or "," in spec:
        # Multi-range responses (`multipart/byteranges`) are not offered;
        # clients like aria2c/axel issue one single-range request per worker.
        return ("ignore", 0, 0)
    parts = re.fullmatch(r"(\d*)\s*-\s*(\d*)", spec)
    if parts is None:
        return ("ignore", 0, 0)
    first, last = parts.group(1), parts.group(2)
    if not first and not last:
        return ("ignore", 0, 0)
    if not first:
        suffix = int(last)
        if suffix <= 0 or size <= 0:
            return ("unsatisfiable", 0, 0)
        return ("ok", max(0, size - suffix), size - 1)
    start = int(first)
    if last:
        end = int(last)
        if end < start:
            return ("ignore", 0, 0)
    else:
        end = size - 1
    if start >= size:
        return ("unsatisfiable", 0, 0)
    return ("ok", start, min(end, size - 1))


def _if_range_matches(header_value: str, etag: str, mtime: float) -> bool:
    """True when `If-Range` still describes the current representation.

    Entity tags use the RFC 9110 strong comparison (a `W/` tag never matches
    for `If-Range`); an HTTP-date is satisfied when the file was not modified
    after it. Anything unparsable means "resend the whole body".
    """
    raw = str(header_value or "").strip()
    if not raw:
        return False
    if raw.startswith("W/"):
        return False
    if raw.startswith('"'):
        return raw == etag
    try:
        parsed = parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return False
    if parsed is None:
        return False
    try:
        return int(parsed.timestamp()) >= int(mtime)
    except (OverflowError, OSError, ValueError):
        return False


def _download_common_headers(
    caller: _FileCaller, target: Path, stat_result: os.stat_result, etag: str
) -> dict[str, str]:
    return {
        "Accept-Ranges": "bytes",
        "ETag": etag,
        "Last-Modified": formatdate(stat_result.st_mtime, usegmt=True),
        "Cache-Control": "no-store",
        "Content-Disposition": _content_disposition(target.name),
        "X-GhostDesk-Env": caller.env.name,
        "X-GhostDesk-Parallelism": "ranges+multipart",
    }


async def _handle_download(request: Request):
    """Shared GET/HEAD `/files/download` implementation."""
    is_head = request.method.upper() == "HEAD"
    caller, err_resp = await _authenticate(
        request, action="download", allow_query_token=True
    )
    if caller is None:
        assert err_resp is not None
        return err_resp

    box = _box(request, DEFAULT_LIST_BOX)
    if box not in VALID_BOXES:
        return JSONResponse(
            {"ok": False, "error": "invalid_box", "boxes": list(VALID_BOXES)}, status_code=400
        )
    raw_path = (request.query_params.get("path") or "").strip()
    if not raw_path:
        return JSONResponse({"ok": False, "error": "path is required"}, status_code=400)
    box_dir = _box_dir(caller.workspace_root, box)
    try:
        target = _resolve(caller.workspace_root, box, raw_path)
    except ValueError as exc:
        return _bad_request(exc)
    rel_path = _rel_posix(target, box_dir)
    restricted = _token_restriction_error(caller, box, rel_path)
    if restricted is not None:
        return restricted
    if not target.is_file():
        return JSONResponse(
            {"ok": False, "error": "not_found", "path": rel_path},
            status_code=404,
        )
    blocked = await _review(request, caller, "download", box, rel_path)
    if blocked is not None:
        return blocked
    try:
        stat_result = target.stat()
    except OSError as exc:
        return _bad_request(exc)
    size = int(stat_result.st_size)
    if MAX_FILE_TRANSFER_BYTES > 0 and size > MAX_FILE_TRANSFER_BYTES:
        return JSONResponse(
            {
                "ok": False,
                "error": "file_too_large",
                "size": size,
                "max_bytes": MAX_FILE_TRANSFER_BYTES,
            },
            status_code=413,
        )
    etag = _etag_for(stat_result)
    headers = _download_common_headers(caller, target, stat_result, etag)

    range_header = (request.headers.get("range") or "").strip()
    if_range = (request.headers.get("if-range") or "").strip()
    if range_header and (not if_range or _if_range_matches(if_range, etag, stat_result.st_mtime)):
        status, start, end = _parse_range_header(range_header, size)
        if status == "ok":
            length = end - start + 1
            part_headers = dict(headers)
            part_headers["Content-Range"] = f"bytes {start}-{end}/{size}"
            part_headers["Content-Length"] = str(length)
            if is_head:
                return Response(
                    status_code=206,
                    headers=part_headers,
                    media_type="application/octet-stream",
                )
            return StreamingResponse(
                _iter_file_range(target, start, length),
                status_code=206,
                media_type="application/octet-stream",
                headers=part_headers,
            )
        if status == "unsatisfiable":
            return Response(
                status_code=416,
                headers={
                    "Content-Range": f"bytes */{size}",
                    "Accept-Ranges": "bytes",
                    "ETag": etag,
                    "Content-Length": "0",
                },
            )

    full_headers = dict(headers)
    full_headers["Content-Length"] = str(size)
    if is_head:
        return Response(
            status_code=200, headers=full_headers, media_type="application/octet-stream"
        )
    return StreamingResponse(
        _iter_file(target),
        media_type="application/octet-stream",
        headers=full_headers,
    )


@router.get("/files/download")
async def download_file(request: Request):
    """Stream a confined file as raw bytes with `Content-Length` / `Content-Disposition`."""
    return await _handle_download(request)


@router.head("/files/download")
async def download_file_head(request: Request):
    """`HEAD /files/download`: metadata + `Accept-Ranges` / `ETag`, no body."""
    return await _handle_download(request)



# ---------------------------------------------------------------------------
# Upload (multipart or raw body, streamed to an atomic temp file)
# ---------------------------------------------------------------------------


def _upload_response(
    caller: _FileCaller,
    box: str,
    box_dir: Path,
    target: Path,
    size: int,
    sha256: str,
) -> JSONResponse:
    return JSONResponse(
        {
            "ok": True,
            "env": caller.env.name,
            "box": box,
            "path": _rel_posix(target, box_dir),
            "container_path": _container_path(caller.workspace_root, target),
            "size": size,
            "sha256": sha256,
        }
    )


class _TooLargeError(Exception):
    """Payload exceeded `MAX_FILE_TRANSFER_BYTES` while streaming."""


class _SizeMismatchError(Exception):
    """Assembled multipart payload did not match the declared `total_size`."""

    def __init__(self, size: int, expected: int) -> None:
        super().__init__(f"size {size} != expected {expected}")
        self.size = size
        self.expected = expected


class _Sha256MismatchError(Exception):
    """Assembled multipart payload did not match the expected `sha256`."""

    def __init__(self, actual: str, expected: str) -> None:
        super().__init__(f"sha256 {actual} != expected {expected}")
        self.actual = actual
        self.expected = expected


class _ContentShaMismatchError(Exception):
    """Streamed body did not match the Ed25519-signed `X-Content-SHA256`."""

    def __init__(self, actual: str, expected: str) -> None:
        super().__init__(f"content sha256 {actual} != signed {expected}")
        self.actual = actual
        self.expected = expected


def _reject_content_sha_mismatch(request: Request, caller: _FileCaller) -> JSONResponse:
    """Audit a signed-digest mismatch and answer 401 (temp file already gone)."""
    cfg: GhostDeskConfig | None = getattr(request.app.state, "cfg", None)
    if cfg is not None:
        try:
            write_audit_event(
                cfg.state_dir,
                method=request.method,
                path=request.url.path,
                query=request.url.query or "",
                client=caller.ed_client_id,
                ok=False,
                reason="content_sha256_mismatch",
            )
        except Exception:  # pragma: no cover - audit must never break a request
            pass
    return _unauthorized(request)


class _HashingStream:
    """Async iterator wrapper that hashes every raw chunk it forwards.

    Used to compute the SHA-256 of a whole `multipart/form-data` body (envelope
    included) while the streaming parser consumes it, so a signed
    `X-Content-SHA256` can be proven with one sequential pass and no buffering.
    """

    __slots__ = ("_stream", "_digest")

    def __init__(self, stream: Any, digest: Any) -> None:
        self._stream = stream
        self._digest = digest

    def __aiter__(self) -> "_HashingStream":
        return self

    async def __anext__(self) -> bytes:
        chunk = await self._stream.__anext__()
        if chunk:
            self._digest.update(chunk)
        return chunk


def _safe_unlink(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


class _AtomicUpload:
    """Stream bytes into a sibling temp file, then `os.replace` onto the target.

    Writing to `.<name>.<random>.upload` in the destination directory keeps the
    final `os.replace` atomic on the same filesystem, so a partially received
    or over-limit body never leaves a truncated visible file behind.
    """

    __slots__ = ("target", "tmp", "size", "_digest", "_handle")

    def __init__(self, target: Path) -> None:
        self.target = target
        self.tmp = target.parent / f".{target.name}.{secrets.token_hex(8)}.upload"
        self.size = 0
        self._digest = hashlib.sha256()
        self._handle: Any = None

    def __enter__(self) -> "_AtomicUpload":
        self.target.parent.mkdir(parents=True, exist_ok=True)
        self._handle = self.tmp.open("wb")
        return self

    def write(self, chunk: bytes) -> None:
        self.size += len(chunk)
        if MAX_FILE_TRANSFER_BYTES > 0 and self.size > MAX_FILE_TRANSFER_BYTES:
            raise _TooLargeError()
        self._handle.write(chunk)
        self._digest.update(chunk)

    def digest(self) -> str:
        """SHA-256 of everything written so far (verify before `commit`)."""
        return self._digest.hexdigest()

    def commit(self, expected_sha256: str | None = None) -> tuple[int, str]:
        """Verify the streamed digest (when signed), then publish the file."""
        actual = self._digest.hexdigest()
        if expected_sha256 and actual != expected_sha256:
            # Nothing is published: the caller's `with` block unlinks the temp.
            raise _ContentShaMismatchError(actual, expected_sha256)
        self._handle.flush()
        os.fsync(self._handle.fileno())
        self._handle.close()
        self._handle = None
        os.replace(self.tmp, self.target)
        return self.size, actual

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._handle is not None:
            try:
                self._handle.close()
            except OSError:
                pass
            self._handle = None
        if self.tmp.exists():
            try:
                self.tmp.unlink()
            except OSError:
                pass


def _too_large_response(limit: int | None = None) -> JSONResponse:
    max_bytes = MAX_FILE_TRANSFER_BYTES if limit is None else int(limit)
    return JSONResponse(
        {"ok": False, "error": "file_too_large", "max_bytes": max_bytes}, status_code=413
    )


# ---------------------------------------------------------------------------
# Minimal streaming `multipart/form-data` reader
#
# `python-multipart` is not a GhostDesk dependency, so `request.form()` cannot
# parse uploads. This stdlib-only reader streams the first file part straight
# into the atomic temp file (bounded memory: only a boundary-sized tail is held
# back) and never buffers a whole part in memory.
# ---------------------------------------------------------------------------

_PART_HEADER_LINE_LIMIT = 16 * 1024
_PART_HEADER_TOTAL_LIMIT = 64 * 1024
_MULTIPART_FIELD_LIMIT = 64 * 1024


class _MultipartError(Exception):
    """Malformed `multipart/form-data` body (mapped to HTTP 400)."""


def _boundary_from_content_type(content_type: str) -> bytes:
    match = re.search(r'boundary\s*=\s*"([^"]+)"|boundary\s*=\s*([^;\s]+)', content_type, re.I)
    if not match:
        raise _MultipartError("multipart boundary is required")
    raw = (match.group(1) or match.group(2) or "").strip()
    if not raw or len(raw) > 200:
        raise _MultipartError("invalid multipart boundary")
    return raw.encode("latin-1", "replace")


def _unquote_header_value(raw: str) -> str:
    return re.sub(r"\\(.)", r"\1", raw)


def _parse_content_disposition(headers: str) -> tuple[str, str | None]:
    """Extract `(name, filename)` from a part's `Content-Disposition` header."""
    name = ""
    filename: str | None = None
    quoted = re.search(r'\bname\s*=\s*"((?:[^"\\]|\\.)*)"', headers, re.I | re.S)
    if quoted:
        name = _unquote_header_value(quoted.group(1))
    else:
        bare = re.search(r"\bname\s*=\s*([^;\s]+)", headers, re.I)
        if bare:
            name = bare.group(1).strip()
    ext = re.search(r"\bfilename\*\s*=\s*([A-Za-z0-9!#$&+\-.^_`|~]+)''([^;\s]+)", headers, re.I)
    if ext:
        filename = unquote(ext.group(2), encoding=ext.group(1) or "utf-8", errors="replace")
    else:
        quoted_file = re.search(
            r'\bfilename\s*=\s*"((?:[^"\\]|\\.)*)"', headers, re.I | re.S
        )
        if quoted_file:
            filename = _unquote_header_value(quoted_file.group(1))
        else:
            bare_file = re.search(r"\bfilename\s*=\s*([^;\s]+)", headers, re.I)
            if bare_file:
                filename = bare_file.group(1).strip()
    return name, filename or None


class _MultipartPart:
    """One parsed part: headers plus an async chunk iterator over its body."""

    __slots__ = ("name", "filename", "headers_text", "_parser")

    def __init__(self, parser: "_MultipartStream", name: str, filename: str | None, headers_text: str) -> None:
        self._parser = parser
        self.name = name
        self.filename = filename
        self.headers_text = headers_text

    async def chunks(self) -> Any:
        async for chunk in self._parser._iter_body():
            yield chunk


class _MultipartStream:
    """Streaming multipart reader that yields parts one at a time."""

    def __init__(self, stream: Any, boundary: bytes) -> None:
        self._stream = stream
        self._buffer = bytearray()
        self._eof = False
        self._boundary = boundary
        self._delimiter = b"\r\n--" + boundary
        self._body_pending = False

    async def _fill(self) -> bool:
        if self._eof:
            return False
        try:
            chunk = await self._stream.__anext__()
        except StopAsyncIteration:
            self._eof = True
            return False
        if chunk:
            self._buffer.extend(chunk)
        return True

    async def _read_line(self) -> bytes:
        while True:
            idx = self._buffer.find(b"\r\n")
            if idx >= 0:
                line = bytes(self._buffer[:idx])
                del self._buffer[: idx + 2]
                return line
            if len(self._buffer) > _PART_HEADER_LINE_LIMIT:
                raise _MultipartError("multipart header line too long")
            if not await self._fill():
                raise _MultipartError("unexpected end of multipart body")

    async def _skip_preamble(self) -> bool:
        marker = b"--" + self._boundary
        for _ in range(64):
            line = await self._read_line()
            if line == marker:
                return True
            if line.strip() == marker + b"--":
                return False
        raise _MultipartError("multipart boundary not found")

    async def _read_part_headers(self) -> str:
        total = 0
        lines: list[str] = []
        while True:
            line = await self._read_line()
            if not line:
                return "\r\n".join(lines)
            total += len(line)
            if total > _PART_HEADER_TOTAL_LIMIT:
                raise _MultipartError("multipart part headers too large")
            lines.append(line.decode("utf-8", "replace"))

    async def _iter_body(self) -> Any:
        """Yield the current part body until the next boundary delimiter."""
        keep = len(self._delimiter) - 1
        self._body_pending = True
        try:
            while True:
                idx = self._buffer.find(self._delimiter)
                if idx >= 0:
                    if idx:
                        yield bytes(self._buffer[:idx])
                    del self._buffer[: idx + len(self._delimiter)]
                    return
                if self._eof:
                    raise _MultipartError("unterminated multipart part")
                if len(self._buffer) > keep:
                    emit = len(self._buffer) - keep
                    yield bytes(self._buffer[:emit])
                    del self._buffer[:emit]
                await self._fill()
        finally:
            self._body_pending = False

    async def parts(self) -> Any:
        """Yield `_MultipartPart` objects; each body must be fully consumed."""
        if not await self._skip_preamble():
            return
        while True:
            headers_text = await self._read_part_headers()
            name, filename = _parse_content_disposition(headers_text)
            part = _MultipartPart(self, name, filename, headers_text)
            yield part
            if self._body_pending:
                raise _MultipartError("multipart part body was not consumed")
            terminator = await self._read_line()
            if terminator == b"--":
                return
            if terminator != b"":
                raise _MultipartError("malformed multipart boundary")


def _discard_part(part: _MultipartPart) -> Any:
    """Consume a non-file part, capped so a giant field cannot exhaust memory."""

    async def _run() -> None:
        seen = 0
        async for chunk in part.chunks():
            seen += len(chunk)
            if seen > _MULTIPART_FIELD_LIMIT:
                raise _MultipartError("multipart field too large")

    return _run()


async def _handle_upload(request: Request) -> JSONResponse:
    caller, err_resp = await _authenticate(request, action="upload")
    if caller is None:
        assert err_resp is not None
        return err_resp

    box = _box(request, DEFAULT_UPLOAD_BOX)
    if box not in VALID_BOXES:
        return JSONResponse(
            {"ok": False, "error": "invalid_box", "boxes": list(VALID_BOXES)}, status_code=400
        )
    raw_path = (request.query_params.get("path") or "").strip()
    content_type = (request.headers.get("content-type") or "").strip()
    is_multipart = content_type.lower().startswith("multipart/form-data")
    box_dir = _box_dir(caller.workspace_root, box)

    declared_len = (request.headers.get("content-length") or "").strip()
    if MAX_FILE_TRANSFER_BYTES > 0 and declared_len.isdigit():
        allowed_len = MAX_FILE_TRANSFER_BYTES + (MULTIPART_OVERHEAD_BYTES if is_multipart else 0)
        if int(declared_len) > allowed_len:
            return _too_large_response()

    if is_multipart:
        try:
            boundary = _boundary_from_content_type(content_type)
        except _MultipartError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        # One sequential pass hashes the *raw* body (envelope included) so a
        # signed `X-Content-SHA256` can be proven without buffering anything.
        body_digest = hashlib.sha256()
        hashing_stream = _HashingStream(request.stream().__aiter__(), body_digest)
        parser = _MultipartStream(hashing_stream, boundary)
        expected_sha = caller.expected_content_sha256
        try:
            async for part in parser.parts():
                if part.filename is None:
                    await _discard_part(part)
                    continue
                rel_name = raw_path or Path(part.filename).name
                if not rel_name:
                    return JSONResponse({"ok": False, "error": "path is required"}, status_code=400)
                try:
                    target = _resolve(caller.workspace_root, box, rel_name)
                except ValueError as exc:
                    return _bad_request(exc)
                rel_path = _rel_posix(target, box_dir)
                restricted = _token_restriction_error(caller, box, rel_path)
                if restricted is not None:
                    return restricted
                blocked = await _review(
                    request, caller, "upload", box, rel_path
                )
                if blocked is not None:
                    return blocked
                with _AtomicUpload(target) as upload:
                    async for chunk in part.chunks():
                        upload.write(chunk)
                    if expected_sha:
                        # Drain the epilogue so the digest covers every byte
                        # the client hashed, then prove it before publishing.
                        async for _trailing in hashing_stream:
                            pass
                        if body_digest.hexdigest() != expected_sha:
                            raise _ContentShaMismatchError(
                                body_digest.hexdigest(), expected_sha
                            )
                    size, digest = upload.commit()
                return _upload_response(caller, box, box_dir, target, size, digest)
        except _MultipartError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        except _ContentShaMismatchError:
            return _reject_content_sha_mismatch(request, caller)
        except _TooLargeError:
            return _too_large_response()
        except OSError as exc:
            return JSONResponse(
                {"ok": False, "error": _scrub_token_text(str(exc), caller.env.daemon_token)},
                status_code=500,
            )
        return JSONResponse(
            {"ok": False, "error": "multipart field 'file' is required"}, status_code=400
        )

    if not raw_path:
        return JSONResponse(
            {"ok": False, "error": "path is required for a raw body upload"}, status_code=400
        )
    try:
        target = _resolve(caller.workspace_root, box, raw_path)
    except ValueError as exc:
        return _bad_request(exc)
    rel_path = _rel_posix(target, box_dir)
    restricted = _token_restriction_error(caller, box, rel_path)
    if restricted is not None:
        return restricted
    blocked = await _review(request, caller, "upload", box, rel_path)
    if blocked is not None:
        return blocked

    try:
        with _AtomicUpload(target) as upload:
            async for chunk in request.stream():
                if chunk:
                    upload.write(chunk)
            size, digest = upload.commit(caller.expected_content_sha256)
    except _ContentShaMismatchError:
        return _reject_content_sha_mismatch(request, caller)
    except _TooLargeError:
        return _too_large_response()
    except OSError as exc:
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), caller.env.daemon_token)},
            status_code=500,
        )
    return _upload_response(caller, box, box_dir, target, size, digest)


@router.post("/files/upload")
async def upload_file_post(request: Request) -> JSONResponse:
    """Upload via `multipart/form-data` (`file` field) or a raw binary body."""
    return await _handle_upload(request)


@router.put("/files/upload")
async def upload_file_put(request: Request) -> JSONResponse:
    """Idempotent alias of `POST /files/upload`."""
    return await _handle_upload(request)


# ---------------------------------------------------------------------------
# Parallel multipart chunk upload sessions
#
# `POST /files/uploads/init` opens a staging session; clients then `PUT` each
# chunk to `/files/uploads/{upload_id}/part?part_number=N` concurrently (over
# parallel HTTP/2 / HTTP/3 streams, or several connections), poll progress with
# `GET /files/uploads/{upload_id}`, and atomically assemble the target with
# `POST /files/uploads/{upload_id}/complete`. Parts are written to a sibling
# temp file and `os.replace`d, so an interrupted chunk never leaves a corrupt
# part, and the final assembly only `os.replace`s the target after the whole
# payload (plus optional `sha256`) verified.
# ---------------------------------------------------------------------------

_UPLOAD_LOCKS: dict[str, asyncio.Lock] = {}


def _upload_lock(key: str) -> asyncio.Lock:
    """Process-local lock serialising part commits + completion per session."""
    lock = _UPLOAD_LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _UPLOAD_LOCKS[key] = lock
    return lock


def _drop_upload_lock(key: str) -> None:
    _UPLOAD_LOCKS.pop(key, None)


def _staging_root(workspace_root: Path) -> Path:
    return workspace_root / MULTIPART_STAGING_DIR


def _staging_dir(workspace_root: Path, upload_id: str) -> Path | None:
    raw = str(upload_id or "").strip()
    if not _UPLOAD_ID_RE.fullmatch(raw):
        return None
    return _staging_root(workspace_root) / raw


def _parts_dir(staging: Path) -> Path:
    return staging / "parts"


def _read_session_file(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _write_session_file(staging: Path, session: dict[str, Any]) -> None:
    staging.mkdir(parents=True, exist_ok=True)
    tmp = staging / f".session.{secrets.token_hex(6)}.tmp"
    tmp.write_text(json.dumps(session, ensure_ascii=False), "utf-8")
    os.replace(tmp, staging / "session.json")


def _sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(TRANSFER_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _cleanup_expired_uploads(workspace_root: Path, now: float | None = None) -> int:
    """Lazily remove expired/orphaned staging sessions (called on `init`)."""
    ts = time.time() if now is None else float(now)
    root = _staging_root(workspace_root)
    if not root.is_dir():
        return 0
    removed = 0
    try:
        children = list(root.iterdir())
    except OSError:
        return 0
    for child in children:
        if not child.is_dir():
            continue
        session = _read_session_file(child / "session.json")
        try:
            mtime = child.stat().st_mtime
        except OSError:
            continue
        if session is None:
            # A crashed `init` can leave a session-less skeleton behind; only
            # collect it once it is well past the normal TTL.
            if ts - mtime > MULTIPART_UPLOAD_TTL * 2:
                shutil.rmtree(child, ignore_errors=True)
                _drop_upload_lock(str(child))
                removed += 1
            continue
        expires = float(session.get("expires_at") or 0.0)
        if expires <= ts:
            shutil.rmtree(child, ignore_errors=True)
            _drop_upload_lock(str(child))
            removed += 1
    return removed


def _upload_urls(upload_id: str) -> dict[str, str]:
    return {
        "status_url": f"/files/uploads/{upload_id}",
        "part_url_template": f"/files/uploads/{upload_id}/part?part_number={{part_number}}",
        "complete_url": f"/files/uploads/{upload_id}/complete",
        "abort_url": f"/files/uploads/{upload_id}",
    }


def _session_payload(
    caller: _FileCaller, staging: Path, session: dict[str, Any]
) -> dict[str, Any]:
    box = str(session.get("box") or DEFAULT_UPLOAD_BOX)
    rel = str(session.get("path") or "")
    target = caller.workspace_root / str(session.get("target_rel") or "")
    return {
        "upload_id": str(session.get("upload_id") or staging.name),
        "env": caller.env.name,
        "box": box,
        "path": rel,
        "container_path": _container_path(caller.workspace_root, target),
        "total_size": session.get("total_size"),
        "chunk_size": int(session.get("chunk_size") or DEFAULT_MULTIPART_CHUNK_BYTES),
        "sha256": session.get("sha256") or None,
        "created_at": session.get("created_at"),
        "expires_at": session.get("expires_at"),
        "max_concurrency": MULTIPART_MAX_CONCURRENCY,
        **_upload_urls(staging.name),
    }


async def _read_json_control_body(
    request: Request, *, allow_empty: bool = False
) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    """Read a small JSON control body (bounded, object-only)."""
    declared = (request.headers.get("content-length") or "").strip()
    if declared.isdigit() and int(declared) > MULTIPART_CONTROL_BODY_LIMIT:
        return None, JSONResponse(
            {
                "ok": False,
                "error": "body_too_large",
                "max_bytes": MULTIPART_CONTROL_BODY_LIMIT,
            },
            status_code=413,
        )
    try:
        raw = await request.body()
    except Exception as exc:  # pragma: no cover - transport failure
        return None, _bad_request(exc)
    if len(raw) > MULTIPART_CONTROL_BODY_LIMIT:
        return None, JSONResponse(
            {
                "ok": False,
                "error": "body_too_large",
                "max_bytes": MULTIPART_CONTROL_BODY_LIMIT,
            },
            status_code=413,
        )
    if not raw.strip():
        if allow_empty:
            return {}, None
        return None, JSONResponse(
            {"ok": False, "error": "json body is required"}, status_code=400
        )
    try:
        payload = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None, JSONResponse(
            {"ok": False, "error": "invalid_json"}, status_code=400
        )
    if not isinstance(payload, dict):
        return None, JSONResponse(
            {"ok": False, "error": "invalid_json", "detail": "expected a JSON object"},
            status_code=400,
        )
    return payload, None


def _upload_session_error(
    caller: _FileCaller, staging: Path | None, *, now: float | None = None
) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    """Load a session and enforce existence + expiry (+ token restrictions)."""
    if staging is None:
        return None, JSONResponse(
            {"ok": False, "error": "invalid_upload_id"}, status_code=400
        )
    session = _read_session_file(staging / "session.json")
    if session is None:
        return None, JSONResponse(
            {"ok": False, "error": "upload_not_found", "upload_id": staging.name},
            status_code=404,
        )
    ts = time.time() if now is None else float(now)
    if float(session.get("expires_at") or 0.0) <= ts:
        return None, JSONResponse(
            {
                "ok": False,
                "error": "upload_expired",
                "upload_id": staging.name,
                "expires_at": session.get("expires_at"),
            },
            status_code=410,
        )
    box = str(session.get("box") or DEFAULT_UPLOAD_BOX)
    restricted = _token_restriction_error(caller, box, str(session.get("path") or ""))
    if restricted is not None:
        return None, restricted
    if str(session.get("env") or "") != caller.env.name:
        return None, _forbidden_env(str(session.get("env") or ""))
    return session, None


@router.post("/files/uploads/init")
async def init_upload_session(request: Request) -> JSONResponse:
    """Open a parallel multipart upload session for one confined target path."""
    body, body_err = await _read_json_control_body(request)
    if body_err is not None:
        return body_err
    assert body is not None

    caller, err_resp = await _authenticate(
        request, action="init", env_hint=str(body.get("env") or "").strip()
    )
    if caller is None:
        assert err_resp is not None
        return err_resp

    box = str(body.get("box") or DEFAULT_UPLOAD_BOX).strip().lower()
    if box not in VALID_BOXES:
        return JSONResponse(
            {"ok": False, "error": "invalid_box", "boxes": list(VALID_BOXES)}, status_code=400
        )
    raw_path = str(body.get("path") or "").strip()
    if not raw_path:
        return JSONResponse({"ok": False, "error": "path is required"}, status_code=400)

    raw_total = body.get("total_size")
    total_size: int | None = None
    if raw_total is not None:
        try:
            total_size = int(raw_total)
        except (TypeError, ValueError):
            return JSONResponse(
                {"ok": False, "error": "invalid_total_size"}, status_code=400
            )
        if total_size < 0:
            return JSONResponse(
                {"ok": False, "error": "invalid_total_size"}, status_code=400
            )
        if MAX_FILE_TRANSFER_BYTES > 0 and total_size > MAX_FILE_TRANSFER_BYTES:
            return JSONResponse(
                {
                    "ok": False,
                    "error": "file_too_large",
                    "size": total_size,
                    "max_bytes": MAX_FILE_TRANSFER_BYTES,
                },
                status_code=413,
            )

    raw_chunk = body.get("chunk_size")
    if raw_chunk is None:
        chunk_size = DEFAULT_MULTIPART_CHUNK_BYTES
    else:
        try:
            chunk_size = int(raw_chunk)
        except (TypeError, ValueError):
            return JSONResponse(
                {"ok": False, "error": "invalid_chunk_size"}, status_code=400
            )
    if not (MIN_MULTIPART_CHUNK_BYTES <= chunk_size <= MAX_MULTIPART_CHUNK_BYTES):
        return JSONResponse(
            {
                "ok": False,
                "error": "invalid_chunk_size",
                "min_bytes": MIN_MULTIPART_CHUNK_BYTES,
                "max_bytes": MAX_MULTIPART_CHUNK_BYTES,
            },
            status_code=400,
        )

    expected_sha = str(body.get("sha256") or "").strip().lower()
    if expected_sha and not _SHA256_RE.fullmatch(expected_sha):
        return JSONResponse(
            {"ok": False, "error": "invalid_sha256"}, status_code=400
        )

    box_dir = _box_dir(caller.workspace_root, box)
    try:
        target = _resolve(caller.workspace_root, box, raw_path)
    except ValueError as exc:
        return _bad_request(exc)
    rel_path = _rel_posix(target, box_dir)
    restricted = _token_restriction_error(caller, box, rel_path)
    if restricted is not None:
        return restricted
    if target.is_dir():
        return JSONResponse(
            {
                "ok": False,
                "error": "target_is_directory",
                "path": rel_path,
            },
            status_code=400,
        )
    blocked = await _review(request, caller, "upload", box, rel_path)
    if blocked is not None:
        return blocked

    _cleanup_expired_uploads(caller.workspace_root)

    staging_root = _staging_root(caller.workspace_root)
    staging_root.mkdir(parents=True, exist_ok=True)
    for _ in range(8):
        upload_id = secrets.token_hex(16)
        staging = staging_root / upload_id
        try:
            staging.mkdir(mode=0o700)
            break
        except FileExistsError:
            continue
    else:  # pragma: no cover - astronomical collision
        return JSONResponse(
            {"ok": False, "error": "upload_id_collision"}, status_code=500
        )

    now = time.time()
    session: dict[str, Any] = {
        "upload_id": upload_id,
        "env": caller.env.name,
        "box": box,
        "path": rel_path,
        "target_rel": _rel_posix(target, caller.workspace_root),
        "client_id": caller.client_id or "",
        "total_size": total_size,
        "chunk_size": chunk_size,
        "sha256": expected_sha or None,
        "max_concurrency": MULTIPART_MAX_CONCURRENCY,
        "created_at": now,
        "expires_at": now + MULTIPART_UPLOAD_TTL,
    }
    try:
        _write_session_file(staging, session)
    except OSError as exc:
        shutil.rmtree(staging, ignore_errors=True)
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), caller.env.daemon_token)},
            status_code=500,
        )

    return JSONResponse({"ok": True, **_session_payload(caller, staging, session)})


@router.put("/files/uploads/{upload_id}/part")
async def upload_session_part(upload_id: str, request: Request) -> JSONResponse:
    """Stream one raw chunk of an upload session into its part file atomically."""
    caller, err_resp = await _authenticate(request, action="part")
    if caller is None:
        assert err_resp is not None
        return err_resp

    raw_part = (request.query_params.get("part_number") or "").strip()
    try:
        part_number = int(raw_part)
    except (TypeError, ValueError):
        return JSONResponse(
            {"ok": False, "error": "part_number must be an integer >= 1"}, status_code=400
        )
    if part_number < 1:
        return JSONResponse(
            {"ok": False, "error": "part_number must be an integer >= 1"}, status_code=400
        )
    if part_number > MAX_MULTIPART_PARTS:
        return JSONResponse(
            {
                "ok": False,
                "error": "part_number_too_large",
                "max_parts": MAX_MULTIPART_PARTS,
            },
            status_code=400,
        )

    staging = _staging_dir(caller.workspace_root, upload_id)
    session, session_err = _upload_session_error(caller, staging)
    if session_err is not None:
        return session_err
    assert session is not None and staging is not None

    declared = (request.headers.get("content-length") or "").strip()
    if (
        MAX_FILE_TRANSFER_BYTES > 0
        and declared.isdigit()
        and int(declared) > MAX_FILE_TRANSFER_BYTES
    ):
        return _too_large_response()

    parts_dir = _parts_dir(staging)
    parts_dir.mkdir(parents=True, exist_ok=True)
    final_part = parts_dir / f"{part_number}.part"
    tmp_part = parts_dir / f".{part_number}.{secrets.token_hex(6)}.tmp"
    digest = hashlib.sha256()
    size = 0
    try:
        with tmp_part.open("wb") as handle:
            async for chunk in request.stream():
                if not chunk:
                    continue
                size += len(chunk)
                if MAX_FILE_TRANSFER_BYTES > 0 and size > MAX_FILE_TRANSFER_BYTES:
                    raise _TooLargeError()
                digest.update(chunk)
                handle.write(chunk)
            handle.flush()
            os.fsync(handle.fileno())
    except _TooLargeError:
        _safe_unlink(tmp_part)
        return _too_large_response()
    except OSError as exc:
        _safe_unlink(tmp_part)
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), caller.env.daemon_token)},
            status_code=500,
        )

    # The Ed25519-signed digest describes this part's bytes: prove it before
    # the part becomes visible to `status` / `complete`.
    signed_part_sha = caller.expected_content_sha256
    if signed_part_sha and digest.hexdigest() != signed_part_sha:
        _safe_unlink(tmp_part)
        return _reject_content_sha_mismatch(request, caller)

    total_size = session.get("total_size")
    async with _upload_lock(str(staging)):
        existing = 0
        try:
            for part in parts_dir.glob("*.part"):
                if part.name == final_part.name:
                    continue
                existing += int(part.stat().st_size)
        except OSError as exc:
            _safe_unlink(tmp_part)
            return JSONResponse(
                {"ok": False, "error": _scrub_token_text(str(exc), caller.env.daemon_token)},
                status_code=500,
            )
        if MAX_FILE_TRANSFER_BYTES > 0 and existing + size > MAX_FILE_TRANSFER_BYTES:
            _safe_unlink(tmp_part)
            return JSONResponse(
                {
                    "ok": False,
                    "error": "file_too_large",
                    "max_bytes": MAX_FILE_TRANSFER_BYTES,
                    "existing_bytes": existing,
                },
                status_code=413,
            )
        if total_size is not None and existing + size > int(total_size):
            _safe_unlink(tmp_part)
            return JSONResponse(
                {
                    "ok": False,
                    "error": "part_exceeds_total_size",
                    "total_size": int(total_size),
                    "existing_bytes": existing,
                    "part_size": size,
                },
                status_code=400,
            )
        try:
            os.replace(tmp_part, final_part)
        except OSError as exc:
            _safe_unlink(tmp_part)
            return JSONResponse(
                {"ok": False, "error": _scrub_token_text(str(exc), caller.env.daemon_token)},
                status_code=500,
            )

    return JSONResponse(
        {
            "ok": True,
            "upload_id": staging.name,
            "part_number": part_number,
            "size": size,
            "sha256": digest.hexdigest(),
        }
    )


@router.get("/files/uploads/{upload_id}")
async def upload_session_status(upload_id: str, request: Request) -> JSONResponse:
    """Report session metadata plus every received part (resume support)."""
    caller, err_resp = await _authenticate(request, action="status")
    if caller is None:
        assert err_resp is not None
        return err_resp

    staging = _staging_dir(caller.workspace_root, upload_id)
    session, session_err = _upload_session_error(caller, staging)
    if session_err is not None:
        return session_err
    assert session is not None and staging is not None

    parts: list[dict[str, Any]] = []
    uploaded_bytes = 0
    parts_dir = _parts_dir(staging)
    try:
        for part in sorted(parts_dir.glob("*.part"), key=lambda p: int(p.stem)):
            number = int(part.stem)
            size = int(part.stat().st_size)
            uploaded_bytes += size
            parts.append(
                {"part_number": number, "size": size, "sha256": _sha256_path(part)}
            )
    except (OSError, ValueError) as exc:
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), caller.env.daemon_token)},
            status_code=500,
        )

    received = {item["part_number"] for item in parts}
    next_part = 1
    while next_part in received:
        next_part += 1
    payload = _session_payload(caller, staging, session)
    payload.update(
        {
            "ok": True,
            "parts": parts,
            "parts_count": len(parts),
            "uploaded_bytes": uploaded_bytes,
            "next_part_number": next_part,
            "complete_ready": bool(parts)
            and received == set(range(1, max(received) + 1)),
        }
    )
    return JSONResponse(payload)


@router.post("/files/uploads/{upload_id}/complete")
async def upload_session_complete(upload_id: str, request: Request) -> JSONResponse:
    """Assemble parts 1..N into the target atomically after sha256 verification."""
    body, body_err = await _read_json_control_body(request, allow_empty=True)
    if body_err is not None:
        return body_err
    assert body is not None

    caller, err_resp = await _authenticate(request, action="complete")
    if caller is None:
        assert err_resp is not None
        return err_resp

    staging = _staging_dir(caller.workspace_root, upload_id)
    session, session_err = _upload_session_error(caller, staging)
    if session_err is not None:
        return session_err
    assert session is not None and staging is not None

    box = str(session.get("box") or DEFAULT_UPLOAD_BOX)
    rel_path = str(session.get("path") or "")
    target_rel = str(session.get("target_rel") or "")
    if not target_rel:
        return JSONResponse(
            {"ok": False, "error": "upload_session_corrupt"}, status_code=500
        )
    target = (caller.workspace_root / target_rel).resolve()
    try:
        target.relative_to(caller.workspace_root)
    except ValueError:
        return JSONResponse(
            {"ok": False, "error": "upload_session_corrupt"}, status_code=500
        )
    box_dir = _box_dir(caller.workspace_root, box)
    blocked = await _review(request, caller, "upload", box, rel_path)
    if blocked is not None:
        return blocked

    parts_dir = _parts_dir(staging)
    requested = body.get("parts")
    if requested is not None:
        if not isinstance(requested, list) or not requested:
            return JSONResponse(
                {"ok": False, "error": "parts must be a non-empty array of part numbers"},
                status_code=400,
            )
        numbers: list[int] = []
        for item in requested:
            try:
                number = int(item)
            except (TypeError, ValueError):
                return JSONResponse(
                    {"ok": False, "error": "parts must contain integers"}, status_code=400
                )
            if number < 1 or number in numbers:
                return JSONResponse(
                    {
                        "ok": False,
                        "error": "parts must be unique positive integers",
                        "part_number": number,
                    },
                    status_code=400,
                )
            numbers.append(number)
    else:
        try:
            numbers = sorted(int(p.stem) for p in parts_dir.glob("*.part"))
        except (OSError, ValueError) as exc:
            return JSONResponse(
                {"ok": False, "error": _scrub_token_text(str(exc), caller.env.daemon_token)},
                status_code=500,
            )
        if not numbers:
            return JSONResponse({"ok": False, "error": "no_parts"}, status_code=400)

    missing = [n for n in numbers if not (parts_dir / f"{n}.part").is_file()]
    if missing:
        return JSONResponse(
            {"ok": False, "error": "missing_parts", "missing": missing[:100]},
            status_code=400,
        )
    contiguous = sorted(numbers) == list(range(1, len(numbers) + 1))
    if requested is None and not contiguous:
        present = set(numbers)
        gaps = [n for n in range(1, max(numbers) + 1) if n not in present]
        return JSONResponse(
            {"ok": False, "error": "missing_parts", "missing": gaps[:100]},
            status_code=400,
        )

    expected_sha = str(body.get("expected_sha256") or session.get("sha256") or "").strip().lower()
    if expected_sha and not _SHA256_RE.fullmatch(expected_sha):
        return JSONResponse(
            {"ok": False, "error": "invalid_sha256"}, status_code=400
        )
    declared_total = session.get("total_size")
    declared_total = int(declared_total) if declared_total is not None else None

    async with _upload_lock(str(staging)):
        try:
            with _AtomicUpload(target) as upload:
                for number in numbers:
                    with (parts_dir / f"{number}.part").open("rb") as handle:
                        while True:
                            chunk = handle.read(TRANSFER_CHUNK_BYTES)
                            if not chunk:
                                break
                            upload.write(chunk)
                if declared_total is not None and upload.size != declared_total:
                    raise _SizeMismatchError(upload.size, declared_total)
                if expected_sha and upload.digest() != expected_sha:
                    raise _Sha256MismatchError(upload.digest(), expected_sha)
                size, digest = upload.commit()
        except _TooLargeError:
            return _too_large_response()
        except _SizeMismatchError as exc:
            return JSONResponse(
                {
                    "ok": False,
                    "error": "size_mismatch",
                    "size": exc.size,
                    "expected_size": exc.expected,
                },
                status_code=400,
            )
        except _Sha256MismatchError as exc:
            return JSONResponse(
                {
                    "ok": False,
                    "error": "sha256_mismatch",
                    "sha256": exc.actual,
                    "expected_sha256": exc.expected,
                },
                status_code=400,
            )
        except OSError as exc:
            return JSONResponse(
                {"ok": False, "error": _scrub_token_text(str(exc), caller.env.daemon_token)},
                status_code=500,
            )

    shutil.rmtree(staging, ignore_errors=True)
    _drop_upload_lock(str(staging))
    return JSONResponse(
        {
            "ok": True,
            "env": caller.env.name,
            "box": box,
            "path": rel_path,
            "container_path": _container_path(caller.workspace_root, target),
            "size": size,
            "sha256": digest,
            "parts_count": len(numbers),
        }
    )


@router.delete("/files/uploads/{upload_id}")
async def upload_session_abort(upload_id: str, request: Request) -> JSONResponse:
    """Abort an upload session and remove its staging directory."""
    caller, err_resp = await _authenticate(request, action="abort")
    if caller is None:
        assert err_resp is not None
        return err_resp

    staging = _staging_dir(caller.workspace_root, upload_id)
    if staging is None:
        return JSONResponse(
            {"ok": False, "error": "invalid_upload_id"}, status_code=400
        )
    if not (staging / "session.json").is_file():
        return JSONResponse(
            {"ok": False, "error": "upload_not_found", "upload_id": staging.name},
            status_code=404,
        )
    session = _read_session_file(staging / "session.json") or {}
    restricted = _token_restriction_error(
        caller, str(session.get("box") or DEFAULT_UPLOAD_BOX), str(session.get("path") or "")
    )
    if restricted is not None:
        return restricted
    shutil.rmtree(staging, ignore_errors=True)
    _drop_upload_lock(str(staging))
    return JSONResponse(
        {"ok": True, "aborted": True, "upload_id": staging.name, "env": caller.env.name}
    )


# ---------------------------------------------------------------------------
# Delete
# ---------------------------------------------------------------------------


@router.delete("/files")
async def delete_file(request: Request) -> JSONResponse:
    """Delete a confined file (never a box root, never a directory)."""
    caller, err_resp = await _authenticate(request, action="delete")
    if caller is None:
        assert err_resp is not None
        return err_resp

    box = _box(request, DEFAULT_LIST_BOX)
    if box not in VALID_BOXES:
        return JSONResponse(
            {"ok": False, "error": "invalid_box", "boxes": list(VALID_BOXES)}, status_code=400
        )
    raw_path = (request.query_params.get("path") or "").strip()
    if not raw_path:
        return JSONResponse({"ok": False, "error": "path is required"}, status_code=400)
    box_dir = _box_dir(caller.workspace_root, box)
    try:
        target = _resolve(caller.workspace_root, box, raw_path)
    except ValueError as exc:
        return _bad_request(exc)
    rel_path = _rel_posix(target, box_dir)
    restricted = _token_restriction_error(caller, box, rel_path)
    if restricted is not None:
        return restricted
    blocked = await _review(request, caller, "delete", box, rel_path)
    if blocked is not None:
        return blocked
    if target.is_dir():
        return JSONResponse(
            {"ok": False, "error": "refusing to delete a directory", "path": rel_path},
            status_code=400,
        )
    if not target.exists():
        return JSONResponse(
            {"ok": False, "error": "not_found", "deleted": False, "path": rel_path},
            status_code=404,
        )
    try:
        target.unlink()
    except OSError as exc:
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), caller.env.daemon_token)},
            status_code=500,
        )
    return JSONResponse(
        {
            "ok": True,
            "deleted": True,
            "env": caller.env.name,
            "box": box,
            "path": rel_path,
            "container_path": _container_path(caller.workspace_root, target),
        }
    )
