# GhostDesk `/api/v1` — AI Agent Onboarding Guide

You have been handed three things:

```text
base_url          e.g. http://127.0.0.1:18080   (or https://host:port)
key_id            e.g. gd-20260101-deadbeef
private_key.pem   Ed25519 PKCS#8 PEM, 0600, never leaves the caller
```

This guide is everything you need to drive a real browser + desktop through
GhostDesk. It is self-contained: read it top to bottom, paste the client, call
`whoami()`, then follow the workflow.

---

## 1. Discovery & self-check

| Call | Auth | Purpose |
| --- | --- | --- |
| `GET /api/v1/guide` | none | this document (markdown) |
| `GET /api/v1/llms.txt` | none | identical document, `text/markdown` |
| `GET /api/v1/whoami` | **yes** | proves your signature works; returns `client_id`, `auth_type`, `allowed_envs`, `tool_count`, endpoint pointers |
| `GET /api/v1/tools` | **yes** | full JSON schema of all 44 MCP tools (`{"count": 44, "tools": [...]}`) |
| `POST /api/v1/tools/{tool_name}` | **yes** | generic runner: invoke any of the 44 tools by name |

Always start with `/api/v1/guide` (no credentials needed), then call
`whoami` before doing any real work. If `whoami` returns `401`, your signing
implementation is wrong — fix that first; nothing else will work.

`/api/v1/tools` is the authoritative schema: read the `inputSchema` of the tool
you intend to call instead of guessing argument names.

---

## 2. Ed25519 authentication protocol

Every authenticated request carries four headers (plus an optional fifth for
streaming bodies):

| Header | Value |
| --- | --- |
| `X-Client-Id` | your `key_id` |
| `X-Timestamp` | Unix epoch **seconds**, decimal, e.g. `1766300000` |
| `X-Nonce` | exactly 32 lowercase hex chars, fresh per request (`secrets.token_hex(16)`) |
| `X-Sig` | **standard** base64 of the raw 64-byte Ed25519 signature |
| `X-Content-SHA256` | optional, see §6 — `<64 lowercase hex>` or `UNSIGNED-PAYLOAD` |

### 2.1 Canonical string (exactly 6 lines, UTF-8, `\n` = LF)

```text
{METHOD}
{PATH}
{QUERY}
{TIMESTAMP}
{NONCE}
{BODY_SHA256}
```

Definitions — get these exactly right or every request is `401`:

- `METHOD` — uppercase HTTP verb (`GET`, `POST`, `PUT`, `DELETE`, `HEAD`).
- `PATH` — the URL path **without** the query string, e.g. `/api/v1/tools`.
  It includes the `/api/v1` prefix and any path parameters
  (`/api/v1/envs/default/select`). No trailing newline beyond the line break.
- `QUERY` — the **exact URL-encoded query string as sent on the wire**, with no
  leading `?`. Empty string `""` when there is no query.
  Example: for `/api/v1/envs/default/select?confirm=default` the query line is
  `confirm=default`; for `/api/v1/screenshot?format=png` it is `format=png`.
  The safest way to produce it is to let your HTTP library build the request
  and read back `request.url.query` (see `build_request` in the client below),
  because the library's percent-encoding is what the server will re-read.
- `TIMESTAMP` — the **same text** you put in `X-Timestamp`.
- `NONCE` — the same text you put in `X-Nonce`.
- `BODY_SHA256` — lowercase hex SHA-256 of the **exact raw request body bytes**
  (never the JSON re-serialised form). For an empty body it is always

  ```text
  e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  ```

`X-Sig = base64(Ed25519_sign(private_key, canonical_string.encode("utf-8")))`.
Standard base64 (with `+`, `/`, `=`), **not** base64url.

### 2.2 Replay & clock-skew rules

- `X-Timestamp` must be within **±300 seconds** of server time.
- Each `X-Nonce` is **single-use**; the nonce is stored server-side for longer
  than the skew window. Re-signing and re-sending the same nonce is a replay
  and fails.
- Any authentication failure — missing/wrong headers, unknown or revoked key,
  clock skew, bad signature, replayed nonce, bad body hash — returns
  **`401 {"error": "unauthorized"}`** with no further detail. Do not try to
  distinguish the cause by error text; regenerate a fresh
  timestamp+nonce and re-sign.

### 2.3 OAuth Bearer alternative

`Authorization: Bearer <token>` is accepted on all `/api/v1/*` routes and on
`/files/*`. This is useful for browser-based or short-lived agents. `gdf_...`
file-transfer tokens are **scope-limited** and are rejected by `/api/v1/*`
(they only work on `/files/*`, and only for the operations their scope grants).
When both signing headers and a Bearer token are present, Ed25519 wins; a
half-signed request is rejected rather than downgraded to Bearer.

---

## 3. Standalone copy-paste Python client

Zero `ghostdesk` package dependency. Requires only `cryptography` and `httpx`.
This client is wire-compatible with `api_keys.py` and `routes_files.py`: it
uses `httpx.build_request()` so the signed `QUERY` line is exactly the encoded
query string that goes on the wire.

```python
"""Standalone GhostDesk API client (copy-paste; cryptography + httpx only)."""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from pathlib import Path
from typing import Any, Mapping

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
CHUNK_SIZE = 1024 * 1024


async def _iter_file(path: Path | str, chunk_size: int = CHUNK_SIZE):
    """Yield a file's bytes without buffering it (async streaming upload)."""
    with Path(path).expanduser().open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            yield chunk


class GhostDeskAPIError(RuntimeError):
    def __init__(self, status_code: int, body: str, url: str = "") -> None:
        self.status_code = status_code
        self.body = body
        self.url = url
        super().__init__(f"HTTP {status_code} for {url or 'request'}: {body[:400]}")


class GhostDeskAPI:
    def __init__(
        self,
        base_url: str,
        key_id: str,
        private_key_path: str | Path | None = None,
        *,
        private_key: Ed25519PrivateKey | None = None,
        verify_ssl: bool | str = True,
        timeout: float = 60.0,
        lock_token: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if private_key is None:
            if private_key_path is None:
                raise ValueError("private_key_path or private_key is required")
            loaded = serialization.load_pem_private_key(
                Path(private_key_path).expanduser().read_bytes(), password=None
            )
            if not isinstance(loaded, Ed25519PrivateKey):
                raise ValueError("private key is not Ed25519")
            private_key = loaded
        self.base_url = str(base_url).rstrip("/")
        self.key_id = str(key_id)
        self.private_key = private_key
        self.lock_token = lock_token
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            verify=verify_ssl,
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
        )

    # -- lifecycle -----------------------------------------------------

    async def close(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "GhostDeskAPI":
        return self

    async def __aexit__(self, *exc_info: Any) -> None:
        await self.close()

    # -- signing -------------------------------------------------------

    def _sign(
        self,
        method: str,
        path: str,
        query: str,
        body: bytes = b"",
        *,
        timestamp: str | None = None,
        nonce: str | None = None,
        content_sha256: str | None = None,
    ) -> dict[str, str]:
        """Build the four signing headers (+ X-Content-SHA256 when declared)."""
        ts = str(int(time.time())) if timestamp is None else str(timestamp)
        nce = secrets.token_hex(16) if nonce is None else str(nonce)
        body_hash = str(content_sha256) if content_sha256 else hashlib.sha256(body).hexdigest()
        message = f"{method.upper()}\n{path}\n{query}\n{ts}\n{nce}\n{body_hash}".encode("utf-8")
        headers = {
            "X-Client-Id": self.key_id,
            "X-Timestamp": ts,
            "X-Nonce": nce,
            "X-Sig": base64.b64encode(self.private_key.sign(message)).decode("ascii"),
        }
        if content_sha256:
            headers["X-Content-SHA256"] = body_hash
        return headers

    @staticmethod
    def _query_text(request: httpx.Request) -> str:
        raw = request.url.query
        return raw.decode("utf-8") if isinstance(raw, bytes) else (raw or "")

    def _authorize(
        self,
        request: httpx.Request,
        *,
        body: bytes = b"",
        content_sha256: str | None = None,
        lock_token: str | None = None,
    ) -> httpx.Request:
        """Sign an already-built request using its own path + encoded query."""
        headers = self._sign(
            request.method,
            request.url.path,
            self._query_text(request),
            body,
            content_sha256=content_sha256,
        )
        token = self.lock_token if lock_token is None else lock_token
        if token:
            headers["X-Lock-Token"] = str(token)
        request.headers.update(headers)
        return request

    # -- core request --------------------------------------------------

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Any = None,
        content: Any = None,
        headers: Mapping[str, str] | None = None,
        lock_token: str | None = None,
        content_sha256: str | None = None,
    ) -> httpx.Response:
        target = path if str(path).startswith("/") else f"/{path}"
        request = self._client.build_request(
            str(method).upper(),
            target,
            params=params,
            json=json_body,
            content=content,
            headers=dict(headers or {}),
        )
        if json_body is not None or isinstance(content, (bytes, bytearray, str)):
            body = request.read()  # in-memory body: sign its exact bytes
        else:
            body = b""  # streamed body: hash it yourself via content_sha256
        self._authorize(
            request, body=body, content_sha256=content_sha256, lock_token=lock_token
        )
        response = await self._client.send(request)
        if response.status_code >= 400:
            raise GhostDeskAPIError(response.status_code, response.text, str(request.url))
        return response

    # -- convenience ---------------------------------------------------

    async def whoami(self) -> dict[str, Any]:
        return (await self.request("GET", "/api/v1/whoami")).json()

    async def list_tools(self) -> dict[str, Any]:
        return (await self.request("GET", "/api/v1/tools")).json()

    async def call_tool(
        self,
        tool_name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        lock_token: str | None = None,
    ) -> dict[str, Any]:
        return (
            await self.request(
                "POST",
                f"/api/v1/tools/{tool_name}",
                json_body=dict(arguments or {}),
                lock_token=lock_token,
            )
        ).json()

    # -- files ---------------------------------------------------------

    @staticmethod
    def _hash_file(path: Path | str, chunk_size: int = CHUNK_SIZE) -> str:
        digest = hashlib.sha256()
        with Path(path).expanduser().open("rb") as fh:
            for chunk in iter(lambda: fh.read(chunk_size), b""):
                digest.update(chunk)
        return digest.hexdigest()

    async def upload_file(
        self,
        env: str,
        box: str,
        filename: str,
        local_path: Path | str,
        *,
        signed_hash: bool = True,
    ) -> dict[str, Any]:
        """PUT /files/upload?env=&box=&path= (raw body, streamed, any size).

        `signed_hash=True` streams the local file once to compute the digest,
        signs that digest into `X-Content-SHA256`, and lets the server verify
        the received bytes before committing. `signed_hash=False` signs
        `UNSIGNED-PAYLOAD` (zero pre-read pass, no integrity check).
        """
        source = Path(local_path).expanduser()
        content_sha = self._hash_file(source) if signed_hash else UNSIGNED_PAYLOAD
        request = self._client.build_request(
            "PUT",
            "/files/upload",
            params={"env": str(env), "box": str(box), "path": str(filename)},
            content=_iter_file(source),
            headers={"content-type": "application/octet-stream"},
        )
        self._authorize(request, content_sha256=content_sha)
        response = await self._client.send(request)
        if response.status_code >= 400:
            raise GhostDeskAPIError(response.status_code, response.text, str(request.url))
        return response.json()

    async def download_file(
        self,
        env: str,
        box: str,
        filename: str,
        dest_path: Path | str,
    ) -> Path:
        """GET /files/download?env=&box=&path= streamed to `dest_path`."""
        request = self._client.build_request(
            "GET",
            "/files/download",
            params={"env": str(env), "box": str(box), "path": str(filename)},
        )
        self._authorize(request)
        dest = Path(dest_path).expanduser()
        dest.parent.mkdir(parents=True, exist_ok=True)
        response = await self._client.send(request, stream=True)
        try:
            if response.status_code >= 400:
                await response.aread()
                raise GhostDeskAPIError(
                    response.status_code, response.text, str(request.url)
                )
            with dest.open("wb") as fh:
                async for chunk in response.aiter_bytes():
                    fh.write(chunk)
        finally:
            await response.aclose()
        return dest
```

Usage smoke test (replace the placeholders):

```python
import asyncio


async def main() -> None:
    async with GhostDeskAPI(
        "http://127.0.0.1:18080",
        "gd-20260101-deadbeef",
        "~/.config/ghostdesk/keys/gd-20260101-deadbeef.pem",
    ) as api:
        print(await api.whoami())
        tools = await api.list_tools()
        print(tools["count"], "tools")
        print((await api.call_tool("env_list", {}))["envs"])


asyncio.run(main())
```

---

## 4. Standard computer-use workflow

1. **List environments** — `POST /api/v1/tools/env_list` with `{}` (or
   `GET /api/v1/envs`). Pick an env you are allowed to use (`whoami` →
   `allowed_envs`; `["*"]` means every env).
2. **Acquire the exclusive lock** —
   `POST /api/v1/envs/{env}/select` with
   `{"agent_name": "my-agent", "purpose": "fill the invoice form"}`.
   The response contains `lock_token`. **This is the only way to get one.**
   Nobody else can drive that env until you unlock it.
3. **Pass the lock on every operational call** — send it as the
   `X-Lock-Token: <lock_token>` header (preferred) or as `"lock_token"` in the
   JSON body. The lock token is *not* part of the signature (it is not in the
   canonical string), so you can attach it after signing.
4. **Perceive → ground → act → verify**:
   - `POST /api/v1/observe` with
     `{"mode": "auto", "scope": "main"}` for a compact `@e1..@eN` snapshot;
     use `markdown` for long pages, `desktop` for cross-window overview.
   - `POST /api/v1/ui/find` with `{"text": "Submit"}` to search the whole page
     or window (not just the visible budget) — it returns `@eN` refs.
   - Actions: `POST /api/v1/act/click` `{"ref": "@e3"}`,
     `/act/type` `{"text": "..."}`, `/act/press` `{"key": "Enter"}`,
     `/act/scroll`, `/act/scroll_to`, `/act/drag`, `/act/hover`,
     `/act/mouse_down` / `/act/mouse_move` / `/act/mouse_up`,
     `/act/batch` (`batch_actions`, up to 80 steps, one verify),
     `/act/ui_action` (`invoke` / `set_value`).
   - Browser: `/api/v1/browser/open`, `/browser/nav`, `/browser/tabs`,
     `/browser/switch_tab`, `/browser/wait`, `/browser/downloads`,
     `/browser/eval` (isolated world JS).
   - Verify after acting: re-`observe`, or read the screenshot.
5. **`terminal/exec` is lock-free** — `POST /api/v1/terminal/exec` takes
   `{"env": "default", "command": "..."}` directly and needs no `lock_token`
   (it is also not blocked by another agent's lock). Use it for shell work,
   `curl`, `sha256sum`, etc.
6. **Save credentials you established** (logins, cookies) before closing:
   `POST /api/v1/credentials/save` with `{"env": "...", "name": "..."}`
   (see `GET /api/v1/credentials` for what is already in the vault).
7. **Release** — `POST /api/v1/envs/{env}/unlock` with the `lock_token`
   (`release_lock: false` keeps ownership while stopping), then optionally
   `POST /api/v1/envs/{env}/stop` and
   `DELETE /api/v1/envs/{env}?confirm={env}`. Never leave a lock behind on a
   long-lived environment: other agents are blocked while you hold it.

Coordinate spaces: `coord_space` defaults to `screen` (physical pixels
matching the screenshot); pass `coord_space: "norm1000"` with 0–999 values to
be immune to screenshot scaling. Prefer `ref: "@eN"` over raw coordinates.

---

## 5. Complete route reference

All `/api/v1/*` routes require authentication (§2). `{env}` in a path is
authoritative and overrides any `env` field in the JSON body.

### 5.1 Generic tool runner

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/v1/tools` | `{"count": 44, "tools": [schema...]}` |
| `POST` | `/api/v1/tools/{tool_name}` | any of the 44 tool names; `404 unknown_tool` otherwise |

### 5.2 Environments

| Method | Path | Backing tool / notes |
| --- | --- | --- |
| `GET` | `/api/v1/envs` | `env_list` |
| `POST` | `/api/v1/envs` | `env_create` |
| `POST` | `/api/v1/envs/{env}/select` | `env_select` — returns `lock_token` |
| `POST` | `/api/v1/envs/{env}/unlock` | `env_unlock` |
| `POST` | `/api/v1/envs/{env}/stop` | `env_stop` |
| `DELETE` | `/api/v1/envs/{env}?confirm={env}` | `env_delete`; `confirm` must equal the env name |

### 5.3 Perception

| Method | Path | Backing tool |
| --- | --- | --- |
| `POST` | `/api/v1/observe` | `observe` |
| `POST` | `/api/v1/ui/find` | `ui_find` |
| `POST` | `/api/v1/screenshot` | `screenshot` — binary PNG with `Accept: image/png` or `?format=png`, JSON (`image_base64`) otherwise |
| `POST` | `/api/v1/crop-zoom` | `crop_zoom` — same binary/JSON switch |

### 5.4 Actions

`POST /api/v1/act/{action}` where `{action}` is one of:
`click`, `type`, `press`, `scroll`, `scroll_to`, `drag`, `hover`,
`mouse_down`, `mouse_move`, `mouse_up`, `batch` (→ `batch_actions`),
`ui_action`. Unknown actions return `404 unknown_action` with the allowed list.

### 5.5 Browser

| Method | Path | Backing tool |
| --- | --- | --- |
| `POST` | `/api/v1/browser/open` | `browser_open` |
| `GET` | `/api/v1/browser/tabs` | `browser_tabs` |
| `POST` | `/api/v1/browser/switch_tab` | `browser_switch_tab` |
| `POST` | `/api/v1/browser/nav` | `browser_nav` |
| `POST` | `/api/v1/browser/wait` | `browser_wait` |
| `GET` / `POST` | `/api/v1/browser/downloads` | `browser_downloads` |
| `POST` | `/api/v1/browser/eval` | `browser_eval` (isolated world; `world: "main"` opts into the page world) |

### 5.6 Desktop, terminal, clipboard

| Method | Path | Backing tool |
| --- | --- | --- |
| `GET` | `/api/v1/windows` | `window_list` |
| `POST` | `/api/v1/windows/focus` | `window_focus` |
| `POST` | `/api/v1/apps/launch` | `app_launch` |
| `POST` | `/api/v1/terminal/exec` | `terminal_exec` — **lock-free**, takes `env` |
| `GET` | `/api/v1/clipboard` | `clipboard_get` |
| `POST` | `/api/v1/clipboard` | `clipboard_set` |

### 5.7 Credentials, profiles, snapshots, human hand-off, tokens

| Method | Path | Backing tool |
| --- | --- | --- |
| `GET` | `/api/v1/credentials` | `credential_list` |
| `POST` | `/api/v1/credentials/save` | `credential_save` |
| `POST` | `/api/v1/credentials/apply` | `credential_apply` |
| `POST` | `/api/v1/credentials/manage` | `credential_manage` |
| `GET` | `/api/v1/profiles` | `profile_list` |
| `POST` | `/api/v1/snapshots` | `session_snapshot` |
| `POST` | `/api/v1/request-human` | `request_human` (escalate to the `/ui` operator) |
| `POST` | `/api/v1/files/token` | `file_transfer_token` — mints `gdf_...` for `/files/*` |

### 5.8 Beyond-MCP console routes

These are not MCP tools; they proxy the sandbox daemon used by the Web
Desktop Console. `{env}` must exist and be in your `allowed_envs` (else
`404 env_not_found` / `403 env_access_denied`).

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/v1/envs/{env}/state` | daemon `GET /state` + env metadata; `502`-style body with `daemon_online: false` when down |
| `POST` | `/api/v1/envs/{env}/resolution` | `{"resolution": "1920x1080"}` from the valid presets; persists to config |
| `GET` | `/api/v1/envs/{env}/traces` | trace metadata + `recordings` list |
| `GET` | `/api/v1/envs/{env}/recordings/{name}` | MP4 (`video/mp4`) from workspace `traces/` or proxied from the daemon |

### 5.9 Screenshot binary mode

```bash
# binary PNG (raw bytes, Content-Type: image/png, X-Mime-Type header)
curl -sS -X POST https://HOST/api/v1/screenshot \
  -H "Accept: image/png" ...signed headers... --output shot.png

# equivalently
POST /api/v1/screenshot?format=png
```

Without that opt-in you get JSON containing `image_base64` and `mime_type`
(and an `images` array when the tool produced more than one image).

---

## 6. Large file transfer (unlimited size, multi-GB streaming)

Files live in **boxes** inside the env workspace:

- `uploads` — agent → sandbox (default for uploads)
- `downloads` — browser/sandbox downloads
- `workspace` — the env's whole workspace (default for listing/downloads)

All routes take `?env={env}&box={box}&path={relative/path}` and authenticate
exactly like `/api/v1/*` (Ed25519 **or** Bearer; `gdf_` tokens allowed and
scope-checked). There is **no size limit** unless the operator sets
`GHOSTDESK_MAX_FILE_TRANSFER_BYTES`; transfers stream end-to-end with 256 KiB
chunks and never buffer the file in RAM.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/files` or `/files/list` | list a box/directory (`path=` optional) |
| `GET` | `/files/info` | one entry's metadata (`size`, `mtime`, `container_path`) |
| `GET` / `HEAD` | `/files/download` | stream; supports `Range`, `ETag`, `If-Range` (`206` / `416`), `HEAD` for metadata |
| `PUT` / `POST` | `/files/upload` | raw body (with `?path=`) or `multipart/form-data` (`file` field); atomic commit |
| `POST` | `/files/uploads/init` | open a parallel chunk session: `{"env","box","path","total_size","chunk_size","sha256"}` |
| `PUT` | `/files/uploads/{upload_id}/part?part_number=N` | stream one chunk (parts may arrive out of order, in parallel) |
| `GET` | `/files/uploads/{upload_id}` | session status + received parts (resume support) |
| `POST` | `/files/uploads/{upload_id}/complete` | assemble + verify (`{"parts": [...], "expected_sha256": ...}` optional) |
| `DELETE` | `/files/uploads/{upload_id}` | abort and remove staging |
| `DELETE` | `/files` | delete one file (`?path=`) |

**Streaming signing.** For uploads and parts the server never reads the body
during authentication. Instead:

- `X-Content-SHA256: <64 lowercase hex>` — the digest is part of the signature
  and the server proves the bytes it streamed hash to it before committing the
  file. **Recommended**: zero RAM buffering *and* full integrity verification.
- `X-Content-SHA256: UNSIGNED-PAYLOAD` — the signature covers the method, path,
  query, timestamp and nonce only. Use it when you cannot pre-hash (and accept
  that the transfer is not integrity-checked).

If the declared digest does not match the received bytes, the upload is
rejected and the partial file is removed (`400`, `sha256_mismatch`). Part
uploads verify **each part** against its own signed digest.

> **Warning:** do **not** use the MCP `file_stage` tool for files larger than
> **128 MiB**. It base64-encodes the payload in memory and is capped at
> 128 MiB. For anything bigger (or for resumable/parallel transfers) use the
> `/files/*` routes above — `upload_file` / `download_file` in §3 do this for
> you and stream.

---

## 7. Error codes & recovery playbook

| Status | Body signal | Meaning | What to do |
| --- | --- | --- | --- |
| `401` | `{"error": "unauthorized"}` | missing/bad `X-Sig`, unknown or revoked key, clock skew > ±300s, replayed `X-Nonce`, body hash mismatch, or missing auth | re-sign with a **fresh** timestamp and nonce; check that `PATH` has no query, that `QUERY` is the exact encoded string, and that `BODY_SHA256` is the SHA-256 of the bytes you actually sent |
| `403` | `lock_token_required` | you called a locked operation without a `lock_token` | `POST /api/v1/envs/{env}/select` and pass the returned token |
| `403` | `invalid_lock_token` | token unknown/expired/revoked | re-`select` the env (the previous lock is gone) and retry |
| `403` | `env_access_denied` / `env_not_allowed` | env outside your key's `allowed_envs` | pick an env from `whoami().allowed_envs`; do not retry the same env |
| `403` | `blocked` (with `status: "blocked"`, `rule_id`, `steering_prompt`) | SafetyReviewer refused the action (payment/credential destruction/escape patterns) | read `reason`/`steering_prompt`; change the approach, do not retry |
| `403` | `lock_not_owned` | the lock belongs to another client id | stop; you cannot take it over |
| `404` | `unknown_tool` | tool name not in the 44 | `GET /api/v1/tools` and use an exact name |
| `404` | `env_not_found` / `unknown_env` | env does not exist or is disabled | `env_list`, then create/select a valid env |
| `409` | `env_locked` + `locked_by` | another agent holds the env | use a different env, or wait for the owner to unlock; never force |
| `503` | `env_offline` | sandbox daemon is unreachable | call `env_select` again **with your existing `lock_token`** and `start_if_down: true`, then retry the original call **once** |
| `504` | `action_timeout` | the daemon is still online but the long action did not return in time | run `observe` / `screenshot` **first** to check whether it actually happened; **do not restart the env**; retry only after confirming nothing changed |
| `413` | `file_too_large` | operator set a transfer cap | use `/files/uploads/*` chunk sessions, or ask the operator |
| `502` | `daemon_unreachable` / `daemon_online: false` | console proxy could not reach the daemon | treat like `503` for the same env |
| `500` | `internal_error` | unexpected server failure | retry once; if it persists, report with the `detail` field |

Rules of thumb:

- One retry maximum for `503`; never loop on a failing call.
- For `504`, verify state before doing anything else — the action may have
  succeeded.
- `409 env_locked` is never resolved by force; it is resolved by the owner
  unlocking or by choosing another env.
- On any `401`, regenerate timestamp + nonce; reusing them guarantees another
  `401`.
