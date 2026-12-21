"""GhostDesk HTTPS API Python client (Ed25519 request signing).

Mirrors `gemini-task-local-agent`'s thin bridge client, but signs the
GhostDesk 6-line canonical string via
`ghostdesk.host.api_keys.canonical` / `sign_headers`, so client and
server can never drift apart.

    from ghostdesk.api_client import GhostDeskClient
    c = GhostDeskClient(
        "https://127.0.0.1:18080",
        key_id="gd-20260101-deadbeef",
        private_key_path="~/.config/ghostdesk/keys/gd-20260101-deadbeef.pem",
        verify_ssl=False,
    )
    print(c.list_tools())
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Iterable, Mapping

import httpx

# Imported lazily-safe: `api_keys` only needs `cryptography` for the
# Ed25519 primitives, which this SDK needs anyway.
try:  # pragma: no cover - import fallback only
    from .host.api_keys import (  # type: ignore[attr-defined]
        UNSIGNED_PAYLOAD,
        load_private,
        sign_headers,
    )
except ImportError:  # pragma: no cover - flat module layout
    from ghostdesk.host.api_keys import (  # type: ignore[no-redef]
        UNSIGNED_PAYLOAD,
        load_private,
        sign_headers,
    )

try:  # pragma: no cover - import fallback only
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:  # pragma: no cover
    Ed25519PrivateKey = Any  # type: ignore[misc,assignment]

#: Chunk size used when hashing/streaming uploads (1 MiB: never buffers a
#: whole file in RAM).
UPLOAD_CHUNK_SIZE = 1024 * 1024


class GhostDeskClientError(RuntimeError):
    """Raised when an API call returns a non-2xx status."""

    def __init__(self, status_code: int, body: str, url: str = "") -> None:
        self.status_code = status_code
        self.body = body
        self.url = url
        super().__init__(f"HTTP {status_code} for {url or 'request'}: {body[:400]}")


def _hash_file(path: Path | str, chunk_size: int = UPLOAD_CHUNK_SIZE) -> str:
    """Streaming lowercase-hex SHA-256 of a file on disk."""
    digest = hashlib.sha256()
    with Path(path).expanduser().open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _iter_file(path: Path | str, chunk_size: int = UPLOAD_CHUNK_SIZE):
    """Yield file bytes chunk by chunk (streaming upload body)."""
    with Path(path).expanduser().open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            yield chunk


class GhostDeskClient:
    """Signed HTTPS client for the GhostDesk gateway/API.

    `verify_ssl` accepts `True` (system CA), `False` (skip verification,
    e.g. a self-signed cert on `127.0.0.1`) or a CA bundle path.
    """

    def __init__(
        self,
        base_url: str,
        key_id: str,
        private_key_path: Path | str | None = None,
        *,
        private_key: "Ed25519PrivateKey | None" = None,
        verify_ssl: bool | str = True,
        timeout: float | httpx.Timeout = 60.0,
        lock_token: str | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if private_key is None:
            if not private_key_path:
                raise ValueError("private_key_path or private_key is required")
            private_key = load_private(private_key_path)
        self.base_url = str(base_url).rstrip("/")
        self.key_id = str(key_id)
        self.private_key = private_key
        self.lock_token = lock_token
        verify: bool | str = verify_ssl
        self._client = httpx.Client(
            base_url=self.base_url,
            verify=verify,
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
        )

    # -- lifecycle -----------------------------------------------------

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "GhostDeskClient":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    # -- core request --------------------------------------------------

    def _signed_headers(
        self,
        method: str,
        path: str,
        query: str,
        body: bytes,
        *,
        extra: Mapping[str, str] | None = None,
        content_sha256: str | None = None,
    ) -> dict[str, str]:
        headers = sign_headers(
            self.private_key,
            self.key_id,
            method,
            path,
            query,
            body,
            content_sha256=content_sha256,
        )
        if extra:
            for k, v in extra.items():
                headers[str(k)] = str(v)
        return headers

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | Iterable[tuple[str, Any]] | None = None,
        json_body: Any = None,
        content: bytes | str | Any = None,
        headers: Mapping[str, str] | None = None,
        lock_token: str | None = None,
        content_sha256: str | None = None,
    ) -> httpx.Response:
        """Send one signed request; raises `GhostDeskClientError` on non-2xx."""
        target_path = path if str(path).startswith("/") else f"/{path}"
        request_obj = self._client.build_request(
            str(method).upper(),
            target_path,
            params=params,
            json=json_body,
            content=content,
            headers=dict(headers or {}),
        )
        body = request_obj.read()
        if json_body is not None:
            request_obj.headers["content-type"] = "application/json"
        extra = dict(request_obj.headers)
        token = lock_token if lock_token is not None else self.lock_token
        if token:
            extra["X-Lock-Token"] = str(token)
        raw_query = request_obj.url.query
        signed = self._signed_headers(
            request_obj.method,
            request_obj.url.path,
            raw_query.decode("utf-8") if isinstance(raw_query, bytes) else (raw_query or ""),
            body,
            extra=extra,
            content_sha256=content_sha256,
        )
        request_obj.headers.update(signed)
        response = self._client.send(request_obj)
        if response.status_code >= 400:
            raise GhostDeskClientError(response.status_code, response.text, str(request_obj.url))
        return response

    # -- convenience API ----------------------------------------------

    def list_tools(self) -> Any:
        """`GET /api/v1/tools` -> parsed JSON."""
        return self.request("GET", "/api/v1/tools").json()

    def call_tool(
        self,
        tool_name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        lock_token: str | None = None,
    ) -> Any:
        """`POST /api/v1/tools/{tool_name}` -> parsed JSON."""
        name = str(tool_name)
        return self.request(
            "POST",
            f"/api/v1/tools/{name}",
            json_body=dict(arguments or {}),
            lock_token=lock_token,
        ).json()

    def upload_file(
        self,
        env: str,
        box: str,
        filename: str,
        file_path: Path | str,
        *,
        signed_hash: bool = True,
    ) -> Any:
        """Stream one file to `PUT /files/upload?env=&box=&path=`.

        `signed_hash=True` hashes the file first (streaming, never fully
        buffered) and signs that digest; otherwise the request is signed
        with `UNSIGNED-PAYLOAD`, letting arbitrarily large uploads stream
        with zero pre-read pass.
        """
        source = Path(file_path).expanduser()
        content_sha = _hash_file(source) if signed_hash else UNSIGNED_PAYLOAD
        request_obj = self._client.build_request(
            "PUT",
            "/files/upload",
            params={"env": str(env), "box": str(box), "path": str(filename)},
            content=_iter_file(source),
            headers={"content-type": "application/octet-stream"},
        )
        raw_query = request_obj.url.query
        query_text = (
            raw_query.decode("utf-8")
            if isinstance(raw_query, bytes)
            else (raw_query or "")
        )
        headers = self._signed_headers(
            "PUT",
            request_obj.url.path,
            query_text,
            b"",
            content_sha256=content_sha,
        )
        token = self.lock_token
        if token:
            headers["X-Lock-Token"] = str(token)
        request_obj.headers.update(headers)
        response = self._client.send(request_obj)
        if response.status_code >= 400:
            raise GhostDeskClientError(response.status_code, response.text, str(request_obj.url))
        return response.json()

    def download_file(
        self,
        env: str,
        box: str,
        filename: str,
        dest_path: Path | str,
    ) -> Path:
        """Stream `GET /files/download?env=&box=&path=` to `dest_path`."""
        request_obj = self._client.build_request(
            "GET",
            "/files/download",
            params={"env": str(env), "box": str(box), "path": str(filename)},
        )
        raw_query = request_obj.url.query
        query_text = (
            raw_query.decode("utf-8")
            if isinstance(raw_query, bytes)
            else (raw_query or "")
        )
        headers = self._signed_headers(
            "GET", request_obj.url.path, query_text, b""
        )
        token = self.lock_token
        if token:
            headers["X-Lock-Token"] = str(token)
        request_obj.headers.update(headers)
        dest = Path(dest_path).expanduser()
        dest.parent.mkdir(parents=True, exist_ok=True)
        response = self._client.send(request_obj, stream=True)
        try:
            if response.status_code >= 400:
                response.read()
                raise GhostDeskClientError(
                    response.status_code, response.text, str(response.request.url)
                )
            with dest.open("wb") as fh:
                for chunk in response.iter_bytes():
                    fh.write(chunk)
        finally:
            response.close()
        return dest


__all__ = [
    "GhostDeskClient",
    "GhostDeskClientError",
    "UPLOAD_CHUNK_SIZE",
]
