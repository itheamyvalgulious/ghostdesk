"""Unit tests for the HTTPS streaming `/files` transfer API (raw bytes, 256 KiB chunks).

Covers raw/multipart upload, listing/metadata, RFC 9110 ranged downloads
(`Accept-Ranges` / `ETag` / `If-Range` / `206` / `416`, 16-way parallel
reassembly), parallel multipart chunk upload sessions (`init` / concurrent
out-of-order `PUT` parts / `status` / `complete` / `abort`), and the
`file_transfer_token` MCP tool plus `gdf_` token scoping.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from ghostdesk.host import api_keys
from ghostdesk.host import gateway as gateway_mod
from ghostdesk.host import oauth, routes_files
from ghostdesk.host.config import GhostDeskConfig


def _make_app(tmp_path: Path) -> tuple[object, GhostDeskConfig, TestClient]:
    cfg = GhostDeskConfig(state_dir=tmp_path / "state", daemon_token="test-token")
    cfg.ensure_dirs()
    # The built-in `desktop10` env (the default env of a fresh config) drives
    # the real host desktop with workspace=$HOME, so create an isolated
    # sandbox env for these file-API tests instead of writing into $HOME.
    env, _created = cfg.create_env("files-env")
    cfg.default_env = env.name
    app = gateway_mod.create_gateway_app(cfg)
    return app, cfg, TestClient(app)


def _bearer(cfg: GhostDeskConfig, client_id: str, env_name: str = "") -> dict[str, str]:
    env_name = env_name or cfg.default_env
    token, _ttl = oauth.issue_token(cfg, {"client_id": client_id, "env": env_name})
    return {"Authorization": f"Bearer {token}"}


def _workspace(cfg: GhostDeskConfig) -> Path:
    env = cfg.ensure_env(cfg.default_env)
    assert env.workspace_dir is not None
    return env.workspace_dir.resolve()


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------


def test_files_endpoints_require_auth_with_resource_metadata(tmp_path: Path) -> None:
    app, _cfg, client = _make_app(tmp_path)
    with client:
        probes = [
            ("get", "/files"),
            ("get", "/files/list"),
            ("get", "/files/info?path=a.txt"),
            ("get", "/files/download?path=a.txt"),
            ("post", "/files/upload?path=a.txt"),
            ("put", "/files/upload?path=a.txt"),
            ("delete", "/files?path=a.txt"),
        ]
        for method, url in probes:
            resp = getattr(client, method)(url)
            assert resp.status_code == 401, (method, url, resp.status_code, resp.text)
            www = resp.headers.get("www-authenticate", "")
            assert www.startswith("Bearer ")
            assert "resource_metadata=" in www
            assert "/.well-known/oauth-protected-resource" in www


def test_files_reject_invalid_bearer(tmp_path: Path) -> None:
    _app, _cfg, client = _make_app(tmp_path)
    with client:
        resp = client.get("/files", headers={"Authorization": "Bearer not-a-real-token"})
        assert resp.status_code == 401


def test_files_accept_ui_session_cookie(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    with client:
        boot = oauth.create_ui_bootstrap_token(cfg, env_name=cfg.default_env)
        assert client.get(f"/ui?token={boot}").status_code == 200
        listing = client.get("/files")
        assert listing.status_code == 200, listing.text
        assert listing.headers["x-ghostdesk-env"] == cfg.default_env
        assert isinstance(listing.json(), list)


# ---------------------------------------------------------------------------
# Round trip: raw + multipart upload, list, info, streamed download, delete
# ---------------------------------------------------------------------------


def test_raw_upload_list_info_download_delete_roundtrip(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    payload = b"ghostdesk-raw-bytes\x00\xff" * 5000

    with client:
        up = client.put("/files/upload?path=artifacts/blob.bin", content=payload, headers=headers)
        assert up.status_code == 200, up.text
        body = up.json()
        assert body["ok"] is True
        assert body["box"] == "uploads"
        assert body["path"] == "artifacts/blob.bin"
        assert body["container_path"] == "/workspace/uploads/artifacts/blob.bin"
        assert body["size"] == len(payload)
        assert body["sha256"] == hashlib.sha256(payload).hexdigest()

        listing = client.get("/files", params={"box": "uploads"}, headers=headers)
        assert listing.status_code == 200
        assert isinstance(listing.json(), list)
        assert listing.headers["x-ghostdesk-env"] == cfg.default_env
        names = [e["name"] for e in listing.json()]
        assert names == ["artifacts"]
        assert listing.json()[0]["is_dir"] is True

        sub = client.get(
            "/files/list",
            params={"box": "uploads", "path": "artifacts"},
            headers=headers,
        )
        assert sub.status_code == 200
        entry = sub.json()[0]
        assert entry["name"] == "blob.bin"
        assert entry["size"] == len(payload)
        assert entry["is_dir"] is False
        assert entry["path"] == "artifacts/blob.bin"

        info = client.get(
            "/files/info", params={"box": "uploads", "path": "artifacts/blob.bin"}, headers=headers
        )
        assert info.status_code == 200
        assert info.json()["size"] == len(payload)

        dl = client.get(
            "/files/download", params={"box": "uploads", "path": "artifacts/blob.bin"}, headers=headers
        )
        assert dl.status_code == 200
        assert dl.content == payload
        assert dl.headers["content-length"] == str(len(payload))
        assert dl.headers["content-disposition"].startswith("attachment; filename=\"blob.bin\"")
        assert dl.headers["content-type"].startswith("application/octet-stream")

        deleted = client.delete(
            "/files", params={"box": "uploads", "path": "artifacts/blob.bin"}, headers=headers
        )
        assert deleted.status_code == 200
        assert deleted.json()["deleted"] is True
        gone = client.get(
            "/files/info", params={"box": "uploads", "path": "artifacts/blob.bin"}, headers=headers
        )
        assert gone.status_code == 404


def test_multipart_upload_uses_upload_filename(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    payload = b"multipart-payload" * 100

    with client:
        up = client.post(
            "/files/upload",
            files={"file": ("报告 v1.txt", payload, "text/plain")},
            headers=headers,
        )
        assert up.status_code == 200, up.text
        body = up.json()
        assert body["path"] == "报告 v1.txt"
        assert body["box"] == "uploads"
        assert body["sha256"] == hashlib.sha256(payload).hexdigest()

        dl = client.get(
            "/files/download", params={"box": "uploads", "path": "报告 v1.txt"}, headers=headers
        )
        assert dl.status_code == 200
        assert dl.content == payload
        # RFC 5987 UTF-8 filename plus an ASCII fallback.
        assert "filename*=UTF-8''" in dl.headers["content-disposition"]

        # Explicit `path` wins over the multipart filename (workspace box).
        up2 = client.post(
            "/files/upload",
            params={"box": "workspace", "path": "notes/inner.txt"},
            files={"file": ("ignored.txt", b"inner", "text/plain")},
            headers=headers,
        )
        assert up2.status_code == 200
        assert up2.json()["container_path"] == "/workspace/notes/inner.txt"
        assert (_workspace(cfg) / "notes" / "inner.txt").read_bytes() == b"inner"


def test_upload_requires_file_field_or_path(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    with client:
        raw = client.post("/files/upload", content=b"no-path", headers=headers)
        assert raw.status_code == 400
        assert "path" in raw.json()["error"]
        multipart = client.post(
            "/files/upload",
            files={"notfile": (None, "value")},
            headers=headers,
        )
        assert multipart.status_code == 400


def test_multipart_upload_large_binary_integrity(tmp_path: Path) -> None:
    """Multi-MiB multipart body (many transport chunks) must hash-match exactly."""
    _app, cfg, client = _make_app(tmp_path)
    client_id, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    payload = bytes(range(256)) * 8192 + b"\r\n--not-a-boundary\r\n" + bytes(range(256)) * 1024
    with client:
        up = client.post(
            "/files/upload",
            files={"file": ("big.bin", payload, "application/octet-stream")},
            headers=headers,
        )
        assert up.status_code == 200, up.text
        assert up.json()["size"] == len(payload)
        assert up.json()["sha256"] == hashlib.sha256(payload).hexdigest()
        dl = client.get("/files/download", params={"box": "uploads", "path": "big.bin"}, headers=headers)
        assert dl.status_code == 200
        assert dl.content == payload


@pytest.mark.asyncio
async def test_multipart_parser_handles_byte_split_boundaries() -> None:
    """Unit-test the stdlib parser with a 1-byte chunk stream (worst-case splits)."""
    boundary = b"----gd-test-boundary"
    payload = bytes(range(256)) * 3 + b"\r\n--not-the-boundary\r\n" + b"tail"
    body = (
        b"--" + boundary + b"\r\n"
        b'Content-Disposition: form-data; name="note"\r\n\r\n'
        b"hello\r\n"
        b"--" + boundary + b"\r\n"
        b'Content-Disposition: form-data; name="file"; filename="a.bin"\r\n'
        b"Content-Type: application/octet-stream\r\n\r\n" + payload + b"\r\n"
        b"--" + boundary + b"--\r\n"
    )

    async def _byte_stream():
        for index in range(len(body)):
            yield body[index : index + 1]

    parser = routes_files._MultipartStream(_byte_stream().__aiter__(), boundary)
    seen: list[tuple[str, str | None, bytes]] = []
    async for part in parser.parts():
        collected = b"".join([chunk async for chunk in part.chunks()])
        seen.append((part.name, part.filename, collected))
    assert seen == [("note", None, b"hello"), ("file", "a.bin", payload)]



# ---------------------------------------------------------------------------
# Size cap: 413 + temp-file cleanup
# ---------------------------------------------------------------------------


def test_upload_over_limit_returns_413_and_removes_temp_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    monkeypatch.setattr(routes_files, "MAX_FILE_TRANSFER_BYTES", 1024)
    uploads = _workspace(cfg) / "uploads"

    with client:
        # Raw body: chunked stream (no Content-Length pre-check short circuit).
        raw = client.put(
            "/files/upload",
            params={"path": "big.bin"},
            content=iter([b"x" * 700, b"y" * 700]),
            headers=headers,
        )
        assert raw.status_code == 413, raw.text
        assert raw.json()["error"] == "file_too_large"
        assert raw.json()["max_bytes"] == 1024
        assert not (uploads / "big.bin").exists()
        assert [p for p in uploads.rglob("*.upload")] == []

        # Multipart body passes the envelope pre-check, so the streaming cap fires.
        multi = client.post(
            "/files/upload",
            files={"file": ("big2.bin", b"z" * 4096)},
            headers=headers,
        )
        assert multi.status_code == 413, multi.text
        assert not (uploads / "big2.bin").exists()
        assert [p for p in uploads.rglob("*.upload")] == []


def test_download_over_limit_returns_413(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    big = _workspace(cfg) / "big.bin"
    big.write_bytes(b"a" * 4096)
    monkeypatch.setattr(routes_files, "MAX_FILE_TRANSFER_BYTES", 1024)
    with client:
        resp = client.get("/files/download", params={"path": "big.bin"}, headers=headers)
        assert resp.status_code == 413
        assert resp.json()["error"] == "file_too_large"


# ---------------------------------------------------------------------------
# Confinement & env authorization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path_value",
    ["../escape.txt", "../../etc/passwd", "/etc/passwd", "/root/.ssh/id_rsa"],
)
def test_upload_path_traversal_is_rejected(tmp_path: Path, path_value: str) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    with client:
        resp = client.put("/files/upload", params={"path": path_value}, content=b"x", headers=headers)
        assert resp.status_code == 400, (path_value, resp.text)
        assert not (_workspace(cfg).parent / "escape.txt").exists()


@pytest.mark.parametrize("path_value", ["../escape.txt", "/etc/passwd"])
def test_download_and_info_traversal_is_rejected(tmp_path: Path, path_value: str) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    with client:
        assert client.get("/files/download", params={"path": path_value}, headers=headers).status_code == 400
        assert client.get("/files/info", params={"path": path_value}, headers=headers).status_code == 400
        assert client.delete("/files", params={"path": path_value}, headers=headers).status_code == 400


def test_invalid_box_is_rejected(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    with client:
        resp = client.get("/files", params={"box": "etc"}, headers=headers)
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_box"


def test_bearer_env_denied_when_not_in_allowed_envs(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    cfg.create_env("alpha")
    client_id, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    with client:
        denied = client.get("/files", params={"env": "alpha"}, headers=headers)
        assert denied.status_code == 403
        assert denied.json()["error"] == "env_forbidden"
        # The bound env itself stays reachable.
        assert client.get("/files", headers=headers).status_code == 200


def test_bearer_env_header_and_wildcard_allowed_envs(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    cfg.create_env("alpha")
    client_id, _secret = oauth.create_client(cfg, allowed_envs=["*"])
    headers = _bearer(cfg, client_id)
    with client:
        resp = client.get("/files", headers={**headers, "X-GhostDesk-Env": "alpha"})
        assert resp.status_code == 200, resp.text
        assert resp.headers["x-ghostdesk-env"] == "alpha"
        # A cross-env upload lands in that env's own workspace.
        up = client.put(
            "/files/upload",
            params={"env": "alpha", "path": "hello.txt"},
            content=b"alpha-data",
            headers=headers,
        )
        assert up.status_code == 200
        assert up.json()["env"] == "alpha"
        alpha_env = cfg.get_env("alpha")
        assert alpha_env is not None and alpha_env.workspace_dir is not None
        assert (alpha_env.workspace_dir / "uploads" / "hello.txt").read_bytes() == b"alpha-data"


def test_unknown_env_returns_404(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _secret = oauth.create_client(cfg, allowed_envs=["*"])
    headers = _bearer(cfg, client_id)
    with client:
        resp = client.get("/files", params={"env": "nope"}, headers=headers)
        assert resp.status_code == 404
        assert resp.json()["error"] == "unknown_env"


# ---------------------------------------------------------------------------
# Delete guards
# ---------------------------------------------------------------------------


def test_delete_refuses_box_root_and_directories(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    subdir = _workspace(cfg) / "keep"
    subdir.mkdir(parents=True, exist_ok=True)
    (subdir / "f.txt").write_bytes(b"x")
    with client:
        root = client.delete("/files", params={"path": "uploads", "box": "workspace"}, headers=headers)
        assert root.status_code == 400
        assert (subdir / "f.txt").is_file()
        directory = client.delete("/files", params={"path": "keep"}, headers=headers)
        assert directory.status_code == 400
        assert subdir.is_dir()
        missing = client.delete("/files", params={"path": "keep/missing.txt"}, headers=headers)
        assert missing.status_code == 404
        ok = client.delete("/files", params={"path": "keep/f.txt"}, headers=headers)
        assert ok.status_code == 200 and ok.json()["deleted"] is True
        assert not (subdir / "f.txt").exists()


# ---------------------------------------------------------------------------
# RFC 9110 range / ETag / If-Range download protocol (parallel accelerators)
# ---------------------------------------------------------------------------


def _pattern_bytes(length: int) -> bytes:
    block = bytes(range(256))
    return (block * (length // len(block) + 1))[:length]


def _mcp_call(
    client: TestClient,
    headers: dict[str, str],
    name: str,
    args: dict[str, object] | None = None,
    req_id: int = 1,
) -> tuple[dict[str, object], bool]:
    resp = client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": args or {}},
        },
    )
    assert resp.status_code == 200, resp.text
    result = resp.json()["result"]
    payload = json.loads(result["content"][0]["text"])
    return payload, bool(result.get("isError"))


def test_head_download_reports_metadata_and_range_support(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _ = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    payload = _pattern_bytes(5000)
    (_workspace(cfg) / "uploads").mkdir(parents=True, exist_ok=True)
    (_workspace(cfg) / "uploads" / "ranged.bin").write_bytes(payload)

    with client:
        head = client.head(
            "/files/download", params={"box": "uploads", "path": "ranged.bin"}, headers=headers
        )
        assert head.status_code == 200, head.text
        assert head.content == b""
        assert head.headers["accept-ranges"] == "bytes"
        assert head.headers["etag"].startswith('"') and head.headers["etag"].endswith('"')
        assert head.headers["content-length"] == str(len(payload))
        assert head.headers["last-modified"]

        ranged_head = client.head(
            "/files/download",
            params={"box": "uploads", "path": "ranged.bin"},
            headers={**headers, "Range": "bytes=0-99"},
        )
        assert ranged_head.status_code == 206
        assert ranged_head.headers["content-range"] == f"bytes 0-99/{len(payload)}"
        assert ranged_head.headers["content-length"] == "100"


def test_get_download_range_variants_reconstruct_exact_bytes(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _ = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    payload = _pattern_bytes(4096 + 7)
    target = _workspace(cfg) / "uploads" / "blob.bin"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(payload)
    params = {"box": "uploads", "path": "blob.bin"}
    size = len(payload)

    with client:
        full = client.get("/files/download", params=params, headers=headers)
        assert full.status_code == 200
        assert full.content == payload
        assert full.headers["accept-ranges"] == "bytes"
        etag = full.headers["etag"]

        cases = {
            "single": ("bytes=0-0", 0, 0),
            "first_chunk": ("bytes=0-255", 0, 255),
            "middle": ("bytes=1024-2047", 1024, 2047),
            "open_ended": (f"bytes={size - 33}-", size - 33, size - 1),
            "suffix": ("bytes=-17", size - 17, size - 1),
            "clamped_tail": (f"bytes={size - 5}-{size + 500}", size - 5, size - 1),
        }
        for name, (spec, start, end) in cases.items():
            resp = client.get(
                "/files/download", params=params, headers={**headers, "Range": spec}
            )
            assert resp.status_code == 206, (name, resp.status_code, resp.text)
            assert resp.content == payload[start : end + 1], name
            assert resp.headers["content-range"] == f"bytes {start}-{end}/{size}", name
            assert resp.headers["content-length"] == str(end - start + 1), name
            assert resp.headers["accept-ranges"] == "bytes"

        # Unsatisfiable -> 416 with the representation length.
        unsat = client.get(
            "/files/download", params=params, headers={**headers, "Range": f"bytes={size}-"}
        )
        assert unsat.status_code == 416
        assert unsat.headers["content-range"] == f"bytes */{size}"

        zero_suffix = client.get(
            "/files/download", params=params, headers={**headers, "Range": "bytes=-0"}
        )
        assert zero_suffix.status_code == 416

        # Syntactically invalid / multi-range -> RFC 9110 "ignore the header".
        for bad in ("bytes=abc", "bytes=10-5", "bytes=0-9,20-29", "items=0-9"):
            resp = client.get(
                "/files/download", params=params, headers={**headers, "Range": bad}
            )
            assert resp.status_code == 200, bad
            assert resp.content == payload, bad

        # If-Range: a matching strong ETag keeps the range, a stale one resends all.
        matching = client.get(
            "/files/download",
            params=params,
            headers={**headers, "Range": "bytes=0-15", "If-Range": etag},
        )
        assert matching.status_code == 206
        assert matching.content == payload[:16]
        stale = client.get(
            "/files/download",
            params=params,
            headers={**headers, "Range": "bytes=0-15", "If-Range": '"stale-etag"'},
        )
        assert stale.status_code == 200
        assert stale.content == payload
        weak = client.get(
            "/files/download",
            params=params,
            headers={**headers, "Range": "bytes=0-15", "If-Range": f"W/{etag}"},
        )
        assert weak.status_code == 200

        # ETag tracks content changes (strong validator).
        target.write_bytes(payload + b"changed")
        refreshed = client.get("/files/download", params=params, headers=headers)
        assert refreshed.headers["etag"] != etag


def test_parallel_range_download_reconstructs_file(tmp_path: Path) -> None:
    """16 concurrent ranged GETs (aria2c-style) reassemble byte-for-byte."""
    _app, cfg, client = _make_app(tmp_path)
    client_id, _ = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    payload = hashlib.sha256(b"seed").digest() * 20000  # 640000 deterministic bytes
    target = _workspace(cfg) / "uploads" / "parallel.bin"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(payload)
    params = {"box": "uploads", "path": "parallel.bin"}

    with client:
        head = client.head("/files/download", params=params, headers=headers)
        assert head.status_code == 200
        size = int(head.headers["content-length"])
        workers = 16
        step = (size + workers - 1) // workers
        spans = [
            (start, min(start + step, size) - 1)
            for start in range(0, size, step)
        ]
        assert len(spans) == workers

        def fetch(span: tuple[int, int]) -> tuple[int, bytes]:
            start, end = span
            resp = client.get(
                "/files/download",
                params=params,
                headers={**headers, "Range": f"bytes={start}-{end}"},
            )
            assert resp.status_code == 206, (span, resp.status_code)
            return start, resp.content

        with ThreadPoolExecutor(max_workers=workers) as pool:
            chunks = list(pool.map(fetch, spans))

    assembled = b"".join(chunk for _start, chunk in sorted(chunks))
    assert assembled == payload
    assert hashlib.sha256(assembled).hexdigest() == hashlib.sha256(payload).hexdigest()


# ---------------------------------------------------------------------------
# Parallel multipart chunk upload sessions
# ---------------------------------------------------------------------------


def _init_upload(
    client: TestClient,
    headers: dict[str, str],
    *,
    path: str,
    total_size: int | None = None,
    chunk_size: int = 64 * 1024,
    sha256: str | None = None,
    box: str = "uploads",
) -> dict[str, object]:
    body: dict[str, object] = {"box": box, "path": path, "chunk_size": chunk_size}
    if total_size is not None:
        body["total_size"] = total_size
    if sha256 is not None:
        body["sha256"] = sha256
    resp = client.post("/files/uploads/init", json=body, headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_parallel_multipart_upload_out_of_order_parts(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _ = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    chunk = 64 * 1024
    payload = hashlib.sha256(b"multipart").digest() * 13000 + b"tail-bytes"
    digest = hashlib.sha256(payload).hexdigest()
    parts = [payload[i : i + chunk] for i in range(0, len(payload), chunk)]
    assert len(parts) >= 5

    with client:
        init = _init_upload(
            client,
            headers,
            path="chunks/big.bin",
            total_size=len(payload),
            chunk_size=chunk,
            sha256=digest,
        )
        upload_id = str(init["upload_id"])
        assert init["ok"] is True
        assert init["chunk_size"] == chunk
        assert init["max_concurrency"] >= 2
        assert init["expires_at"] > init["created_at"]
        assert init["complete_url"] == f"/files/uploads/{upload_id}/complete"
        assert "{part_number}" in str(init["part_url_template"])

        # Out-of-order, concurrent part uploads (3, 5, 1, 4, 2, 6, 7, ...).
        order = [3, 5, 1, 4, 2] + list(range(6, len(parts) + 1))

        def send(number: int) -> int:
            resp = client.put(
                f"/files/uploads/{upload_id}/part",
                params={"part_number": number},
                content=parts[number - 1],
                headers=headers,
            )
            assert resp.status_code == 200, (number, resp.status_code, resp.text)
            body = resp.json()
            assert body["part_number"] == number
            assert body["size"] == len(parts[number - 1])
            assert body["sha256"] == hashlib.sha256(parts[number - 1]).hexdigest()
            return number

        with ThreadPoolExecutor(max_workers=len(order)) as pool:
            sent = sorted(pool.map(send, order))
        assert sent == list(range(1, len(parts) + 1))

        status = client.get(f"/files/uploads/{upload_id}", headers=headers)
        assert status.status_code == 200, status.text
        info = status.json()
        assert info["parts_count"] == len(parts)
        assert info["uploaded_bytes"] == len(payload)
        assert [p["part_number"] for p in info["parts"]] == list(range(1, len(parts) + 1))
        assert info["complete_ready"] is True
        assert info["next_part_number"] == len(parts) + 1

        done = client.post(f"/files/uploads/{upload_id}/complete", json={}, headers=headers)
        assert done.status_code == 200, done.text
        body = done.json()
        assert body["ok"] is True
        assert body["path"] == "chunks/big.bin"
        assert body["box"] == "uploads"
        assert body["container_path"] == "/workspace/uploads/chunks/big.bin"
        assert body["size"] == len(payload)
        assert body["sha256"] == digest
        assert body["parts_count"] == len(parts)

        written = _workspace(cfg) / "uploads" / "chunks" / "big.bin"
        assert written.read_bytes() == payload
        staging = _workspace(cfg) / routes_files.MULTIPART_STAGING_DIR / upload_id
        assert not staging.exists()

        # The assembled file still serves ranged reads.
        ranged = client.get(
            "/files/download",
            params={"box": "uploads", "path": "chunks/big.bin"},
            headers={**headers, "Range": "bytes=10-29"},
        )
        assert ranged.status_code == 206
        assert ranged.content == payload[10:30]


def test_multipart_complete_sha_mismatch_writes_no_file(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _ = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    payload = b"integrity-check" * 1000

    with client:
        init = _init_upload(client, headers, path="shatest.bin")
        upload_id = str(init["upload_id"])
        put = client.put(
            f"/files/uploads/{upload_id}/part",
            params={"part_number": 1},
            content=payload,
            headers=headers,
        )
        assert put.status_code == 200, put.text

        bad = client.post(
            f"/files/uploads/{upload_id}/complete",
            json={"expected_sha256": "0" * 64},
            headers=headers,
        )
        assert bad.status_code == 400, bad.text
        assert bad.json()["error"] == "sha256_mismatch"
        assert not (_workspace(cfg) / "uploads" / "shatest.bin").exists()
        # No stray `.upload` temp file survived either.
        assert [p for p in (_workspace(cfg) / "uploads").rglob("*.upload")] == []

        # The session is still resumable: a correct hash completes it.
        good = client.post(
            f"/files/uploads/{upload_id}/complete",
            json={"expected_sha256": hashlib.sha256(payload).hexdigest()},
            headers=headers,
        )
        assert good.status_code == 200, good.text
        assert (_workspace(cfg) / "uploads" / "shatest.bin").read_bytes() == payload


def test_multipart_abort_removes_staging_and_over_limit_part_413(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _ = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)

    with client:
        init = _init_upload(client, headers, path="aborted.bin")
        upload_id = str(init["upload_id"])
        staging = _workspace(cfg) / routes_files.MULTIPART_STAGING_DIR / upload_id
        assert staging.is_dir()
        abort = client.delete(f"/files/uploads/{upload_id}", headers=headers)
        assert abort.status_code == 200, abort.text
        assert abort.json()["aborted"] is True
        assert not staging.exists()
        missing = client.delete(f"/files/uploads/{upload_id}", headers=headers)
        assert missing.status_code == 404

        monkeypatch.setattr(routes_files, "MAX_FILE_TRANSFER_BYTES", 1024)
        init2 = _init_upload(client, headers, path="too-big.bin")
        upload_id2 = str(init2["upload_id"])
        oversized = client.put(
            f"/files/uploads/{upload_id2}/part",
            params={"part_number": 1},
            content=b"x" * 4096,
            headers=headers,
        )
        assert oversized.status_code == 413, oversized.text
        assert oversized.json()["max_bytes"] == 1024
        staging2 = _workspace(cfg) / routes_files.MULTIPART_STAGING_DIR / upload_id2
        assert [p for p in staging2.rglob("*.tmp")] == []
        assert not any((staging2 / "parts").glob("*.part"))

        # Declared total_size above the cap is refused at init.
        big_init = client.post(
            "/files/uploads/init",
            json={"box": "uploads", "path": "huge.bin", "total_size": 4096},
            headers=headers,
        )
        assert big_init.status_code == 413


def test_multipart_expired_sessions_are_reaped_on_init(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _ = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)

    with client:
        stale = _init_upload(client, headers, path="stale.bin")
        stale_id = str(stale["upload_id"])
        staging = _workspace(cfg) / routes_files.MULTIPART_STAGING_DIR / stale_id
        session = json.loads((staging / "session.json").read_text("utf-8"))
        session["expires_at"] = 1.0
        (staging / "session.json").write_text(json.dumps(session), "utf-8")
        assert staging.is_dir()

        fresh = _init_upload(client, headers, path="fresh.bin")
        assert fresh["ok"] is True
        assert not staging.exists()


# ---------------------------------------------------------------------------
# `file_transfer_token` MCP tool + `gdf_` token scoping
# ---------------------------------------------------------------------------


def _mint(
    client: TestClient, headers: dict[str, str], **args: object
) -> tuple[dict[str, object], bool]:
    return _mcp_call(client, headers, "file_transfer_token", dict(args))


def _seed_upload(cfg: GhostDeskConfig, name: str, payload: bytes) -> None:
    uploads = _workspace(cfg) / "uploads"
    uploads.mkdir(parents=True, exist_ok=True)
    (uploads / name).write_bytes(payload)


def test_file_transfer_token_tool_is_listed_and_mints_scoped_token(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _ = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)

    with client:
        listing = client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 7, "method": "tools/list"},
        )
        assert listing.status_code == 200
        names = {tool["name"] for tool in listing.json()["result"]["tools"]}
        assert "file_transfer_token" in names

        payload, is_error = _mint(client, headers, scope="download")
        assert not is_error, payload
        assert payload["ok"] is True
        token = str(payload["token"])
        assert token.startswith("gdf_")
        assert payload["token_type"] == "Bearer"
        assert payload["env"] == cfg.default_env
        assert payload["scope"] == "download"
        assert payload["ttl_seconds"] == 900
        assert payload["box"] is None and payload["path"] is None
        assert payload["base_url"] == f"http://{cfg.gateway_host}:{cfg.gateway_port}"
        assert payload["protocols"] == {
            "download": "http-range-parallel",
            "upload": "multipart-chunk-parallel",
        }
        examples = payload["examples"]
        assert "aria2c -x 16 -s 16" in examples["aria2c_parallel"]
        assert str(payload["endpoints"]["multipart_init"]).endswith("/files/uploads/init")
        # A `gdf_` token is never a master OAuth token.
        assert oauth.verify_token(cfg, token) is None
        assert oauth.verify_file_token(cfg, token) is not None


def test_file_transfer_token_download_scope_is_limited(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _ = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    _seed_upload(cfg, "scoped.bin", b"download-only")

    with client:
        payload, is_error = _mint(client, headers, scope="download")
        assert not is_error, payload
        token = str(payload["token"])
        auth = {"Authorization": f"Bearer {token}"}

        assert client.get("/files", headers=auth).status_code == 200
        assert (
            client.get(
                "/files/info", params={"box": "uploads", "path": "scoped.bin"}, headers=auth
            ).status_code
            == 200
        )
        download = client.get(
            "/files/download", params={"box": "uploads", "path": "scoped.bin"}, headers=auth
        )
        assert download.status_code == 200
        assert download.content == b"download-only"

        blocked_upload = client.put(
            "/files/upload", params={"path": "nope.bin"}, content=b"x", headers=auth
        )
        assert blocked_upload.status_code == 403
        assert blocked_upload.json()["error"] == "scope_forbidden"
        assert client.delete("/files", params={"path": "scoped.bin"}, headers=auth).status_code == 403
        assert (
            client.post(
                "/files/uploads/init",
                json={"path": "nope.bin"},
                headers=auth,
            ).status_code
            == 403
        )


def test_file_transfer_token_upload_scope_is_limited(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _ = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    _seed_upload(cfg, "existing.bin", b"already-here")

    with client:
        payload, is_error = _mint(client, headers, scope="upload")
        assert not is_error, payload
        auth = {"Authorization": f"Bearer {str(payload['token'])}"}

        assert (
            client.get(
                "/files/download",
                params={"box": "uploads", "path": "existing.bin"},
                headers=auth,
            ).status_code
            == 403
        )
        assert client.get("/files", headers=auth).status_code == 403

        init = client.post(
            "/files/uploads/init",
            json={"box": "uploads", "path": "upload-only.bin", "chunk_size": 64 * 1024},
            headers=auth,
        )
        assert init.status_code == 200, init.text
        upload_id = str(init.json()["upload_id"])
        data = b"upload-only-scope" * 100
        part = client.put(
            f"/files/uploads/{upload_id}/part",
            params={"part_number": 1},
            content=data,
            headers=auth,
        )
        assert part.status_code == 200, part.text
        assert client.get(f"/files/uploads/{upload_id}", headers=auth).status_code == 200
        complete = client.post(f"/files/uploads/{upload_id}/complete", json={}, headers=auth)
        assert complete.status_code == 200, complete.text
        assert (_workspace(cfg) / "uploads" / "upload-only.bin").read_bytes() == data


def test_file_transfer_token_path_and_box_restrictions(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _ = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    _seed_upload(cfg, "allowed.bin", b"allowed-bytes")
    _seed_upload(cfg, "other.bin", b"other-bytes")

    with client:
        payload, is_error = _mint(
            client,
            headers,
            scope="download",
            box="uploads",
            path="allowed.bin",
            ttl_seconds=120,
        )
        assert not is_error, payload
        assert payload["box"] == "uploads"
        assert payload["path"] == "allowed.bin"
        assert payload["ttl_seconds"] == 120
        assert "direct_url" in payload
        token = str(payload["token"])
        auth = {"Authorization": f"Bearer {token}"}

        ok = client.get(
            "/files/download", params={"box": "uploads", "path": "allowed.bin"}, headers=auth
        )
        assert ok.status_code == 200
        assert ok.content == b"allowed-bytes"

        other = client.get(
            "/files/download", params={"box": "uploads", "path": "other.bin"}, headers=auth
        )
        assert other.status_code == 403
        assert other.json()["error"] == "token_path_forbidden"

        listing = client.get("/files", params={"box": "uploads"}, headers=auth)
        assert listing.status_code == 403

        wrong_box = client.get(
            "/files/download", params={"box": "downloads", "path": "allowed.bin"}, headers=auth
        )
        assert wrong_box.status_code == 403
        assert wrong_box.json()["error"] == "token_box_forbidden"

        # The minted `direct_url` embeds the token and works on its own.
        direct = client.get(str(payload["direct_url"]).replace(
            payload["base_url"], ""  # type: ignore[arg-type]
        ))
        assert direct.status_code == 200
        assert direct.content == b"allowed-bytes"


def test_file_transfer_token_env_binding_and_mint_permissions(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    cfg.create_env("alpha")
    other_id, _ = oauth.create_client(cfg, allowed_envs=["*"])
    other_headers = _bearer(cfg, other_id, "alpha")

    with client:
        payload, is_error = _mint(client, other_headers, scope="download", env="alpha")
        assert not is_error, payload
        assert payload["env"] == "alpha"
        token = str(payload["token"])

        # Token bound to `alpha` refuses a request targeting the default env.
        mismatch = client.get(
            "/files/download",
            params={"env": cfg.default_env, "path": "x.bin"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert mismatch.status_code == 403
        assert mismatch.json()["error"] == "env_forbidden"

        # Same env is accepted (404 for a missing file, not 403).
        same = client.get(
            "/files/download",
            params={"env": "alpha", "path": "missing.bin"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert same.status_code == 404

        # A client scoped to one env cannot mint a token for another.
        narrow_id, _ = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
        narrow_headers = _bearer(cfg, narrow_id)
        denied, denied_error = _mint(client, narrow_headers, env="alpha")
        assert denied_error is True
        assert denied["error"] == "env_forbidden"


def test_gdf_token_is_rejected_by_mcp_and_ui_api(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _ = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)

    with client:
        payload, is_error = _mint(client, headers, scope="read_write")
        assert not is_error, payload
        token = str(payload["token"])
        gdf_headers = {"Authorization": f"Bearer {token}"}

        mcp = client.post(
            "/mcp",
            headers=gdf_headers,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert mcp.status_code == 401
        ui = client.get("/api/ui/state", headers=gdf_headers)
        assert ui.status_code == 401
        ui_envs = client.get("/api/ui/envs", headers=gdf_headers)
        assert ui_envs.status_code == 401


def test_gdf_query_token_works_but_master_token_in_query_is_rejected(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _ = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    _seed_upload(cfg, "query.bin", b"query-token-bytes")

    with client:
        payload, is_error = _mint(client, headers, scope="download")
        assert not is_error, payload
        token = str(payload["token"])

        # No Authorization header and no cookie: `?token=gdf_...` alone works.
        anonymous = client.get(
            "/files/download",
            params={"box": "uploads", "path": "query.bin", "token": token},
        )
        assert anonymous.status_code == 200, anonymous.text
        assert anonymous.content == b"query-token-bytes"
        assert (
            client.get(
                "/files/info",
                params={"box": "uploads", "path": "query.bin", "token": token},
            ).status_code
            == 200
        )

        # A master OAuth token is never accepted from the query string.
        master = headers["Authorization"].split(" ", 1)[1]
        rejected = client.get(
            "/files/download",
            params={"box": "uploads", "path": "query.bin", "token": master},
        )
        assert rejected.status_code == 401

        # `?token=` is only honoured on download/HEAD/info, not on mutations.
        upload_rejected = client.put(
            "/files/upload",
            params={"path": "nope.bin", "token": token},
            content=b"x",
        )
        assert upload_rejected.status_code == 401


def test_env_delete_and_client_revoke_invalidate_file_tokens(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    client_id, _ = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    _seed_upload(cfg, "revoked.bin", b"revoked-bytes")

    with client:
        payload, _ = _mint(client, headers, scope="download")
        token = str(payload["token"])
        auth = {"Authorization": f"Bearer {token}"}
        assert (
            client.get(
                "/files/download", params={"box": "uploads", "path": "revoked.bin"}, headers=auth
            ).status_code
            == 200
        )

        counts = oauth.revoke_env_credentials(cfg, cfg.default_env)
        assert counts["file_tokens"] >= 1
        assert oauth.verify_file_token(cfg, token) is None
        assert (
            client.get(
                "/files/download", params={"box": "uploads", "path": "revoked.bin"}, headers=auth
            ).status_code
            == 401
        )

        # Fresh master token + fresh file token, then revoke the client itself.
        client_two, _ = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
        headers_two = _bearer(cfg, client_two)
        payload_two, is_error = _mint(client, headers_two, scope="download")
        assert not is_error, payload_two
        token_two = str(payload_two["token"])
        assert oauth.revoke_client(cfg, client_two) is True
        assert oauth.verify_file_token(cfg, token_two) is None
        denied = client.get(
            "/files/download",
            params={"box": "uploads", "path": "revoked.bin"},
            headers={"Authorization": f"Bearer {token_two}"},
        )
        assert denied.status_code == 401


# ---------------------------------------------------------------------------
# Unlimited transfers: no default 512 MiB cap
# ---------------------------------------------------------------------------


def test_default_transfer_cap_is_unlimited() -> None:
    """The module default is 0 (unlimited) unless the env var says otherwise."""
    env = {k: v for k, v in os.environ.items() if k != "GHOSTDESK_MAX_FILE_TRANSFER_BYTES"}
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "from ghostdesk.host import routes_files as r; print(r.MAX_FILE_TRANSFER_BYTES)",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "0"
    # The imported module in this process matches the same env-var contract.
    assert routes_files.MAX_FILE_TRANSFER_BYTES == int(
        os.environ.get("GHOSTDESK_MAX_FILE_TRANSFER_BYTES", "0")
    )


def test_unlimited_upload_and_download_without_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cap 0 => a payload far past the old 512 MiB-era logic streams freely."""
    _app, cfg, client = _make_app(tmp_path)
    client_id, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    headers = _bearer(cfg, client_id)
    monkeypatch.setattr(routes_files, "MAX_FILE_TRANSFER_BYTES", 0)
    payload = _pattern_bytes(3 * 1024 * 1024)

    with client:
        up = client.put(
            "/files/upload", params={"path": "huge.bin"}, content=payload, headers=headers
        )
        assert up.status_code == 200, up.text
        assert up.json()["size"] == len(payload)

        dl = client.get(
            "/files/download", params={"box": "uploads", "path": "huge.bin"}, headers=headers
        )
        assert dl.status_code == 200
        assert dl.content == payload

        # Multi-GiB sessions are accepted at `init` (no cap on `total_size`).
        init = client.post(
            "/files/uploads/init",
            json={
                "box": "uploads",
                "path": "multi-gib.bin",
                "total_size": 3 * 1024**3,
                "chunk_size": 64 * 1024,
            },
            headers=headers,
        )
        assert init.status_code == 200, init.text
        assert init.json()["total_size"] == 3 * 1024**3


# ---------------------------------------------------------------------------
# Ed25519 signed `/files` API
# ---------------------------------------------------------------------------


def _ed25519_key(
    cfg: GhostDeskConfig,
    *,
    label: str = "files-test",
    allowed_envs: list[str] | None = None,
) -> tuple[object, str]:
    """Register a fresh Ed25519 key and return `(private_key, key_id)`."""
    priv, pub_b64 = api_keys.generate_keypair()
    key_id = api_keys.make_key_id(pub_b64, label)
    api_keys.ApiKeyStore(cfg.state_dir).add_key(
        key_id, pub_b64, allowed_envs=allowed_envs or ["*"], label=label
    )
    return priv, key_id


def _signed(
    priv: object,
    key_id: str,
    method: str,
    path: str,
    query: str = "",
    body: bytes = b"",
    content_sha256: str | None = None,
) -> dict[str, str]:
    """Ed25519 signing headers for one exact request line."""
    return api_keys.sign_headers(
        priv, key_id, method, path, query, body, content_sha256=content_sha256
    )


def _multipart_body(boundary: bytes, filename: str, payload: bytes) -> bytes:
    """A single-file `multipart/form-data` body with a known exact byte layout."""
    return (
        b"--"
        + boundary
        + b"\r\n"
        + b'Content-Disposition: form-data; name="file"; filename="'
        + filename.encode("utf-8")
        + b'"\r\n'
        + b"Content-Type: application/octet-stream\r\n\r\n"
        + payload
        + b"\r\n--"
        + boundary
        + b"--\r\n"
    )


def test_ed25519_signed_list_info_download_head_delete(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    priv, key_id = _ed25519_key(cfg)
    _seed_upload(cfg, "signed.bin", b"ed25519-signed-bytes")

    with client:
        listing = client.get(
            "/files?box=uploads", headers=_signed(priv, key_id, "GET", "/files", "box=uploads")
        )
        assert listing.status_code == 200, listing.text
        assert [e["name"] for e in listing.json()] == ["signed.bin"]

        info = client.get(
            "/files/info?box=uploads&path=signed.bin",
            headers=_signed(
                priv, key_id, "GET", "/files/info", "box=uploads&path=signed.bin"
            ),
        )
        assert info.status_code == 200, info.text
        assert info.json()["size"] == len(b"ed25519-signed-bytes")

        download = client.get(
            "/files/download?box=uploads&path=signed.bin",
            headers=_signed(
                priv, key_id, "GET", "/files/download", "box=uploads&path=signed.bin"
            ),
        )
        assert download.status_code == 200, download.text
        assert download.content == b"ed25519-signed-bytes"

        head = client.head(
            "/files/download?box=uploads&path=signed.bin",
            headers=_signed(
                priv, key_id, "HEAD", "/files/download", "box=uploads&path=signed.bin"
            ),
        )
        assert head.status_code == 200, head.text
        assert head.content == b""
        assert head.headers["content-length"] == str(len(b"ed25519-signed-bytes"))

        deleted = client.delete(
            "/files?box=uploads&path=signed.bin",
            headers=_signed(
                priv, key_id, "DELETE", "/files", "box=uploads&path=signed.bin"
            ),
        )
        assert deleted.status_code == 200, deleted.text
        assert deleted.json()["deleted"] is True
        assert not (_workspace(cfg) / "uploads" / "signed.bin").exists()


def test_ed25519_raw_upload_signed_hash_unsigned_payload_and_plain_body(
    tmp_path: Path,
) -> None:
    _app, cfg, client = _make_app(tmp_path)
    priv, key_id = _ed25519_key(cfg)
    payload = _pattern_bytes(200_000)
    digest = hashlib.sha256(payload).hexdigest()

    with client:
        signed = client.put(
            "/files/upload?path=signed.bin",
            content=payload,
            headers=_signed(
                priv,
                key_id,
                "PUT",
                "/files/upload",
                "path=signed.bin",
                content_sha256=digest,
            ),
        )
        assert signed.status_code == 200, signed.text
        assert signed.json()["sha256"] == digest
        assert (_workspace(cfg) / "uploads" / "signed.bin").read_bytes() == payload

        unsigned_body = _pattern_bytes(300_000)
        unsigned = client.put(
            "/files/upload?path=unsigned.bin",
            content=unsigned_body,
            headers=_signed(
                priv,
                key_id,
                "PUT",
                "/files/upload",
                "path=unsigned.bin",
                content_sha256=api_keys.UNSIGNED_PAYLOAD,
            ),
        )
        assert unsigned.status_code == 200, unsigned.text
        assert unsigned.json()["sha256"] == hashlib.sha256(unsigned_body).hexdigest()

        # No `X-Content-SHA256` at all: the signature covers sha256(body).
        plain_body = b"plain-signed-body"
        plain = client.post(
            "/files/upload?path=plain.bin",
            content=plain_body,
            headers=_signed(
                priv, key_id, "POST", "/files/upload", "path=plain.bin", body=plain_body
            ),
        )
        assert plain.status_code == 200, plain.text
        assert plain.json()["sha256"] == hashlib.sha256(plain_body).hexdigest()


@pytest.mark.asyncio
async def test_ed25519_streaming_upload_auth_never_reads_the_body(
    tmp_path: Path,
) -> None:
    """Signed streaming uploads verify the digest header without buffering."""
    from types import SimpleNamespace

    from starlette.requests import Request

    cfg = GhostDeskConfig(state_dir=tmp_path / "state", daemon_token="test-token")
    cfg.ensure_dirs()
    env, _created = cfg.create_env("files-env")
    cfg.default_env = env.name
    priv, key_id = _ed25519_key(cfg)
    payload = b"streamed-payload"
    headers = _signed(
        priv,
        key_id,
        "PUT",
        "/files/upload",
        "path=x.bin",
        content_sha256=hashlib.sha256(payload).hexdigest(),
    )
    app = SimpleNamespace(state=SimpleNamespace(cfg=cfg))
    seen = {"receive": 0}

    async def receive() -> dict[str, object]:
        seen["receive"] += 1
        return {"type": "http.request", "body": payload, "more_body": False}

    def build() -> Request:
        scope = {
            "type": "http",
            "http_version": "1.1",
            "method": "PUT",
            "scheme": "http",
            "server": ("testserver", 80),
            "path": "/files/upload",
            "raw_path": b"/files/upload",
            "query_string": b"path=x.bin",
            "headers": [
                (k.lower().encode("latin-1"), v.encode("latin-1"))
                for k, v in headers.items()
            ],
            "app": app,
        }
        return Request(scope, receive)

    caller, err_resp = await routes_files._authenticate(build(), action="upload")
    assert err_resp is None
    assert caller is not None
    assert caller.expected_content_sha256 == hashlib.sha256(payload).hexdigest()
    # Zero buffering: the body channel was never pulled for a signed upload.
    assert seen["receive"] == 0

    # Non-streaming actions (here `download`) do read + hash the body.
    download_headers = _signed(priv, key_id, "GET", "/files/download", "path=x.bin", body=payload)
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "server": ("testserver", 80),
        "path": "/files/download",
        "raw_path": b"/files/download",
        "query_string": b"path=x.bin",
        "headers": [
            (k.lower().encode("latin-1"), v.encode("latin-1"))
            for k, v in download_headers.items()
        ],
        "app": app,
    }
    seen["receive"] = 0
    caller2, err2 = await routes_files._authenticate(Request(scope, receive), action="download")
    assert err2 is None and caller2 is not None
    assert seen["receive"] == 1
    assert caller2.expected_content_sha256 is None


def test_ed25519_multipart_upload_signs_raw_body(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    priv, key_id = _ed25519_key(cfg)
    payload = _pattern_bytes(150_000)
    boundary = b"----gd-ed25519-boundary"
    body = _multipart_body(boundary, "signed-multi.bin", payload)
    headers = _signed(
        priv,
        key_id,
        "POST",
        "/files/upload",
        "box=uploads",
        content_sha256=hashlib.sha256(body).hexdigest(),
    )
    headers["content-type"] = f"multipart/form-data; boundary={boundary.decode('ascii')}"

    with client:
        up = client.post("/files/upload?box=uploads", content=body, headers=headers)
        assert up.status_code == 200, up.text
        assert up.json()["path"] == "signed-multi.bin"
        assert up.json()["sha256"] == hashlib.sha256(payload).hexdigest()
        assert (_workspace(cfg) / "uploads" / "signed-multi.bin").read_bytes() == payload


def test_ed25519_multipart_session_init_part_status_complete(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    priv, key_id = _ed25519_key(cfg)
    chunk = 64 * 1024
    payload = hashlib.sha256(b"ed25519-session").digest() * 9000 + b"tail"
    parts = [payload[i : i + chunk] for i in range(0, len(payload), chunk)]
    assert len(parts) >= 2

    with client:
        init_body = json.dumps(
            {
                "box": "uploads",
                "path": "signed/chunks.bin",
                "total_size": len(payload),
                "chunk_size": chunk,
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
        ).encode("utf-8")
        init = client.post(
            "/files/uploads/init",
            content=init_body,
            headers={
                **_signed(priv, key_id, "POST", "/files/uploads/init", body=init_body),
                "content-type": "application/json",
            },
        )
        assert init.status_code == 200, init.text
        upload_id = str(init.json()["upload_id"])

        for number, part in enumerate(parts, start=1):
            resp = client.put(
                f"/files/uploads/{upload_id}/part?part_number={number}",
                content=part,
                headers=_signed(
                    priv,
                    key_id,
                    "PUT",
                    f"/files/uploads/{upload_id}/part",
                    f"part_number={number}",
                    content_sha256=hashlib.sha256(part).hexdigest(),
                ),
            )
            assert resp.status_code == 200, resp.text
            assert resp.json()["sha256"] == hashlib.sha256(part).hexdigest()

        status = client.get(
            f"/files/uploads/{upload_id}",
            headers=_signed(priv, key_id, "GET", f"/files/uploads/{upload_id}"),
        )
        assert status.status_code == 200, status.text
        assert status.json()["parts_count"] == len(parts)
        assert status.json()["uploaded_bytes"] == len(payload)

        complete_body = b"{}"
        done = client.post(
            f"/files/uploads/{upload_id}/complete",
            content=complete_body,
            headers={
                **_signed(
                    priv,
                    key_id,
                    "POST",
                    f"/files/uploads/{upload_id}/complete",
                    body=complete_body,
                ),
                "content-type": "application/json",
            },
        )
        assert done.status_code == 200, done.text
        assert done.json()["sha256"] == hashlib.sha256(payload).hexdigest()
        assert (_workspace(cfg) / "uploads" / "signed" / "chunks.bin").read_bytes() == payload
        staging = _workspace(cfg) / routes_files.MULTIPART_STAGING_DIR / upload_id
        assert not staging.exists()


def test_ed25519_upload_session_abort(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    priv, key_id = _ed25519_key(cfg)
    with client:
        init_body = json.dumps({"box": "uploads", "path": "abort-me.bin"}).encode("utf-8")
        init = client.post(
            "/files/uploads/init",
            content=init_body,
            headers={
                **_signed(priv, key_id, "POST", "/files/uploads/init", body=init_body),
                "content-type": "application/json",
            },
        )
        assert init.status_code == 200, init.text
        upload_id = str(init.json()["upload_id"])
        staging = _workspace(cfg) / routes_files.MULTIPART_STAGING_DIR / upload_id
        assert staging.is_dir()

        abort = client.delete(
            f"/files/uploads/{upload_id}",
            headers=_signed(priv, key_id, "DELETE", f"/files/uploads/{upload_id}"),
        )
        assert abort.status_code == 200, abort.text
        assert abort.json()["aborted"] is True
        assert not staging.exists()


def test_ed25519_raw_upload_digest_mismatch_is_401_and_leaves_no_temp(
    tmp_path: Path,
) -> None:
    _app, cfg, client = _make_app(tmp_path)
    priv, key_id = _ed25519_key(cfg)
    honest = b"honest-payload-" * 100
    tampered = b"T" * len(honest)
    assert len(honest) == len(tampered)

    with client:
        resp = client.put(
            "/files/upload?path=tampered.bin",
            content=tampered,
            headers=_signed(
                priv,
                key_id,
                "PUT",
                "/files/upload",
                "path=tampered.bin",
                content_sha256=hashlib.sha256(honest).hexdigest(),
            ),
        )
        assert resp.status_code == 401, resp.text
        assert resp.json()["error"] == "unauthorized"
        uploads = _workspace(cfg) / "uploads"
        assert not (uploads / "tampered.bin").exists()
        assert [p for p in uploads.rglob("*.upload")] == []
        # The mismatch is audited.
        audit = (cfg.state_dir / api_keys.AUDIT_FILE_NAME).read_text("utf-8")
        assert "content_sha256_mismatch" in audit


def test_ed25519_multipart_upload_digest_mismatch_is_401_and_leaves_no_temp(
    tmp_path: Path,
) -> None:
    _app, cfg, client = _make_app(tmp_path)
    priv, key_id = _ed25519_key(cfg)
    boundary = b"----gd-ed25519-tamper"
    body = _multipart_body(boundary, "tampered-multi.bin", b"real-bytes")
    tampered = body.replace(b"real-bytes", b"fake-bytes")
    assert tampered != body
    headers = _signed(
        priv,
        key_id,
        "POST",
        "/files/upload",
        "",
        content_sha256=hashlib.sha256(body).hexdigest(),
    )
    headers["content-type"] = f"multipart/form-data; boundary={boundary.decode('ascii')}"

    with client:
        resp = client.post("/files/upload", content=tampered, headers=headers)
        assert resp.status_code == 401, resp.text
        uploads = _workspace(cfg) / "uploads"
        assert not (uploads / "tampered-multi.bin").exists()
        assert [p for p in uploads.rglob("*.upload")] == []


def test_ed25519_part_digest_mismatch_is_401_and_leaves_no_part(
    tmp_path: Path,
) -> None:
    _app, cfg, client = _make_app(tmp_path)
    priv, key_id = _ed25519_key(cfg)
    with client:
        init_body = json.dumps({"box": "uploads", "path": "part-tamper.bin"}).encode("utf-8")
        init = client.post(
            "/files/uploads/init",
            content=init_body,
            headers={
                **_signed(priv, key_id, "POST", "/files/uploads/init", body=init_body),
                "content-type": "application/json",
            },
        )
        assert init.status_code == 200, init.text
        upload_id = str(init.json()["upload_id"])
        staging = _workspace(cfg) / routes_files.MULTIPART_STAGING_DIR / upload_id

        resp = client.put(
            f"/files/uploads/{upload_id}/part?part_number=1",
            content=b"tampered-part-bytes",
            headers=_signed(
                priv,
                key_id,
                "PUT",
                f"/files/uploads/{upload_id}/part",
                "part_number=1",
                content_sha256=hashlib.sha256(b"honest-part-bytes!!").hexdigest(),
            ),
        )
        assert resp.status_code == 401, resp.text
        parts_dir = staging / "parts"
        assert not (list(parts_dir.glob("*.part")) if parts_dir.is_dir() else [])
        assert [p for p in staging.rglob("*.tmp")] == []
        status = client.get(
            f"/files/uploads/{upload_id}",
            headers=_signed(priv, key_id, "GET", f"/files/uploads/{upload_id}"),
        )
        assert status.status_code == 200
        assert status.json()["parts_count"] == 0


def test_ed25519_env_access_denied_replay_and_revoked(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    cfg.create_env("alpha")
    priv, key_id = _ed25519_key(cfg, label="narrow", allowed_envs=["alpha"])
    _seed_upload(cfg, "narrow.bin", b"narrow-bytes")

    with client:
        denied = client.get(
            "/files?box=uploads", headers=_signed(priv, key_id, "GET", "/files", "box=uploads")
        )
        assert denied.status_code == 403, denied.text
        assert denied.json()["error"] == "env_access_denied"
        assert denied.json()["env"] == cfg.default_env

        # Same key is accepted for the env it is bound to.
        allowed = client.get(
            "/files?box=uploads&env=alpha",
            headers=_signed(priv, key_id, "GET", "/files", "box=uploads&env=alpha"),
        )
        assert allowed.status_code == 200, allowed.text
        assert allowed.headers["x-ghostdesk-env"] == "alpha"

    # Replay protection: one signed header set is single-use.
    wild_priv, wild_id = _ed25519_key(cfg, label="wild")
    with client:
        headers = _signed(wild_priv, wild_id, "GET", "/files", "box=uploads")
        assert client.get("/files?box=uploads", headers=headers).status_code == 200
        replay = client.get("/files?box=uploads", headers=headers)
        assert replay.status_code == 401, replay.text

    # Revoked key: the gateway re-reads the registry on every request.
    store = api_keys.ApiKeyStore(cfg.state_dir)
    assert store.revoke_key(wild_id) is True
    with client:
        revoked = client.get(
            "/files?box=uploads",
            headers=_signed(wild_priv, wild_id, "GET", "/files", "box=uploads"),
        )
        assert revoked.status_code == 401, revoked.text


def test_ed25519_bad_signature_and_missing_headers_are_401(tmp_path: Path) -> None:
    _app, cfg, client = _make_app(tmp_path)
    priv, key_id = _ed25519_key(cfg)

    with client:
        wrong_sig = _signed(priv, key_id, "GET", "/files", "box=uploads")
        wrong_sig[api_keys.HEADER_SIG] = api_keys.b64e(b"\x00" * 64)
        assert client.get("/files?box=uploads", headers=wrong_sig).status_code == 401

        unknown_key = _signed(priv, "gd-19700101-deadbeef", "GET", "/files", "box=uploads")
        assert client.get("/files?box=uploads", headers=unknown_key).status_code == 401

        # A signed MASTER request may not be replayed with altered query text.
        signed = _signed(priv, key_id, "GET", "/files", "box=uploads")
        assert client.get("/files?box=downloads", headers=signed).status_code == 401
        assert client.get("/files?box=uploads", headers=signed).status_code == 200


# ---------------------------------------------------------------------------
# Python SDK (`GhostDeskClient`) end-to-end against the gateway app
# ---------------------------------------------------------------------------


def _route_paths(app: object) -> set[str]:
    """Every route path, descending into FastAPI's included-router wrappers."""
    paths: set[str] = set()
    stack = list(getattr(app, "routes", []))
    while stack:
        route = stack.pop()
        paths.add(str(getattr(route, "path", "")))
        inner = getattr(route, "original_router", None)
        if inner is not None:
            stack.extend(getattr(inner, "routes", []))
    return paths


def test_ghostdesk_client_upload_and_download_end_to_end(tmp_path: Path) -> None:
    """`GhostDeskClient` streams signed uploads/downloads against the real app."""
    from ghostdesk import api_client as api_client_mod

    app, cfg, client = _make_app(tmp_path)
    mounted = _route_paths(app)
    if not {"/files/upload", "/files/download"} <= mounted:
        pytest.skip("`/files/upload` + `/files/download` routes are not mounted")
    priv, key_id = _ed25519_key(cfg, label="sdk")
    payload = _pattern_bytes(250_000)
    source = tmp_path / "sdk-source.bin"
    source.write_bytes(payload)
    expected_sha = hashlib.sha256(payload).hexdigest()

    with client:
        transport = getattr(client, "_transport", None) or client.transport  # type: ignore[attr-defined]
        sdk = api_client_mod.GhostDeskClient(
            "http://testserver",
            key_id=key_id,
            private_key=priv,
            verify_ssl=False,
            transport=transport,
        )
        try:
            for signed_hash, name in ((True, "sdk-hash.bin"), (False, "sdk-unsigned.bin")):
                result = sdk.upload_file(
                    cfg.default_env,
                    "uploads",
                    name,
                    source,
                    signed_hash=signed_hash,
                )
                assert result["sha256"] == expected_sha
                assert (_workspace(cfg) / "uploads" / name).read_bytes() == payload

            dest = tmp_path / "sdk-download.bin"
            sdk.download_file(cfg.default_env, "uploads", "sdk-hash.bin", dest)
            assert dest.read_bytes() == payload
        finally:
            # Never `close()`: the transport is owned by the `TestClient`.
            pass
