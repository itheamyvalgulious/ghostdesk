"""Step-level JSON Trace recorder and `wf-recorder` 60-second ring buffer manager (`TraceManager`).

Features:
- Records compact JSON trace entries for every action step (timestamp, op, args, resolved target,
  latency_ms, VerifyResult, compact base64 JPEG before/after thumbnails) into memory and
  `<trace_dir>/traces.jsonl`.
- Manages optional background `wf-recorder -o HEADLESS-1` 60-second ring buffer (rotating 15s MP4
  segments in `$XDG_RUNTIME_DIR/ring/`, retaining only the latest 4 segments = 60s).
- On action failure/exception (or explicit trigger), seals/concatenates the last 60s into
  `<trace_dir>/failure_<ts>.mp4` for Web Desktop Console replay via `GET /traces/recording/{name}`.
"""

from __future__ import annotations

import asyncio
import base64
import collections
import io
import json
import logging
import os
import shutil
import signal
import time
from pathlib import Path
from typing import Any

from PIL import Image

from ghostdesk.sandbox.desktop.sway import SwayController
from ghostdesk.sandbox.subproc_log import (
    close_subprocess_log,
    open_subprocess_log,
    tail_subprocess_log,
)

logger = logging.getLogger(__name__)


def encode_thumbnail_b64(png_bytes: bytes | None, max_size: tuple[int, int] = (320, 180)) -> str | None:
    """Convert full PNG bytes into a compact base64 JPEG thumbnail (~4-10 KB)."""
    if not png_bytes:
        return None
    try:
        with Image.open(io.BytesIO(png_bytes)) as im:
            rgb = im.convert("RGB")
            rgb.thumbnail(max_size, Image.Resampling.BILINEAR)
            buf = io.BytesIO()
            rgb.save(buf, format="JPEG", quality=70, optimize=True)
            return base64.b64encode(buf.getvalue()).decode("ascii")
    except Exception:
        return None


class TraceManager:
    """Manages step trace persistence and the `wf-recorder` 60-second failure replay ring buffer."""

    def __init__(
        self,
        trace_dir: str | None = None,
        ring_dir: str | None = None,
        sway: SwayController | None = None,
        max_memory_traces: int = 200,
        segment_seconds: float = 15.0,
        ring_segments: int = 4,
        max_disk_traces: int = 500,
        max_failure_mp4s: int = 20,
    ) -> None:
        xdg = os.environ.get("XDG_RUNTIME_DIR", "/tmp")
        ws_dir = os.environ.get("GHOSTDESK_WORKSPACE_DIR", "/workspace")
        if trace_dir:
            resolved_trace = trace_dir
        elif os.path.isdir(ws_dir) and os.access(ws_dir, os.W_OK):
            resolved_trace = os.path.join(ws_dir, "traces")
        else:
            resolved_trace = os.path.join(xdg, "ghostdesk-traces")

        self.trace_dir = Path(resolved_trace).resolve()
        self.ring_dir = Path(ring_dir or os.path.join(xdg, "ring")).resolve()
        self.trace_dir.mkdir(parents=True, exist_ok=True)
        self.ring_dir.mkdir(parents=True, exist_ok=True)

        self.sway = sway or SwayController()
        self.segment_seconds = float(segment_seconds)
        self.ring_segments = max(2, int(ring_segments))
        self.max_disk_traces = max(10, int(max_disk_traces))
        self.max_failure_mp4s = max(1, int(max_failure_mp4s))

        self._traces: collections.deque[dict[str, Any]] = collections.deque(maxlen=max_memory_traces)
        self._step_seq = 0
        self._ring_task: asyncio.Task[None] | None = None
        self._current_rec_proc: asyncio.subprocess.Process | None = None
        self._current_seg_started_at: float = 0.0
        self._ring_running = False
        self._seal_lock = asyncio.Lock()

    def record_step(
        self,
        op: str,
        args: dict[str, Any],
        resolved_target: dict[str, Any] | None,
        latency_ms: float,
        verify_dict: dict[str, Any] | None = None,
        before_png: bytes | None = None,
        after_png: bytes | None = None,
        status: str = "ok",
        error: str = "",
        recording_name: str | None = None,
    ) -> dict[str, Any]:
        """Persist a step trace entry with compact before/after thumbnails."""
        self._step_seq += 1
        ts = round(time.time(), 3)
        safe_args = {
            k: (f"<{len(str(v))} chars>" if k in ("content_b64", "text") and len(str(v)) > 120 else v)
            for k, v in (args or {}).items()
        }

        entry: dict[str, Any] = {
            "step_id": self._step_seq,
            "timestamp": ts,
            "op": op,
            "status": status,
            "args": safe_args,
            "resolved_target": resolved_target or {},
            "latency_ms": round(float(latency_ms), 1),
            "verify": verify_dict or {},
            "error": error,
            "recording": recording_name,
            "thumb_before_b64": encode_thumbnail_b64(before_png),
            "thumb_after_b64": encode_thumbnail_b64(after_png),
        }
        self._traces.append(entry)

        # Persist compact JSONL record (without base64 thumbnails in JSONL to keep disk tiny; save JPEGs separately)
        try:
            disk_rec = {k: v for k, v in entry.items() if not k.startswith("thumb_")}
            if entry["thumb_before_b64"]:
                b_name = f"step_{self._step_seq:05d}_before.jpg"
                (self.trace_dir / b_name).write_bytes(base64.b64decode(entry["thumb_before_b64"]))
                disk_rec["thumb_before_file"] = b_name
            if entry["thumb_after_b64"]:
                a_name = f"step_{self._step_seq:05d}_after.jpg"
                (self.trace_dir / a_name).write_bytes(base64.b64decode(entry["thumb_after_b64"]))
                disk_rec["thumb_after_file"] = a_name

            with open(self.trace_dir / "traces.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps(disk_rec, ensure_ascii=False) + "\n")
            self._prune_disk_traces()
        except Exception as exc:
            logger.debug("Trace disk write skipped: %s", exc)

        return entry

    def _prune_disk_traces(self) -> None:
        """Keep trace JPEGs and `traces.jsonl` bounded to `max_disk_traces`."""
        cap = self.max_disk_traces
        min_keep_seq = max(1, self._step_seq - cap + 1)
        for jpg in self.trace_dir.glob("step_*.jpg"):
            parts = jpg.name.split("_", 2)
            if len(parts) >= 2 and parts[1].isdigit() and int(parts[1]) < min_keep_seq:
                try:
                    jpg.unlink(missing_ok=True)
                except OSError:
                    pass
        jsonl_path = self.trace_dir / "traces.jsonl"
        if jsonl_path.is_file() and (self._step_seq % 50 == 0):
            try:
                lines = jsonl_path.read_text(encoding="utf-8").splitlines()
                if len(lines) > cap * 2:
                    tmp = jsonl_path.with_suffix(".jsonl.tmp")
                    tmp.write_text("\n".join(lines[-cap:]) + "\n", encoding="utf-8")
                    tmp.replace(jsonl_path)
            except OSError:
                pass

    def _prune_failure_recordings(self) -> None:
        """Keep at most `max_failure_mp4s` sealed MP4 recordings on disk."""
        try:
            mp4s = sorted(self.trace_dir.glob("*.mp4"), key=lambda p: p.stat().st_mtime)
        except OSError:
            return
        while len(mp4s) > self.max_failure_mp4s:
            old = mp4s.pop(0)
            try:
                old.unlink(missing_ok=True)
            except OSError:
                pass

    def list_traces(self, limit: int = 80, include_thumbs: bool = True) -> list[dict[str, Any]]:
        items = list(self._traces)[-max(1, limit) :]
        if include_thumbs:
            return items
        return [{k: v for k, v in it.items() if not k.startswith("thumb_")} for it in items]

    def list_recordings(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if not self.trace_dir.is_dir():
            return out
        for mp4 in sorted(self.trace_dir.glob("*.mp4"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                st = mp4.stat()
                out.append(
                    {
                        "name": mp4.name,
                        "size_bytes": int(st.st_size),
                        "mtime": round(float(st.st_mtime), 3),
                    }
                )
            except OSError:
                continue
        return out

    def resolve_recording_path(self, name: str) -> Path | None:
        safe = Path(name).name
        if not safe or safe != name or not safe.endswith(".mp4"):
            return None
        candidate = (self.trace_dir / safe).resolve()
        if candidate.parent != self.trace_dir or not candidate.is_file():
            return None
        return candidate

    # ------------------------------------------------------------------
    # 60-Second `wf-recorder` Ring Buffer
    # ------------------------------------------------------------------

    async def start_ring_recorder(self, output_name: str = "HEADLESS-1") -> bool:
        """Start background 15s x 4 segment rotating `wf-recorder` loop if binary & Wayland exist."""
        if self._ring_running:
            return True
        if not shutil.which("wf-recorder") or not self.sway.resolve_wayland_display():
            return False
        self._ring_running = True
        self._ring_task = asyncio.create_task(self._ring_loop(output_name))
        return True

    async def stop_ring_recorder(self) -> None:
        self._ring_running = False
        await self._finalize_active_segment()
        if self._ring_task is not None:
            self._ring_task.cancel()
            try:
                await self._ring_task
            except (asyncio.CancelledError, Exception):
                pass
            self._ring_task = None

    async def _finalize_active_segment(self, min_record_sec: float = 0.0) -> None:
        proc = self._current_rec_proc
        if proc is not None and proc.returncode is None:
            if min_record_sec > 0.0 and self._current_seg_started_at > 0.0:
                elapsed = time.monotonic() - self._current_seg_started_at
                if elapsed < min_record_sec:
                    await asyncio.sleep(min_record_sec - elapsed)
            try:
                proc.send_signal(signal.SIGINT)
                await asyncio.wait_for(proc.wait(), timeout=3.0)
            except Exception:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
        self._current_rec_proc = None

    def _prune_old_ring_segments(self) -> list[Path]:
        segs = sorted(self.ring_dir.glob("seg_*.mp4"))
        while len(segs) > self.ring_segments:
            old = segs.pop(0)
            try:
                old.unlink()
            except OSError:
                pass
        return segs

    async def _ring_loop(self, output_name: str) -> None:
        wf_bin = shutil.which("wf-recorder")
        if not wf_bin:
            self._ring_running = False
            return

        seq = 0
        while self._ring_running:
            seq += 1
            seg_path = self.ring_dir / f"seg_{seq:06d}.mp4"
            env = dict(os.environ)
            wdisp = self.sway.resolve_wayland_display()
            if wdisp:
                env["WAYLAND_DISPLAY"] = wdisp

            try:
                # Damage-driven capture (no `-D`) keeps idle CPU near 0% while
                # `-c libx264 -F format=yuv420p -p preset=ultrafast` guarantees HTML5 <video> H.264 4:2:0 playback.
                log_fp, _ = open_subprocess_log("wf-recorder")
                try:
                    proc = await asyncio.create_subprocess_exec(
                        wf_bin,
                        "-o",
                        output_name,
                        "-c",
                        "libx264",
                        "-F",
                        "fps=12,format=yuv420p",
                        "-p",
                        "preset=ultrafast",
                        "-f",
                        str(seg_path),
                        stdout=log_fp,
                        stderr=log_fp,
                        env=env,
                    )
                finally:
                    close_subprocess_log(log_fp)
                self._current_rec_proc = proc
                self._current_seg_started_at = time.monotonic()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=self.segment_seconds)
                    if proc.returncode not in (0, None, -2, -15):
                        logger.warning(
                            "wf-recorder exited rc=%s: %s",
                            proc.returncode,
                            tail_subprocess_log("wf-recorder", max_bytes=1024),
                        )
                except asyncio.TimeoutError:
                    await self._finalize_active_segment()
                self._prune_old_ring_segments()
                # If finalized early by seal_failure_recording, wait until seal finishes copying
                if self._seal_lock.locked():
                    async with self._seal_lock:
                        pass
            except asyncio.CancelledError:
                await self._finalize_active_segment()
                break
            except Exception as exc:
                logger.debug("wf-recorder ring iteration paused: %s", exc)
                await asyncio.sleep(2.0)

    async def seal_failure_recording(self, prefix: str = "failure") -> str | None:
        """Seal the latest <= 4 ring segments (last 60s) into `<trace_dir>/failure_<ts>.mp4`."""
        async with self._seal_lock:
            # Ensure active segment has captured at least ~0.75s of frames before SIGINT finalization
            await self._finalize_active_segment(min_record_sec=0.75)
            segs = [
                p
                for p in sorted(self.ring_dir.glob("seg_*.mp4"))
                if p.is_file() and p.stat().st_size > 256
            ][-self.ring_segments :]

            if not segs:
                return None

            ts_int = int(time.time() * 1000)
            out_name = f"{prefix}_{ts_int}.mp4"
            out_path = self.trace_dir / out_name

            ffmpeg_bin = shutil.which("ffmpeg")
            if len(segs) == 1 or not ffmpeg_bin:
                shutil.copyfile(segs[-1], out_path)
                return out_name

            concat_file = self.ring_dir / f"concat_{ts_int}.txt"
            try:
                lines = [f"file '{s.as_posix()}'" for s in segs]
                concat_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
                log_fp, _ = open_subprocess_log("ffmpeg")
                try:
                    proc = await asyncio.create_subprocess_exec(
                        ffmpeg_bin,
                        "-y",
                        "-f",
                        "concat",
                        "-safe",
                        "0",
                        "-i",
                        str(concat_file),
                        "-c",
                        "copy",
                        str(out_path),
                        stdout=log_fp,
                        stderr=log_fp,
                    )
                finally:
                    close_subprocess_log(log_fp)
                await asyncio.wait_for(proc.wait(), timeout=8.0)
                if proc.returncode == 0 and out_path.is_file() and out_path.stat().st_size > 256:
                    self._prune_failure_recordings()
                    return out_name
                if proc.returncode not in (0, None):
                    logger.warning(
                        "ffmpeg concat failed rc=%s: %s",
                        proc.returncode,
                        tail_subprocess_log("ffmpeg", max_bytes=1024),
                    )
                shutil.copyfile(segs[-1], out_path)
                self._prune_failure_recordings()
                return out_name
            except Exception:
                try:
                    shutil.copyfile(segs[-1], out_path)
                    self._prune_failure_recordings()
                    return out_name
                except Exception:
                    return None
            finally:
                try:
                    concat_file.unlink(missing_ok=True)
                except OSError:
                    pass
