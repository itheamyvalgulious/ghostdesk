"""Isolated AT-SPI2 desktop accessibility collector and XWayland/Qt/Wine app launcher.

Directly resolves the 3 AT-SPI2 desktop pitfalls from `PLAN.md` Section 3.3 & Section 4.B:
1. **Pitfall 1 (25s D-Bus Freeze)**: Runs `gi.repository.Atspi` / `pyatspi` introspection inside a
   dedicated subprocess worker with a strict `1.5s` hard timeout (`SIGKILL` + `wait()` reap on stall,
   streaming NDJSON lines so healthy apps' nodes are retained even when a frozen app stalls D-Bus).
   Observe uses `max_depth <= 14` / `max_nodes <= 250` by default; explicit whole-tree
   search may deepen named-container chains up to the 64 hard top (see
   DEFAULT_MAX_DEPTH / MAX_EFF_DEPTH_HARD), keeping only `showing` & `visible` interactive
   or text-bearing nodes.
2. **Pitfall 2 (Wayland `(0, 0)` Window-Relative Coordinates)**: Correlates AT-SPI application PID /
   root frame title against `swaymsg` window `content_rect_screen`, automatically shifting descendant
   bounding boxes by `(wx - root_fx, wy - root_fy)` whenever AT-SPI reports window-local coordinates.
3. **Pitfall 3 (Qt / Legacy Electron Wayland Bridge & Wine)**: `DesktopAppLauncher` populates full
   session accessibility variables (`GTK_MODULES=gail:atk-bridge`, `QT_ACCESSIBILITY=1`,
   `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1`, `ACCESSIBILITY_ENABLED=1`), injects `QT_QPA_PLATFORM=xcb`
   for Qt binaries, `--ozone-platform=x11` for `app_type="xwayland"`, and `wine64` for `.exe`/Wine.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import os
import sys
import threading
from typing import Any

from ghostdesk.models import ElementSource, UIElement
from ghostdesk.proc_utils import await_proc_wait, proc_kill, reap_after_cancel
from ghostdesk.sandbox.subproc_log import (
    close_subprocess_log,
    open_subprocess_log,
    tail_subprocess_log,
)
from ghostdesk.sandbox.desktop.app_launcher import (
    KNOWN_QT_APPS,
    DesktopAppLauncher,
    find_wine_binary,
    )
from ghostdesk.sandbox.desktop.atspi_worker import (
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_NODES,
    DEFAULT_MAX_VISITED_NODES,
    GROUP_HEADER_RAW_ROLES,
    INTERACTIVE_ROLES,
    LAYOUT_CONTAINER_RAW_ROLES,
    MAX_CHILDREN_PER_NODE,
    MAX_EFF_DEPTH_HARD,
    MAX_NODE_NAME_CHARS,
    MAX_NODE_TEXT_CHARS,
    MAX_NODE_VALUE_CHARS,
    MAX_RAW_DEPTH_HARD,
    ROLE_NORMALIZATION,
    _TEXT_SEGMENT_NAME_FALLBACK_ROLES,
    _accessible_action_entries,
    _extract_node_record,
    _frame_title_matches,
    _isolate_worker_rpc_stdout,
    _lookup_record,
    _node_for_path,
    _node_identity,
    _normalize_window_title,
    _perform_action_on_accessible,
    _pid_ancestry,
    _resolve_eff_max_depth,
    _resolve_path_context,
    _role_key,
    _text_segments_from_accessible,
    _traverse_desktop,
    _worker_main,
    _worker_main_impl,
    extract_full_text,
    fix_wayland_offset,
    group_header_title,
    is_layout_container,
    normalize_atspi_role,
    paginate_text_segments,
    text_segments_from_accessible,
    )

logger = logging.getLogger(__name__)


# Resident/one-shot worker NDJSON lines can legitimately exceed asyncio's
# default 64 KiB StreamReader limit (a node carrying up to 20k text chars +
# metadata). 8 MiB accommodates
# those while still bounding a single line; anything larger is a structured
# worker_stream_error (see AtspiCollector._call_worker) rather than a
# silently desynchronized stream.
WORKER_STREAM_LIMIT_BYTES: int = 8 * 1024 * 1024

# Total-budget ledger (R17/R18): ONE collect/extract_text/perform_action
# call gets ONE deadline — `timeout_sec` (per-call override, else the
# collector's `self.timeout_sec`, itself hard-capped at 1.5s in
# __init__). Every fallback segment (resident collect -> one-shot;
# extract_text RPC -> collect -> its one-shot; perform_action resident
# RPC -> one-shot action, including after a drain/RPC timeout while
# budget remains; `_run_isolated_worker` resident -> one-shot) only
# receives the budget *remaining* until that single deadline, and a
# fallback segment only starts at all while at least
# FALLBACK_MIN_REMAINING_SEC remains; below that the call returns the
# structured result already obtained instead of stacking a fresh full
# budget on top (which previously amplified one call to 3.0-4.5s, and
# relocate's 0.75s to 1.5s). Segment budgets are therefore always
# `min(segment need, remaining)`, never a fresh `self.timeout_sec`.
TOTAL_TIMEOUT_HARD_CAP_SEC: float = 1.5
FALLBACK_MIN_REMAINING_SEC: float = 0.2



def _recover_ndjson_object(raw_line: bytes) -> dict[str, Any] | None:
    """Best-effort resync of a merged `fragment{json}` line (pure).

    A C-layer fragment without a trailing newline glued onto the
    front of an NDJSON line makes the whole line unparsable; the
    JSON object itself is still intact after the fragment. Try each
    `{` position as a parse start and return the first suffix that
    parses to a dict (callers still count + warn the line as bad).
    """
    try:
        text = raw_line.decode("utf-8", errors="replace")
    except Exception:
        return None
    for idx, ch in enumerate(text):
        if ch != "{":
            continue
        try:
            obj = json.loads(text[idx:])
        except Exception:
            continue
        if isinstance(obj, dict):
            return obj
    return None



class AtspiCollector:
    """Resident AT-SPI2 tree collector with a strict per-call `1.5s` hard timeout.

    A long-lived `--serve` helper process speaks NDJSON-RPC over stdin/stdout
    (warm queries cost one D-Bus round trip instead of a fresh interpreter +
    gi import). A hung D-Bus window stalls exactly one request: the deadline
    expires, the helper is `SIGKILL`ed, partial records are kept, and the next
    call lazily respawns a clean helper. A one-shot `--worker` runner remains
    as a fallback when the resident process cannot start at all.
    """

    def __init__(
        self,
        timeout_sec: float = 1.5,
        max_depth: int = DEFAULT_MAX_DEPTH,
        max_nodes: int = DEFAULT_MAX_NODES,
        worker_cmd: list[str] | None = None,
        one_shot_cmd: list[str] | None = None,
    ) -> None:
        self.timeout_sec = min(float(timeout_sec), 1.5)
        # Default observe budget is 14; an explicitly constructed deeper
        # collector may go up to the hard top (per-call collect(max_depth=)
        # is the usual whole-tree route, see _resolve_eff_max_depth).
        self.max_depth = min(int(max_depth), MAX_EFF_DEPTH_HARD)
        self.max_nodes = min(int(max_nodes), 250)
        self._worker_cmd: list[str] | None = list(worker_cmd) if worker_cmd else None
        # Optional one-shot fallback command prefix (tests/custom wrappers);
        # `worker_args` are appended. Default: the `atspi_worker` module's `--worker` mode.
        self._one_shot_cmd: list[str] | None = list(one_shot_cmd) if one_shot_cmd else None
        self._proc: asyncio.subprocess.Process | None = None
        # (R23) Pids of one-shot `--worker` children currently in flight
        # (`_run_one_shot_stream` registers on spawn, unregisters in its
        # `finally`). The daemon's subreaper reads this exact attribute
        # to reap one-shot helpers without mistaking them for stray
        # processes; it must therefore exist from construction and hold
        # ONLY live one-shot pids (never the resident serve pid).
        self._inflight_one_shot_pids: set[int] = set()
        self._rpc_lock = asyncio.Lock()
        self._req_seq = 0
        # Last worker stream failure (e.g. a >limit NDJSON line) seen by the
        # resident or one-shot paths; surfaced in collect/perform meta/results
        # so an over-limit line is a structured error, never silent desync.
        # Serial boundary (R16): resident RPCs are serialized by
        # `_rpc_lock` inside `_call_worker`, so resident-path accesses
        # cannot interleave; one-shot paths (`_run_one_shot_*`, action
        # fallback) run outside that lock and may interleave with
        # resident/concurrent one-shot calls. Every read/write therefore
        # goes through the lock-backed `_last_stream_error` property
        # (atomic snapshot, never a torn value); callers needing *this*
        # call's error prefer locally returned meta (see
        # `_run_one_shot_worker_with_meta` / `collect`).
        # (R17) The lock only prevents torn values: across an `await` a
        # concurrent call may still overwrite this shared field, so
        # `collect`/`extract_text` never re-read it after an await —
        # they capture their own payload/meta error into a local right
        # after the await that produced it. This field remains only as
        # the legacy tail for direct readers without a payload/meta
        # (e.g. callers of `_run_one_shot_worker` / `_call_worker`).
        self._stream_error_lock = threading.Lock()
        self._last_stream_error_value: str | None = None

    def _inflight_one_shot_pids_set(self) -> set[int]:
        """The live `_inflight_one_shot_pids` set, lazily created for bare
        instances (tests constructing via `__new__` without `__init__`)."""
        pids = self.__dict__.get("_inflight_one_shot_pids")
        if pids is None:
            pids = set()
            self.__dict__["_inflight_one_shot_pids"] = pids
        return pids

    def _stream_error_guard(self) -> threading.Lock:
        lock = self.__dict__.get("_stream_error_lock")
        if lock is None:  # bare instance (no __init__): lazily create
            lock = threading.Lock()
            self.__dict__["_stream_error_lock"] = lock
        return lock

    @property
    def _last_stream_error(self) -> str | None:
        with self._stream_error_guard():
            return self.__dict__.get("_last_stream_error_value")

    @_last_stream_error.setter
    def _last_stream_error(self, value: str | None) -> None:
        with self._stream_error_guard():
            self.__dict__["_last_stream_error_value"] = value

    def _resolve_total_budget(self, timeout_sec: float | None = None) -> float:
        """Total budget for one collect/extract_text/perform_action call (R17/R18 ledger).

        `timeout_sec` is the per-call override when given, else the
        collector's `self.timeout_sec`; either way the plan's 1.5s hard
        cap applies (`self.timeout_sec` is already capped in __init__,
        the min() here keeps a larger per-call override honest too).
        """
        raw = self.timeout_sec if timeout_sec is None else float(timeout_sec)
        return max(0.01, min(raw, TOTAL_TIMEOUT_HARD_CAP_SEC))

    @staticmethod
    def _remaining_until(deadline: float) -> float:
        """Seconds left until `deadline` on the running loop's clock.

        Uses `asyncio` loop time (monotonic) — the same clock
        `_call_worker` builds its per-segment deadline from, so the
        segments of one call share a single comparable deadline.
        """
        return deadline - asyncio.get_running_loop().time()

    def _worker_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env.setdefault("GTK_MODULES", "gail:atk-bridge")
        env.setdefault("QT_ACCESSIBILITY", "1")
        env.setdefault("QT_LINUX_ACCESSIBILITY_ALWAYS_ON", "1")
        env.setdefault("ACCESSIBILITY_ENABLED", "1")
        # Ensure PYTHONPATH includes our package `src/` root so `-m ghostdesk.sandbox.desktop.atspi_worker` resolves
        pkg_src = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
        cur_pp = env.get("PYTHONPATH", "")
        if pkg_src not in cur_pp.split(os.pathsep):
            env["PYTHONPATH"] = f"{pkg_src}{os.pathsep}{cur_pp}".strip(os.pathsep)
        return env

    @property
    def worker_pid(self) -> int | None:
        return self._proc.pid if self._proc is not None else None

    def _spawn_cmd(self) -> list[str]:
        if self._worker_cmd:
            return list(self._worker_cmd)
        return [sys.executable, "-m", "ghostdesk.sandbox.desktop.atspi_worker", "--serve"]

    @staticmethod
    async def _await_proc_wait(proc: Any, timeout: float = 0.5) -> None:
        """Await `proc.wait()` (tolerating sync/async test doubles), bounded."""
        await await_proc_wait(proc, timeout=timeout)

    @staticmethod
    async def _proc_kill(proc: Any) -> None:
        await proc_kill(proc)

    async def _reap_worker(self, proc: Any) -> None:
        """Reclaim an exited/EOF worker: `wait()` first, *then* clear `_proc`.

        Clearing the reference before waiting strands a zombie (and a stale
        `worker_pid`); waiting first guarantees the child is reaped before
        any next `_ensure_worker` spawn. If it refuses to exit within the
        grace window it is SIGKILLed and waited again.
        """
        if proc is None:
            return
        await await_proc_wait(proc, timeout=0.5)
        if getattr(proc, "returncode", None) is None:
            await proc_kill(proc)
            await await_proc_wait(proc, timeout=0.5)
        if self._proc is proc:
            self._proc = None

    async def _reap_after_cancel(self, proc: Any) -> None:
        """Cancellation回收: kill + wait + clear `_proc`."""
        await reap_after_cancel(proc)
        if self._proc is proc:
            self._proc = None

    async def _ensure_worker(self) -> asyncio.subprocess.Process | None:
        if self._proc is not None and self._proc.returncode is None:
            return self._proc
        if self._proc is not None:
            # Exited but not yet reaped by us: reclaim before dropping the ref.
            await self._reap_worker(self._proc)
            self._proc = None
        log_fp, _ = open_subprocess_log("atspi-worker")
        try:
            self._proc = await asyncio.create_subprocess_exec(
                *self._spawn_cmd(),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=log_fp,
                env=self._worker_env(),
                limit=WORKER_STREAM_LIMIT_BYTES,
            )
        except Exception as exc:
            logger.debug("Failed to spawn resident AT-SPI worker: %s", exc)
            self._proc = None
            return None
        finally:
            close_subprocess_log(log_fp)
        return self._proc

    async def _kill_worker(self) -> None:
        proc = self._proc
        if proc is None:
            return
        if proc.returncode is None:
            await self._proc_kill(proc)
            await self._await_proc_wait(proc, timeout=0.5)
        # Clear only after the wait above has reaped the child (no zombie,
        # no dirty reference visible to a concurrent _ensure_worker caller
        # holding the RPC lock).
        if self._proc is proc:
            self._proc = None

    async def close(self) -> None:
        async with self._rpc_lock:
            await self._kill_worker()

    async def _call_worker(
        self,
        op: str,
        args: dict[str, Any],
        timeout_sec: float | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any], bool]:
        """One NDJSON-RPC round trip to the resident helper.

        Returns `(node_records, done_payload, timed_out)`. On deadline expiry the
        helper is killed and `self._proc` cleared so the next call respawns it.
        On a stream failure (over-limit line, broken pipe, incomplete read)
        the helper is likewise killed/reaped and this call returns a
        structured `worker_stream_error` payload with *no* records: callers
        must fall back to the one-shot worker for this call instead of
        trusting a desynchronized stream. On EOF/exit the child is reaped
        via `wait()` before `_proc` is cleared (no zombie/dirty ref);
        EOF without a `done` after ≥1 node record synthesizes a
        `worker_eof_partial` payload (R20: partial/truncated, records
        kept) instead of an empty payload that would masquerade as a
        complete tree, while zero-record EOF keeps the legacy `{}`.
        On caller cancellation (`asyncio.CancelledError`, a BaseException)
        the worker is likewise reaped/killed and `_proc` cleared, then the
        cancellation is re-raised unchanged.
        """
        budget = self.timeout_sec if timeout_sec is None else float(timeout_sec)
        records: list[dict[str, Any]] = []
        payload: dict[str, Any] = {}
        async with self._rpc_lock:
            proc = await self._ensure_worker()
            if proc is None or proc.stdin is None or proc.stdout is None:
                return (records, payload, False)
            self._req_seq += 1
            req_id = self._req_seq
            # The deadline starts *before* the write: `stdin.write` of a
            # payload larger than the pipe buffer only completes its
            # `drain()` once the worker reads, so an unbounded drain could
            # block forever against a worker that never reads stdin.
            # Bounding drain by the same remaining budget routes that case
            # into the kill + one-shot-fallback stream-error path below.
            deadline = asyncio.get_running_loop().time() + max(budget, 0.01)
            try:
                line_out = json.dumps({"id": req_id, "op": op, "args": args}, ensure_ascii=False) + "\n"
                proc.stdin.write(line_out.encode("utf-8"))
                _remaining = deadline - asyncio.get_running_loop().time()
                if _remaining <= 0:
                    raise asyncio.TimeoutError("worker stdin drain budget exhausted before write")
                await asyncio.wait_for(proc.stdin.drain(), timeout=_remaining)
            except asyncio.CancelledError:
                # Caller cancellation is BaseException, not Exception: reap
                # (kill+wait+clear _proc via _reap_worker, shielded so the
                # cleanup itself completes) and re-raise unchanged instead
                # of stranding a hung worker / dirty stdout stream.
                await asyncio.shield(self._reap_after_cancel(proc))
                raise
            except Exception as exc:
                logger.debug("AT-SPI worker write failed: %s", exc)
                err = f"{type(exc).__name__}: {exc}"
                self._last_stream_error = err
                await self._kill_worker()
                # (R17) A drain timeout consumed this segment's whole
                # budget, so it IS a timeout: classify it as such in
                # both the payload (`timed_out`/`drain_timed_out`) and
                # the returned flag. Previously the flag was swallowed
                # as `False`, so callers silently spent a second full
                # budget on the one-shot fallback (1.5s -> 3.0s+).
                # Non-timeout write failures (broken pipe etc.) keep
                # `timed_out=False`.
                _drain_timed_out = isinstance(exc, asyncio.TimeoutError)
                return (
                    [],
                    {
                        "id": req_id,
                        "kind": "done",
                        "ok": False,
                        "error_code": "worker_stream_error",
                        "error": f"AT-SPI worker stream write failed ({err}); killed, will one-shot fallback",
                        "stream_error": err,
                        "drain_timed_out": _drain_timed_out,
                        "timed_out": _drain_timed_out,
                    },
                    _drain_timed_out,
                )
            timed_out = False
            stream_error: str | None = None
            saw_eof = False
            cancelled_exc: asyncio.CancelledError | None = None
            # Unparsable lines (C-layer fragments leaking onto the RPC
            # channel): discarded + counted + warned, never silently
            # dropped; a following well-formed `done` still completes
            # this call (the count rides the done payload's
            # `stream_error`/`bad_line_count` fields). Over-limit lines
            # remain the fatal desync path above (kill + fallback).
            bad_line_count = 0
            bad_line_preview = ""
            while True:
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    timed_out = True
                    break
                try:
                    raw_line = await asyncio.wait_for(proc.stdout.readline(), timeout=remaining)
                except asyncio.TimeoutError:
                    timed_out = True
                    break
                except asyncio.CancelledError as exc:
                    # BaseException逃逸原先不回收worker: 记下后跳出循环,
                    # 与流异常分支共用 _reap_worker 收尾 (kill+wait+清_proc)
                    # 再原样 re-raise, 下次调用自愈重生。
                    cancelled_exc = exc
                    break
                except (asyncio.LimitOverrunError, ValueError, asyncio.IncompleteReadError, EOFError, ConnectionError, OSError) as exc:
                    # LimitOverrunError (65k default limit hit / still over
                    # the 8 MiB limit) and friends leave the byte stream
                    # desynchronized mid-line: never continue reading it.
                    stream_error = f"{type(exc).__name__}: {exc}"
                    break
                except Exception as exc:  # any other stream failure: same desync rule
                    stream_error = f"{type(exc).__name__}: {exc}"
                    break
                if not raw_line:
                    saw_eof = True  # helper stdout closed: exited or exiting
                    break
                try:
                    obj = json.loads(raw_line.decode("utf-8", errors="replace"))
                except Exception as _bogus:
                    bad_line_count += 1
                    if not bad_line_preview:
                        bad_line_preview = raw_line.decode("utf-8", errors="replace").strip()[:120]
                    # Fragment-glued line (`junk{...}`): the JSON suffix
                    # is still recoverable — count/warn the line as bad
                    # but keep its object so a glued `done` stays
                    # reachable; a pure garbage line is simply dropped.
                    obj = _recover_ndjson_object(raw_line)
                    logger.warning(
                        "AT-SPI2 resident worker unparsable line #%d %s (%s: %s); "
                        "counted in stream_error, awaiting done req_id=%s",
                        bad_line_count,
                        "recovered-suffix" if obj is not None else "discarded",
                        type(_bogus).__name__,
                        bad_line_preview,
                        req_id,
                    )
                    if obj is None:
                        continue
                if not isinstance(obj, dict):
                    bad_line_count += 1
                    logger.warning(
                        "AT-SPI2 resident worker non-object line #%d discarded; "
                        "counted in stream_error, awaiting done req_id=%s",
                        bad_line_count,
                        req_id,
                    )
                    continue
                if obj.get("id") != req_id:
                    continue
                if obj.get("kind") == "node":
                    records.append(obj)
                elif obj.get("kind") == "done":
                    if bad_line_count:
                        _bad_err = (
                            f"unparsable_worker_lines: {bad_line_count} "
                            f"(first: {bad_line_preview!r})"
                        )
                        obj = {
                            **obj,
                            "stream_error": obj.get("stream_error") or _bad_err,
                            "bad_line_count": bad_line_count,
                            "worker_bad_line_count": bad_line_count,
                        }
                        self._last_stream_error = str(obj["stream_error"])
                    payload = obj
                    break
            if cancelled_exc is not None:
                await asyncio.shield(self._reap_after_cancel(proc))
                raise cancelled_exc
            if stream_error is not None:
                self._last_stream_error = stream_error
                logger.warning(
                    "AT-SPI2 resident worker stream error (%s); SIGKILL + reap, "
                    "discarding partial=%d, caller falls back to one-shot",
                    stream_error,
                    len(records),
                )
                await self._kill_worker()
                return (
                    [],
                    {
                        "id": req_id,
                        "kind": "done",
                        "ok": False,
                        "error_code": "worker_stream_error",
                        "error": f"AT-SPI worker stream failed ({stream_error}); killed, one-shot fallback required",
                        "stream_error": stream_error,
                        "bad_line_count": bad_line_count,
                        "worker_bad_line_count": bad_line_count,
                    },
                    False,
                )
            if timed_out:
                logger.warning(
                    "AT-SPI2 resident worker hit %.2fs hard timeout (frozen D-Bus window); "
                    "SIGKILL + lazy restart (partial=%d)",
                    budget,
                    len(records),
                )
                await self._kill_worker()
                # Timeout (not a stream desync): records already read line-by-line
                # from the incrementally-streaming serve helper are kept as a
                # structured partial instead of being discarded with the kill.
                payload = {
                    "id": req_id,
                    "kind": "done",
                    "ok": False,
                    "error_code": "atspi_worker_timeout",
                    "timed_out": True,
                    "partial": True,
                    "truncated": True,
                    "partial_count": len(records),
                }
                if bad_line_count:
                    payload["bad_line_count"] = bad_line_count
                    payload["worker_bad_line_count"] = bad_line_count
                    payload["stream_error"] = (
                        f"unparsable_worker_lines: {bad_line_count} (first: {bad_line_preview!r})"
                    )
                    self._last_stream_error = str(payload["stream_error"])
            elif saw_eof or (self._proc is not None and self._proc.returncode is not None):
                if bad_line_count:
                    self._last_stream_error = (
                        f"unparsable_worker_lines: {bad_line_count} (first: {bad_line_preview!r})"
                    )
                # EOF/exit without a `done`: reap (await wait) before clearing
                # the reference so no zombie or stale pid survives; the next
                # call lazily respawns a clean helper (self-heal).
                await self._reap_worker(proc)
                # (R20, P1) Mid-stream EOF *with* records already read is a
                # structured partial, never a silent complete tree: the
                # worker died before its terminal `done`, so the records
                # in hand are a truncated prefix. Synthesize an explicit
                # `worker_eof_partial` payload (partial/truncated +
                # partial_count) so `collect`/`extract_text` surface it
                # (`partial=True`, `truncated=True`, non-empty
                # `error_code`) and — budget permitting — still run the
                # one-shot fallback to complete the walk. Zero records
                # keep the legacy `{}` payload: the existing
                # empty-result/timeout/stream-error口径 (and the
                # `not payload and not raw_nodes` fallback trigger) is
                # unchanged. A real `done` already in `payload` is never
                # overwritten (worker may exit right after sending it).
                if records and not payload:
                    _eof_payload: dict[str, Any] = {
                        "id": req_id,
                        "kind": "done",
                        "ok": False,
                        "error_code": "worker_eof_partial",
                        "error": (
                            f"AT-SPI worker EOF without done after {len(records)} "
                            "node(s); partial tree kept, one-shot fallback may complete it"
                        ),
                        "partial": True,
                        "truncated": True,
                        "partial_count": len(records),
                        "eof_without_done": True,
                    }
                    if bad_line_count:
                        _eof_payload["bad_line_count"] = bad_line_count
                        _eof_payload["worker_bad_line_count"] = bad_line_count
                        _eof_payload["stream_error"] = (
                            f"unparsable_worker_lines: {bad_line_count} (first: {bad_line_preview!r})"
                        )
                    payload = _eof_payload
                    self._last_stream_error = str(_eof_payload["error"])
        return (records, payload, timed_out)

    def _resolve_one_shot_cmd(
        self,
        worker_args: list[str],
        cmd_override: list[str] | None = None,
    ) -> list[str]:
        """Command for a one-shot `--worker` run (override > injected > module)."""
        if cmd_override:
            return list(cmd_override)
        if self._one_shot_cmd:
            return [*self._one_shot_cmd, *[str(a) for a in worker_args]]
        return [sys.executable, "-m", "ghostdesk.sandbox.desktop.atspi_worker", "--worker", *[str(a) for a in worker_args]]

    async def _finalize_one_shot_proc(self, proc: Any, *, kill_needed: bool) -> None:
        """Unified one-shot child reaping on *every* exit path (no leaks).

        Normal EOF: bounded `wait()`, SIGKILL+wait only if still running.
        Timeout/stream-error/exception: SIGKILL (when still running) + `wait()`.
        The child reference is dropped by the caller after this returns, so
        `returncode` is observable and no zombie/residual process survives.
        """
        try:
            if kill_needed:
                if getattr(proc, "returncode", None) is None:
                    await self._proc_kill(proc)
                await self._await_proc_wait(proc, timeout=0.5)
                if getattr(proc, "returncode", None) is None:
                    await self._await_proc_wait(proc, timeout=0.5)
            else:
                await self._await_proc_wait(proc, timeout=0.5)
                if getattr(proc, "returncode", None) is None:
                    await self._proc_kill(proc)
                    await self._await_proc_wait(proc, timeout=0.5)
        except Exception:
            pass
        try:
            stdin = getattr(proc, "stdin", None)
            close = getattr(stdin, "close", None) if stdin is not None else None
            if callable(close):
                close()
        except Exception:
            pass

    async def _run_one_shot_stream(
        self,
        cmd: list[str],
        *,
        timeout_sec: float,
        input_bytes: bytes | None = None,
    ) -> dict[str, Any]:
        """Shared one-shot subprocess executor for worker *and* action paths.

        Spawns `cmd`, optionally feeds `input_bytes` on stdin (then closes
        it), reads stdout line-by-line as NDJSON objects until EOF under one
        overall deadline, and *always* finalizes the child (normal: wait;
        timeout/stream-error/exception: kill + wait). Returns
        `{objects, timed_out, stream_error, spawn_error, pid, returncode}`;
        objects read before a timeout are kept (partial), while a stream
        desync (over-limit line) stops reading that stream entirely.
        """
        result: dict[str, Any] = {
            "objects": [],
            "timed_out": False,
            "stream_error": None,
            "spawn_error": None,
            "pid": None,
            "returncode": None,
            "bad_line_count": 0,
            "bad_line_error": None,
        }
        objects: list[dict[str, Any]] = result["objects"]
        stream_error: str | None = None
        timed_out = False
        bad_line_count = 0
        bad_line_preview = ""
        log_fp, _ = open_subprocess_log("atspi-oneshot")
        try:
            proc = await asyncio.create_subprocess_exec(
                *[str(c) for c in cmd],
                stdin=asyncio.subprocess.PIPE if input_bytes is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=log_fp,
                env=self._worker_env(),
                limit=WORKER_STREAM_LIMIT_BYTES,
            )
        except asyncio.CancelledError:
            # No child was handed to us yet on this path; cancellation must
            # propagate unchanged (never swallowed as a spawn_error result).
            raise
        except Exception as exc:
            logger.debug("Failed to spawn AT-SPI one-shot worker: %s", exc)
            result["spawn_error"] = f"{type(exc).__name__}: {exc}"
            return result
        finally:
            close_subprocess_log(log_fp)
        result["pid"] = getattr(proc, "pid", None)
        # (R23) Register the freshly spawned one-shot child BEFORE any
        # reading happens (the daemon subreaper may scan the set the
        # moment the child exists); unregistered in the `finally` below
        # on every exit path (normal/timeout/stream-error/cancel).
        _one_shot_pid = result["pid"] if isinstance(result["pid"], int) and result["pid"] > 0 else None
        if _one_shot_pid is not None:
            self._inflight_one_shot_pids_set().add(_one_shot_pid)

        async def _consume() -> None:
            nonlocal stream_error, bad_line_count, bad_line_preview
            if input_bytes is not None and getattr(proc, "stdin", None) is not None:
                proc.stdin.write(input_bytes)
                await proc.stdin.drain()
                try:
                    proc.stdin.close()
                except Exception:
                    pass
            assert proc.stdout is not None
            while True:
                try:
                    line = await proc.stdout.readline()
                except asyncio.CancelledError:
                    # Caller cancellation is a BaseException: never convert it
                    # into a stream_error here; the outer handler reaps the
                    # child (kill+wait, shielded) and re-raises unchanged.
                    raise
                except (asyncio.LimitOverrunError, ValueError, asyncio.IncompleteReadError, EOFError, ConnectionError, OSError) as exc:
                    stream_error = f"{type(exc).__name__}: {exc}"
                    break
                except Exception as exc:
                    stream_error = f"{type(exc).__name__}: {exc}"
                    break
                if not line:
                    break
                try:
                    obj = json.loads(line.decode("utf-8", errors="replace"))
                except Exception as _bogus:
                    # Same口径 as the resident reader: count + warn (never
                    # a silent drop); a fragment-glued JSON suffix is
                    # recovered, pure garbage is discarded, and
                    # well-formed lines around the bad one complete the call.
                    bad_line_count += 1
                    if not bad_line_preview:
                        bad_line_preview = line.decode("utf-8", errors="replace").strip()[:120]
                    obj = _recover_ndjson_object(line)
                    logger.warning(
                        "AT-SPI2 one-shot worker unparsable line #%d %s (%s: %s); "
                        "counted in stream_error",
                        bad_line_count,
                        "recovered-suffix" if obj is not None else "discarded",
                        type(_bogus).__name__,
                        bad_line_preview,
                    )
                    if obj is None:
                        continue
                if isinstance(obj, dict):
                    objects.append(obj)
                else:
                    bad_line_count += 1
                    logger.warning(
                        "AT-SPI2 one-shot worker non-object line #%d discarded; counted in stream_error",
                        bad_line_count,
                    )

        try:
            try:
                await asyncio.wait_for(_consume(), timeout=max(float(timeout_sec), 0.01))
            except asyncio.CancelledError:
                # Caller cancellation (BaseException): the generic handlers below
                # never see it, so without this the child is orphaned (never
                # killed/reaped). Kill+wait shielded (same口径 as the resident
                # _call_worker/_reap_after_cancel path and _finalize_one_shot_proc
                # with kill_needed=True), then re-raise unchanged.
                await asyncio.shield(self._finalize_one_shot_proc(proc, kill_needed=True))
                raise
            except asyncio.TimeoutError:
                timed_out = True
            except Exception as exc:
                logger.debug("AT-SPI one-shot stream error: %s", exc)
                if stream_error is None:
                    stream_error = f"{type(exc).__name__}: {exc}"
            # Every exit path (normal EOF, timeout, stream error, exception)
            # reaps the child here; previously the action path leaked the
            # process on the stream-error return.
            await self._finalize_one_shot_proc(proc, kill_needed=bool(timed_out or stream_error is not None))
            result["timed_out"] = timed_out
            result["stream_error"] = stream_error
            result["bad_line_count"] = bad_line_count
            result["bad_line_error"] = (
                f"unparsable_worker_lines: {bad_line_count} (first: {bad_line_preview!r})"
                if bad_line_count
                else None
            )
            result["returncode"] = getattr(proc, "returncode", None)
            if result["returncode"] not in (0, None) and not timed_out:
                logger.warning(
                    "AT-SPI one-shot worker exited rc=%s: %s",
                    result["returncode"],
                    tail_subprocess_log("atspi-oneshot", max_bytes=1024),
                )
            return result
        finally:
            # (R23) Unregister on EVERY exit (incl. cancellation re-raise
            # above): the set holds only genuinely in-flight one-shots.
            if _one_shot_pid is not None:
                self._inflight_one_shot_pids_set().discard(_one_shot_pid)

    def _record_one_shot_stream_meta(
        self,
        res: dict[str, Any],
        done_meta: dict[str, Any],
    ) -> tuple[Any, dict[str, Any]]:
        """Update `_last_stream_error` and `done_meta` from a one-shot stream result."""
        stream_error = res.get("stream_error")
        meta = dict(done_meta)
        if stream_error is not None:
            self._last_stream_error = str(stream_error)
            meta["stream_error"] = str(stream_error)
        bad_count = int(res.get("bad_line_count") or 0)
        if bad_count:
            bad_err = str(res.get("bad_line_error") or f"unparsable_worker_lines: {bad_count}")
            meta["stream_error"] = meta.get("stream_error") or bad_err
            meta["bad_line_count"] = bad_count
            meta["worker_bad_line_count"] = bad_count
            if stream_error is None:
                self._last_stream_error = bad_err
        return stream_error, meta

    async def _run_one_shot_worker_with_meta(
        self,
        worker_args: list[str],
        timeout_sec: float,
        deadline: float | None = None,
    ) -> tuple[list[dict[str, Any]], bool, dict[str, Any]]:
        """One-shot worker returning `(records, timed_out, done_meta)`.

        `done_meta` is the traversal meta carried by the one-shot worker's
        terminal `done` line (same flattened fields the resident serve
        `done` payload carries: truncated/child_truncated_count/visited/
        depth caps/...), minus transport keys (`kind`/`ok`/`id`). Empty when
        the child emitted no `done` (timeout/stream-error/spawn-error).
        Cancellation propagates from `_run_one_shot_stream` (child already
        killed+reaped there) so this never returns on a cancelled call.

        (R19) Shared-deadline convergence for this variant: callers that
        already ran an earlier segment of the same call (resident RPC)
        pass the call's single `deadline`; the effective budget is then
        `min(timeout_sec, remaining-until-deadline)` and the one-shot
        does not start at all while less than
        `FALLBACK_MIN_REMAINING_SEC` remains (structured timeout meta
        instead) — the with-meta path can no longer stack a fresh full
        budget on top of the resident segment, same ledger as
        `_run_one_shot_worker`/`_run_isolated_worker`. Direct callers
        without a prior segment keep the plain `timeout_sec` budget.
        """
        _eff_timeout = float(timeout_sec)
        if deadline is not None:
            _remaining = self._remaining_until(deadline)
            if _remaining < FALLBACK_MIN_REMAINING_SEC:
                return (
                    [],
                    True,
                    {
                        "timed_out": True,
                        "partial": True,
                        "truncated": True,
                        "error_code": "atspi_worker_timeout",
                    },
                )
            _eff_timeout = min(_eff_timeout, _remaining)
        res = await self._run_one_shot_stream(
            self._resolve_one_shot_cmd(worker_args), timeout_sec=_eff_timeout
        )
        if res.get("spawn_error"):
            return ([], False, {})
        records = [o for o in res["objects"] if isinstance(o, dict) and o.get("kind") == "node"]
        done_meta: dict[str, Any] = {}
        saw_done = False
        for obj in res["objects"]:
            if isinstance(obj, dict) and obj.get("kind") == "done":
                saw_done = True
                done_meta = {k: v for k, v in obj.items() if k not in ("kind", "ok", "id")}
        timed_out = bool(res.get("timed_out"))
        if timed_out:
            logger.warning(
                "AT-SPI2 worker hit %.2fs hard timeout (frozen D-Bus window); killing worker cleanly (partial=%d)",
                _eff_timeout,
                len(records),
            )
        stream_error, done_meta = self._record_one_shot_stream_meta(res, done_meta)
        if stream_error is not None:
            logger.warning("AT-SPI2 one-shot worker stream error (%s); partial=%d kept, remainder discarded", stream_error, len(records))
        # (R20, P1) One-shot twin of the resident rule: EOF after ≥1 node
        # record but no terminal `done` is a structured partial
        # (`worker_eof_partial`), never a clean complete walk. Tracked via
        # `saw_done` (a bare `{"kind": "done", "ok": True}` frame yields an
        # empty meta yet IS a completion). Timeout/stream-error outcomes
        # keep their existing meta口径 (callers already derive partial
        # from `timed_out`/fatal stream error); zero records unchanged.
        if not saw_done and records and not timed_out and stream_error is None:
            done_meta = {
                "partial": True,
                "truncated": True,
                "error_code": "worker_eof_partial",
                "partial_count": len(records),
                "eof_without_done": True,
                **done_meta,
            }
        return (records, timed_out, done_meta)

    async def _run_one_shot_worker(
        self,
        worker_args: list[str],
        timeout_sec: float,
        deadline: float | None = None,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Legacy one-shot isolated worker (fallback path), hard SIGKILL on timeout.

        A stream failure here (line still over the 8 MiB limit) is recorded
        in `self._last_stream_error` for the caller to surface as a
        structured error in its meta; already-parsed preceding lines are
        kept, the desynchronized remainder is discarded with the process.
        Node lines already streamed by the child before a timeout are kept
        as partial records (the child is killed/reaped either way).
        `deadline` (R19) is forwarded to `_run_one_shot_worker_with_meta`
        so this variant shares the caller's single total deadline too.
        """
        records, timed_out, _done_meta = await self._run_one_shot_worker_with_meta(
            worker_args, timeout_sec=timeout_sec, deadline=deadline
        )
        return (records, timed_out)

    async def _run_isolated_worker(
        self,
        worker_args: list[str],
        timeout_sec: float,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Backward-compatible shim: resident RPC first, one-shot fallback on dead helper.

        (R18) Both segments share ONE deadline (`timeout_sec` total):
        the one-shot only receives the budget the resident segment left
        behind and only starts while `FALLBACK_MIN_REMAINING_SEC` of it
        remains (see the module ledger constants).
        """
        params: dict[str, Any] = {}
        lookup_path: Any = None
        idx = 0
        while idx < len(worker_args):
            token = str(worker_args[idx])
            # 带值flag统一 --flag=value 形式(值以"-"开头时argparse不再把
            # 值误判为新选项); 同时兼容旧的 --flag value 空格形式(测试/
            # 外部调用方直传), 两者解析口径一致。
            inline_val: str | None = None
            flag = token
            if token.startswith("--") and "=" in token:
                flag, inline_val = token.split("=", 1)
            if flag == "--exclude-chrome":
                params["exclude_chrome"] = True
            elif flag == "--include-text":
                params["include_text"] = True
            elif flag in ("--max-depth", "--max-nodes", "--max-visited-nodes", "--target-pid", "--target-frame-title", "--lookup-path"):
                if inline_val is not None:
                    val = inline_val
                elif idx + 1 < len(worker_args):
                    val = str(worker_args[idx + 1])
                    idx += 1
                else:
                    val = None
                if val is not None:
                    if flag == "--lookup-path":
                        lookup_path = val
                    elif flag == "--target-frame-title":
                        params["target_frame_title"] = val
                    else:
                        params[flag[2:].replace("-", "_")] = int(val)
            idx += 1
        def _stream_failed(pl: dict[str, Any]) -> bool:
            return isinstance(pl, dict) and pl.get("error_code") == "worker_stream_error"

        # (R18) ONE shared deadline for resident -> one-shot: the
        # resident segment only receives the remaining budget and the
        # one-shot fallback only starts (with only the remainder) while
        # at least FALLBACK_MIN_REMAINING_SEC remains — previously each
        # segment got the full `timeout_sec`, so relocate's 0.75s could
        # stack to 1.5s on one call.
        _deadline = asyncio.get_running_loop().time() + max(float(timeout_sec), 0.01)
        if lookup_path is not None:
            op, rpc_args = "lookup", {"path": json.loads(lookup_path)}
        else:
            op, rpc_args = "collect", params
        _resident_seg = max(self._remaining_until(_deadline), 0.01)
        records, payload, timed_out = await self._call_worker(
            op, rpc_args, timeout_sec=_resident_seg
        )
        # Fallback triggers (existing口径, plus a records-free timeout —
        # e.g. a drain timeout that returned early with budget to
        # spare): stream desync, or nothing usable obtained at all
        # (empty/unavailable resident, or a timeout with no partial
        # records to keep). A timeout WITH partial records keeps them,
        # exactly as before.
        _needs_fallback = bool(
            _stream_failed(payload)
            or (not records and (timed_out or not payload))
        )
        if _needs_fallback:
            _remaining = self._remaining_until(_deadline)
            if _remaining >= FALLBACK_MIN_REMAINING_SEC:
                # (R19) Pass the shared deadline through the with-meta
                # variant as well (not just the precomputed remainder):
                # it re-derives the remainder at entry and refuses to
                # start below FALLBACK_MIN_REMAINING_SEC, so no segment
                # of this call can ever draw a fresh full budget.
                return await self._run_one_shot_worker(
                    worker_args, timeout_sec=_remaining, deadline=_deadline
                )
            # Budget (nearly) spent by the resident segment: return its
            # structured outcome instead of stacking a fresh budget.
        return (records, timed_out)

    def _target_window(
        self,
        sway_windows: list[dict[str, Any]] | None,
        window_id: int | None,
        target_pid: int | None,
    ) -> tuple[int | None, str | None, dict[str, Any] | None]:
        """Resolve `(target_pid, frame_title, window_error)` for a Sway `window_id` (pure).

        An explicit `window_id` that is not present in `sway_windows` (including
        an empty/missing window list) is a structured `window_not_found` error
        carrying the known ids — callers must surface it instead of silently
        falling back to a whole-tree traversal. `window_id=None` keeps the
        previous unscoped behaviour.
        """
        windows = list(sway_windows or [])
        if window_id is None:
            return (target_pid, None, None)
        known_ids = [
            w.get("id") for w in windows if isinstance(w, dict) and w.get("id") is not None
        ]
        for win in windows:
            if not isinstance(win, dict):
                continue
            if win.get("id") == window_id or str(win.get("id")) == str(window_id):
                pid = win.get("pid")
                return (
                    int(pid) if pid is not None and target_pid is None else target_pid,
                    str(win.get("name") or "") or None,
                    None,
                )
        return (
            target_pid,
            None,
            {
                "error_code": "window_not_found",
                "error": f"No Sway window with id {window_id}",
                "window_id": window_id,
                "known_window_ids": known_ids,
            },
        )

    async def collect(
        self,
        sway_windows: list[dict[str, Any]] | None = None,
        exclude_chrome: bool = False,
        target_pid: int | None = None,
        screen_size: tuple[int, int] = (1920, 1080),
        window_id: int | None = None,
        max_nodes: int | None = None,
        max_depth: int | None = None,
        include_text: bool = False,
        max_visited_nodes: int | None = None,
        timeout_sec: float | None = None,
    ) -> tuple[list[UIElement], dict[str, Any]]:
        """Collect AT-SPI2 UIElements within strict `1.5s` budget and apply Wayland coord fix.

        `timeout_sec` (R17) is this call's TOTAL budget override: the
        resident attempt and any one-shot fallback share the single
        deadline captured at entry (default `self.timeout_sec`, hard
        cap 1.5s). The one-shot only runs while
        `FALLBACK_MIN_REMAINING_SEC` of that budget remains and receives
        only the remainder, so one call can never stack two full
        budgets (see the ledger constants at the top of this module).

        `window_id` scopes the traversal to one Sway window (resolved to its PID +
        frame title so background apps cannot eat the node budget). Depth uses
        the three-layer budget (DEFAULT_MAX_DEPTH=14 observe default; explicit
        whole-tree search up to MAX_EFF_DEPTH_HARD=64 hard top): an explicit
        `max_depth` wins, and `max_nodes` above the default records cap (250,
        e.g. ui_find's 5000) with no explicit depth infers the hard-top depth
        so named containers deeper than 14 stay findable (see
        _resolve_eff_max_depth). `max_nodes` may likewise exceed the render
        default for whole-tree search.
        `max_visited_nodes` bounds total nodes *visited* (containers included,
        default 5000 in the worker); hitting any cap is reported as
        `meta["truncated"]=True`, never a silent partial tree, and a worker
        stream failure on this call falls back to the one-shot worker.
        (R20) A mid-stream EOF with records but no `done` synthesizes a
        `worker_eof_partial` payload: the one-shot fallback still runs
        while budget remains, and if nothing completes the walk the
        result is `partial=True`/`truncated=True`/`error_code=
        "worker_eof_partial"` over the truncated prefix, never a silent
        complete-looking tree.
        """
        _deadline = asyncio.get_running_loop().time() + self._resolve_total_budget(timeout_sec)
        eff_max_nodes = max(1, int(max_nodes)) if max_nodes is not None else self.max_nodes
        eff_max_depth = _resolve_eff_max_depth(max_depth, max_nodes, self.max_depth)
        eff_pid, eff_title, window_error = self._target_window(sway_windows, window_id, target_pid)
        if window_error is not None:
            # Explicit window not in the known list: structured error, no
            # silent whole-tree traversal (daemon pre-checks already return
            # this shape; this is the collector-level defence in depth).
            return (
                [],
                {
                    "timed_out": False,
                    "partial": False,
                    "partial_count": 0,
                    "raw_count": 0,
                    "element_count": 0,
                    "window_id": window_id,
                    "target_pid": eff_pid,
                    "target_frame_title": eff_title,
                    "worker_pid": self.worker_pid,
                    "resident": False,
                    "truncated": False,
                    "traversal_truncated": False,
                    "text_truncated": False,
                    "visited_nodes": None,
                    "max_depth": eff_max_depth,
                    "max_nodes": eff_max_nodes,
                    "max_visited_nodes": max_visited_nodes or DEFAULT_MAX_VISITED_NODES,
                    "worker_stream_error": None,
                    "worker_bad_line_count": 0,
                    "bad_line_count": 0,
                    "resident_bad_line_count": 0,
                    "one_shot_bad_line_count": 0,
                    "error_code": "window_not_found",
                    "error": window_error.get("error"),
                    "empty_window": False,
                    "known_window_ids": list(window_error.get("known_window_ids") or []),
                    "raw_depth_capped": False,
                    "eff_depth_capped": False,
                    "raw_depth_pruned_count": 0,
                    "eff_depth_pruned_count": 0,
                    "records_capped": False,
                    "visited_capped": False,
                    "frame_title_missing": False,
                    "child_truncated": False,
                    "child_truncated_count": 0,
                    "child_capped": False,
                    "max_children_per_node": MAX_CHILDREN_PER_NODE,
                },
            )
        rpc_args: dict[str, Any] = {
            "max_depth": eff_max_depth,
            "max_nodes": eff_max_nodes,
            "exclude_chrome": bool(exclude_chrome),
            "include_text": bool(include_text),
        }
        if max_visited_nodes is not None:
            rpc_args["max_visited_nodes"] = int(max_visited_nodes)
        if eff_pid is not None:
            rpc_args["target_pid"] = int(eff_pid)
        if eff_title:
            rpc_args["target_frame_title"] = eff_title
        # Resident segment: only the budget remaining until the shared
        # deadline (never a fresh full `self.timeout_sec`).
        _resident_seg = max(self._remaining_until(_deadline), 0.01)
        raw_nodes, payload, timed_out = await self._call_worker(
            "collect", rpc_args, timeout_sec=_resident_seg
        )
        # (R17) Drain-timeout classification transfer: `_call_worker`
        # returns it now, but a payload still carrying
        # `drain_timed_out` (legacy/fake workers) also counts as timed
        # out for this call.
        if isinstance(payload, dict) and payload.get("drain_timed_out"):
            timed_out = True
        stream_failed = isinstance(payload, dict) and payload.get("error_code") == "worker_stream_error"
        # (R20, P1) Resident mid-stream EOF with records already streamed:
        # `_call_worker` synthesizes a `worker_eof_partial` payload. That
        # is neither clean nor a desync discard — the records are a
        # truncated prefix, so the one-shot fallback must still get its
        # (budget-gated) chance to complete the walk, and if it cannot,
        # the result stays honestly partial.
        eof_partial = bool(
            isinstance(payload, dict)
            and (payload.get("error_code") == "worker_eof_partial" or payload.get("eof_without_done"))
        )
        resident_payload = payload
        resident_timed_out = bool(timed_out)
        # (R17, Item2) Capture THIS call's resident stream error into a
        # local from its own returned payload, immediately after the
        # await. The shared `_last_stream_error` field is deliberately
        # NOT read here (a concurrent call may have overwritten it
        # during the await); it remains only for legacy direct readers
        # without a payload. A stream-failed payload without an
        # explicit `stream_error` still surfaces as the structured
        # `worker_stream_error` marker, never another call's error.
        resident_stream_error: str | None = None
        if stream_failed:
            _resident_se = payload.get("stream_error") if isinstance(payload, dict) else None
            resident_stream_error = str(_resident_se) if _resident_se else "worker_stream_error"
        one_shot_stream_error: str | None = None
        one_shot_meta: dict[str, Any] = {}
        fallback_attempted = False
        fallback_skipped_budget = False
        # Resident EOF-partial records, kept verbatim in case the one-shot
        # fallback yields nothing usable (spawn error / empty EOF): the
        # truncated prefix is still more truthful than an empty "clean"
        # tree, and stays flagged partial below.
        _resident_eof_records = list(raw_nodes) if eof_partial else []
        if stream_failed or eof_partial or (not payload and not raw_nodes and not timed_out):
            _fallback_remaining = self._remaining_until(_deadline)
            if _fallback_remaining < FALLBACK_MIN_REMAINING_SEC:
                # (R17) Total budget (nearly) spent by the resident
                # attempt (e.g. a drain timeout): do NOT stack another
                # traversal. Fall through with the resident outcome
                # already in hand — `timed_out`/`partial`/
                # `resident_stream_error` are all locals of this call,
                # so the meta below is its structured timeout/partial
                # result, with `fallback_skipped_budget` forcing
                # `partial=True` even when the resident failure was a
                # stream error rather than a classified timeout.
                fallback_skipped_budget = True
            else:
                fallback_attempted = True
                # 带值flag一律 --flag=value: 值(eff_title)以"-"开头时
                # argparse空格形式会报错退出, "="形式可安全透传(数字型同口径)。
                one_args = [
                    f"--max-depth={eff_max_depth}",
                    f"--max-nodes={eff_max_nodes}",
                ]
                if max_visited_nodes is not None:
                    one_args.extend([f"--max-visited-nodes={int(max_visited_nodes)}"])
                if exclude_chrome:
                    one_args.append("--exclude-chrome")
                if eff_pid is not None:
                    one_args.extend([f"--target-pid={int(eff_pid)}"])
                if eff_title:
                    one_args.extend([f"--target-frame-title={eff_title}"])
                if include_text:
                    one_args.append("--include-text")
                # One-shot segment gets only what is left of the SAME
                # deadline the resident segment drew from. (R19) The
                # shared `deadline` is passed through too, so the
                # with-meta variant itself re-derives the remainder at
                # entry and refuses to start below the floor.
                raw_nodes, timed_out, one_shot_meta = await self._run_one_shot_worker_with_meta(
                    one_args, timeout_sec=_fallback_remaining, deadline=_deadline
                )
                # (R17, Item2) This call's one-shot error is the local
                # meta returned above — no shared-field clear before
                # the await and no re-read after it (both race with
                # concurrent collects; the shared field is only the
                # legacy tail for readers without meta). Absence in
                # meta means THIS one-shot reported no stream error.
                one_shot_stream_error = (
                    str(one_shot_meta.get("stream_error"))
                    if isinstance(one_shot_meta, dict) and one_shot_meta.get("stream_error") is not None
                    else None
                )
                if not stream_failed:
                    resident_payload = payload
        # (R20, P1) Final EOF-partial verdict for THIS call: the resident
        # EOF stands unless a clean one-shot `done` completed the walk.
        # The one-shot-with-meta variant synthesizes the same
        # `worker_eof_partial` meta on its own EOF-with-records; a
        # one-shot that yielded no records at all (spawn error/empty)
        # restores the resident truncated prefix instead of silently
        # replacing it with an empty clean-looking tree.
        _one_shot_eof_partial = bool(
            fallback_attempted
            and isinstance(one_shot_meta, dict)
            and (one_shot_meta.get("error_code") == "worker_eof_partial" or one_shot_meta.get("eof_without_done"))
        )
        _restored_eof_records = False
        if (
            eof_partial
            and fallback_attempted
            and not raw_nodes
            and _resident_eof_records
            and (timed_out or one_shot_stream_error is not None or _one_shot_eof_partial or not one_shot_meta)
        ):
            raw_nodes = _resident_eof_records
            _restored_eof_records = True
        _final_eof_partial = bool(
            _restored_eof_records or _one_shot_eof_partial or (eof_partial and not fallback_attempted)
        )
        # Bad-line (unparsable but discarded) accounting for both
        # transports: counted + warned at read time, surfaced here in
        # meta instead of silently dropping the affected lines. A
        # bad-only string is NOT a fatal stream desync (partial /
        # error_code stay governed by the fatal paths below).
        resident_bad_line_count = (
            int(payload.get("bad_line_count") or payload.get("worker_bad_line_count") or 0)
            if isinstance(payload, dict)
            else 0
        )
        resident_bad_line_error = (
            str(payload.get("stream_error"))
            if resident_bad_line_count and not stream_failed and isinstance(payload, dict) and payload.get("stream_error")
            else None
        )
        one_shot_bad_line_count = int(one_shot_meta.get("bad_line_count") or one_shot_meta.get("worker_bad_line_count") or 0)
        one_shot_bad_line_error = (
            str(one_shot_meta.get("stream_error")) if one_shot_bad_line_count else None
        )
        _one_shot_bad_only = bool(
            one_shot_stream_error and str(one_shot_stream_error).startswith("unparsable_worker_lines:")
        )
        one_shot_fatal_stream_error = None if _one_shot_bad_only else one_shot_stream_error
        total_bad_line_count = resident_bad_line_count + one_shot_bad_line_count
        bad_line_error_total = resident_bad_line_error or one_shot_bad_line_error
        if total_bad_line_count and not bad_line_error_total:
            bad_line_error_total = f"unparsable_worker_lines: {total_bad_line_count}"
        elif total_bad_line_count and resident_bad_line_error and one_shot_bad_line_error:
            bad_line_error_total = (
                f"unparsable_worker_lines: {total_bad_line_count} "
                f"(resident: {resident_bad_line_error}; one_shot: {one_shot_bad_line_error})"
            )

        fixed_nodes = fix_wayland_offset(raw_nodes, sway_windows or [], target_window_id=window_id)
        _empty_window = False
        if window_id is not None and sway_windows:
            with_ids = [
                n for n in fixed_nodes
                if n.get("window_id") == window_id or str(n.get("window_id")) == str(window_id)
            ]
            if with_ids:
                fixed_nodes = with_ids
            else:
                # Explicit window_id but no node attributed to it: never
                # silently fall back to the whole desktop (R12). Two
                # paths diverge on whether the id is known (R16):
                # unknown id -> structured window_not_found (mirroring
                # _target_window); known id + clean completion (done
                # reached, no timeout/stream failure) + zero attributed
                # nodes -> a legitimate empty window (Wine/SDL/terminal/
                # self-drawn windows expose no AT-SPI nodes), surfaced
                # as an empty ok result with `empty_window` meta below,
                # never as window_not_found. A zero-record
                # timeout/stream-failure keeps its existing timed_out /
                # stream-error meta instead of being masked as missing,
                # and other-window nodes under a non-clean completion
                # still yield window_not_found (no whole-desktop leak).
                known_ids = [
                    w.get("id") for w in sway_windows
                    if isinstance(w, dict) and w.get("id") is not None
                ]
                _id_known = any(
                    kid == window_id or str(kid) == str(window_id) for kid in known_ids
                )
                _clean_done = bool(
                    not timed_out
                    and not _final_eof_partial
                    and resident_stream_error is None
                    and one_shot_fatal_stream_error is None
                    and (
                        (isinstance(payload, dict) and payload.get("kind") == "done" and not stream_failed)
                        or (fallback_attempted and bool(one_shot_meta))
                    )
                )
                if not _id_known or (fixed_nodes and not _clean_done):
                    _fatal_err = one_shot_fatal_stream_error or resident_stream_error
                    _win_partial = bool(timed_out or _final_eof_partial)
                    return (
                        [],
                        {
                            "timed_out": bool(timed_out),
                            "partial": _win_partial,
                            "partial_count": len(raw_nodes) if _win_partial else 0,
                            "raw_count": len(raw_nodes),
                            "element_count": 0,
                            "window_id": window_id,
                            "target_pid": eff_pid,
                            "target_frame_title": eff_title,
                            "worker_pid": self.worker_pid,
                            "resident": False,
                            "truncated": _win_partial,
                            "traversal_truncated": _win_partial,
                            "text_truncated": False,
                            "visited_nodes": (one_shot_meta.get("visited_nodes") if one_shot_meta else (payload.get("visited_nodes") if isinstance(payload, dict) else None)),
                            "max_depth": eff_max_depth,
                            "max_nodes": eff_max_nodes,
                            "max_visited_nodes": max_visited_nodes or DEFAULT_MAX_VISITED_NODES,
                            "worker_stream_error": _fatal_err or bad_line_error_total,
                            "resident_stream_error": resident_stream_error,
                            "one_shot_stream_error": one_shot_stream_error,
                            "worker_bad_line_count": total_bad_line_count,
                            "bad_line_count": total_bad_line_count,
                            "resident_bad_line_count": resident_bad_line_count,
                            "one_shot_bad_line_count": one_shot_bad_line_count,
                            "error_code": "window_not_found",
                            "error": f"No Sway window with id {window_id} in traversal results",
                            "known_window_ids": list(known_ids),
                            "raw_depth_capped": False,
                            "eff_depth_capped": False,
                            "raw_depth_pruned_count": 0,
                            "eff_depth_pruned_count": 0,
                            "records_capped": False,
                            "visited_capped": False,
                            "frame_title_missing": False,
                            "child_truncated": False,
                            "child_truncated_count": 0,
                            "child_capped": False,
                            "empty_window": False,
                            "max_children_per_node": MAX_CHILDREN_PER_NODE,
                        },
                    )
                if _clean_done:
                    # Known window, clean completion, zero attributed
                    # nodes: legitimate empty window. Any other-window
                    # nodes are dropped by the attribution filter above
                    # (they never reach `elements`); fall through to the
                    # normal empty result (`empty_window` meta, no error).
                    _empty_window = True
                    fixed_nodes = []

        sw, sh = int(screen_size[0]), int(screen_size[1])
        elements: list[UIElement] = []

        for item in fixed_nodes[:eff_max_nodes]:
            bx, by, bw, bh = [int(v) for v in item["bbox"]]
            if bw <= 1 or bh <= 1:
                # (R17, Item3) Zero-size TEXT nodes scrolled off-screen
                # (native paragraphs report 0x0) must survive when the
                # caller asked for text: same exemption as the worker's
                # `_extract_node_record` size gate — text-bearing role
                # (the text-segment fallback set, normalized or raw) or
                # an actual `text` payload. Non-text interactive nodes
                # keep the historical size filter unchanged.
                if not (
                    include_text
                    and (
                        str(item.get("role") or "") in _TEXT_SEGMENT_NAME_FALLBACK_ROLES
                        or str(item.get("raw_role") or "") in _TEXT_SEGMENT_NAME_FALLBACK_ROLES
                        or bool(str(item.get("text") or "").strip())
                    )
                ):
                    continue
            states = list(item.get("states") or [])
            if bx + bw <= 0 or by + bh <= 0 or bx >= sw or by >= sh:
                if "offscreen" not in states:
                    states.append("offscreen")

            cx = bx + bw // 2
            cy = by + bh // 2
            # Neighbour locators (R16): prefer the record's explicit
            # fields; derive from `atspi_path` for legacy records that
            # carry only the path. Same-frame siblings share
            # `parent_path` and order by `sibling_index`.
            _raw_path = item.get("atspi_path") or []
            try:
                _path_ints = [int(x) for x in _raw_path]
            except (TypeError, ValueError):
                _path_ints = []
            _parent_path = item.get("parent_path")
            if isinstance(_parent_path, list):
                try:
                    _parent_path = [int(x) for x in _parent_path]
                except (TypeError, ValueError):
                    _parent_path = _path_ints[:-1]
            else:
                _parent_path = _path_ints[:-1]
            _sibling_index = item.get("sibling_index")
            if _sibling_index is None:
                _sibling_index = _path_ints[-1] if _path_ints else None
            elements.append(
                UIElement(
                    ref="",
                    source=ElementSource.ATSPI.value,
                    role=str(item.get("role") or "widget"),
                    name=str(item.get("name") or ""),
                    value=item.get("value"),
                    states=states,
                    bbox_screen=[bx, by, bw, bh],
                    bbox_viewport=None,
                    center=[cx, cy],
                    confidence=1.0,
                    backend_handle={
                        "atspi_path": item.get("atspi_path"),
                        "parent_path": list(_parent_path),
                        "sibling_index": _sibling_index,
                        "app_pid": item.get("app_pid"),
                        "app_name": item.get("app_name"),
                        "frame_title": item.get("frame_title"),
                        "window_id": item.get("window_id"),
                        "actions": list(item.get("actions") or []),
                        "action_entries": list(item.get("action_entries") or []),
                        "group_path": list(item.get("group_path") or []),
                        "group_title": str(item.get("group_title") or ""),
                        "depth": item.get("depth"),
                        "text": str(item.get("text") or "")[:MAX_NODE_TEXT_CHARS] or None,
                        "text_truncated": bool(
                            item.get("text_truncated")
                            or len(str(item.get("text") or "")) > MAX_NODE_TEXT_CHARS
                        ),
                        "text_original_chars": int(
                            item.get("text_original_chars") or len(str(item.get("text") or ""))
                        ),
                    },
                )
            )

        _rp = resident_payload if isinstance(resident_payload, dict) else {}
        # Effective done-meta for traversal/truncation fields: on the
        # one-shot fallback path the worker's `done` meta (same flattened
        # fields as resident) decides, merged over any resident payload; when
        # the one-shot emitted no `done` (timeout/desync) the resident
        # payload stands and partial/stream fields carry the outcome.
        _done_meta = _rp
        if fallback_attempted and one_shot_meta:
            # (R20, P1) A clean one-shot `done` completed the walk: the
            # resident EOF-partial synthesis keys (partial/truncated/
            # error_code/…) must not leak into the merged meta and make
            # the completed tree look truncated. A one-shot that itself
            # ended EOF-partial keeps both sides' flags (both True).
            _one_shot_clean = not _one_shot_eof_partial
            _base_meta = {
                k: v
                for k, v in _rp.items()
                if k not in ("partial", "truncated", "error_code", "eof_without_done", "partial_count")
            } if _one_shot_clean else _rp
            _done_meta = {**_base_meta, **one_shot_meta}
        # Timeout = traversal never delivered `done`: records streamed in
        # before the kill are a structured partial (kept), never a complete
        # tree. A stream desync is different: that path discards and falls
        # back (R1 semantics), so `partial` here tracks the final attempt.
        if fallback_attempted:
            # The fallback's outcome decides completeness: a clean one-shot
            # EOF completed the walk even if the resident attempt failed.
            # Bad-line-only errors (lines discarded, done still arrived)
            # do not by themselves make the walk partial.
            partial = bool(
                timed_out
                or one_shot_fatal_stream_error is not None
                or _one_shot_eof_partial
                or _restored_eof_records
            )
        else:
            # `fallback_skipped_budget`: the resident attempt spent the
            # total budget, so no one-shot traversal completed the walk
            # — the returned resident outcome is partial by definition.
            partial = bool(timed_out or _rp.get("partial") or fallback_skipped_budget)
        traversal_truncated = bool(_done_meta.get("truncated") or partial) if _done_meta else bool(partial)
        # Raw/effective depth pruning, records/visited caps and per-node
        # child fan-out pruning all count toward traversal truncation
        # (surfaced separately below).
        traversal_truncated = bool(
            traversal_truncated
            or _done_meta.get("raw_depth_capped")
            or _done_meta.get("eff_depth_capped")
            or _done_meta.get("records_capped")
            or _done_meta.get("visited_capped")
            or _done_meta.get("child_truncated")
            or int(_done_meta.get("child_truncated_count") or 0) > 0
        )
        text_truncated = any(
            bool((el.backend_handle or {}).get("text_truncated")) for el in elements
        )
        # Stream-error chain: resident failure, one-shot failure, or both.
        # `worker_stream_error` is never silently None when either transport
        # stream-failed on this call. (R17, Item2) Both locals were
        # captured from this call's own payload/meta right after their
        # awaits; the shared `_last_stream_error` field is NOT re-read
        # here — after the awaits above it may already belong to a
        # concurrent call. It stays only as the legacy tail for direct
        # readers with no payload/meta (see __init__ note).
        effective_stream_error = one_shot_fatal_stream_error or resident_stream_error
        if effective_stream_error and str(effective_stream_error).startswith("unparsable_worker_lines:"):
            effective_stream_error = None  # bad-line-only: surfaced below, not fatal
        # frame_title_missing: resident done payload的meta优先; one-shot
        # 回退只回records不回meta时, 从records的frame_title为空推导
        # (needle非空且record显式带空frame_title才算, 不误报缺键)。
        frame_title_missing = bool(_done_meta.get("frame_title_missing")) or bool(
            eff_title
            and any(
                isinstance(n, dict)
                and "frame_title" in n
                and not _normalize_window_title(n.get("frame_title"))
                for n in fixed_nodes
            )
        )
        meta = {
            "timed_out": timed_out,
            "partial": partial,
            "partial_count": len(raw_nodes) if partial else 0,
            "raw_count": len(raw_nodes),
            "element_count": len(elements),
            "window_id": window_id,
            "target_pid": eff_pid,
            "target_frame_title": eff_title,
            "worker_pid": self.worker_pid,
            "resident": bool(_rp) and not stream_failed and not resident_timed_out and not eof_partial,
            # Traversal-cap truncation (records/visited/raw+eff depth),
            # timeout partials, and per-node text truncation are all
            # surfaced, never silent.
            "truncated": bool(traversal_truncated or text_truncated),
            "traversal_truncated": traversal_truncated,
            "text_truncated": bool(text_truncated),
            "visited_nodes": _done_meta.get("visited_nodes"),
            "max_depth": eff_max_depth,
            "max_nodes": eff_max_nodes,
            "max_visited_nodes": _done_meta.get("max_visited_nodes", max_visited_nodes or DEFAULT_MAX_VISITED_NODES),
            "raw_depth_capped": bool(_done_meta.get("raw_depth_capped")),
            "eff_depth_capped": bool(_done_meta.get("eff_depth_capped")),
            "raw_depth_pruned_count": int(_done_meta.get("raw_depth_pruned_count") or 0),
            "eff_depth_pruned_count": int(_done_meta.get("eff_depth_pruned_count") or 0),
            "records_capped": bool(_done_meta.get("records_capped")),
            "visited_capped": bool(_done_meta.get("visited_capped")),
            "child_truncated": bool(
                _done_meta.get("child_truncated") or int(_done_meta.get("child_truncated_count") or 0) > 0
            ),
            "child_truncated_count": int(_done_meta.get("child_truncated_count") or 0),
            "child_capped": bool(
                _done_meta.get("child_capped") or int(_done_meta.get("child_truncated_count") or 0) > 0
            ),
            "max_children_per_node": int(_done_meta.get("max_children_per_node") or MAX_CHILDREN_PER_NODE),
            "frame_title_missing": bool(frame_title_missing),
            "worker_stream_error": effective_stream_error or bad_line_error_total,
            "resident_stream_error": resident_stream_error,
            "one_shot_stream_error": one_shot_stream_error,
            "worker_bad_line_count": total_bad_line_count,
            "bad_line_count": total_bad_line_count,
            "resident_bad_line_count": resident_bad_line_count,
            "one_shot_bad_line_count": one_shot_bad_line_count,
            "empty_window": bool(_empty_window),
            # (R20, P1) EOF-without-done partials surface their own code;
            # a clean one-shot completion after a resident EOF clears it.
            "error_code": (
                "worker_stream_error"
                if effective_stream_error
                else ("worker_eof_partial" if (_final_eof_partial and partial) else None)
            ),
        }
        return (elements, meta)

    async def extract_text(
        self,
        sway_windows: list[dict[str, Any]] | None = None,
        target_pid: int | None = None,
        window_id: int | None = None,
        offset: int = 0,
        max_chars: int = 6000,
        screen_size: tuple[int, int] = (1920, 1080),
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Paginated full-text extraction via the AT-SPI `Text` interface (no 200-char cap).

        Primary path is the resident worker's `extract_text` op; the fallback
        collects text-bearing nodes and paginates their segments in-process.

        (R17) `timeout_sec` is this call's TOTAL budget: the RPC segment,
        the collect() fallback segment and collect's own one-shot segment
        all draw from the single deadline captured here (each receives
        only the remainder, and a segment only starts while
        `FALLBACK_MIN_REMAINING_SEC` remains). Without the ledger the
        three segments could stack to 4.5s on one frozen window.
        """
        _deadline = asyncio.get_running_loop().time() + self._resolve_total_budget(timeout_sec)
        eff_pid, eff_title, window_error = self._target_window(sway_windows, window_id, target_pid)
        if window_error is not None:
            return {
                "text": "",
                "total_chars": 0,
                "offset": int(offset or 0),
                "max_chars": int(max_chars or 0),
                "truncated": False,
                "next_offset": None,
                "segment_count": 0,
                "text_truncated": False,
                "node_text_truncated": False,
                "timed_out": False,
                "source": "atspi_text",
                "error_code": "window_not_found",
                "error": window_error.get("error"),
                "window_id": window_id,
                "known_window_ids": list(window_error.get("known_window_ids") or []),
            }
        rpc_args: dict[str, Any] = {
            "offset": int(offset or 0),
            "max_chars": int(max_chars or 0),
            # Match the collect(max_nodes=1000) fallback below: whole-tree
            # text extraction may deepen named chains to the hard top.
            "max_depth": MAX_EFF_DEPTH_HARD,
            "max_nodes": 1000,
        }
        if eff_pid is not None:
            rpc_args["target_pid"] = int(eff_pid)
        if eff_title:
            rpc_args["target_frame_title"] = eff_title
        # Segment 1 (RPC): bounded by the shared deadline's remainder.
        _rpc_seg = max(self._remaining_until(_deadline), 0.01)
        _records, payload, timed_out = await self._call_worker(
            "extract_text", rpc_args, timeout_sec=_rpc_seg
        )
        text_payload = payload.get("text_payload") if isinstance(payload, dict) else None
        # RPC超时(timed_out=True, 无论来自_call_worker返回值还是payload自带;
        # 含R17的drain超时分类 `drain_timed_out`/`timed_out` payload标记)
        # 直接回结构化超时结果, 绝不再回退collect()重走一轮遍历——那会把
        # 1.5s硬超时放大到3s+(冻结窗口双倍等待)。已得partial文本若有
        # (优先超时前已流式到达的node records, 否则text_payload)一并带回。
        rpc_timed_out = bool(
            timed_out
            or (
                isinstance(payload, dict)
                and (payload.get("timed_out") or payload.get("drain_timed_out"))
            )
        )
        if rpc_timed_out:
            if _records:
                # (R17, Item4) Streamed node lines are already in the
                # parent; assemble the partial from them (single
                # assembly, see the success path below).
                result = _text_segments_from_accessible(
                    _records, offset=offset, max_chars=max_chars
                )
                node_trunc = bool(result.get("text_truncated"))
                return {
                    **result,
                    "truncated": True,
                    "partial": True,
                    "text_truncated": node_trunc,
                    "node_text_truncated": node_trunc,
                    "timed_out": True,
                    "error_code": "atspi_worker_timeout",
                    "source": "atspi_text",
                }
            if isinstance(text_payload, dict) and text_payload.get("total_chars") is not None:
                node_trunc = bool(text_payload.get("text_truncated") or text_payload.get("node_text_truncated"))
                return {
                    **text_payload,
                    "text_truncated": node_trunc,
                    "node_text_truncated": node_trunc,
                    "truncated": True,
                    "partial": True,
                    "timed_out": True,
                    "error_code": "atspi_worker_timeout",
                    "source": "atspi_text",
                }
            result = _text_segments_from_accessible(
                _records or [], offset=offset, max_chars=max_chars
            )
            node_trunc = bool(result.get("text_truncated"))
            return {
                **result,
                "truncated": True,
                "partial": True,
                "text_truncated": node_trunc,
                "node_text_truncated": node_trunc,
                "timed_out": True,
                "error_code": "atspi_worker_timeout",
                "source": "atspi_text",
            }
        # (R20, P1) Mid-stream EOF with records but no `done`: the streamed
        # records are a truncated prefix, NOT a complete text. While the
        # shared budget remains, the collect() segment (which itself may
        # one-shot-fallback) gets its chance to complete the walk; a
        # clean collect result wins, otherwise the resident prefix is
        # returned honestly partial (`worker_eof_partial`), timed_out
        # staying False (EOF is not a timeout). Zero-record EOF never
        # reaches here (no synthetic payload) and keeps the legacy
        # payload-only/collect-fallback口径 below.
        rpc_eof_partial = bool(
            isinstance(payload, dict)
            and (payload.get("error_code") == "worker_eof_partial" or payload.get("eof_without_done"))
        )
        if rpc_eof_partial and _records:
            _eof_remaining = self._remaining_until(_deadline)
            if _eof_remaining >= FALLBACK_MIN_REMAINING_SEC:
                _fb_elements, _fb_meta = await self.collect(
                    sway_windows=sway_windows,
                    target_pid=target_pid,
                    window_id=window_id,
                    screen_size=screen_size,
                    max_nodes=1000,
                    include_text=True,
                    timeout_sec=_eof_remaining,
                )
                if _fb_elements:
                    fb_result = _text_segments_from_accessible(
                        _fb_elements, offset=offset, max_chars=max_chars
                    )
                    fb_node_trunc = bool(_fb_meta.get("text_truncated") or fb_result.get("text_truncated"))
                    fb_out: dict[str, Any] = {
                        **fb_result,
                        "truncated": bool(
                            fb_result.get("truncated")
                            or fb_node_trunc
                            or _fb_meta.get("partial")
                            or _fb_meta.get("truncated")
                        ),
                        "text_truncated": fb_node_trunc,
                        "node_text_truncated": fb_node_trunc,
                        "timed_out": bool(_fb_meta.get("timed_out")),
                        "source": "atspi_text_fallback",
                    }
                    if _fb_meta.get("partial"):
                        fb_out["partial"] = True
                        fb_out["error_code"] = _fb_meta.get("error_code") or "worker_eof_partial"
                    return fb_out
            result = _text_segments_from_accessible(
                _records, offset=offset, max_chars=max_chars
            )
            node_trunc = bool(result.get("text_truncated"))
            return {
                **result,
                "truncated": True,
                "partial": True,
                "text_truncated": node_trunc,
                "node_text_truncated": node_trunc,
                "timed_out": False,
                "error_code": "worker_eof_partial",
                "source": "atspi_text",
            }
        # (R23) A CLEANLY completed RPC — terminal `done` with `ok`, the
        # traversal meta flattened into the frame (same口径 as collect's
        # `done`), and no error/stream markers — makes even a 0-record /
        # 0-text outcome a legitimate EMPTY result (empty windows such
        # as Wine/Canvas expose no text nodes): return it directly and
        # NEVER re-run collect() (previously that stacked up to three
        # full traversals before the OCR fallback). Only an RPC failure
        # (no `done`, `ok` false, stream error, EOF/timeout above) may
        # fall through to the legacy payload/collect fallback below.
        # A bare legacy `{"kind": "done", "ok": True}` with NO meta keys
        # is not clean by this口径, so payload-only legacy workers keep
        # their existing path.
        _rpc_meta_keys = (
            "app_count", "raw_count", "truncated", "traversal_truncated",
            "visited_nodes", "max_visited_nodes", "max_nodes", "max_depth",
            "max_raw_depth", "raw_depth_capped", "eff_depth_capped",
            "raw_depth_pruned_count", "eff_depth_pruned_count",
            "records_capped", "visited_capped", "child_truncated",
            "child_truncated_count", "child_capped", "max_children_per_node",
            "cycle_skipped", "frame_title_missing", "partial",
            "partial_count", "text_truncated", "node_text_truncated",
        )
        _payload_dict = payload if isinstance(payload, dict) else {}
        _rpc_explicit_error = bool(
            _payload_dict.get("kind") in (None, "done") and _payload_dict.get("ok") is False
        )
        rpc_clean_done = bool(
            any(k in _payload_dict for k in _rpc_meta_keys)
            and _payload_dict.get("ok")
            and _payload_dict.get("kind") in (None, "done")
            and not _payload_dict.get("error_code")
            and not _payload_dict.get("stream_error")
            and not _payload_dict.get("bad_line_count")
            and not _payload_dict.get("timed_out")
            and not _payload_dict.get("drain_timed_out")
        )
        if _records or rpc_clean_done or _rpc_explicit_error:
            result = _text_segments_from_accessible(
                _records or [], offset=offset, max_chars=max_chars
            )
            node_trunc = bool(
                result.get("text_truncated")
                or _payload_dict.get("text_truncated")
                or _payload_dict.get("node_text_truncated")
            )
            try:
                _child_trunc_count = int(_payload_dict.get("child_truncated_count") or 0)
            except (TypeError, ValueError):
                _child_trunc_count = 0
            _traversal_trunc = bool(
                _payload_dict.get("truncated")
                or _payload_dict.get("traversal_truncated")
                or _payload_dict.get("raw_depth_capped")
                or _payload_dict.get("eff_depth_capped")
                or _payload_dict.get("records_capped")
                or _payload_dict.get("visited_capped")
                or _payload_dict.get("child_truncated")
                or _child_trunc_count > 0
            )
            clean_out: dict[str, Any] = {
                **result,
                "text_truncated": node_trunc,
                "node_text_truncated": node_trunc,
                "truncated": bool(result.get("truncated") or node_trunc or _traversal_trunc or _rpc_explicit_error),
                "timed_out": False,
                "source": "atspi_text",
            }
            if _rpc_explicit_error:
                clean_out["partial"] = True
                clean_out["error_code"] = str(_payload_dict.get("error_code") or "atspi_worker_error")
                if _payload_dict.get("error"):
                    clean_out["error"] = str(_payload_dict["error"])
            elif _payload_dict.get("partial"):
                clean_out["partial"] = True
                if _payload_dict.get("error_code"):
                    clean_out["error_code"] = _payload_dict["error_code"]
                elif _payload_dict.get("partial_count") is not None:
                    clean_out["partial_count"] = _payload_dict["partial_count"]
            return clean_out
        if isinstance(text_payload, dict) and text_payload.get("total_chars") is not None:
            node_trunc = bool(text_payload.get("text_truncated") or text_payload.get("node_text_truncated"))
            return {
                **text_payload,
                "text_truncated": node_trunc,
                "node_text_truncated": node_trunc,
                # Pagination truncation OR per-node 20k truncation: either
                # means the returned window is not the whole text.
                "truncated": bool(text_payload.get("truncated") or node_trunc),
                "timed_out": timed_out,
                "source": "atspi_text",
            }
        # Resident unavailable / stream-failed (error payload has no
        # text_payload): fall back to collecting text-bearing nodes —
        # segment 2 of the SAME total budget. Below
        # `FALLBACK_MIN_REMAINING_SEC` no new traversal starts; return
        # the structured result already obtained from the RPC segment.
        _collect_remaining = self._remaining_until(_deadline)
        if _collect_remaining < FALLBACK_MIN_REMAINING_SEC:
            result = _text_segments_from_accessible(
                _records or [], offset=offset, max_chars=max_chars
            )
            node_trunc = bool(result.get("text_truncated"))
            return {
                **result,
                "truncated": True,
                "partial": True,
                "text_truncated": node_trunc,
                "node_text_truncated": node_trunc,
                "timed_out": True,
                "error_code": "atspi_worker_timeout",
                "source": "atspi_text",
            }
        elements, meta = await self.collect(
            sway_windows=sway_windows,
            target_pid=target_pid,
            window_id=window_id,
            screen_size=screen_size,
            max_nodes=1000,
            include_text=True,
            timeout_sec=_collect_remaining,
        )
        result = _text_segments_from_accessible(elements, offset=offset, max_chars=max_chars)
        node_trunc_fb = bool(meta.get("text_truncated") or result.get("text_truncated"))
        return {
            **result,
            "truncated": bool(result.get("truncated") or node_trunc_fb),
            "text_truncated": node_trunc_fb,
            "node_text_truncated": node_trunc_fb,
            "timed_out": bool(timed_out or meta.get("timed_out")),
            "source": "atspi_text_fallback",
        }

    async def relocate_element(
        self,
        backend_handle: dict[str, Any],
        sway_windows: list[dict[str, Any]] | None = None,
    ) -> list[int] | None:
        """Re-query a single AT-SPI path (`0.75s` hard timeout) for pre-action drift check."""
        atspi_path = backend_handle.get("atspi_path")
        if not atspi_path:
            return None
        args = [f"--lookup-path={json.dumps(atspi_path)}"]
        records, _ = await self._run_isolated_worker(args, timeout_sec=0.75)
        if not records:
            return None
        fixed = fix_wayland_offset(
            records,
            sway_windows or [],
            target_window_id=backend_handle.get("window_id"),
        )
        bbox = fixed[0].get("bbox")
        if isinstance(bbox, list) and len(bbox) == 4 and bbox[2] > 1 and bbox[3] > 1:
            return [int(v) for v in bbox]
        return None

    async def _run_one_shot_action(
        self,
        worker_args: list[str],
        timeout_sec: float,
    ) -> dict[str, Any] | None:
        """One-shot `--worker` action fallback; returns the `action_result` dict or `None`.

        Rides the shared one-shot executor, so the child is killed+reaped on
        stream-error/timeout/exception exits exactly like the collect
        fallback (previously the stream-error return leaked the process).
        """
        res = await self._run_one_shot_stream(
            self._resolve_one_shot_cmd(worker_args), timeout_sec=timeout_sec
        )
        if res.get("spawn_error"):
            logger.debug("Failed to spawn AT-SPI one-shot action worker: %s", res.get("spawn_error"))
            return None
        result: dict[str, Any] | None = None
        for obj in res["objects"]:
            if not isinstance(obj, dict):
                continue
            if obj.get("kind") == "done" and isinstance(obj.get("action_result"), dict):
                result = dict(obj["action_result"])
            elif obj.get("kind") == "action_result":
                result = {k: v for k, v in obj.items() if k != "kind"}
        timed_out = bool(res.get("timed_out"))
        stream_error, stream_meta = self._record_one_shot_stream_meta(res, {})
        if stream_error is not None and result is None:
            return {
                "ok": False,
                "error_code": "worker_stream_error",
                "error": f"AT-SPI one-shot action worker stream failed ({stream_error})",
                "stream_error": stream_meta.get("stream_error", stream_error),
                "actions": [],
                "timed_out": bool(timed_out),
            }
        if timed_out and result is None:
            return {
                "ok": False,
                "error_code": "atspi_worker_timeout",
                "error": f"AT-SPI one-shot action worker hit {timeout_sec:.2f}s hard timeout; SIGKILL applied",
                "actions": [],
                "timed_out": True,
                "partial": True,
                "truncated": True,
            }
        if timed_out and result is not None:
            # 已得action_result但整轮仍超时: 保留真实超时标志(并计入
            # partial/truncated), 不让上层 _enrich 覆写为False。
            result = {**result, "timed_out": True, "partial": True, "truncated": True}
        return result

    async def perform_action(
        self,
        atspi_path: Any,
        *,
        action: str = "invoke",
        action_name: str | None = None,
        value: Any = None,
        expected_meta: dict[str, Any] | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Semantic AT-SPI action on one node via the resident worker (one-shot fallback).

        `action="invoke"` -> resident op `invoke`; `action="set_value"` -> op
        `set_value`. Both ride the existing 1.5s hard timeout + SIGKILL self-heal
        in `_call_worker`. When the resident helper is unavailable the one-shot
        `--worker` path performs the same operation, so behavior does not depend
        on which transport answered.

        (R18) `timeout_sec` is this call's TOTAL budget (same ledger as
        collect/extract_text): the resident RPC receives only the
        remaining budget, and after a drain/RPC timeout the one-shot
        fallback still runs — but only while
        `FALLBACK_MIN_REMAINING_SEC` remains and only with that
        remainder. Below the floor the structured
        `atspi_worker_timeout` result is returned as before; a success
        via the one-shot keeps `source="one_shot_worker"` with its own
        (real) `timed_out` value.
        """
        kind = str(action or "invoke").strip().lower()
        if kind not in ("invoke", "set_value"):
            return {
                "ok": False,
                "error_code": "unsupported_action",
                "error": f"Unsupported ui_action kind {kind!r}; expected 'invoke' or 'set_value'",
                "actions": [],
            }
        try:
            path = [int(x) for x in (atspi_path or [])]
        except (TypeError, ValueError):
            path = []
        if not path:
            return {
                "ok": False,
                "error_code": "invalid_atspi_path",
                "error": f"Invalid AT-SPI path {atspi_path!r}",
                "actions": [],
            }
        rpc_args: dict[str, Any] = {"path": path}
        if action_name is not None:
            rpc_args["action_name"] = str(action_name)
        if value is not None:
            rpc_args["value"] = value
        if isinstance(expected_meta, dict) and expected_meta:
            rpc_args["expected_meta"] = dict(expected_meta)
        # (R18) ONE total deadline for resident RPC -> one-shot, same
        # ledger as collect/extract_text: the resident segment draws
        # only the remaining budget, never a fresh full timeout.
        _total_budget = self._resolve_total_budget(timeout_sec)
        _deadline = asyncio.get_running_loop().time() + _total_budget
        _resident_seg = max(self._remaining_until(_deadline), 0.01)
        _records, payload, timed_out = await self._call_worker(
            kind, rpc_args, timeout_sec=_resident_seg
        )
        # Drain-timeout classification transfer (same口径 as collect):
        # a legacy/fake payload still carrying `drain_timed_out` counts
        # as timed out for this call even if the returned flag is False.
        if isinstance(payload, dict) and (payload.get("drain_timed_out") or payload.get("timed_out")):
            timed_out = True
        action_result = payload.get("action_result") if isinstance(payload, dict) else None

        def _enrich(res: dict[str, Any], source: str) -> dict[str, Any]:
            # Daemon-side contract: success carries snapshot_stale/mutated so
            # the daemon can invalidate the observation snapshot and trace
            # the mutation; failure explicitly does not claim staleness.
            out = dict(res)
            ok = bool(out.get("ok"))
            out.setdefault("snapshot_stale", ok)
            out.setdefault("mutated", ok)
            out.setdefault("trace_op", f"ui_action:{kind}")
            # timed_out取真实值: resident看本轮RPC超时, one-shot看回退
            # 结果自带的 timed_out (旧逻辑写死False, 把one-shot超时
            # 覆写掉)。超时同时计入 partial/truncated。
            effective_timed_out = bool(out.get("timed_out") or (timed_out if source == "resident_worker" else False))
            out.update({"source": source, "timed_out": effective_timed_out})
            if effective_timed_out:
                out["partial"] = True
                out["truncated"] = True
            return out

        if isinstance(action_result, dict):
            return _enrich(action_result, "resident_worker")
        # (R18) Budget-in fallback: previously a classified timeout
        # (drain or RPC) returned `atspi_worker_timeout` immediately,
        # even though a wedged resident often means a fresh one-shot
        # could still succeed. Now the one-shot runs whenever the
        # shared deadline still has >= FALLBACK_MIN_REMAINING_SEC left
        # (timed-out or not) and receives only that remainder; below
        # the floor the resident's structured outcome stands — the
        # timeout dict for a timed-out RPC, unavailable otherwise.
        _fallback_remaining = self._remaining_until(_deadline)
        if _fallback_remaining < FALLBACK_MIN_REMAINING_SEC:
            if timed_out:
                return {
                    "ok": False,
                    "error_code": "atspi_worker_timeout",
                    "error": f"AT-SPI resident worker hit {_total_budget:.2f}s hard timeout; SIGKILL + lazy restart applied",
                    "actions": [],
                    "timed_out": True,
                    "partial": True,
                    "truncated": True,
                    "source": "resident_worker",
                }
            return {
                "ok": False,
                "error_code": "atspi_worker_unavailable",
                "error": "AT-SPI worker unavailable (resident path failed and the total budget is exhausted)",
                "actions": [],
                "timed_out": False,
            }
        # 带值flag一律 --flag=value: value/action_name以"-"开头时
        # argparse空格形式会报错退出, "="形式可安全透传。
        one_args = [
            f"--action-path={json.dumps(path)}",
            f"--action-kind={kind}",
        ]
        if action_name is not None:
            one_args.extend([f"--action-name={action_name}"])
        if value is not None:
            one_args.extend([f"--action-value={value}"])
        if isinstance(expected_meta, dict) and expected_meta:
            one_args.extend([f"--expected-meta={json.dumps(expected_meta, ensure_ascii=False)}"])
        one_result = await self._run_one_shot_action(one_args, timeout_sec=_fallback_remaining)
        if isinstance(one_result, dict):
            return _enrich(one_result, "one_shot_worker")
        return {
            "ok": False,
            "error_code": "atspi_worker_unavailable",
            "error": "AT-SPI worker unavailable (resident and one-shot paths both failed)",
            "actions": [],
            "timed_out": False,
        }

    async def invoke_action(
        self,
        atspi_path: Any,
        *,
        action_name: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Convenience wrapper: `perform_action(..., action="invoke")`."""
        return await self.perform_action(
            atspi_path, action="invoke", action_name=action_name, timeout_sec=timeout_sec
        )

    async def set_value_action(
        self,
        atspi_path: Any,
        *,
        value: Any,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Convenience wrapper: `perform_action(..., action="set_value")`."""
        return await self.perform_action(
            atspi_path, action="set_value", value=value, timeout_sec=timeout_sec
        )

