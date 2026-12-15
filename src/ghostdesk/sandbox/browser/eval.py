"""Gated ``browser_eval`` support for the browser adapter.

Authoritative home of the untrusted-text sanitizers
(`sanitize_untrusted_text` / `wrap_untrusted_page_block`), the pure
`browser_eval` result-shaping helpers, and `BrowserEvalMixin`, which
carries the `browser_eval` methods formerly defined on `BrowserAdapter`.
Mixin methods reach adapter state (CDP sessions, launcher, isolated-world
cache) through `self` at runtime; this module intentionally does not
import `adapter` (no import cycle — `adapter` imports and re-exports
everything defined here).
"""

from __future__ import annotations

import inspect
import json
import logging
import re
import time
from typing import Any

logger = logging.getLogger(__name__)

# Invisible Unicode bidi / zero-width prompt-injection obfuscation characters
INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")


def _escape_untrusted_boundary_markers(text: str) -> str:
    """Escape forged PAGE/SCREEN boundary markers (idempotent).

    Whitespace-preserving so newline-sensitive producers (`<pre>` raw text)
    keep their layout while a page can never forge the isolation boundaries
    (`[UNTRUSTED_PAGE_CONTENT]` sandbox-side, `[BEGIN_UNTRUSTED_SCREEN_CONTENT]`
    host-side) that outer observe output is wrapped in. Already-escaped
    `*_ESCAPED` forms contain none of the literal markers, so re-running this
    is a no-op (no double-escape).
    """
    if not text:
        return text
    return (
        text.replace("[/UNTRUSTED_PAGE_CONTENT]", "[/UNTRUSTED_ESCAPED]")
        .replace("[UNTRUSTED_PAGE_CONTENT]", "[UNTRUSTED_ESCAPED]")
        .replace("[/UNTRUSTED_SCREEN_CONTENT]", "[/UNTRUSTED_SCREEN_ESCAPED]")
        .replace("[BEGIN_UNTRUSTED_SCREEN_CONTENT]", "[BEGIN_UNTRUSTED_SCREEN_ESCAPED]")
        .replace("[END_UNTRUSTED_SCREEN_CONTENT]", "[END_UNTRUSTED_SCREEN_ESCAPED]")
        .replace("[UNTRUSTED_SCREEN_CONTENT]", "[UNTRUSTED_SCREEN_ESCAPED]")
    )


def sanitize_untrusted_text(text: str | None, max_len: int = 160) -> str:
    """Strip zero-width/bidi control characters and collapse whitespace from untrusted DOM text."""
    if not text:
        return ""
    cleaned = INVISIBLE_CHARS_RE.sub("", str(text))
    cleaned = _escape_untrusted_boundary_markers(cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_len]


def wrap_untrusted_page_block(body: str) -> str:
    """Wrap untrusted content inside structural prompt-injection isolation markers.

    Central boundary exit: any forged `[UNTRUSTED_PAGE_CONTENT]` /
    `[/UNTRUSTED_PAGE_CONTENT]` markers inside `body` are escaped first
    (same literal replacement as `_escape_untrusted_boundary_markers`,
    idempotent for already-escaped `[UNTRUSTED_ESCAPED]` content; forged
    SCREEN markers are escaped by the same helper), so the only real
    boundary markers in the result are the ones added here —
    regardless of whether the body came from the browser adapter, the
    daemon's native AT-SPI/OCR text paths, or the host passthrough.
    """
    return f"[UNTRUSTED_PAGE_CONTENT]\n{_escape_untrusted_boundary_markers(body)}\n[/UNTRUSTED_PAGE_CONTENT]"


# -- Phase 3 low-risk track: gated `browser_eval` (isolated world, zero Runtime.enable) -----
BROWSER_EVAL_DEFAULT_TIMEOUT_S = 10.0
BROWSER_EVAL_MAX_TIMEOUT_S = 30.0
BROWSER_EVAL_MAX_RESULT_CHARS = 12 * 1024
# Fixed isolated-world name (reused per frame): a fresh uuid world per eval
# leaks Blink isolated worlds. Reuse means JS globals set by one eval are
# visible to the next in the same frame — normal isolated-world semantics,
# accepted here (the world is still isolated from the page main world).
BROWSER_EVAL_WORLD_NAME = "ghostdesk-eval"


def normalize_browser_eval_timeout(value: Any) -> float:
    """Clamp an eval timeout to `(0, BROWSER_EVAL_MAX_TIMEOUT_S]` (pure)."""
    try:
        timeout = float(value) if value is not None else BROWSER_EVAL_DEFAULT_TIMEOUT_S
    except (TypeError, ValueError):
        timeout = BROWSER_EVAL_DEFAULT_TIMEOUT_S
    if timeout <= 0:
        timeout = BROWSER_EVAL_DEFAULT_TIMEOUT_S
    return min(timeout, BROWSER_EVAL_MAX_TIMEOUT_S)


def serialize_browser_eval_value(remote_result: dict[str, Any]) -> str:
    """Serialize a `Runtime.evaluate` remote object (`returnByValue`) to text (pure)."""
    if not isinstance(remote_result, dict):
        return ""
    if "value" in remote_result:
        val = remote_result.get("value")
        if isinstance(val, str):
            return val
        try:
            return json.dumps(val, ensure_ascii=False)
        except (TypeError, ValueError):
            return str(val)
    description = remote_result.get("description")
    if description:
        return str(description)
    rtype = str(remote_result.get("type") or "")
    return rtype or ""


def sanitize_browser_eval_value(value: Any) -> Any:
    """Recursively sanitize string leaves/keys of a non-string eval value (pure).

    Mirrors the host-side second-pass `_sanitize_untrusted_value`: every
    string leaf (and dict key) goes through the shared
    `sanitize_untrusted_text` (invisible/bidi stripping, forged PAGE/SCREEN
    boundary-marker escaping, whitespace collapse), while structured
    numbers/bools/``None`` are preserved verbatim. Tuples become lists
    (JSON-shaped), matching the host mirror, so a host second pass over the
    adapter output is an identity transform.
    """
    if isinstance(value, str):
        return sanitize_untrusted_text(value, BROWSER_EVAL_MAX_RESULT_CHARS)
    if isinstance(value, dict):
        return {
            sanitize_untrusted_text(str(key), BROWSER_EVAL_MAX_RESULT_CHARS): sanitize_browser_eval_value(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [sanitize_browser_eval_value(item) for item in value]
    if value is None or isinstance(value, bool) or isinstance(value, (int, float)):
        return value
    return sanitize_untrusted_text(str(value), BROWSER_EVAL_MAX_RESULT_CHARS)


def format_browser_eval_result(
    serialized: str,
    *,
    max_chars: int = BROWSER_EVAL_MAX_RESULT_CHARS,
) -> dict[str, Any]:
    """Sanitize + 12KB-cap an eval result for untrusted return (pure).

    Goes through the shared `sanitize_untrusted_text` (invisible-char stripping /
    marker escaping / whitespace collapse) exactly like DOM/AX text, then the
    daemon/host wraps it with `wrap_untrusted_page_block`
    (`[UNTRUSTED_PAGE_CONTENT] ... [/UNTRUSTED_PAGE_CONTENT]`, the sandbox-side
    isolation marker actually used by this codebase).
    """
    raw = str(serialized or "")
    cleaned = sanitize_untrusted_text(raw, int(max_chars))
    return {
        "text": cleaned,
        "truncated": len(raw) > int(max_chars),
        "original_chars": len(raw),
        "returned_chars": len(cleaned),
    }


class BrowserEvalMixin:
    """`browser_eval` methods mixed into `BrowserAdapter` (state via `self`)."""

    # -- browser_eval isolated-world cache (R17 items 1-2) -------------------

    def _eval_world_cache(self) -> dict[tuple[str, str], int]:
        """Lazily-created `(session_id, frame_id) -> executionContextId` cache."""
        cache = getattr(self, "_eval_isolated_worlds", None)
        if cache is None:
            cache = {}
            self._eval_isolated_worlds = cache
        return cache

    def _clear_eval_worlds(
        self,
        session_id: str | None = None,
        frame_id: str | None = None,
    ) -> None:
        """Drop cached isolated worlds (all, or one session/frame) after navigation."""
        cache = self._eval_world_cache()
        if session_id is None and frame_id is None:
            cache.clear()
            return
        for key in list(cache.keys()):
            if session_id is not None and key[0] != str(session_id):
                continue
            if frame_id is not None and key[1] != str(frame_id):
                continue
            cache.pop(key, None)

    # -- Phase 3 low-risk track: `browser_eval` (no JS content screening) -----
    # There is no allow_js_eval switch or content review at any layer: the
    # agent has full browser control once the env/desktop locks pass. This
    # method itself never sends `Runtime.enable` (enforced by the
    # PipeCDPClient guard) and defaults to an isolated world so page main-world
    # detection/behavior is not disturbed.

    @staticmethod
    def _callable_accepts_kw(func: Any, name: str) -> bool:
        """True when `func` accepts keyword `name` (or `**kwargs`); legacy fakes tolerated."""
        try:
            params = inspect.signature(func).parameters
        except (TypeError, ValueError):
            return True
        if name in params:
            return True
        return any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())

    @staticmethod
    def _eval_context_is_stale(error: Any) -> bool:
        """True only for *protocol-layer* execution-context loss (R23 item 2).

        Accepted shapes (the discrimination is by source shape, not by text
        alone, so a user script that throws `Error("execution context
        destroyed")` can never be mistaken for a dead context):

        - a protocol error dict (`result["error"]` / CDP `{code, message}`),
          optionally nested under an `"error"` key;
        - a transport `Exception` raised by the CDP client (e.g.
          `RuntimeError("CDP error (-32000): Cannot find context ...")`
          from `PipeCDPClient`), including exceptions carrying
          `code`/`message` attributes;
        - the stringified transport form `"CDP error (<code>): <message>"`.

        Plain arbitrary strings (e.g. JS exception text) return False.
        `exceptionDetails` are never passed here: a JS exception means the
        script already ran (with side effects) and must not be replayed.
        """
        message = ""
        if isinstance(error, dict):
            err: Any = error.get("error") if "error" in error else error
            if isinstance(err, dict):
                if "message" not in err and "code" not in err and "error" not in err:
                    return False
                nested = err.get("error")
                message = str(err.get("message") or nested or "")
            elif isinstance(err, str):
                return BrowserEvalMixin._eval_context_is_stale(err)
            else:
                return False
        elif isinstance(error, Exception):
            code_attr = getattr(error, "code", None)
            msg_attr = getattr(error, "message", None)
            if msg_attr:
                message = str(msg_attr)
            elif code_attr is not None and not str(error):
                message = str(code_attr)
            else:
                message = str(error)
        elif isinstance(error, str):
            # Only the PipeCDPClient transport stringification is protocol
            # shaped; bare user/JS text is not.
            if not error.startswith("CDP error ("):
                return False
            message = error
        else:
            return False
        low = message.lower()
        return any(
            marker in low
            for marker in (
                "cannot find context",
                "execution context",
                "context destroyed",
                "context was destroyed",
                "invalid context",
                "no execution context",
            )
        )

    async def _terminate_eval_execution(self, cdp: Any, session_id: str) -> bool:
        """Best-effort `Runtime.terminateExecution` after an eval timeout (R17 item 1).

        A runaway script (`while(true){}`) locks the page's renderer until
        execution is terminated; the Python-side timeout alone leaves the
        tab wedged. Failures are swallowed (logged as a warning) so the
        structured `eval_timeout` result is always returned.
        """
        try:
            terminate = getattr(cdp, "terminate_execution", None)
            if callable(terminate):
                if self._callable_accepts_kw(terminate, "timeout"):
                    await terminate(session_id, timeout=5.0)
                else:
                    await terminate(session_id)
            else:
                await cdp.send(
                    "Runtime.terminateExecution", {}, session_id=session_id, timeout=5.0
                )
            return True
        except Exception as exc:
            logger.warning(
                "Runtime.terminateExecution failed on session %s: %s", session_id, exc
            )
            return False

    async def browser_eval(
        self,
        expression: str,
        *,
        world: str = "isolated",
        timeout_s: float = BROWSER_EVAL_DEFAULT_TIMEOUT_S,
    ) -> dict[str, Any]:
        """Evaluate JS in an isolated world (default) or, explicitly, the main world.

        No JS content screening or allow_js_eval gatekeeping happens at any
        layer (host or daemon); execution is bounded only by the timeout
        clamp, isolated-world/main-world selection, and the result cap/sanitiser
        in this method. Here: resolve the active page session,
        optionally `Page.createIsolatedWorld` on the main frame, then
        `Runtime.evaluate(returnByValue=True, awaitPromise=True)`. JS exceptions
        (`exceptionDetails`) and transport errors return structured dicts instead
        of raising, so the daemon never crashes on page script errors.
        """
        expr = str(expression or "")
        world_norm = str(world or "isolated").strip().lower()
        if world_norm not in ("isolated", "main"):
            return {
                "ok": False,
                "error": f"browser_eval world must be 'isolated' or 'main', got {world_norm!r}",
                "error_code": "invalid_world",
                "world": world_norm,
            }
        if not expr.strip():
            return {
                "ok": False,
                "error": "browser_eval expression is required",
                "error_code": "empty_expression",
                "world": world_norm,
            }
        timeout_eff = normalize_browser_eval_timeout(timeout_s)
        cdp = getattr(self.launcher, "cdp", None) if hasattr(self, "launcher") else None
        if cdp is None or self.mode == "zero_cdp" or not getattr(cdp, "is_connected", True):
            return {
                "ok": False,
                "error": "CDP not connected (zero_cdp mode or browser stopped); browser_eval requires stealth_cdp",
                "error_code": "browser_unavailable",
                "world": world_norm,
                "timeout_s": timeout_eff,
            }
        try:
            tid, sid, _tinfo = await self._resolve_page_session(cdp)
        except Exception as exc:
            return {
                "ok": False,
                "error_code": "session_unavailable",
                "error": f"Could not resolve page session for browser_eval: {exc}",
                "world": world_norm,
                "timeout_s": timeout_eff,
            }
        if not sid:
            return {
                "ok": False,
                "error_code": "session_unavailable",
                "error": "Could not resolve page session for browser_eval",
                "world": world_norm,
                "timeout_s": timeout_eff,
            }

        frame_id: str | None = None
        context_id: int | None = None
        world_name: str | None = None
        context_from_cache = False
        eval_cache_key: tuple[str, str] | None = None

        async def _create_fresh_isolated_world() -> tuple[int | None, dict[str, Any] | None]:
            """Create the isolated world once; returns `(context_id, error_dict)`."""
            assert frame_id is not None
            try:
                # High-level CDP primitive (the only sanctioned isolated-world
                # entry); fall back to a bare send only for clients/test
                # doubles that predate the primitive.
                create_world = getattr(cdp, "create_isolated_world", None)
                if callable(create_world):
                    iso = await cdp.create_isolated_world(
                        sid, frame_id, BROWSER_EVAL_WORLD_NAME, timeout=timeout_eff
                    )
                else:
                    iso = await cdp.send(
                        "Page.createIsolatedWorld",
                        {"frameId": frame_id, "worldName": BROWSER_EVAL_WORLD_NAME},
                        session_id=sid,
                        timeout=timeout_eff,
                    )
            except Exception as exc:
                return (None, {
                    "ok": False,
                    "error_code": "isolated_world_failed",
                    "error": f"Page.createIsolatedWorld failed: {exc}",
                    "world": world_norm,
                    "frame_id": frame_id,
                    "timeout_s": timeout_eff,
                })
            raw_ctx = iso.get("executionContextId") if isinstance(iso, dict) else None
            try:
                fresh_id = int(raw_ctx) if raw_ctx is not None else None
            except (TypeError, ValueError):
                fresh_id = None
            if fresh_id is None:
                return (None, {
                    "ok": False,
                    "error_code": "execution_context_unavailable",
                    "error": "Page.createIsolatedWorld returned no executionContextId",
                    "world": world_norm,
                    "frame_id": frame_id,
                    "world_name": BROWSER_EVAL_WORLD_NAME,
                    "timeout_s": timeout_eff,
                })
            return (fresh_id, None)

        if world_norm == "isolated":
            try:
                frame_tree_res = await cdp.get_frame_tree(sid)
            except TypeError:
                frame_tree_res = await cdp.send("Page.getFrameTree", {}, session_id=sid, timeout=timeout_eff)
            except Exception as exc:
                return {
                    "ok": False,
                    "error_code": "frame_tree_failed",
                    "error": f"Page.getFrameTree failed: {exc}",
                    "world": world_norm,
                    "timeout_s": timeout_eff,
                }
            frame_node: dict[str, Any] = {}
            if isinstance(frame_tree_res, dict):
                tree = frame_tree_res.get("frameTree") or frame_tree_res
                if isinstance(tree, dict):
                    frame_node = tree.get("frame") if isinstance(tree.get("frame"), dict) else tree
            frame_id = str((frame_node or {}).get("id") or tid or "")
            if not frame_id:
                return {
                    "ok": False,
                    "error_code": "main_frame_unavailable",
                    "error": "Could not determine main frameId for isolated world",
                    "world": world_norm,
                    "timeout_s": timeout_eff,
                }
            world_name = BROWSER_EVAL_WORLD_NAME
            eval_cache_key = (str(sid), str(frame_id))
            # Session liveness: a resolved session absent from the client's
            # session registry has detached — its cached contexts are dead.
            _session_registry = getattr(cdp, "session_to_target", None)
            if (
                isinstance(_session_registry, dict)
                and _session_registry
                and str(sid) not in _session_registry
            ):
                self._clear_eval_worlds(session_id=str(sid))
            # R17 item 2: create once per (session, frame), reuse the cached
            # executionContextId afterwards (the fixed world name is only
            # the first-creation name; repeated createIsolatedWorld calls
            # leak Blink worlds even under a fixed name).
            context_id = self._eval_world_cache().get(eval_cache_key)
            context_from_cache = context_id is not None
            if context_id is None:
                context_id, _world_error = await _create_fresh_isolated_world()
                if _world_error is not None:
                    return _world_error
                assert context_id is not None and eval_cache_key is not None
                self._eval_world_cache()[eval_cache_key] = context_id

        # R17 item 1: the CDP `timeout` field (ms) bounds the script inside
        # Chrome *and* the Python pipe wait is capped at the same budget;
        # on Python timeout the execution is terminated on this session so
        # a `while(true){}` cannot lock the tab forever.
        timeout_ms = int(round(timeout_eff * 1000))
        result: dict[str, Any] = {}
        for _attempt in range(2):
            eval_params: dict[str, Any] = {
                "expression": expr,
                "returnByValue": True,
                "awaitPromise": True,
                "timeout": timeout_ms,
            }
            if context_id is not None:
                eval_params["contextId"] = context_id
            _eval_started = time.monotonic()
            try:
                # High-level CDP primitive (`returnByValue`/`awaitPromise` +
                # CDP-side `timeout`); bare-send fallback only for
                # clients/test doubles without the primitive.
                evaluate = getattr(cdp, "evaluate", None)
                if callable(evaluate):
                    _eval_kwargs: dict[str, Any] = {
                        "context_id": context_id,
                        "timeout": timeout_eff,
                    }
                    if self._callable_accepts_kw(evaluate, "timeout_ms"):
                        _eval_kwargs["timeout_ms"] = timeout_ms
                    result = await cdp.evaluate(sid, expr, **_eval_kwargs)
                else:
                    result = await cdp.send(
                        "Runtime.evaluate",
                        eval_params,
                        session_id=sid,
                        timeout=timeout_eff,
                    )
            except TimeoutError as exc:
                _elapsed_s = round(time.monotonic() - _eval_started, 3)
                _terminated = await self._terminate_eval_execution(cdp, sid)
                return {
                    "ok": False,
                    "error_code": "eval_timeout",
                    "error": f"Runtime.evaluate timed out after {timeout_eff:g}s: {exc}",
                    "world": world_norm,
                    "frame_id": frame_id,
                    "world_name": world_name,
                    "execution_context_id": context_id,
                    "timeout_s": timeout_eff,
                    "elapsed_s": _elapsed_s,
                    "duration_s": _elapsed_s,
                    "terminated": _terminated,
                }
            except Exception as exc:
                if (
                    world_norm == "isolated"
                    and context_from_cache
                    and _attempt == 0
                    and eval_cache_key is not None
                    and self._eval_context_is_stale(exc)
                ):
                    # Navigation destroyed the cached context between evals:
                    # drop it, recreate the world once, and retry (the stale
                    # context error means the expression never ran).
                    self._clear_eval_worlds(
                        session_id=eval_cache_key[0], frame_id=eval_cache_key[1]
                    )
                    context_from_cache = False
                    context_id, _world_error = await _create_fresh_isolated_world()
                    if _world_error is not None:
                        return _world_error
                    assert context_id is not None
                    self._eval_world_cache()[eval_cache_key] = context_id
                    continue
                return {
                    "ok": False,
                    "error_code": "eval_failed",
                    "error": f"Runtime.evaluate failed: {exc}",
                    "world": world_norm,
                    "frame_id": frame_id,
                    "world_name": world_name,
                    "execution_context_id": context_id,
                    "timeout_s": timeout_eff,
                }
            if not isinstance(result, dict):
                result = {}
            # R23 item 2: retry ONLY on protocol-layer context loss, i.e. a
            # returned `result["error"]` ({code, message}) indicating the
            # cached context no longer exists (the expression never ran).
            # `exceptionDetails` are JS exceptions: the script already ran
            # and may have had side effects, so they are NEVER replayed here
            # (they fall through to the structured `js_exception` return
            # below) — even when the thrown text contains context markers.
            _proto_error = result.get("error")
            if isinstance(_proto_error, (dict, str)) and _proto_error:
                if (
                    world_norm == "isolated"
                    and context_from_cache
                    and _attempt == 0
                    and eval_cache_key is not None
                    and self._eval_context_is_stale(_proto_error)
                ):
                    self._clear_eval_worlds(
                        session_id=eval_cache_key[0], frame_id=eval_cache_key[1]
                    )
                    context_from_cache = False
                    context_id, _world_error = await _create_fresh_isolated_world()
                    if _world_error is not None:
                        return _world_error
                    assert context_id is not None
                    self._eval_world_cache()[eval_cache_key] = context_id
                    continue
                if isinstance(_proto_error, dict):
                    _perr_text = str(
                        _proto_error.get("message") or _proto_error.get("error") or _proto_error
                    )
                else:
                    _perr_text = str(_proto_error)
                return {
                    "ok": False,
                    "error_code": "eval_failed",
                    "error": f"Runtime.evaluate failed: {_perr_text}",
                    "world": world_norm,
                    "frame_id": frame_id,
                    "world_name": world_name,
                    "execution_context_id": context_id,
                    "timeout_s": timeout_eff,
                }
            break

        exception_details = result.get("exceptionDetails")
        if isinstance(exception_details, dict) and exception_details:
            exc_text = str(exception_details.get("text") or "")
            exc_obj = exception_details.get("exception") if isinstance(exception_details.get("exception"), dict) else {}
            desc = str(exc_obj.get("description") or exc_obj.get("value") or exc_text or "JS exception")
            clean_desc = sanitize_untrusted_text(desc, 2000)
            return {
                "ok": False,
                "error_code": "js_exception",
                "error": f"JS exception: {clean_desc}",
                "world": world_norm,
                "frame_id": frame_id,
                "execution_context_id": context_id,
                "timeout_s": timeout_eff,
                "exception_details": {
                    "text": sanitize_untrusted_text(exc_text, 500),
                    "description": clean_desc,
                    "exception_type": str(exc_obj.get("type") or ""),
                    "subtype": str(exc_obj.get("subtype") or ""),
                },
            }

        remote = result.get("result") if isinstance(result.get("result"), dict) else {}
        serialized = serialize_browser_eval_value(remote)
        formatted = format_browser_eval_result(serialized)
        cleaned = str(formatted["text"])
        raw_value = remote.get("value") if isinstance(remote, dict) else None
        if isinstance(raw_value, str) or formatted["truncated"]:
            value_out: Any = cleaned
        else:
            # Non-string (dict/list/number/bool) values keep their structure,
            # but every string leaf/key is recursively sanitized first (same
            # calibre as the host second pass); the 12KB cap is re-checked on
            # the *cleaned* serialization before the structure is returned.
            cleaned_value = sanitize_browser_eval_value(raw_value)
            try:
                cleaned_serialized = json.dumps(cleaned_value, ensure_ascii=False)
            except (TypeError, ValueError):
                cleaned_serialized = str(cleaned_value)
            if len(cleaned_serialized) > BROWSER_EVAL_MAX_RESULT_CHARS:
                value_out = cleaned
            else:
                value_out = cleaned_value
        wrapped = wrap_untrusted_page_block(cleaned)
        return {
            "ok": True,
            "world": world_norm,
            "frame_id": frame_id,
            "world_name": world_name,
            "execution_context_id": context_id,
            "timeout_s": timeout_eff,
            "result_type": str(remote.get("type") or "") if isinstance(remote, dict) else "",
            "value": value_out,
            "result_text": wrapped,
            "truncated": bool(formatted["truncated"]),
            "original_result_chars": int(formatted["original_chars"]),
            "result_chars": int(formatted["returned_chars"]),
        }
