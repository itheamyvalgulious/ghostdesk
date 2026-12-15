"""Scroll state capture, container hit-testing, viewport resolution, and scroll_to execution."""

from __future__ import annotations

import inspect
import logging
from typing import Any

from fastapi import HTTPException

from ghostdesk.models import ElementSource, UIElement
from ghostdesk.sandbox.daemon_helpers import (
    css_viewport_point_to_physical,
    parse_layout_metrics_scroll,
    resolve_observe_channel,
    resolve_scroll_args,
    scroll_target_y,
)

logger = logging.getLogger(__name__)


class ScrollEngine:
    """Encapsulates browser/native scroll state probing, container detection, and scroll actions."""

    def __init__(self, daemon: Any) -> None:
        self.daemon = daemon

    @staticmethod
    def window_rect(win: dict[str, Any] | None) -> dict[str, Any]:
        if not win:
            return {}
        rect = win.get("content_rect_screen") or win.get("rect") or {}
        return rect if isinstance(rect, dict) else {}

    async def resolve_scroll_viewport_dim(
        self, axis: str, *, unit: str, explicit: Any = None
    ) -> float | None:
        """Resolve visible page height (`axis='y'`) or width (`axis='x'`) for viewport-unit scroll."""
        if explicit is not None:
            try:
                value = float(explicit)
                if value > 0:
                    return value
            except (TypeError, ValueError):
                pass
        if str(unit or "").strip().lower() not in ("viewport", "page", "pages", "screen"):
            return None
        is_width = axis == "x"
        dim_key = "width" if is_width else "height"
        cdp_idx = 0 if is_width else 1
        fallback_px = float(
            (getattr(self.daemon.coords, "screen_w", 0) or 1920)
            if is_width
            else (getattr(self.daemon.coords, "screen_h", 0) or 1080)
        )

        awin: dict[str, Any] | None = None
        try:
            awin = await self.daemon.sway.get_active_window()
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("viewport_%s via active window failed: %s", dim_key, exc)

        if awin and not self.daemon._is_chrome_window(awin):
            adim = float(self.window_rect(awin).get(dim_key) or 0)
            return adim if adim > 0 else fallback_px

        try:
            size = await self.daemon.browser.viewport_css_size()
            if size and float(size[cdp_idx]) > 0:
                return float(size[cdp_idx])
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("viewport_%s via CDP failed: %s", dim_key, exc)

        if awin:
            adim = float(self.window_rect(awin).get(dim_key) or 0)
            if adim > 0:
                return adim

        try:
            win = await self.daemon.sway.find_chrome_window(self.daemon.browser.launcher.pid)
            wdim = float(self.window_rect(win).get(dim_key) or 0)
            if wdim > 0:
                return wdim
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("viewport_%s via sway window failed: %s", dim_key, exc)

        return fallback_px

    @staticmethod
    def extract_scroll_fields(state: dict[str, Any], src: Any) -> None:
        """Fill still-missing scroll fields from one dict (top-level or coverage)."""
        if not isinstance(src, dict):
            return

        def _set(key: str, value: Any) -> None:
            if state.get(key) is None and value is not None:
                try:
                    state[key] = float(value)
                except (TypeError, ValueError):
                    pass

        _set("scroll_y", src.get("scroll_y"))
        _set("doc_height", src.get("doc_height") if src.get("doc_height") is not None else src.get("scroll_height"))
        _set("viewport_h", src.get("viewport_h"))
        cov = src.get("coverage") if isinstance(src.get("coverage"), dict) else None
        if cov:
            _set("scroll_y", cov.get("scroll_y"))
            _set("doc_height", cov.get("doc_height") if cov.get("doc_height") is not None else cov.get("scroll_height"))
            _set("viewport_h", cov.get("viewport_h"))
        vp_css = src.get("viewport_css")
        if state.get("viewport_w") is None and isinstance(vp_css, (list, tuple)) and len(vp_css) >= 2:
            _set("viewport_w", vp_css[0])
            _set("viewport_h", vp_css[1])

    async def fetch_live_scroll_metrics(self) -> dict[str, Any]:
        """Live `Page.getLayoutMetrics` geometry via adapter/CDP without DOMSnapshot scan."""
        parsed: dict[str, Any] = {"scroll_y": None, "doc_height": None, "viewport_h": None}
        browser = getattr(self.daemon, "browser", None)
        if browser is None:
            return parsed
        cdp = getattr(getattr(browser, "launcher", None), "cdp", None) or getattr(browser, "cdp", None)
        sid: Any = None
        if cdp is not None:
            for name in ("_resolve_page_session", "_ensure_active_page_session"):
                fn = getattr(browser, name, None)
                if callable(fn):
                    try:
                        res = await fn(cdp)
                        if isinstance(res, (list, tuple)) and len(res) >= 2:
                            sid = res[1]
                        break
                    except Exception:
                        continue

        def _merge_parsed(metrics_dict: Any) -> bool:
            got = parse_layout_metrics_scroll(metrics_dict)
            for k, v in got.items():
                if parsed.get(k) is None and v is not None:
                    parsed[k] = v
            return parsed.get("scroll_y") is not None

        geo_fn = getattr(browser, "_page_geometry", None)
        if callable(geo_fn) and cdp is not None and sid is not None:
            try:
                if _merge_parsed(await geo_fn(cdp, sid)):
                    return parsed
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("live scroll geometry via _page_geometry failed: %s", exc)

        metrics_fn = getattr(cdp, "get_layout_metrics", None) if cdp is not None else None
        if callable(metrics_fn):
            try:
                try:
                    metrics = await metrics_fn(sid)
                except TypeError:
                    metrics = await metrics_fn()
                if _merge_parsed(metrics):
                    return parsed
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("live scroll geometry via CDP failed: %s", exc)

        direct_fn = getattr(browser, "get_layout_metrics", None)
        if callable(direct_fn):
            try:
                try:
                    metrics = await direct_fn(sid)
                except TypeError:
                    metrics = await direct_fn()
                _merge_parsed(metrics)
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("live scroll geometry via browser failed: %s", exc)

        if parsed.get("viewport_h") is None:
            try:
                size = await browser.viewport_css_size()
                if size and float(size[1]) > 0:
                    parsed["viewport_h"] = float(size[1])
                    if parsed.get("viewport_w") is None and float(size[0]) > 0:
                        parsed["viewport_w"] = float(size[0])
            except Exception:
                pass
        return parsed

    @staticmethod
    def container_backend_id(container: Any) -> Any:
        if not isinstance(container, dict):
            return None
        for key in ("backendNodeId", "backend_node_id", "id"):
            if container.get(key) is not None:
                return container.get(key)
        return None

    @classmethod
    def resolve_container_scroll_metrics(
        cls, container: dict[str, Any], containers: Any
    ) -> dict[str, Any] | None:
        if not isinstance(container, dict):
            return None
        bid = cls.container_backend_id(container)

        def _f(src: dict[str, Any], key: str) -> float | None:
            value = src.get(key)
            if value is None:
                return None
            try:
                return float(value)
            except (TypeError, ValueError):
                return None

        if isinstance(containers, list):
            match: dict[str, Any] | None = None
            if bid is not None:
                for cand in containers:
                    if isinstance(cand, dict) and cls.container_backend_id(cand) == bid:
                        match = cand
                        break
            if match is None:
                return None
            src: dict[str, Any] = {**container, **match}
            if _f(match, "scroll_y") is None:
                src.pop("scroll_y", None)
        else:
            src = container

        scroll_y = _f(src, "scroll_y")
        doc_h = _f(src, "scroll_height")
        if doc_h is None:
            doc_h = _f(src, "doc_height")
        vp_h = _f(src, "client_height")
        if vp_h is None:
            vp_h = _f(src, "viewport_h")
        if scroll_y is None and doc_h is None:
            return None
        return {
            "scroll_y": scroll_y,
            "doc_height": doc_h,
            "viewport_h": vp_h,
            "backend_id": bid,
        }

    def _window_chrome_identity(self, win: Any) -> bool | None:
        if not isinstance(win, dict) or not win:
            return None
        if not (win.get("app_id") or win.get("window_class") or win.get("pid") is not None):
            return None
        try:
            return bool(self.daemon._is_chrome_window(win))
        except Exception:  # pragma: no cover - defensive
            return None

    def snapshot_channel_is_chrome(self, snap: Any) -> bool | None:
        if snap is None:
            return None
        aw = getattr(snap, "active_window", None)
        ident = self._window_chrome_identity(aw if isinstance(aw, dict) else None)
        if ident is not None:
            return ident
        bstate = getattr(snap, "browser_state", None)
        if isinstance(bstate, dict) and (
            bstate.get("url")
            or bstate.get("tab_id")
            or bstate.get("scroll_containers")
            or bstate.get("viewport_css")
            or bstate.get("adapter_snapshot_id")
        ):
            return True
        snap_meta = getattr(snap, "meta", None)
        if isinstance(snap_meta, dict) and snap_meta.get("adapter_snapshot_id"):
            return True
        mode_used = str(getattr(snap, "mode_used", "") or "").lower()
        if "browser" in mode_used:
            return True
        if any(k in mode_used for k in ("native", "atspi", "desktop", "ocr", "visual")):
            return False
        srcs = {
            str(getattr(el, "source", "") or "")
            for el in (getattr(snap, "elements", None) or [])
            if el is not None
        }
        if any(s == ElementSource.CDP_AX.value for s in srcs):
            return True
        native_srcs = {
            ElementSource.ATSPI.value,
            ElementSource.OCR.value,
            ElementSource.VISION.value,
            "dialog",
        }
        if srcs and srcs <= native_srcs:
            return False
        if isinstance(snap_meta, dict) and isinstance(snap_meta.get("sources"), dict):
            mkeys = {str(k) for k in snap_meta.get("sources") or {}}
            if ElementSource.CDP_AX.value in mkeys:
                return True
            if mkeys and mkeys <= native_srcs:
                return False
        return None

    async def _current_channel_is_chrome(
        self, *, window_id: Any = None, snapshot_is_chrome: bool | None = None
    ) -> bool | None:
        sway = getattr(self.daemon, "sway", None)
        list_fn = getattr(sway, "list_windows", None) if sway is not None else None
        windows: Any = None
        if callable(list_fn):
            try:
                windows = await list_fn()
            except Exception:  # pragma: no cover - defensive
                windows = None
        if isinstance(windows, list) and windows:
            if window_id is not None:
                for win in windows:
                    if isinstance(win, dict) and (win.get("id") == window_id or str(win.get("id")) == str(window_id)):
                        ident = self._window_chrome_identity(win)
                        return ident if ident is not None else snapshot_is_chrome
                return snapshot_is_chrome
            win = self.daemon._resolve_target_window(list(windows), None)
            return self._window_chrome_identity(win)
        if isinstance(windows, list):
            return snapshot_is_chrome
        browser = getattr(self.daemon, "browser", None)
        if browser is not None and getattr(browser, "is_running", None) is True:
            return True
        return None

    async def _snapshot_scroll_fallback_mismatched(
        self, snap: Any, *, window_id: Any = None
    ) -> bool:
        snap_chrome = self.snapshot_channel_is_chrome(snap)
        if snap_chrome is None:
            return False
        current = await self._current_channel_is_chrome(
            window_id=window_id, snapshot_is_chrome=snap_chrome
        )
        if current is None:
            return False
        return bool(snap_chrome != current)

    async def _fetch_browser_state_for_scroll(self, *, fresh: bool = False) -> dict[str, Any]:
        browser = getattr(self.daemon, "browser", None)
        fn = getattr(browser, "get_browser_state", None)
        if fn is None:
            return {}
        if not fresh:
            return await fn()
        try:
            params = inspect.signature(fn).parameters
        except (TypeError, ValueError):
            params = {}
        accepts_fresh = (
            "fresh" in params
            or "refresh" in params
            or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        )
        if not accepts_fresh:
            return await fn()
        try:
            if "fresh" in params or "refresh" not in params:
                return await fn(fresh=True)
            return await fn(refresh=True)
        except TypeError:
            return await fn()

    async def capture_scroll_state(
        self, container: dict[str, Any] | None = None, *, window_id: Any = None, fresh: bool = False
    ) -> dict[str, Any]:
        state: dict[str, Any] = {"scroll_y": None, "doc_height": None, "viewport_h": None, "viewport_w": None}
        bstate: dict[str, Any] = {}
        want_fresh = bool(fresh) or isinstance(container, dict)
        try:
            bstate = await self._fetch_browser_state_for_scroll(fresh=want_fresh)
        except Exception:
            bstate = {}
        self.extract_scroll_fields(state, bstate)
        if isinstance(bstate, dict) and isinstance(bstate.get("scroll_containers"), list):
            state["scroll_containers"] = bstate.get("scroll_containers")
        if state["scroll_y"] is None or state["doc_height"] is None or state["viewport_h"] is None:
            live = await self.fetch_live_scroll_metrics()
            for key in ("scroll_y", "doc_height", "viewport_h", "viewport_w"):
                if state.get(key) is None and live.get(key) is not None:
                    state[key] = live.get(key)
        snap = getattr(self.daemon, "latest_snapshot", None)
        if state["scroll_y"] is None and snap is not None:
            if not await self._snapshot_scroll_fallback_mismatched(snap, window_id=window_id):
                snap_bstate = snap.browser_state or {}
                snap_cov = (snap.meta or {}).get("coverage") or {}
                self.extract_scroll_fields(state, snap_bstate)
                self.extract_scroll_fields(state, snap_cov if isinstance(snap_cov, dict) else {})
                if state.get("scroll_containers") is None and isinstance(snap_bstate, dict):
                    state["scroll_containers"] = snap_bstate.get("scroll_containers")
        return self._finalize_scroll_state(state, container=container)

    def _finalize_scroll_state(
        self, state: dict[str, Any], *, container: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        if state.get("doc_height") is not None:
            state["scroll_height"] = state["doc_height"]
        if isinstance(container, dict):
            metrics = self.resolve_container_scroll_metrics(container, state.get("scroll_containers"))
            if metrics is not None:
                state["main_scroll_y"] = state.get("scroll_y")
                state["scroll_y"] = metrics["scroll_y"]
                state["doc_height"] = metrics["doc_height"]
                state["viewport_h"] = metrics["viewport_h"]
                if metrics["doc_height"] is not None:
                    state["scroll_height"] = metrics["doc_height"]
                else:
                    state.pop("scroll_height", None)
                state["scroll_mode"] = "container"
                state["scroll_container_id"] = metrics["backend_id"]
                state["container_id"] = metrics["backend_id"]
            else:
                state["main_scroll_y"] = state.get("scroll_y")
                state["scroll_mode"] = "container_no_metrics"
                cid = self.container_backend_id(container)
                state["scroll_container_id"] = cid
                state["container_id"] = cid
        scroll_y = state.get("scroll_y")
        doc_h = state.get("doc_height")
        vp_h = state.get("viewport_h")
        state["at_top"] = scroll_y is not None and scroll_y <= 0.5
        state["at_bottom"] = (
            scroll_y is not None and doc_h is not None and vp_h is not None and (scroll_y + vp_h) >= (doc_h - 0.5)
        )
        return state

    @staticmethod
    def container_doc_rect(container: dict[str, Any]) -> list[float] | None:
        for key in ("bbox_doc", "bbox", "rect"):
            rect = container.get(key)
            if isinstance(rect, (list, tuple)) and len(rect) == 4:
                try:
                    return [float(rect[0]), float(rect[1]), float(rect[2]), float(rect[3])]
                except (TypeError, ValueError):
                    continue
        return None

    def _hit_scroll_container(
        self, containers: list[Any], cx: float, cy: float
    ) -> dict[str, Any] | None:
        hits: list[tuple[float, int, dict[str, Any]]] = []
        for idx, container in enumerate(containers):
            if not isinstance(container, dict):
                continue
            rect = self.container_doc_rect(container)
            if rect is None:
                continue
            rx, ry, rw, rh = rect
            if rx <= cx <= rx + rw and ry <= cy <= ry + rh:
                hits.append((max(0.0, rw) * max(0.0, rh), idx, container))
        if not hits:
            return None
        hits.sort(key=lambda hit: (hit[0], hit[1]))
        return hits[0][2]

    def detect_scroll_container(
        self,
        *,
        window_id: Any = None,
        windows: list[dict[str, Any]] | None = None,
        target_win: dict[str, Any] | None = None,
        scroll_y: float | None = None,
        viewport_css: tuple[float, float] | list[float] | None = None,
        doc_point: tuple[float, float] | None = None,
    ) -> dict[str, Any] | None:
        """Innermost scrollable container containing viewport centre (or `doc_point`)."""
        snap = getattr(self.daemon, "latest_snapshot", None)
        if snap is None:
            return None
        win: dict[str, Any] | None = target_win if isinstance(target_win, dict) else None
        wid: int | None = None
        if window_id is not None:
            try:
                wid = int(window_id)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                return None
        if win is None and wid is not None:
            if windows:
                win = next((w for w in windows if isinstance(w, dict) and w.get("id") == wid), None)
            if win is None:
                aw = snap.active_window if isinstance(getattr(snap, "active_window", None), dict) else {}
                if aw.get("id") == wid and (aw.get("app_id") or aw.get("window_class") or aw.get("pid") is not None):
                    win = aw
                else:
                    return None
        if win is None and windows:
            win = self.daemon._resolve_target_window(list(windows), None)
        if win is None:
            aw = snap.active_window if isinstance(getattr(snap, "active_window", None), dict) else {}
            if aw and (aw.get("app_id") or aw.get("window_class") or aw.get("pid") is not None):
                win = aw
            else:
                return None
        if not self.daemon._is_chrome_window(win):
            return None
        bstate = snap.browser_state or {}
        containers = bstate.get("scroll_containers") or []
        if not isinstance(containers, list) or not containers:
            return None
        if doc_point is not None:
            cx, cy = float(doc_point[0]), float(doc_point[1])
        else:
            vp = viewport_css if viewport_css is not None else (bstate.get("viewport_css") or [0, 0])
            try:
                vw, vh = float(vp[0] or 0), float(vp[1] or 0)
            except (TypeError, ValueError, IndexError):
                vw = vh = 0.0
            sy = float(scroll_y if scroll_y is not None else (bstate.get("scroll_y") or 0.0))
            cx, cy = vw * 0.5, sy + vh * 0.5
        return self._hit_scroll_container(containers, cx, cy)

    async def detect_scroll_container_live(
        self,
        window_id: Any = None,
        *,
        scroll_y: float | None = None,
        viewport_css: tuple[float, float] | list[float] | None = None,
        doc_point: tuple[float, float] | None = None,
    ) -> dict[str, Any] | None:
        windows: list[dict[str, Any]] | None = None
        try:
            windows = await self.daemon.sway.list_windows()
        except Exception:  # pragma: no cover - defensive
            windows = None
        return self.detect_scroll_container(
            window_id=window_id,
            windows=windows,
            scroll_y=scroll_y,
            viewport_css=viewport_css,
            doc_point=doc_point,
        )

    async def detect_scroll_container_at_screen_point(
        self,
        px: float,
        py: float,
        *,
        window_id: Any = None,
        scroll_state: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Convert physical screen point `(px, py)` to CSS doc coords and find containing scroller."""
        win: dict[str, Any] | None = None
        try:
            win = await self.daemon.sway.get_active_window()
        except Exception:
            win = None
        wrect = self.window_rect(win or {})
        if not wrect.get("width"):
            try:
                win = await self.daemon.sway.find_chrome_window(self.daemon.browser.launcher.pid)
                wrect = self.window_rect(win or {})
            except Exception:
                pass
        wx = float(wrect.get("x", 0) or 0)
        wy = float(wrect.get("y", 0) or 0)
        left_off, top_off, dpr = self.chrome_page_offsets(scroll_state=scroll_state)
        main_y = float((scroll_state or {}).get("scroll_y") or 0.0)
        doc_x = (float(px) - wx - left_off) / dpr
        doc_y = (float(py) - wy - top_off) / dpr + main_y
        return await self.detect_scroll_container_live(window_id=window_id, doc_point=(doc_x, doc_y))

    def chrome_page_offsets(
        self,
        scroll_state: dict[str, Any] | None = None,
        container: dict[str, Any] | None = None,
    ) -> tuple[float, float, float]:
        for src in (scroll_state, container):
            if isinstance(src, dict) and any(k in src for k in ("chrome_top_offset", "chrome_left_offset", "dpr")):
                try:
                    dpr = float(src.get("dpr") or 1.0)
                except (TypeError, ValueError):
                    dpr = 1.0
                return (
                    float(src.get("chrome_left_offset") or 0.0),
                    float(src.get("chrome_top_offset") or 0.0),
                    dpr if dpr > 0 else 1.0,
                )
        cal = getattr(getattr(self.daemon, "coords", None), "last_browser_calibration", None)
        if cal is not None:
            try:
                dpr = float(getattr(cal, "dpr", 1.0) or 1.0)
            except (TypeError, ValueError):
                dpr = 1.0
            return (
                float(getattr(cal, "chrome_left_offset", 0.0) or 0.0),
                float(getattr(cal, "chrome_top_offset", 0.0) or 0.0),
                dpr if dpr > 0 else 1.0,
            )
        snap = getattr(self.daemon, "latest_snapshot", None)
        bstate = (snap.browser_state or {}) if snap is not None else {}
        if isinstance(bstate, dict) and any(k in bstate for k in ("chrome_top_offset", "chrome_left_offset", "dpr")):
            try:
                dpr = float(bstate.get("dpr") or 1.0)
            except (TypeError, ValueError):
                dpr = 1.0
            return (
                float(bstate.get("chrome_left_offset") or 0.0),
                float(bstate.get("chrome_top_offset") or 0.0),
                dpr if dpr > 0 else 1.0,
            )
        return (0.0, 0.0, 1.0)

    async def scroll_point_for_container(
        self, container: dict[str, Any] | None, *, scroll_state: dict[str, Any] | None = None
    ) -> tuple[float, float] | None:
        if not container:
            return None
        rect = self.container_doc_rect(container)
        if rect is None:
            return None
        doc_cx, doc_cy = rect[0] + rect[2] * 0.5, rect[1] + rect[3] * 0.5
        main_scroll_y = 0.0
        if scroll_state and scroll_state.get("scroll_y") is not None:
            main_scroll_y = float(scroll_state.get("scroll_y") or 0.0)
        elif getattr(self.daemon, "latest_snapshot", None) is not None:
            main_scroll_y = float((self.daemon.latest_snapshot.browser_state or {}).get("scroll_y") or 0.0)
        vx, vy = doc_cx, doc_cy - main_scroll_y
        try:
            win = await self.daemon.sway.get_active_window()
        except Exception:
            win = None
        wrect = self.window_rect(win or {})
        if wrect.get("width") and wrect.get("height"):
            if self.daemon._is_chrome_window(win):
                left_off, top_off, dpr = self.chrome_page_offsets(
                    scroll_state=scroll_state, container=container
                )
            else:
                left_off, top_off, dpr = 0.0, 0.0, 1.0
            px, py = css_viewport_point_to_physical(
                vx,
                vy,
                window_x=float(wrect.get("x", 0) or 0),
                window_y=float(wrect.get("y", 0) or 0),
                chrome_top_offset=top_off,
                chrome_left_offset=left_off,
                dpr=dpr,
            )
            sw = float(getattr(self.daemon.coords, "screen_w", 0) or 0)
            sh = float(getattr(self.daemon.coords, "screen_h", 0) or 0)
            if sw > 0:
                px = min(max(px, 0.0), sw)
            if sh > 0:
                py = min(max(py, 0.0), sh)
            return (px, py)
        try:
            win = await self.daemon.sway.find_chrome_window(self.daemon.browser.launcher.pid)
        except Exception:
            win = None
        wrect = self.window_rect(win or {})
        if wrect.get("width") and wrect.get("height"):
            left_off, top_off, dpr = self.chrome_page_offsets(scroll_state=scroll_state, container=container)
            return css_viewport_point_to_physical(
                vx,
                vy,
                window_x=float(wrect.get("x", 0) or 0),
                window_y=float(wrect.get("y", 0) or 0),
                chrome_top_offset=top_off,
                chrome_left_offset=left_off,
                dpr=dpr,
            )
        return (vx, vy)

    async def scroll_selector_channel_is_native(self, window_id: Any) -> bool:
        wid: int | None = None
        if window_id is not None:
            try:
                wid = int(window_id)
            except (TypeError, ValueError):
                wid = None
        windows: list[dict[str, Any]] = []
        active_win: dict[str, Any] | None = None
        try:
            windows = await self.daemon.sway.list_windows()
        except Exception:
            windows = []
        try:
            active_win = await self.daemon.sway.get_active_window()
        except Exception:
            active_win = None
        if active_win is None and windows:
            active_win = self.daemon._resolve_target_window(windows, None)
        target_win = self.daemon._resolve_target_window(windows, wid) if wid is not None else active_win
        browser = getattr(self.daemon, "browser", None)
        chrome_pid = getattr(getattr(browser, "launcher", None), "pid", None)
        browser_ok = bool(
            browser is not None
            and getattr(browser, "is_running", False)
            and getattr(browser, "mode", "") != "zero_cdp"
        )
        cdp_check = getattr(browser, "is_cdp_available", None) if browser is not None else None
        if browser_ok and callable(cdp_check):
            avail = cdp_check()
            if inspect.isawaitable(avail):
                avail = await avail
            browser_ok = bool(avail)
        chrome_focused = bool(active_win and self.daemon._is_chrome_window(active_win))
        has_native_dialog = bool(
            active_win is not None
            and not chrome_focused
            and active_win.get("floating")
            and any(isinstance(w, dict) and self.daemon._is_chrome_window(w) for w in windows)
        )
        channel = resolve_observe_channel(
            req_mode="markdown",
            browser_running=browser_ok,
            active_win=active_win,
            target_win=target_win,
            window_id=wid,
            chrome_pid=chrome_pid,
            chrome_focused=chrome_focused,
            has_native_dialog_over_chrome=has_native_dialog,
        )
        if channel == "native_text":
            return True
        if wid is not None and target_win is not None:
            return not self.daemon._is_chrome_window(target_win) or not browser_ok
        if channel == "browser":
            return False
        use_browser = bool(
            browser_ok
            and (
                self.daemon._is_chrome_window(target_win)
                or (wid is None and (active_win is None or self.daemon._is_chrome_window(active_win)))
            )
        )
        return not use_browser

    async def execute_scroll(
        self,
        args: dict[str, Any],
        cadence: str,
        *,
        resolve_target_fn: Any,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Execute `scroll`, detecting embedded containers for both viewport-center and `ref`/`bbox` targets."""
        bbox, xy, el = await resolve_target_fn(
            ref=args.get("ref"),
            x=args.get("x"),
            y=args.get("y"),
            coord_space=str(args.get("coord_space") or "screen"),
            snapshot_id=args.get("snapshot_id"),
            cadence=cadence,
        )
        resolved_meta = {"ref": el.ref if el else args.get("ref"), "bbox_screen": bbox}
        scroll_req = resolve_scroll_args(args)
        scroll_unit = str(scroll_req["unit"])
        scroll_vp_px = await self.resolve_scroll_viewport_dim(
            "y", unit=scroll_unit, explicit=args.get("viewport_px")
        )
        scroll_vp_w_px = await self.resolve_scroll_viewport_dim(
            "x", unit=scroll_unit, explicit=args.get("viewport_width_px")
        )
        main_before = await self.capture_scroll_state(window_id=args.get("window_id"))
        scroll_x = xy[0] if xy else None
        scroll_y_pt = xy[1] if xy else None
        container: dict[str, Any] | None = None
        container_mode = False

        if bbox is not None and xy is None:
            bx = float(bbox[0]) + float(bbox[2]) * 0.5
            by = float(bbox[1]) + float(bbox[3]) * 0.5
            container = await self.detect_scroll_container_at_screen_point(
                bx, by, window_id=args.get("window_id"), scroll_state=main_before
            )
            container_mode = isinstance(container, dict)
        elif bbox is None and scroll_x is not None and scroll_y_pt is not None:
            container = await self.detect_scroll_container_at_screen_point(
                float(scroll_x), float(scroll_y_pt), window_id=args.get("window_id"), scroll_state=main_before
            )
            container_mode = isinstance(container, dict)
        elif bbox is None and scroll_x is None:
            live_vp = None
            if main_before.get("viewport_w") and main_before.get("viewport_h"):
                live_vp = [main_before["viewport_w"], main_before["viewport_h"]]
            container = await self.detect_scroll_container_live(
                args.get("window_id"),
                scroll_y=main_before.get("scroll_y"),
                viewport_css=live_vp,
            )
            container_pt = await self.scroll_point_for_container(container, scroll_state=main_before)
            if container_pt is not None:
                scroll_x, scroll_y_pt = container_pt
                container_mode = isinstance(container, dict)
            else:
                scroll_x, scroll_y_pt = await self.daemon._viewport_center_xy()

        state_before = (
            await self.capture_scroll_state(container, window_id=args.get("window_id"))
            if container_mode
            else main_before
        )
        container_no_metrics = False
        if container_mode and state_before.get("scroll_mode") == "container_no_metrics":
            container_no_metrics = True
        elif container_mode and state_before.get("scroll_mode") != "container":
            container_mode = False
            state_before = main_before

        scroll_extra: dict[str, Any] = {}
        scroll_fn = getattr(self.daemon.input_client, "scroll", None)
        try:
            scroll_params = inspect.signature(scroll_fn).parameters  # type: ignore[arg-type]
        except (TypeError, ValueError):
            scroll_params = {}
        if "viewport_width_px" in scroll_params or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in scroll_params.values()
        ):
            scroll_extra["viewport_width_px"] = scroll_vp_w_px

        act_detail = await self.daemon.input_client.scroll(
            dx=float(scroll_req["dx"]),
            dy=float(scroll_req["dy"]),
            bbox_screen=bbox,
            x=scroll_x,
            y=scroll_y_pt,
            cadence=cadence,
            unit=scroll_unit,
            viewport_px=scroll_vp_px,
            **scroll_extra,
        )
        state_after = await self.capture_scroll_state(
            container if container_mode else None, window_id=args.get("window_id")
        )
        if isinstance(act_detail, dict):
            act_detail = {
                **act_detail,
                "unit": scroll_unit,
                "scroll_y_before": state_before.get("scroll_y"),
                "scroll_y_after": state_after.get("scroll_y"),
                "doc_height": state_after.get("doc_height") or state_before.get("doc_height"),
                "at_top": state_after.get("at_top"),
                "at_bottom": state_after.get("at_bottom"),
                "scroll_container": container,
            }
            if container_mode:
                cid = state_before.get("container_id", state_before.get("scroll_container_id"))
                if cid is None and isinstance(container, dict):
                    cid = self.container_backend_id(container)
                act_detail["scroll_mode"] = (
                    "container_no_metrics"
                    if container_no_metrics or state_after.get("scroll_mode") == "container_no_metrics"
                    else "container"
                )
                act_detail["container_id"] = cid
                act_detail["scroll_container_id"] = cid
                act_detail["main_scroll_y"] = state_before.get("main_scroll_y", main_before.get("scroll_y"))
        self.daemon._mark_snapshot_stale("scroll")
        return act_detail, resolved_meta

    async def _probe_percent_state(
        self,
        state_container: dict[str, Any] | None,
        *,
        window_id: Any,
        baseline: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Probe scroll offset for `scroll_to(percent=...)` using lightweight layout metrics when available."""
        if state_container is not None:
            return await self.capture_scroll_state(state_container, window_id=window_id, fresh=True)
        live = await self.fetch_live_scroll_metrics()
        if live.get("scroll_y") is not None:
            state: dict[str, Any] = {
                "scroll_y": live.get("scroll_y"),
                "doc_height": live.get("doc_height")
                if live.get("doc_height") is not None
                else (baseline or {}).get("doc_height"),
                "viewport_h": live.get("viewport_h")
                if live.get("viewport_h") is not None
                else (baseline or {}).get("viewport_h"),
                "viewport_w": live.get("viewport_w")
                if live.get("viewport_w") is not None
                else (baseline or {}).get("viewport_w"),
            }
            snap = getattr(self.daemon, "latest_snapshot", None)
            if isinstance(getattr(snap, "browser_state", None), dict):
                bstate = snap.browser_state
                if state["doc_height"] is None or state["viewport_h"] is None:
                    self.extract_scroll_fields(state, bstate)
                if isinstance(bstate.get("scroll_containers"), list):
                    state["scroll_containers"] = bstate.get("scroll_containers")
            if state.get("doc_height") is not None:
                return self._finalize_scroll_state(state)
        return await self.capture_scroll_state(None, window_id=window_id, fresh=True)

    async def execute_scroll_to(
        self,
        args: dict[str, Any],
        cadence: str,
        *,
        resolve_target_fn: Any,
    ) -> dict[str, Any]:
        percent = args.get("percent")
        window_id = args.get("window_id")
        if percent is not None:
            before = await self._probe_percent_state(None, window_id=window_id)
        else:
            before = await self.capture_scroll_state(window_id=window_id, fresh=False)

        detail: dict[str, Any] = {
            "scroll_y_before": before.get("scroll_y"),
            "doc_height": before.get("doc_height"),
        }
        state_container: dict[str, Any] | None = None

        if percent is not None:
            try:
                pct = max(0.0, min(1.0, float(percent)))
            except (TypeError, ValueError) as exc:
                raise HTTPException(status_code=400, detail=f"scroll_to percent must be 0.0-1.0: {exc}") from exc
            detail["percent"] = pct
            doc_h = before.get("doc_height")
            vp_px = await self.resolve_scroll_viewport_dim(
                "y", unit="viewport", explicit=args.get("viewport_px")
            )
            if vp_px is None and before.get("viewport_h"):
                vp_px = float(before.get("viewport_h"))
            live_vp = (
                [before["viewport_w"], before["viewport_h"]]
                if before.get("viewport_w") and before.get("viewport_h")
                else None
            )
            container = await self.detect_scroll_container_live(
                window_id,
                scroll_y=before.get("scroll_y"),
                viewport_css=live_vp,
            )
            wheel_pt = await self.scroll_point_for_container(container, scroll_state=before)
            if wheel_pt is None:
                wheel_pt = await self.daemon._viewport_center_xy()
            detail["scroll_container"] = container

            if isinstance(container, dict):
                c_before = await self.capture_scroll_state(container, window_id=window_id)
                if c_before.get("scroll_mode") == "container" and c_before.get("doc_height"):
                    state_container = container
                    doc_h = c_before.get("doc_height")
                    if c_before.get("viewport_h"):
                        vp_px = float(c_before.get("viewport_h"))
                    detail["scroll_mode"] = "container"
                    detail["scroll_y_before"] = c_before.get("scroll_y")
                    detail["doc_height"] = c_before.get("doc_height")
                    detail["container_id"] = c_before.get("container_id", c_before.get("scroll_container_id"))
                    detail["scroll_container_id"] = detail["container_id"]
                    detail["main_scroll_y"] = c_before.get("main_scroll_y", before.get("scroll_y"))
                elif c_before.get("scroll_mode") == "container_no_metrics":
                    detail["scroll_mode"] = "container_no_metrics"
                    detail["container_id"] = c_before.get("container_id", c_before.get("scroll_container_id"))
                    detail["scroll_container_id"] = detail["container_id"]
                    detail["main_scroll_y"] = c_before.get("main_scroll_y", before.get("scroll_y"))

            if doc_h:
                target_y = scroll_target_y(pct, float(doc_h), float(vp_px or before.get("viewport_h") or 0))
                detail["target_y"] = round(float(target_y), 2)
                tolerance = max(40.0, float(vp_px or 0) * 0.05)
                for _attempt in range(8):
                    cur = await self._probe_percent_state(
                        state_container, window_id=window_id, baseline=before
                    )
                    cur_doc_h = cur.get("doc_height") or doc_h
                    cur_vp = float(cur.get("viewport_h") or vp_px or 0)
                    target_y = scroll_target_y(pct, float(cur_doc_h), cur_vp)
                    detail["target_y"] = round(float(target_y), 2)
                    cur_y = float(cur.get("scroll_y") or 0.0)
                    delta = float(target_y) - cur_y
                    if abs(delta) <= tolerance:
                        break
                    cx, cy = wheel_pt
                    await self.daemon.input_client.scroll(
                        dx=0.0, dy=float(delta), x=cx, y=cy, cadence=cadence, unit="px", viewport_px=vp_px
                    )
            else:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error_code": "native_scroll_percent_unsupported",
                        "error": (
                            f"scroll_to(percent={pct}) requires document metrics (doc_height) to locate an "
                            "absolute scroll position; this window exposes none, so percent cannot be mapped "
                            "(percent=0.0 cannot locate the top either). Nothing was scrolled."
                        ),
                        "percent": pct,
                        "hint": "无文档指标时 percent 不可定位；请用 px/notch 滚动，或用 ref/text 定位目标元素",
                    },
                )
            detail["mode"] = "percent"
        elif args.get("ref") or args.get("selector") or args.get("text"):
            ref = args.get("ref")
            if not ref and args.get("selector"):
                want_index = max(0, int(args.get("index") or 0))
                selector_str = str(args.get("selector"))
                if await self.scroll_selector_channel_is_native(window_id):
                    raise HTTPException(
                        status_code=400,
                        detail={
                            "error_code": "selector_requires_browser",
                            "error": (
                                f"scroll_to selector {selector_str!r} requires the browser channel: "
                                "CSS selectors are browser-only and ignored on the native route. "
                                "On a native window use text/ref/percent to locate the target instead."
                            ),
                            "selector": selector_str,
                            "index": want_index,
                            "channel": "native",
                            "window_id": window_id,
                            "hint": "原生窗口请用 text/ref/percent 定位（selector 仅浏览器通道）",
                        },
                    )
                find_kwargs: dict[str, Any] = {
                    "selector": selector_str,
                    "text": args.get("text"),
                    "role": args.get("role"),
                    "near_text": args.get("near_text"),
                    "limit": max(1, want_index + 1),
                }
                if window_id is not None:
                    find_kwargs["window_id"] = window_id
                found = await self.daemon.ui_find(**find_kwargs)
                if not isinstance(found, dict) or found.get("ok") is False:
                    upstream = found if isinstance(found, dict) else {}
                    upstream_code = str(upstream.get("error_code") or "").strip() or "ui_find_failed"
                    upstream_msg = str(upstream.get("error") or upstream.get("message") or "").strip() or "ui_find failed"
                    if upstream_code.startswith("invalid_"):
                        upstream_status = 400
                    elif upstream_code.endswith("_not_found"):
                        upstream_status = 404
                    else:
                        upstream_status = 400
                    upstream_detail: dict[str, Any] = {
                        "error_code": upstream_code,
                        "error": f"ui_find failed for selector {selector_str!r} (index {want_index}): {upstream_msg}",
                        "selector": selector_str,
                        "index": want_index,
                        "upstream_error": upstream_msg,
                        "warnings": upstream.get("warnings") or [],
                        "hint": "先 observe/ui_find 确认 selector 与可用 index 后重试",
                    }
                    if upstream.get("source") is not None:
                        upstream_detail["source"] = upstream.get("source")
                    if upstream.get("total") is not None:
                        try:
                            upstream_detail["total"] = int(upstream.get("total"))  # type: ignore[arg-type]
                        except (TypeError, ValueError):
                            pass
                    raise HTTPException(status_code=upstream_status, detail=upstream_detail)
                found_matches = found.get("matches") or []
                if len(found_matches) > want_index:
                    ref = str(found_matches[want_index].get("ref") or "")
                if not ref:
                    raw_total = found.get("total")
                    try:
                        total = int(raw_total) if raw_total is not None else len(found_matches)
                    except (TypeError, ValueError):
                        total = len(found_matches)
                    if total == 0:
                        error_msg = f"No element matching selector {selector_str!r}"
                    else:
                        error_msg = f"index {want_index} out of range for selector {selector_str!r} (total {total})"
                    raise HTTPException(
                        status_code=404,
                        detail={
                            "error_code": "scroll_target_not_found",
                            "error": f"{error_msg}; 先 observe/ui_find 确认 selector 与可用 index 后重试",
                            "selector": selector_str,
                            "index": want_index,
                            "total": total,
                            "hint": "先 observe/ui_find 确认 selector 与可用 index 后重试",
                        },
                    )
            bbox, _xy, el = await resolve_target_fn(
                ref=str(ref) if ref else None,
                text=None if ref else args.get("text"),
                coord_space=str(args.get("coord_space") or "screen"),
                snapshot_id=args.get("snapshot_id"),
                cadence=cadence,
                role=args.get("role"),
                index=int(args.get("index") or 0),
                near_text=args.get("near_text"),
            )
            detail["mode"] = "element"
            detail["ref"] = el.ref if el else ref
            detail["name"] = el.name if el else args.get("text")
            detail["bbox_screen"] = bbox
            if el is not None and el.source != ElementSource.CDP_AX.value:
                handle = el.backend_handle or {}
                target_window_id = handle.get("window_id")
                target_pid = handle.get("app_pid") or handle.get("pid") or handle.get("window_pid")
                win_cx: float | None = None
                win_cy: float | None = None
                center_source = "foreground_window_fallback"
                if target_window_id is not None or target_pid is not None:
                    target_win: dict[str, Any] | None = None
                    try:
                        windows = await self.daemon.sway.list_windows()
                    except Exception:
                        windows = []
                    for win in windows or []:
                        if not isinstance(win, dict):
                            continue
                        if target_window_id is not None:
                            if win.get("id") == target_window_id or str(win.get("id")) == str(target_window_id):
                                target_win = win
                                break
                        elif target_pid is not None and win.get("pid") is not None and str(win.get("pid")) == str(target_pid):
                            target_win = win
                            break
                    if target_win is not None:
                        wrect = self.window_rect(target_win)
                        rw = float(wrect.get("width", 0) or 0)
                        rh = float(wrect.get("height", 0) or 0)
                        if rw > 0 and rh > 0:
                            win_cx = float(wrect.get("x", 0) or 0) + rw * 0.5
                            win_cy = float(wrect.get("y", 0) or 0) + rh * 0.5
                            center_source = "target_window"
                            detail["scroll_target_window_id"] = target_win.get("id")
                if win_cx is None or win_cy is None:
                    win_cx, win_cy = await self.daemon._viewport_center_xy()
                    if target_window_id is not None:
                        detail["scroll_target_window_id"] = target_window_id
                detail["window_center_source"] = center_source
                delta_y = float(el.center[1]) - float(win_cy)
                if abs(delta_y) > 12.0:
                    await self.daemon.input_client.scroll(
                        dx=0.0,
                        dy=float(delta_y),
                        x=float(win_cx),
                        y=float(win_cy),
                        cadence=cadence,
                        unit="px",
                    )
                    detail["scrolled_px"] = round(delta_y, 2)
                    detail["wheel_xy"] = [float(win_cx), float(win_cy)]
        else:
            raise HTTPException(
                status_code=400,
                detail="scroll_to requires one of 'ref', 'selector', 'text', or 'percent' (0.0-1.0)",
            )

        if percent is not None:
            after = await self._probe_percent_state(state_container, window_id=window_id, baseline=before)
        else:
            after = await self.capture_scroll_state(state_container, window_id=window_id, fresh=False)
        detail["scroll_y_after"] = after.get("scroll_y")
        if after.get("doc_height") is not None:
            detail["doc_height"] = after.get("doc_height")
        detail["at_top"] = after.get("at_top")
        detail["at_bottom"] = after.get("at_bottom")
        self.daemon._mark_snapshot_stale("scroll_to")
        return detail
