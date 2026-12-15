"""Shared data contracts between GhostDesk Host Control Plane and Container Sandbox Daemon.

Defines:
- UIElement & ObservationSnapshot (`Perceive -> Ground (@eN) -> Act -> Verify`)
- ActionLock modes (`standalone`, `ai_auto`, `human_takeover`, `needs_human`)
- VerifyResult & StepTrace schemas
- Sandbox Daemon HTTP API request/response contracts (default `127.0.0.1:44780`, header `X-GhostDesk-Token`)
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import os
from typing import Any


class ElementSource(str, Enum):
    CDP_AX = "cdp_ax"
    ATSPI = "atspi"
    OCR = "ocr"
    VISION = "vision"


class ControlMode(str, Enum):
    STANDALONE = "standalone"
    AI_AUTO = "ai_auto"
    HUMAN_TAKEOVER = "human_takeover"
    NEEDS_HUMAN = "needs_human"


class CadenceMode(str, Enum):
    FAST = "fast"
    NORMAL = "normal"
    STEALTH = "stealth"


def _escape_untrusted_boundary_markers(text: str) -> str:
    """Escape forged PAGE/SCREEN boundary markers in `text` (idempotent).

    Mirrors the sandbox/host escaping (`_*_ESCAPED` forms contain none of the
    literal markers, so a second pass is a no-op): a page-controlled element
    name/value rendered through `UIElement.compact_line` — the shared
    daemon/host rendering exit — can never forge the `[UNTRUSTED_PAGE_CONTENT]`
    sandbox boundary or the host `[BEGIN_UNTRUSTED_SCREEN_CONTENT]` /
    `[END_UNTRUSTED_SCREEN_CONTENT]` screen boundary.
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


@dataclass
class UIElement:
    """Unified UI element contract across CDP AXTree, AT-SPI2, RapidOCR, and Vision SoM."""

    ref: str  # e.g. "@e1"
    source: str  # "cdp_ax" | "atspi" | "ocr" | "vision"
    role: str  # "button" | "textbox" | "link" | "menuitem" | "checkbox" | "window" | "text_block" | "icon_candidate" | ...
    name: str
    value: str | None = None
    states: list[str] = field(default_factory=list)  # focused / disabled / checked / expanded / offscreen
    bbox_screen: list[int] = field(default_factory=lambda: [0, 0, 0, 0])  # [x, y, w, h] physical screen pixels
    bbox_viewport: list[float] | None = None  # [x, y, w, h] CSS viewport coords (cdp_ax only)
    center: list[int] = field(default_factory=lambda: [0, 0])  # [cx, cy]
    confidence: float = 1.0
    backend_handle: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def compact_line(self) -> str:
        """Compact 1-line representation for 1k-3k token budget in `observe`.

        Offscreen elements never leak their raw (negative / far-beyond-screen)
        bbox: they render ` @[offscreen]` instead (the `[offscreen]` state tag
        in ``st`` is kept for host-side hint scanners). Click by `ref` so the
        adapter scrolls the element into view first. This is the single rule
        every caller (`format_browser_table`, daemon `_compact_line`, host
        compact rendering) inherits. `name`/`value` are boundary-escaped
        (PAGE + SCREEN markers) before rendering so a forged marker in page
        text never survives literally in the line.
        """
        bbox_vals = list(self.bbox_screen or [0, 0, 0, 0])
        bx, by, bw, bh = (bbox_vals + [0, 0, 0, 0])[:4]
        st = f" [{','.join(self.states)}]" if self.states else ""
        val = ""
        if self.value:
            v_short = _escape_untrusted_boundary_markers(
                str(self.value).replace("\n", " ")[:60]
            )
            val = f' val="{v_short}"'
        nm = _escape_untrusted_boundary_markers(
            str(self.name or "").replace("\n", " ").strip()[:80]
        )
        if "offscreen" in (self.states or []):
            bbox = "@[offscreen]"
        else:
            bbox = f"@[{bx},{by},{bw}x{bh}]"
        return f'{self.ref} ({self.source}:{self.role}) "{nm}"{val}{st} {bbox}'


@dataclass
class VerifyResult:
    """Post-action closed-loop verification delta."""

    settled: bool = True
    changed: bool = False
    frame_diff_ratio: float = 0.0
    settle_ms: int = 0
    # `None` = URL never observed (unknown); `""` = observed empty page.
    url_before: str | None = ""
    url_after: str | None = ""
    title_before: str | None = ""
    title_after: str | None = ""
    active_window_before: str = ""
    active_window_after: str = ""
    focused_before: str = ""
    focused_after: str = ""
    added_summary: list[str] = field(default_factory=list)
    removed_summary: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    needs_human: bool = False
    needs_human_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ObservationSnapshot:
    """Unified perception snapshot returned by `observe`."""

    snapshot_id: str
    timestamp: float
    mode_used: str
    screen_size: list[int]  # [width, height]
    control_mode: str
    active_window: dict[str, Any] = field(default_factory=dict)
    browser_state: dict[str, Any] = field(default_factory=dict)
    elements: list[UIElement] = field(default_factory=list)
    compact_table: str = ""
    needs_human: bool = False
    needs_human_reason: str = ""
    screenshot_b64: str | None = None
    screenshot_mime: str = "image/png"
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self, include_raw_elements: bool = True) -> dict[str, Any]:
        d = {
            "snapshot_id": self.snapshot_id,
            "timestamp": self.timestamp,
            "mode_used": self.mode_used,
            "screen_size": self.screen_size,
            "control_mode": self.control_mode,
            "active_window": self.active_window,
            "browser_state": self.browser_state,
            "element_count": len(self.elements),
            "compact_table": self.compact_table,
            "needs_human": self.needs_human,
            "needs_human_reason": self.needs_human_reason,
            "meta": self.meta,
        }
        if include_raw_elements:
            d["elements"] = [e.to_dict() for e in self.elements]
        if self.screenshot_b64:
            d["screenshot_b64"] = self.screenshot_b64
            d["screenshot_mime"] = self.screenshot_mime
        return d


# Standard Daemon Loopback HTTP Endpoints (`http://127.0.0.1:<daemon_port>`, header `X-GhostDesk-Token`):
# - GET  /healthz              -> {"ok": True, "control_mode": ..., "screen_size": [w, h], "chrome_running": bool, "wayvnc_running": bool, "active_profile": ...}
# - GET  /state                -> full runtime state, control_mode, needs_human_reason, latest snapshot_id, active_window, browser_state
# - POST /control              -> {"mode": "standalone"|"ai_auto"|"human_takeover"|"needs_human", "reason": "..."} -> switch ActionLock mode
# - POST /wayvnc/acquire       -> {"client_id": "..."} -> ensures wayvnc running on 127.0.0.1:<vnc_port>, returns {"ok": True, "host": "127.0.0.1", "port": 5900}
# - POST /wayvnc/release       -> {"client_id": "..."} -> decrements active viewer count; schedules idle auto-stop after wayvnc_idle_sec (default 60s)
# - POST /observe              -> {"mode": "auto"|"browser"|"desktop"|"ocr"|"visual"|"markdown"|"text", "view": "auto"|"elements"|"text"|"both", "text_offset": int (default 0), "text_max_chars": int (default 6000), "text_scope": str (default "document"), "scope": str|None, "window_id": int|None, "region": [x,y,w,h]|None, "diff": bool (default False), "base_snapshot_id": str|None, "offset": int|None (overrides text_offset), "max_chars": int|None (overrides text_max_chars), "query": str|None, "include_controls": bool (default True), "include_screenshot": bool, "som": bool, "max_elements": int (default 120, clamped 1..250)}
# - POST /ui_find              -> {"text": str|None, "pattern": str|None, "role": str|None, "selector": str|None (browser channel only), "checked": "any"|bool-ish (default "any"), "near_text": str|None, "in_viewport": bool, "window_id": int|None, "offset": int (default 0), "limit": int (default 20)} -> {"ok": bool, "total": int, "matches": [...], "elements": [...], "source": ...}
# - POST /screenshot           -> {"region": [x,y,w,h]|None, "som": bool, "max_width": int (default 1920)} -> {"image_b64": ..., "mime": "image/png", "width": ..., "height": ..., "snapshot_id": ..., "snapshot_stale": bool, ...}
# - POST /crop_zoom            -> {"ref": "@eN"|None, "bbox": [x,y,w,h]|None, "snapshot_id": str|None, "padding": int (default 24), "fresh": bool (default True), "grid": bool} -> {"image_b64": ..., "mime": "image/png", "bbox_screen": [x,y,w,h], "width": ..., "height": ...}
# - POST /act/click            -> {"ref": ..., "text": ..., "x": ..., "y": ..., "button": "left"|"right"|"middle", "clicks": 1, "modifiers": [], "cadence": "normal", "input_backend": "compositor"|"cdp"}
# - POST /act/type             -> {"text": ..., "ref": ..., "x": ..., "y": ..., "clear_first": bool, "submit": bool, "cadence": "normal", "strategy": "auto"|"key"|"unicode"|"clipboard"}
# - POST /act/press            -> {"keys": "Ctrl+V"|"Enter"|..., "hold_ms": int|None, "cadence": "normal"}
# - POST /act/scroll           -> {"dx": float, "dy": float, "amount": float, "amount_x": float, "unit": "axis"|"notch"|"px"|"viewport" (default "viewport"), "viewport_px": float|None, "ref": ..., "x": ..., "y": ..., "snapshot_id": ..., "coord_space": "screen"|"norm1000"|"auto", "cadence": "normal", "verify": "full"|"light"|"none"}
# - POST /act/scroll_to        -> {"ref": ..., "selector": ..., "text": ..., "role": ..., "near_text": ..., "index": int, "window_id": int|None, "percent": float|None (0.0-1.0), "unit": str, "viewport_px": float|None, "cadence": "normal", "verify": "full"|"light"|"none"} (exactly one of ref/selector/text/percent)
# - POST /act/drag             -> {"from_ref": ..., "from_x": ..., "from_y": ..., "to_ref": ..., "to_x": ..., "to_y": ..., "button": "left", "hold_ms": 80, "cadence": "normal"}
# - POST /act/hover            -> {"ref": ..., "text": ..., "x": ..., "y": ..., "cadence": "normal"}
# - POST /act/batch            -> {"steps": [...], "verify": "end"|"each"|"none" (default "end"), "cadence": str (default "fast"), "stop_on_error": bool (default True), "include_screenshot": bool, "max_width": int (default 1280)}; steps (max 80) are {"action"|"op": "click"|"type"|"press"|"scroll"|"scroll_to"|"drag"|"hover"|"wait" (wait: "ms"/"wait_ms", default 200ms, max 15000ms), ...that action's params...} or an embedded ui_action step {"tool"|"name"|"op": "ui_action", "action": "invoke"|"set_value", "ref"|"text": ..., "index"/"role"/"near_text"/"window_id"/"snapshot_id"/"action_name"/"value": ...} (bare {"action": "invoke"|"set_value", ...} is also recognised as ui_action, host-review口径); batch screenshot resize uses max_width default 1280, unlike /screenshot's 1920
# - POST /browser_eval         -> {"expression": str, "world": "isolated" (default), "timeout_s": float (default 10)} (daemon gate: GHOSTDESK_ALLOW_JS_EVAL env + desktop lock; refusal returns structured ok=False without touching CDP)
# - POST /ui_action            -> {"action": "invoke"|"set_value" (default "invoke"), "ref": str|None, "text": str|None, "index": int (default 0), "role": str|None, "near_text": str|None, "window_id": int|None, "snapshot_id": str|None, "action_name": str|None, "value": str|number|bool|None (required for set_value), "verify": "full"|"light"|"none" (default "light")}
# - POST /act/ui_action        -> same handler/fields as /ui_action (single shared route handler)
# - POST /browser/open         -> {"url": ..., "new_tab": bool, "mode": "stealth_cdp"|"zero_cdp", "wait_until": "settled"}
# - GET  /browser/tabs         -> {"tabs": [...], "mode": ...}
# - POST /browser/switch_tab   -> {"tab_id": ..., "index": ..., "close": bool}
# - POST /browser/nav          -> {"action": "back"|"forward"|"reload"|"goto", "url": ...}
# - POST /browser/wait         -> {"selector": ..., "text": ..., "state": "settled", "timeout_ms": 10000}
# - POST /browser/downloads    -> {"wait_for_new": bool, "timeout_ms": 5000}
# - POST /browser/stop         -> graceful Chrome stop & Singleton lock cleanup
# - GET  /desktop/windows      -> {"windows": [...], "screen_size": [w, h]}
# - POST /desktop/window_focus -> {"window_id": ..., "title": ..., "app_id": ..., "action": "focus"|"fullscreen"|"floating"|"tiled"|"close"|"resolution", "resolution": "1920x1080"}
# - POST /desktop/app_launch   -> {"command": ..., "argv": [...], "app_type": "auto"|"wayland"|"xwayland"|"qt"|"wine", "cwd": ..., "env": {...}}
# - POST /desktop/terminal_exec-> {"command": ..., "argv": [...], "cwd": ..., "timeout_ms": 60000, "background": bool, "job_id": ...}
# - GET  /desktop/clipboard    -> {"text": ...}
# - POST /desktop/clipboard    -> {"text": ...}
# - POST /files/stage          -> {"action": "list"|"upload"|"download"|"delete", "box": "uploads"|"downloads"|"workspace", "filename": ..., "path": ..., "content_b64": ...}
# - GET  /traces               -> {"traces": [...], "recordings": [...]}
# - GET  /traces/recording/{name} -> raw MP4 bytes
# - WS   /ws/events            -> real-time JSON stream (state_changed, overlay_elements, mouse_trajectory, action_started, action_verified, needs_human, trace_added)


def sniff_file_mime(fpath: str) -> str:
    """Detect file MIME type from magic bytes first (handling extensionless blob downloads), then extension."""
    try:
        with open(fpath, "rb") as fh:
            head = fh.read(16)
        if head.startswith(b"\x89PNG\r\n\x1a\n"):
            return "image/png"
        if head.startswith(b"\xff\xd8\xff"):
            return "image/jpeg"
        if head.startswith((b"GIF87a", b"GIF89a")):
            return "image/gif"
        if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
            return "image/webp"
        if head.startswith(b"%PDF-"):
            return "application/pdf"
        if head.startswith(b"PK\x03\x04"):
            return "application/zip"
        if head.startswith(b"\x1f\x8b"):
            return "application/gzip"
    except OSError:
        pass
    ext = os.path.splitext(fpath)[1].lower()
    return {
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".webp": "image/webp",
        ".pdf": "application/pdf",
        ".txt": "text/plain",
        ".json": "application/json",
        ".html": "text/html",
        ".mp4": "video/mp4",
    }.get(ext, "application/octet-stream")
