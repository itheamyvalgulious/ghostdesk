"""MCP tool JSON schema definitions (split from `mcp_tools`; re-exported there)."""

from __future__ import annotations

from typing import Any

def _int_arg(args: dict[str, Any], key: str, default: int) -> int:
    """Integer tool argument where only an absent/`None`/blank value defaults.

    An explicit `0` is a legitimate value (e.g. `limit=0`, `index=0`,
    `max_elements=0`) and must be preserved instead of being swallowed by
    the old `int(args.get(k) or default)` idiom; the valid domain remains
    enforced by the JSON schema and downstream clamps as before.
    """
    value = args.get(key)
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    return int(value)


def _schema(props: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": props,
        "required": required or [],
    }


COORD_SPACE_SCHEMA = {
    "type": "string",
    "enum": ["screen", "norm1000", "auto", "vlm"],
    "description": (
        "Coordinate space for raw (x, y) values. 'screen' (default) is physical screen pixels; "
        "'norm1000' is 0-999 screen-relative per-mille coordinates (immunes to VLM screenshot "
        "rescaling); 'auto' is legacy opt-in scaling from the latest screenshot dimensions; "
        "'vlm' treats coordinates as the VLM's reported image pixels."
    ),
}
CADENCE_SCHEMA = {
    "type": "string",
    "enum": ["fast", "normal", "stealth"],
    "description": "Humanized kinematics profile (`stealth` uses full Fitts/Bezier/ex-Gaussian cadence).",
}
VERIFY_SCHEMA = {
    "type": "string",
    "enum": ["full", "light", "none"],
    "description": (
        "Post-action verification depth: 'full' = structural probe supplement on change "
        "(default for click/type/press/drag), 'light' = state/frame probe only "
        "(default for hover/scroll/scroll_to/ui_action), 'none' = skip verification."
    ),
}

TOOLS: list[dict[str, Any]] = [
    # --- Perception ---
    {
        "name": "observe",
        "description": (
            "Perceive active browser/desktop state (`Perceive -> Ground (@eN)`). "
            "Returns `snapshot_id`, active window/tab metadata, and compact `@e1..@eN` element table "
            "budgeted to MAX_OBSERVE_CHARS=8800 (~2.2k tokens), plus optional PNG screenshot block. "
            "Table shows the viewport-prioritised, budget-trimmed subset: the header's `N shown / M total` "
            "and `coverage:` line report the true candidate/page totals, so M > N is normal on long pages — "
            "scroll then re-observe, or use scope='document', instead of expecting every element at once. "
            "To read a long page/form end-to-end use mode=\"markdown\" with offset/max_chars pagination "
            "(mode=\"text\" is a legacy alias of mode=\"markdown\"). "
            "Hidden native controls behind custom styling appear as their visible label/proxy element; click its @eN ref. "
            "In screenshots/OCR, ignore Chrome's own 'unsupported command-line flag' banner: it is browser UI chrome, not page content."
        ),
        "inputSchema": _schema(
            {
                "mode": {
                    "type": "string",
                    "enum": ["auto", "markdown", "browser", "desktop", "ocr", "visual", "text"],
                    "description": "Perception pipeline mode (default: auto). 'text' aliases 'markdown' (reading mode: browser main-content or native AT-SPI Text/OCR paragraphs).",
                },
                "view": {
                    "type": "string",
                    "enum": ["auto", "viewport", "document", "main", "desktop"],
                    "description": "View scope for observation (default: auto).",
                },
                "scope": {
                    "type": "string",
                    "enum": ["main", "viewport", "document", "desktop"],
                    "description": "Unified scope: markdown defaults to main (denoised), browser to viewport; desktop defaults to the active window, while scope='desktop' gives a cross-window overview.",
                },
                "window_id": {
                    "type": "integer",
                    "description": "Native desktop target Sway window id (observe that window without stealing focus).",
                },
                "region": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "minItems": 4,
                    "maxItems": 4,
                    "description": "Optional physical-screen [x, y, width, height] ROI to restrict observation/OCR to.",
                },
                "diff": {"type": "boolean", "description": "Return only +/~/- changes versus base_snapshot_id (default false)."},
                "base_snapshot_id": {"type": "string", "description": "Daemon snapshot id used as diff baseline (defaults to the previous observe)."},
                "query": {"type": "string", "description": "Optional keyword filter for markdown reading blocks."},
                "include_controls": {"type": "boolean", "description": "Inline live form controls with @eN handles in markdown/text mode (default: true)."},
                "offset": {"type": "integer", "description": "Pagination offset alias for text_offset/max_chars in unified modes."},
                "max_chars": {"type": "integer", "description": "Pagination char budget alias for text_max_chars." },
                "text_scope": {
                    "type": "string",
                    "enum": ["viewport", "document"],
                    "default": "document",
                    "description": "Scope for text-mode extraction (default: document).",
                },
                "text_offset": {
                    "type": "integer",
                    "default": 0,
                    "description": "Character offset into extracted text for text mode (default: 0).",
                },
                "text_max_chars": {
                    "type": "integer",
                    "default": 6000,
                    "description": "Maximum characters of extracted text to return in text mode (default: 6000).",
                },
                "include_screenshot": {
                    "type": "boolean",
                    "description": "Attach MCP image/png content block (resized to max_width=1280) alongside @eN table (default: false).",
                },
                "som": {
                    "type": "boolean",
                    "description": "Overlay Set-of-Mark (@eN) bounding boxes on screenshot when included.",
                },
                "max_elements": {
                    "type": "integer",
                    "description": "Maximum interactive/salient @eN elements to emit (default: 120, clamped 1..250).",
                },
            }
        ),
    },
    {
        "name": "ui_find",
        "description": (
            "Whole-page / whole-window search without scrolling and without the observe display budget: "
            "find by text substring, regex pattern, role, CSS selector (browser), checked state, or near_text disambiguation. "
            "Returns structured JSON (`total`, `matches`, `elements`, `snapshot_id`, `untrusted_content`) with a paginated slice; "
            "matches are registered into the current snapshot as @eN refs you can click directly. "
            "Use this to locate offscreen/long-page targets (e.g. text='False', near_text='Question 17') instead of scrolling blindly."
        ),
        "inputSchema": _schema(
            {
                "text": {"type": "string", "description": "Case-insensitive substring matched against name/value/context."},
                "pattern": {"type": "string", "description": "Regex matched against name/value/context."},
                "role": {"type": "string", "description": "Normalized role filter (e.g. 'radio', 'checkbox', 'button', 'textbox', 'link')."},
                "selector": {"type": "string", "description": "CSS selector (browser channel only)."},
                "checked": {
                    "type": ["boolean", "string"],
                    "description": "Checked-state filter: true/false, or 'any' (default) for no filtering.",
                },
                "near_text": {"type": "string", "description": "Anchor text used to rank/disambiguate nearby matches."},
                "in_viewport": {"type": "boolean", "description": "Restrict matches to the currently visible viewport/window."},
                "window_id": {"type": "integer", "description": "Native target Sway window id (searches that window's full AT-SPI tree)."},
                "offset": {"type": "integer", "description": "Pagination offset into the match list (default: 0)."},
                "limit": {"type": "integer", "description": "Max matches to return (default: 20)."},
            }
        ),
    },
    # --- Visual Inspection ---
    {
        "name": "screenshot",
        "description": "Capture lossless PNG screenshot of full desktop or region (always returns an MCP image/png block; omit `region` for full screen, optional Set-of-Mark overlay; pass `lock_token`).",
        "inputSchema": _schema(
            {
                "region": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "minItems": 4,
                    "maxItems": 4,
                    "description": "Optional [x, y, width, height] physical screen crop.",
                },
                "som": {"type": "boolean", "description": "Render @eN Set-of-Mark boxes on image."},
                "max_width": {
                    "type": "integer",
                    "description": "Max output width in pixels for VLM token efficiency (default: 1920).",
                },
            }
        ),
    },
    {
        "name": "crop_zoom",
        "description": "Capture 1:1 unscaled high-DPI local crop around `@eN` ref or `[x,y,w,h]` bbox for tiny icons/toolbars.",
        "inputSchema": _schema(
            {
                "ref": {"type": "string", "description": "Element reference handle such as '@e12'."},
                "bbox": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "minItems": 4,
                    "maxItems": 4,
                    "description": "Explicit [x, y, width, height] screen bbox when ref is omitted.",
                },
                "padding": {"type": "integer", "description": "Context padding in pixels (default: 24)."},
                "grid": {"type": "boolean", "description": "Overlay physical-screen X/Y ruler lines on the crop (default: false)."},
                "snapshot_id": {"type": "string", "description": "Snapshot the ref belongs to (defaults to latest; daemon resolves ref within it)."},
                "fresh": {"type": "boolean", "description": "Capture a fresh screenshot before cropping (default: true; false crops the cached full-screen screenshot)."},
            }
        ),
    },
    # --- Humanized Interaction (all returning Post-Action VerifyResult) ---
    {
        "name": "click",
        "description": "Humanized pointer move + Gaussian safe-zone click on `ref` (`@eN`), `text`, or `(x, y)`. Returns Post-Action VerifyResult.",
        "inputSchema": _schema(
            {
                "ref": {"type": "string", "description": "Preferred element handle from latest observe (e.g. '@e5')."},
                "text": {"type": "string", "description": "Fallback visible text/accessible name match."},
                "role": {"type": "string", "description": "Role filter to disambiguate text matches (e.g. 'radio')."},
                "index": {"type": "integer", "description": "0-based index among text matches (default: 0)."},
                "near_text": {"type": "string", "description": "Anchor text near the intended match for disambiguation."},
                "snapshot_id": {"type": "string", "description": "Snapshot the ref belongs to (defaults to latest)."},
                "exact": {"type": "boolean", "description": "Click exact bbox center instead of Gaussian safe-zone sampling (default: false)."},
                "verify": VERIFY_SCHEMA,
                "x": {"type": "integer", "description": "Fallback physical screen X coordinate."},
                "y": {"type": "integer", "description": "Fallback physical screen Y coordinate."},
                "button": {"type": "string", "enum": ["left", "right", "middle"]},
                "clicks": {"type": "integer", "description": "1 for single click, 2 for double click."},
                "coord_space": COORD_SPACE_SCHEMA,
                "modifiers": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional held modifiers e.g. ['Ctrl', 'Shift'].",
                },
                "cadence": CADENCE_SCHEMA,
                "input_backend": {
                    "type": "string",
                    "enum": ["compositor", "cdp"],
                    "description": "Default 'compositor' (real Wayland wlr-inputd).",
                },
            }
        ),
    },
    {
        "name": "type",
        "description": (
            "Humanized 3-tier text entry (XKB keystrokes for short ASCII, Unicode/IME for short CJK, "
            "backup-paste-restore clipboard for >40 chars). Optionally focuses `ref` first and submits."
        ),
        "inputSchema": _schema(
            {
                "text": {"type": "string", "description": "Text to enter."},
                "ref": {"type": "string", "description": "Optional @eN target input to click/focus first."},
                "snapshot_id": {"type": "string", "description": "Snapshot the ref belongs to (defaults to latest)."},
                "x": {"type": "integer"},
                "y": {"type": "integer"},
                "clear_first": {"type": "boolean", "description": "Select-all & clear existing text before typing."},
                "submit": {"type": "boolean", "description": "Press Enter after typing."},
                "coord_space": COORD_SPACE_SCHEMA,
                "cadence": CADENCE_SCHEMA,
                "preserve_clipboard": {"type": "boolean", "description": "Back up and restore the clipboard around clipboard-tier typing (default: true)."},
                "verify": VERIFY_SCHEMA,
                "strategy": {"type": "string", "enum": ["auto", "key", "unicode", "clipboard"]},
            },
            ["text"],
        ),
    },
    {
        "name": "press",
        "description": (
            "Press keyboard key or chord (e.g. 'Enter', 'Escape', 'Tab', 'Ctrl+L', 'Ctrl+Shift+T'). "
            "Use `state='tap'` (default) for a full press+release, `state='down'` to hold a key/modifier, "
            "or `state='up'` to release (supports `keys='all'`)."
        ),
        "inputSchema": _schema(
            {
                "keys": {"type": "string", "description": "Key name or chord such as 'Ctrl+V' or 'Enter' (or 'all' when state='up')."},
                "state": {
                    "type": "string",
                    "enum": ["tap", "down", "up"],
                    "default": "tap",
                    "description": "Key action state: 'tap' (default), 'down' (press and hold), or 'up' (release).",
                },
                "hold_ms": {"type": "integer", "description": "Optional explicit key hold duration in ms (when state='tap')."},
                "cadence": CADENCE_SCHEMA,
                "verify": VERIFY_SCHEMA,
            },
            ["keys"],
        ),
    },
    {
        "name": "scroll",
        "description": (
            "Inertial multi-step wheel scroll (optionally moving the pointer over `ref` or `(x, y)` first). "
            "Amounts are interpreted in `unit` (default 'viewport': 0.8 == 80% of the visible page, resolved "
            "from the live CSS viewport for Chrome or the native window height otherwise). Explicit units: "
            "'axis' = raw Wayland axis units (10 units == 1 wheel notch; Chromium maps one notch to 120 px, so "
            "1 axis unit ≈ 12 px in Chrome), 'notch' = physical wheel clicks, 'px' is Chrome-calibrated (px/12) "
            "and not guaranteed for non-Chromium surfaces. "
            "Large amounts are split into inertial flick bursts with every axis event <=44 units, avoiding "
            "Chrome's one-viewport clamp that turns a single oversized delta (~100 units) into only ~1 screen. "
            "Response reports requested unit, emitted axis delta and expected_px on Chrome. "
            "For long pages: scroll one viewport, then re-observe — do not trust a single huge dy."
        ),
        "inputSchema": _schema(
            {
                "amount": {"type": "number", "description": "Vertical amount in `unit` (shorthand; overrides dy)."},
                "amount_x": {"type": "number", "description": "Horizontal amount in `unit` (overrides dx)."},
                "unit": {
                    "type": "string",
                    "enum": ["axis", "notch", "px", "viewport"],
                    "default": "viewport",
                    "description": "Unit for amount/dx/dy (default: viewport = fraction of the visible page; amount defaults to 0.8).",
                },
                "dx": {"type": "number", "description": "Legacy horizontal delta expressed in `unit` (default: 0)."},
                "dy": {"type": "number", "description": "Legacy vertical delta expressed in `unit` (+down / -up; when amount/dx/dy are all omitted, amount=0.8 viewport is used)."},
                "viewport_px": {"type": "number", "description": "Explicit viewport height for unit='viewport' (defaults to live CSS viewport)."},
                "viewport_width_px": {"type": "number", "description": "Explicit viewport width for horizontal unit='viewport' (defaults to live CSS viewport width)."},
                "window_id": {"type": "integer", "description": "Native target Sway window id for scroll metric capture."},
                "ref": {"type": "string"},
                "snapshot_id": {"type": "string", "description": "Snapshot the ref belongs to (defaults to latest)."},
                "x": {"type": "integer"},
                "y": {"type": "integer"},
                "coord_space": COORD_SPACE_SCHEMA,
                "cadence": CADENCE_SCHEMA,
                "verify": VERIFY_SCHEMA,
            }
        ),
    },
    {
        "name": "scroll_to",
        "description": (
            "Scroll so a target lands in view: by `ref`/`selector`/`text` (browser scrolls the node into view; "
            "native wheels it toward the window centre) or by `percent` 0.0-1.0 of the document/window. "
            "Returns Post-Action `verify` plus `action` metrics (`scroll_y_before`, `scroll_y_after`, `doc_height`, `at_top`, `at_bottom`)."
        ),
        "inputSchema": _schema(
            {
                "ref": {"type": "string", "description": "Element handle from latest observe (e.g. '@e5')."},
                "selector": {"type": "string", "description": "CSS selector resolved via ui_find (browser)."},
                "text": {"type": "string", "description": "Visible text to scroll to."},
                "percent": {"type": "number", "description": "Target scroll position as a 0.0-1.0 fraction of the document."},
                "role": {"type": "string", "description": "Role filter for text resolution."},
                "index": {"type": "integer", "description": "0-based index among text matches."},
                "near_text": {"type": "string", "description": "Anchor text for disambiguation."},
                "window_id": {"type": "integer", "description": "Native target Sway window id (daemon scroll/selection scope)."},
                "snapshot_id": {"type": "string", "description": "Snapshot the ref belongs to (defaults to latest)."},
                "viewport_px": {"type": "number", "description": "Explicit viewport height for percent calculation."},
                "coord_space": COORD_SPACE_SCHEMA,
                "cadence": CADENCE_SCHEMA,
                "verify": VERIFY_SCHEMA,
            }
        ),
    },
    {
        "name": "drag",
        "description": "Humanized press-drag-release gesture between `@eN` refs or screen coordinates.",
        "inputSchema": _schema(
            {
                "from_ref": {"type": "string"},
                "from_x": {"type": "integer"},
                "from_y": {"type": "integer"},
                "to_ref": {"type": "string"},
                "to_x": {"type": "integer"},
                "to_y": {"type": "integer"},
                "snapshot_id": {"type": "string", "description": "Snapshot the refs belong to (defaults to latest)."},
                "button": {"type": "string", "enum": ["left", "right", "middle"]},
                "hold_ms": {"type": "integer"},
                "coord_space": COORD_SPACE_SCHEMA,
                "cadence": CADENCE_SCHEMA,
                "verify": VERIFY_SCHEMA,
            }
        ),
    },
    {
        "name": "hover",
        "description": "Move pointer along humanized Bezier trajectory to hover over `ref`, `text`, or `(x, y)`.",
        "inputSchema": _schema(
            {
                "ref": {"type": "string"},
                "text": {"type": "string"},
                "role": {"type": "string", "description": "Role filter to disambiguate text matches."},
                "index": {"type": "integer", "description": "0-based index among text matches (default: 0)."},
                "near_text": {"type": "string", "description": "Anchor text near the intended match for disambiguation."},
                "snapshot_id": {"type": "string", "description": "Snapshot the ref belongs to (defaults to latest)."},
                "exact": {"type": "boolean", "description": "Move to exact bbox center instead of Gaussian safe-zone sampling (default: false)."},
                "x": {"type": "integer"},
                "y": {"type": "integer"},
                "coord_space": COORD_SPACE_SCHEMA,
                "cadence": CADENCE_SCHEMA,
                "verify": VERIFY_SCHEMA,
            }
        ),
    },
    {
        "name": "mouse_down",
        "description": (
            "Move pointer (optional: if ref/text/(x,y) is omitted, presses at current cursor position) "
            "and press & HOLD a mouse button without releasing. Pair with `mouse_move` + `observe`/`screenshot` "
            "+ `mouse_up` for staged drags (drag -> inspect without releasing -> drag further -> release)."
        ),
        "inputSchema": _schema(
            {
                "ref": {"type": "string", "description": "Optional @eN target to move to before pressing."},
                "text": {"type": "string", "description": "Optional visible text target to move to before pressing."},
                "role": {"type": "string"},
                "index": {"type": "integer"},
                "near_text": {"type": "string"},
                "snapshot_id": {"type": "string"},
                "exact": {"type": "boolean", "description": "Move to exact bbox center instead of Gaussian safe-zone (default: false)."},
                "x": {"type": "number"},
                "y": {"type": "number"},
                "button": {"type": "string", "enum": ["left", "right", "middle"], "default": "left"},
                "modifiers": {"type": "array", "items": {"type": "string"}},
                "coord_space": COORD_SPACE_SCHEMA,
                "cadence": CADENCE_SCHEMA,
                "verify": VERIFY_SCHEMA,
            }
        ),
    },
    {
        "name": "mouse_move",
        "description": (
            "Move pointer along a humanized trajectory to `ref`/`text`/`(x, y)` or by relative delta `(dx, dy)` "
            "WITHOUT changing held mouse button state. When a button is held (`mouse_down`), overshoot is automatically "
            "disabled so staged drags never snap back past the target."
        ),
        "inputSchema": _schema(
            {
                "ref": {"type": "string"},
                "text": {"type": "string"},
                "role": {"type": "string"},
                "index": {"type": "integer"},
                "near_text": {"type": "string"},
                "snapshot_id": {"type": "string"},
                "exact": {"type": "boolean", "description": "Exact landing (defaults to true for explicit (x,y)/(dx,dy), false for bbox)."},
                "x": {"type": "number"},
                "y": {"type": "number"},
                "dx": {"type": "number", "description": "Relative horizontal offset from current cursor position."},
                "dy": {"type": "number", "description": "Relative vertical offset from current cursor position."},
                "coord_space": COORD_SPACE_SCHEMA,
                "cadence": CADENCE_SCHEMA,
                "verify": VERIFY_SCHEMA,
            }
        ),
    },
    {
        "name": "mouse_up",
        "description": (
            "Optionally finish moving to `ref`/`text`/`(x, y)`/`(dx, dy)` while held, then release mouse `button` "
            "(`left`, `right`, `middle`, or `all` to release every held button)."
        ),
        "inputSchema": _schema(
            {
                "ref": {"type": "string"},
                "text": {"type": "string"},
                "role": {"type": "string"},
                "index": {"type": "integer"},
                "near_text": {"type": "string"},
                "snapshot_id": {"type": "string"},
                "exact": {"type": "boolean"},
                "x": {"type": "number"},
                "y": {"type": "number"},
                "dx": {"type": "number"},
                "dy": {"type": "number"},
                "button": {"type": "string", "enum": ["left", "right", "middle", "all"], "default": "left"},
                "coord_space": COORD_SPACE_SCHEMA,
                "cadence": CADENCE_SCHEMA,
                "verify": VERIFY_SCHEMA,
            }
        ),
    },
    {
        "name": "batch_actions",
        "description": "Execute a low-latency sequence of humanized UI or real-time game actions (`click`, `drag`, `mouse_down`, `mouse_move`, `mouse_up`, `press`, `key_down`, `key_up`, `type`, `scroll`, `scroll_to`, `hover`, `wait`, embedded `ui_action`, up to 80 steps) in one burst, optionally returning a fresh screenshot. Scroll steps accept `amount`/`dx`/`dy` plus `unit` (`axis`|`notch`|`px`|`viewport`), same semantics as the `scroll` tool; `scroll_to` steps accept `ref`/`selector`/`text`/`percent` (plus `role`/`index`/`near_text`), same semantics as the `scroll_to` tool. Embedded `ui_action` steps name the tool (`tool`/`name`/`op`='ui_action') with semantic `action`='invoke'|'set_value' (a bare `invoke`/`set_value` action kind is also recognised) plus the `ui_action` tool's parameters. `verify='end'` (default) runs the whole batch unverified then verifies once at the end; 'each' verifies per step; 'none' skips verification.",
        "inputSchema": _schema(
            {
                "steps": {
                    "type": "array",
                    "description": "Ordered list of action objects, each with `action` ('click'|'drag'|'mouse_down'|'mouse_move'|'mouse_up'|'press'|'key_down'|'key_up'|'type'|'scroll'|'scroll_to'|'hover'|'wait'|'ui_action') plus that action's parameters (or `ms` for 'wait'). 'scroll_to' steps take `ref`/`selector`/`text`/`percent` (+`role`/`index`/`near_text`). 'ui_action' steps instead carry `tool`/`name`/`op`='ui_action' with semantic `action`='invoke'|'set_value' plus `ref`/`text` (+`index`/`role`/`near_text`/`window_id`/`snapshot_id`/`action_name`/`value`); a bare `invoke`/`set_value` action kind is likewise recognised as `ui_action`.",
                    "items": {"type": "object"},
                },
                "cadence": CADENCE_SCHEMA,
                "verify": {
                    "type": "string",
                    "enum": ["end", "each", "none"],
                    "default": "end",
                    "description": "Batch verification strategy: 'end' verifies once after all steps (default), 'each' verifies every step, 'none' skips verification.",
                },
                "stop_on_error": {"type": "boolean", "description": "Stop immediately if any step fails (default: true)."},
                "timeout_s": {
                    "type": "number",
                    "description": (
                        "Total batch deadline in seconds, passed through to the daemon unchanged. "
                        "Daemon口径 (`resolve_batch_timeout_s`): a positive explicit value wins, "
                        "clamped to a 600s maximum; when omitted/invalid/non-positive, the deadline "
                        "is derived from the step count as min(300, 0.8 * max(90, 4*n + 20)) seconds."
                    ),
                },
                "include_screenshot": {"type": "boolean", "description": "Capture and attach a post-batch PNG screenshot."},
                "max_width": {"type": "integer", "description": "Max width of attached screenshot (default: 1280)."},
            },
            ["steps"],
        ),
    },
    {
        "name": "ui_action",
        "description": (
            "Native AT-SPI semantic action on one desktop element: `action='invoke'` triggers the element's "
            "default AT-SPI action (or `action_name` when given), `action='set_value'` writes `value` via "
            "EditableText/Value (text inputs, sliders). Target by `ref` (preferred) or `text` substring over the "
            "active window's full AT-SPI tree (`index` picks the n-th hit). Returns Post-Action VerifyResult "
            "(light by default). Elements without an Action/Value interface return a structured error listing "
            "the element role/actions — never a silent success."
        ),
        "inputSchema": _schema(
            {
                "action": {
                    "type": "string",
                    "enum": ["invoke", "set_value"],
                    "description": "Semantic action kind (default: invoke).",
                },
                "ref": {"type": "string", "description": "Element handle from latest observe/ui_find (preferred, native elements only)."},
                "text": {"type": "string", "description": "Substring searched over the active/target window's full AT-SPI tree."},
                "index": {"type": "integer", "description": "0-based index among text matches (default: 0)."},
                "role": {"type": "string", "description": "Role filter for text resolution."},
                "near_text": {"type": "string", "description": "Anchor text for disambiguation."},
                "window_id": {"type": "integer", "description": "Native target Sway window id."},
                "snapshot_id": {"type": "string", "description": "Snapshot the ref belongs to (defaults to latest)."},
                "action_name": {"type": "string", "description": "AT-SPI action name for invoke (default: the element's first/default action)."},
                "value": {
                    "type": ["string", "number", "boolean"],
                    "description": "Value to write for action='set_value' (required then; numeric for Value/sliders).",
                },
                "verify": {
                    "type": "string",
                    "enum": ["full", "light", "none"],
                    "default": "light",
                    "description": "Post-action verification depth (default: light).",
                },
            },
            ["action"],
        ),
    },
    # --- Browser ---
    {
        "name": "browser_open",
        "description": (
            "Launch/navigate real headed Google Chrome Stable (`stealth_cdp` pipe or `zero_cdp`) to `url`. "
            "NetworkGuard blocks private LAN, link-local and cloud metadata targets by design (loopback/"
            "localhost targets on any port and path are allowed); file:// is allowed only under /workspace."
        ),
        "inputSchema": _schema(
            {
                "url": {"type": "string", "description": "Target HTTP/HTTPS URL (or about:blank)."},
                "new_tab": {"type": "boolean", "description": "Open in a new browser tab."},
                "mode": {
                    "type": "string",
                    "enum": ["stealth_cdp", "zero_cdp"],
                    "description": "Browser perception backend ('stealth_cdp' default, 'zero_cdp' for zero debug flags).",
                },
                "wait_until": {"type": "string", "enum": ["settled", "domcontentloaded", "none"]},
            },
            ["url"],
        ),
    },
    {
        "name": "browser_tabs",
        "description": "List open browser tabs with active tab indicator, titles, and URLs.",
        "inputSchema": _schema({}),
    },
    {
        "name": "browser_switch_tab",
        "description": "Activate or close a browser tab by `tab_id` or 0-based `index`.",
        "inputSchema": _schema(
            {
                "tab_id": {"type": "string"},
                "index": {"type": "integer"},
                "close": {"type": "boolean", "description": "Close target tab instead of switching to it."},
            }
        ),
    },
    {
        "name": "browser_nav",
        "description": "Navigate current browser tab (`back`, `forward`, `reload`, or `goto`).",
        "inputSchema": _schema(
            {
                "action": {"type": "string", "enum": ["back", "forward", "reload", "goto"]},
                "url": {"type": "string", "description": "Required when action='goto'."},
            },
            ["action"],
        ),
    },
    {
        "name": "browser_wait",
        "description": "Wait for page frame/network settle or specific text/selector appearance.",
        "inputSchema": _schema(
            {
                "selector": {"type": "string"},
                "text": {"type": "string"},
                "state": {"type": "string", "enum": ["settled", "visible", "hidden"]},
                "timeout_ms": {"type": "integer", "description": "Timeout in milliseconds (default: 10000)."},
            }
        ),
    },
    {
        "name": "browser_downloads",
        "description": "List completed and in-progress files in `/workspace/downloads`.",
        "inputSchema": _schema(
            {
                "wait_for_new": {"type": "boolean"},
                "timeout_ms": {"type": "integer"},
            }
        ),
    },
    {
        "name": "browser_eval",
        "description": (
            "Evaluates `expression` in an isolated world "
            "(Page.createIsolatedWorld, never Runtime.enable) unless world='main'. "
            "Once the env exclusive lock and the desktop ActionLock (needs_human takeover) pass, "
            "the agent has full browser control and any expression executes as-is. "
            "Result is untrusted-isolated and capped at 12KB."
        ),
        "inputSchema": _schema(
            {
                "expression": {"type": "string", "description": "JavaScript expression to evaluate."},
                "world": {
                    "type": "string",
                    "enum": ["isolated", "main"],
                    "default": "isolated",
                    "description": "'isolated' (default) creates an isolated world; 'main' runs in the page main world.",
                },
                "timeout_s": {
                    "type": "number",
                    "default": 10,
                    "description": "Eval timeout in seconds (default: 10, max: 30).",
                },
            },
            ["expression"],
        ),
    },
    # --- Desktop & Files ---
    {
        "name": "window_list",
        "description": "List all Sway Wayland & XWayland desktop windows (`id`, `app_id`, `title`, `focused`, `rect`).",
        "inputSchema": _schema({}),
    },
    {
        "name": "window_focus",
        "description": "Manage Sway windows (`focus`, `fullscreen`, `floating`, `tiled`, `close`) or switch physical `resolution`.",
        "inputSchema": _schema(
            {
                "window_id": {"type": "integer"},
                "title": {"type": "string"},
                "app_id": {"type": "string"},
                "action": {
                    "type": "string",
                    "enum": ["focus", "fullscreen", "floating", "tiled", "close", "resolution"],
                },
                "resolution": {
                    "type": "string",
                    "description": "Preset resolution e.g. '1920x1080', '1440x900', '1280x720' when action='resolution'.",
                },
            }
        ),
    },
    {
        "name": "app_launch",
        "description": "Launch a GUI desktop application inside Sway (auto-injecting AT-SPI2 / XWayland accessibility env for Qt/Electron).",
        "inputSchema": _schema(
            {
                "command": {"type": "string"},
                "argv": {"type": "array", "items": {"type": "string"}},
                "app_type": {"type": "string", "enum": ["auto", "wayland", "xwayland", "qt", "wine"]},
                "cwd": {"type": "string"},
                "env": {"type": "object", "additionalProperties": {"type": "string"}},
            }
        ),
    },
    {
        "name": "terminal_exec",
        "description": (
            "Execute a sandboxed shell command inside `/workspace` (guarded by SafetyReviewer), "
            "or poll a background job by `job_id`. "
            "Lock-free: does NOT require `env_select` or a `lock_token` and is not blocked by desktop "
            "locks (another agent's env lock or human takeover); use `env` to pick the target environment "
            "(defaults to `default_env`). "
            "Result keeps stdout and stderr as SEPARATE fields plus returncode: on failure read `stderr` "
            "(e.g. returncode 127 means command not found, named on stderr) — streams are never merged. "
            "cwd is confined to /workspace."
        ),
        "inputSchema": _schema(
            {
                "env": {
                    "type": "string",
                    "description": "Target environment name (defaults to `cfg.default_env` / first configured env).",
                },
                "command": {"type": "string"},
                "argv": {"type": "array", "items": {"type": "string"}},
                "cwd": {"type": "string", "description": "Working directory inside sandbox (default: /workspace)."},
                "timeout_ms": {
                    "type": "integer",
                    "description": "Timeout in ms (default: 60000; foreground max 120000, background max 600000).",
                },
                "background": {
                    "type": "boolean",
                    "description": "Run asynchronously in background and return `job_id` immediately (default: false).",
                },
                "job_id": {
                    "type": "string",
                    "description": "Poll status/output of an existing background job by passing `job_id` without `command`/`argv`.",
                },
            }
        ),
    },
    {
        "name": "clipboard_get",
        "description": "Read current Wayland desktop clipboard text (`wl-paste`).",
        "inputSchema": _schema({}),
    },
    {
        "name": "clipboard_set",
        "description": "Write UTF-8 text directly to Wayland desktop clipboard (`wl-copy`).",
        "inputSchema": _schema(
            {"text": {"type": "string", "description": "Clipboard text to set."}},
            ["text"],
        ),
    },
    {
        "name": "file_stage",
        "description": (
            "List, upload, download, or delete staged files (up to 128 MiB) in `/workspace/uploads` (default), "
            "`/workspace/downloads`, or `/workspace` (`box='workspace'`)."
        ),
        "inputSchema": _schema(
            {
                "action": {"type": "string", "enum": ["list", "upload", "download", "delete"]},
                "box": {"type": "string", "enum": ["uploads", "downloads", "workspace"], "description": "Target directory box (default: uploads)."},
                "filename": {"type": "string"},
                "path": {"type": "string"},
                "content_b64": {"type": "string", "description": "Base64 file payload when action='upload'."},
            },
            ["action"],
        ),
    },
    {
        "name": "file_transfer_token",
        "description": (
            "Mint a short-lived, strictly `/files/*`-scoped file transfer token (`gdf_...`) for one environment, so a "
            "download accelerator or script never needs the master OAuth bearer token. The reply carries `base_url`, "
            "endpoint URLs, the supported parallel protocols (`http-range-parallel` resumable download via "
            "`Accept-Ranges`/`ETag`/`If-Range`; `multipart-chunk-parallel` upload via init/part/status/complete) and "
            "ready-to-run `aria2c -x 16 -s 16`, `axel`/`curl` recipes. Tokens expire in `ttl_seconds` (60..3600, "
            "default 900), can be limited to `scope=download|upload|read_write` and optionally pinned to one `box` "
            "and one relative `path`. They are REFUSED by `/mcp` and `/api/ui/*` (401), so they are safe to hand to "
            "aria2c, IDM or a teammate's shell."
        ),
        "inputSchema": _schema(
            {
                "env": {
                    "type": "string",
                    "description": "Environment to bind the token to (defaults to the current/locked env, then `cfg.default_env`). The caller's `allowed_envs` is enforced.",
                },
                "scope": {
                    "type": "string",
                    "enum": ["download", "upload", "read_write"],
                    "description": "Capability scope (default: read_write). 'download' allows list/info/download; 'upload' allows init/part/status/complete/abort/upload; 'read_write' allows everything on /files/*.",
                },
                "box": {
                    "type": "string",
                    "enum": ["uploads", "downloads", "workspace"],
                    "description": "Optional box restriction: requests for any other box get 403.",
                },
                "path": {
                    "type": "string",
                    "description": "Optional box-relative path restriction (exact path or subtree); requests outside it get 403.",
                },
                "ttl_seconds": {
                    "type": "integer",
                    "minimum": 60,
                    "maximum": 3600,
                    "description": "Token lifetime in seconds (default: 900, clamped to 60..3600).",
                },
            }
        ),
    },
    # --- HITL & Session ---
    {
        "name": "request_human",
        "description": (
            "Trigger Human-in-the-Loop (`needs_human`) alert banner on Web Desktop Console (`/ui`) only when "
            "you have tried to handle a task 3 consecutive times with no visible improvement, or the user asks "
            "you to request a human in that situation. Use it as sparingly as possible to keep the user experience smooth."
        ),
        "inputSchema": _schema(
            {
                "reason": {"type": "string", "description": "Clear message shown to human operator on /ui banner."},
                "blocking": {"type": "boolean", "description": "Wait until human clicks [Hand back to AI]."},
                "timeout_ms": {"type": "integer", "description": "Max wait time when blocking=true (default: 300000)."},
            },
            ["reason"],
        ),
    },
    {
        "name": "env_list",
        "description": (
            "List sandbox environments visible to this MCP client (filtered by its `allowed_envs`; local stdio sees all), "
            "their ports/GPU/profile, daemon reachability, and exclusive lock owner (`lock`). Never returns secrets."
        ),
        "inputSchema": _schema({}),
    },
    {
        "name": "env_create",
        "description": (
            "Create a new isolated sandbox environment (separate container, Chrome profile, workspace, auto-assigned daemon/VNC ports) "
            "and optionally start it now. Pass `agent_name` + `purpose` together to take the exclusive lock before startup and receive "
            "a one-time `lock_token` (pass this `lock_token` on subsequent desktop/GUI/browser/locked operational tool calls without needing to call `env_select`; "
            "`terminal_exec` is lock-free and only needs the optional `env`). "
            "On an already-existing env the caller must be within its `allowed_envs` (no auto-grant)."
        ),
        "inputSchema": _schema(
            {
                "name": {"type": "string", "description": "Environment name: 1-32 chars of [a-z0-9][a-z0-9_-]*."},
                "profile": {"type": "string", "description": "Browser profile name (defaults to environment name)."},
                "gpu_mode": {"type": "string", "enum": ["intel", "nvidia", "wsl2", "cpu"]},
                "resolution": {"type": "string", "description": "Screen resolution such as 1920x1080."},
                "start": {"type": "boolean", "description": "Start the sandbox container immediately (default: true)."},
                "agent_name": {"type": "string", "description": "Stable agent identity for the exclusive lock (pair with purpose)."},
                "purpose": {"type": "string", "description": "Short human-readable reason for holding the lock (pair with agent_name)."},
                "lock_token": {
                    "type": "string",
                    "description": "Existing lock token; required (with the holder client) to renew while pre-locking.",
                },
                "lock_ttl": {
                    "type": "integer",
                    "description": "Pre-lock lifetime in seconds when agent_name+purpose are passed (default 3600, max 86400; same clamp as env_select).",
                },
            },
            ["name"],
        ),
    },
    {
        "name": "env_select",
        "description": (
            "Take (or renew) the exclusive lock on `env`, optionally start it if down, and return a short "
            "`lock_token`. Pass this `lock_token` as an argument in EVERY subsequent desktop/GUI/browser "
            "operational tool call to route directly to `env` and prove exclusive ownership (multiple parallel "
            "agents can share one MCP connection). `terminal_exec` is lock-free and does not require this lock. "
            "`agent_name` + `purpose` are REQUIRED: another agent holding the lock returns error='env_locked' "
            "with `locked_by` and the container is NOT started. Renew by passing the original `lock_token` "
            "(`lock_ttl` seconds, max 86400). If any tool returns error='env_offline', call this once with "
            "start_if_down=true (pass your existing `lock_token` only when renewing) and then retry the original call."
        ),
        "inputSchema": _schema(
            {
                "env": {"type": "string", "description": "Target environment name (from env_list)."},
                "agent_name": {"type": "string", "description": "Stable agent identity recorded on the lock (required)."},
                "purpose": {"type": "string", "description": "Short human-readable reason for holding the lock (required)."},
                "lock_token": {"type": "string", "description": "Existing lock token to renew instead of acquiring a new lock."},
                "lock_ttl": {
                    "type": "integer",
                    "description": "Lock lifetime in seconds after acquiring/renewing (default 3600, max 86400).",
                },
                "start_if_down": {"type": "boolean", "description": "Start the environment when its daemon is unreachable (default: false)."},
            },
            ["env", "agent_name", "purpose"],
        ),
    },
    {
        "name": "env_unlock",
        "description": (
            "Release this client's exclusive lock on `env` using the one-time `lock_token` from env_select. "
            "When the environment is not locked returns ok=true with was_locked=false."
        ),
        "inputSchema": _schema(
            {
                "env": {"type": "string", "description": "Locked environment name."},
                "lock_token": {"type": "string", "description": "Token returned by env_select/env_create."},
            },
            ["env", "lock_token"],
        ),
    },
    {
        "name": "env_stop",
        "description": (
            "Stop a sandbox environment container. If it is locked, `lock_token` is required and only the holder may stop it. "
            "The lock is released after a successful stop by default; pass release_lock=false to keep ownership."
        ),
        "inputSchema": _schema(
            {
                "env": {"type": "string", "description": "Environment to stop."},
                "lock_token": {"type": "string", "description": "Required when the environment is locked."},
                "claim_token": {
                    "type": "string",
                    "description": "Optional retry credential: the claim_token from a previous failed env_stop response; re-arms this client's retained stop-claim (same client only). Accepted alongside/as `lock_token`.",
                },
                "release_lock": {"type": "boolean", "description": "Release the lock after a successful stop (default: true)."},
            },
            ["env"],
        ),
    },
    {
        "name": "env_delete",
        "description": (
            "Permanently delete an environment: stop container, remove Quadlet unit, revoke its OAuth/UI tokens, drop its lock and config, "
            "and delete its workspace only when it lives under state_dir/envs/<name>. Browser profile and `.snapshots` are preserved. "
            "Refuses to delete protected environments (protected=true); `confirm` must exactly equal `env`. "
            "`lock_token` is REQUIRED when the environment is locked (only the current lock holder, presenting its token, may delete it); "
            "an unlocked environment may be deleted without a token — deletion atomically claims the env so a concurrent "
            "env_select cannot grab it mid-purge."
        ),
        "inputSchema": _schema(
            {
                "env": {"type": "string", "description": "Environment to delete (must not be protected)."},
                "confirm": {"type": "string", "description": "Must exactly equal `env` to confirm the destructive action."},
                "lock_token": {
                    "type": "string",
                    "description": "Holder lock token from env_select/env_create; required only when the env is locked (omit when unlocked).",
                },
                "claim_token": {
                    "type": "string",
                    "description": "Optional retry credential: the claim_token from a previous failed env_delete response; re-arms this client's retained delete-claim or cleans it up (same client only). Accepted alongside/as `lock_token`.",
                },
            },
            ["env", "confirm"],
        ),
    },
    {
        "name": "profile_list",
        "description": "List persistent browser/desktop profiles, fingerprint metadata, lock status, and snapshot counts.",
        "inputSchema": _schema({}),
    },
    {
        "name": "session_snapshot",
        "description": (
            "Create, list, rollback, clone, or delete OFFLINE disk snapshots of the whole browser Profile directory (login state). "
            "This is NOT an in-page undo: rollback stops Chrome and replaces profile files, and create refuses while the profile owner is active. "
            "Do not call it to undo a misclick or form entry on a live page — re-observe and correct in-page, or request_human."
        ),
        "inputSchema": _schema(
            {
                "action": {"type": "string", "enum": ["list", "create", "rollback", "clone", "delete"]},
                "profile_name": {"type": "string", "description": "Target profile (defaults to environment profile)."},
                "snapshot_name": {"type": "string", "description": "Snapshot identifier (required for create/rollback/delete)."},
                "target_profile_name": {"type": "string", "description": "New destination profile name when action='clone'."},
            },
            ["action"],
        ),
    },
    # --- Browser Credential Vault (cross-env reusable login state) ---
    {
        "name": "credential_list",
        "description": (
            "List saved reusable browser login credentials from the host vault (titles, sites, domains, accounts, "
            "captured/updated/last-used timestamps, expiry status, tags). Never exposes raw cookie or token values. "
            "Can be called before env_create/env_select (no lock_token required)."
        ),
        "inputSchema": _schema(
            {
                "query": {"type": "string", "description": "Case-insensitive search across title, site, account, notes, domains, tags."},
                "site": {"type": "string", "description": "Filter by site URL or base domain."},
                "domain": {"type": "string", "description": "Filter by domain match."},
                "account": {"type": "string", "description": "Filter by account/username substring."},
                "tag": {"type": "string", "description": "Filter by exact tag."},
                "limit": {"type": "integer", "description": "Max entries to return (default 100, max 500)."},
            }
        ),
    },
    {
        "name": "credential_manage",
        "description": (
            "Inspect metadata (`get`), edit metadata (`update`: title/site/account/domains/tags/notes), or `delete` "
            "a saved browser credential in the host vault. Never exposes raw cookie/token values (no lock_token required)."
        ),
        "inputSchema": _schema(
            {
                "action": {"type": "string", "enum": ["get", "update", "delete"]},
                "credential_id": {"type": "string", "description": "Target credential ID (e.g. 'cred_...')."},
                "title": {"type": "string", "description": "Updated human-readable title (for action='update')."},
                "site": {"type": "string", "description": "Updated primary site URL (for action='update')."},
                "account": {"type": "string", "description": "Updated account/username label (for action='update')."},
                "domains": {"type": "array", "items": {"type": "string"}, "description": "Updated domain allowlist (for action='update')."},
                "tags": {"type": "array", "items": {"type": "string"}, "description": "Updated tags (for action='update')."},
                "notes": {"type": "string", "description": "Updated notes (for action='update')."},
            },
            ["action", "credential_id"],
        ),
    },
    {
        "name": "credential_save",
        "description": (
            "Salvage browser login state (cookies incl. HttpOnly + matching open-tab localStorage) from the locked "
            "environment's Chrome into the host Credential Vault so it survives `env_delete` and can be reused by "
            "any other environment. Raw secrets stay on the host and are never returned to the agent."
        ),
        "inputSchema": _schema(
            {
                "title": {"type": "string", "description": "Human-readable label (defaults to active page title / host)."},
                "site": {"type": "string", "description": "Site URL (defaults to active browser tab URL)."},
                "account": {"type": "string", "description": "Account/username label for disambiguation."},
                "domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Domains to capture (defaults to base domain of `site`).",
                },
                "include_all_domains": {"type": "boolean", "description": "Capture all cookies in the browser profile instead of scoping to `domains` (default: false)."},
                "include_local_storage": {"type": "boolean", "description": "Capture localStorage from matching open tabs (default: true)."},
                "include_session_storage": {"type": "boolean", "description": "Also capture sessionStorage from matching open tabs (default: false)."},
                "start_browser_if_stopped": {"type": "boolean", "description": "Start Chrome in stealth_cdp if stopped to read its profile cookies (default: true)."},
                "tags": {"type": "array", "items": {"type": "string"}},
                "notes": {"type": "string"},
                "credential_id": {"type": "string", "description": "Optional existing credential_id to refresh in place."},
            }
        ),
    },
    {
        "name": "credential_apply",
        "description": (
            "Inject a saved credential from the host Credential Vault directly into the locked environment's Chrome "
            "(cookies + origin localStorage) and optionally open the target site, without exposing raw secrets to the agent."
        ),
        "inputSchema": _schema(
            {
                "credential_id": {"type": "string", "description": "Saved credential ID from credential_list."},
                "open_site": {"type": "boolean", "description": "Navigate to `url` or saved `site` after injecting (default: true)."},
                "url": {"type": "string", "description": "Optional override URL to open after injecting."},
                "clear_existing": {"type": "boolean", "description": "Delete existing cookies for matching domains before injecting (default: false)."},
                "wait_until": {"type": "string", "enum": ["settled", "domcontentloaded", "none"], "default": "settled"},
            },
            ["credential_id"],
        ),
    },
]

ENV_MANAGEMENT_TOOLS = frozenset(
    {
        "env_list",
        "env_create",
        "env_select",
        "env_unlock",
        "env_stop",
        "env_delete",
        "credential_list",
        "credential_manage",
        "file_transfer_token",
    }
)

LOCK_TOKEN_SCHEMA: dict[str, Any] = {
    "type": "string",
    "description": (
        "Short lock_token returned by env_select (or env_create with agent_name+purpose). "
        "Required on desktop/GUI/browser/locked operational tool calls (not on lock-free "
        "`terminal_exec`, which accepts optional `env`): routes directly to that locked "
        "environment and proves exclusive ownership."
    ),
}

for _tool_def in TOOLS:
    if _tool_def["name"] in ENV_MANAGEMENT_TOOLS:
        continue
    _schema_obj = _tool_def["inputSchema"]
    _props = _schema_obj.setdefault("properties", {})
    _req = _schema_obj.setdefault("required", [])
    if _tool_def["name"] == "terminal_exec":
        # Environment exec is lock-free: keep `lock_token` as an optional
        # routing/back-compat property but never require it.
        _props["lock_token"] = {
            "type": "string",
            "description": (
                "Optional lock_token from env_select. `terminal_exec` is lock-free and does not require "
                "it; when provided it routes to the locked environment (validated like desktop tools)."
            ),
        }
        if "lock_token" in _req:
            _req.remove("lock_token")
        continue
    _props["lock_token"] = LOCK_TOKEN_SCHEMA
    if "lock_token" not in _req:
        _req.append("lock_token")
