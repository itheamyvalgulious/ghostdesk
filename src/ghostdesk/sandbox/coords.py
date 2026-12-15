"""Unified 4-space coordinate mapper (`CoordinateMapper`) with <= 1px viewport-to-screen accuracy.

Converts across:
1. CDP CSS viewport `(vx, vy, vw, vh)` (+ nested iframe CSS offsets, visualViewport scale/offset,
   devicePixelRatio, and dynamically calibrated Chrome top UI chrome height from Sway `content_rect_screen`)
   -> physical screen `[sx, sy, sw, sh]`.
2. AT-SPI2 window/desktop coordinates -> physical screen `[sx, sy, sw, sh]`.
3. Physical screen coordinates (identity + bounds normalization).
4. VLM downscaled screenshot coordinates (`max_width=1280` or region crop) -> physical screen.
5. Normalized screen per-mille coordinates (`coord_space="norm1000"`, 0-999) -> physical screen.

Coordinate spaces exposed to callers (`coord_space`):
- `screen`  : physical screen pixels (DEFAULT; never re-scaled by any screenshot size).
- `norm1000`: integer 0-999 per-mille of the physical screen (immune to VLM resizing).
- `auto` / `vlm` / `screenshot`: legacy opt-in, scales from the last `observe`/`screenshot`
  image size (1280 px wide) back to physical pixels. Kept for compatibility only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

NORM1000_MAX = 999
"""Highest value of the `norm1000` coordinate space (0 and 999 are both on-screen)."""


@dataclass
class BrowserViewportCalibration:
    """Live geometry calibration connecting Chrome's Sway window to its Blink CSS viewport."""

    window_x: int
    window_y: int
    window_width: int
    window_height: int
    css_viewport_width: float
    css_viewport_height: float
    dpr: float
    chrome_top_offset: float
    chrome_left_offset: float
    visual_scale: float = 1.0
    visual_offset_x: float = 0.0
    visual_offset_y: float = 0.0


class CoordinateMapper:
    """Stateless & stateful coordinate conversion engine across all 4 GhostDesk coordinate spaces."""

    def __init__(self, screen_size: tuple[int, int] = (1920, 1080)) -> None:
        self.screen_w, self.screen_h = int(screen_size[0]), int(screen_size[1])
        self.last_browser_calibration: BrowserViewportCalibration | None = None
        self._clean_top_offset_by_win_h: dict[int, float] = {}

    def set_screen_size(self, width: int, height: int) -> None:
        self.screen_w = max(1, int(width))
        self.screen_h = max(1, int(height))

    def calibrate_browser_viewport(
        self,
        chrome_window: dict[str, Any] | None,
        layout_metrics: dict[str, Any] | None,
        dpr_override: float | None = None,
        chrome_top_offset_override: float | None = None,
    ) -> BrowserViewportCalibration:
        """Compute exact Chrome top UI height & DPR from Sway `content_rect_screen` + CDP layoutMetrics."""
        if chrome_window:
            crect = chrome_window.get("content_rect_screen") or chrome_window.get("rect") or {}
            wx = int(crect.get("x", 0))
            wy = int(crect.get("y", 0))
            ww = int(crect.get("width") or self.screen_w)
            wh = int(crect.get("height") or self.screen_h)
        else:
            wx, wy, ww, wh = 0, 0, self.screen_w, self.screen_h

        lm = layout_metrics or {}
        css_lv = lm.get("cssLayoutViewport") or lm.get("layoutViewport") or {}
        phys_lv = lm.get("layoutViewport") or css_lv
        css_vv = lm.get("cssVisualViewport") or lm.get("visualViewport") or {}
        css_cs = lm.get("cssContentSize") or lm.get("contentSize") or {}

        css_w = float(css_lv.get("clientWidth") or ww)
        css_h = float(css_lv.get("clientHeight") or max(1, wh - 87))
        phys_w = float(phys_lv.get("clientWidth") or css_w)
        content_w = float(css_cs.get("width") or css_w)

        if dpr_override is not None and dpr_override > 0:
            dpr = float(dpr_override)
        elif lm.get("devicePixelRatio"):
            dpr = float(lm["devicePixelRatio"])
        elif css_w > 0 and phys_w > 0 and "cssLayoutViewport" in lm and "layoutViewport" in lm:
            ratio = phys_w / css_w
            # Snap very close ratios (e.g. 0.9995..1.0005) to exact 1.0 to avoid 1px rounding drift
            dpr = 1.0 if abs(ratio - 1.0) < 0.005 else round(ratio, 4)
        else:
            dpr = 1.0

        vp_phys_h = css_h * dpr

        if chrome_top_offset_override is not None:
            top_offset = float(chrome_top_offset_override)
        else:
            raw_top_diff = max(0.0, float(wh) - vp_phys_h)
            has_horiz_scrollbar = content_w > (css_w + 1.0)
            if not has_horiz_scrollbar:
                top_offset = raw_top_diff
                self._clean_top_offset_by_win_h[wh] = top_offset
            elif wh in self._clean_top_offset_by_win_h:
                # Bottom horizontal scrollbar shrinks clientHeight without moving top Chrome UI
                top_offset = self._clean_top_offset_by_win_h[wh]
            else:
                # Estimate ~15px bottom horizontal scrollbar thickness scaled by DPR
                top_offset = max(0.0, raw_top_diff - 15.0 * dpr)

        # Sway's `content_rect_screen` already excludes Sway's 2px window border (`window_rect.x`).
        # Any remaining width difference (`ww - css_w * dpr`, typically ~15px) is the right-hand
        # vertical scrollbar, NOT a left margin — web content starts at x=0 inside content_rect_screen.
        left_offset = 0.0

        vis_scale = float(css_vv.get("scale") or 1.0)
        vis_off_x = float(css_vv.get("offsetX") or 0.0)
        vis_off_y = float(css_vv.get("offsetY") or 0.0)

        cal = BrowserViewportCalibration(
            window_x=wx,
            window_y=wy,
            window_width=ww,
            window_height=wh,
            css_viewport_width=css_w,
            css_viewport_height=css_h,
            dpr=dpr,
            chrome_top_offset=top_offset,
            chrome_left_offset=left_offset,
            visual_scale=vis_scale,
            visual_offset_x=vis_off_x,
            visual_offset_y=vis_off_y,
        )
        self.last_browser_calibration = cal
        return cal

    def cdp_viewport_to_screen(
        self,
        bbox_viewport: list[float] | tuple[float, float, float, float],
        chrome_window: dict[str, Any] | None = None,
        layout_metrics: dict[str, Any] | None = None,
        frame_offset_css: tuple[float, float] = (0.0, 0.0),
        calibration: BrowserViewportCalibration | None = None,
        dpr_override: float | None = None,
        chrome_top_offset_override: float | None = None,
    ) -> tuple[list[int], bool]:
        """Map CDP CSS viewport `[vx, vy, vw, vh]` (+ iframe CSS offset) to screen `[sx, sy, sw, sh]`.

        Returns `(bbox_screen, is_offscreen)`.
        """
        cal = calibration or self.calibrate_browser_viewport(
            chrome_window=chrome_window,
            layout_metrics=layout_metrics,
            dpr_override=dpr_override,
            chrome_top_offset_override=chrome_top_offset_override,
        )

        vx = float(bbox_viewport[0]) + float(frame_offset_css[0])
        vy = float(bbox_viewport[1]) + float(frame_offset_css[1])
        vw = max(0.0, float(bbox_viewport[2]))
        vh = max(0.0, float(bbox_viewport[3]))

        # Check visibility inside Chrome's CSS layout viewport before mapping to global screen
        cx_css = vx + vw * 0.5
        cy_css = vy + vh * 0.5
        is_offscreen = (
            vx + vw <= 1.0
            or vy + vh <= 1.0
            or vx >= cal.css_viewport_width - 1.0
            or vy >= cal.css_viewport_height - 1.0
            or not (0.0 <= cx_css <= cal.css_viewport_width and 0.0 <= cy_css <= cal.css_viewport_height)
        )

        vx_vis = (vx - cal.visual_offset_x) * cal.visual_scale
        vy_vis = (vy - cal.visual_offset_y) * cal.visual_scale

        sx_f, sy_f = self.css_viewport_to_physical_point(
            vx_vis,
            vy_vis,
            window_x=cal.window_x,
            window_y=cal.window_y,
            chrome_top_offset=cal.chrome_top_offset,
            chrome_left_offset=cal.chrome_left_offset,
            dpr=cal.dpr,
        )
        sx = int(round(sx_f))
        sy = int(round(sy_f))
        sw = max(1, int(round(vw * cal.visual_scale * cal.dpr)))
        sh = max(1, int(round(vh * cal.visual_scale * cal.dpr)))

        # Also mark offscreen if physical coordinates fall outside screen output bounds
        if sx + sw <= 0 or sy + sh <= 0 or sx >= self.screen_w or sy >= self.screen_h:
            is_offscreen = True

        return ([sx, sy, sw, sh], is_offscreen)

    @staticmethod
    def css_viewport_to_physical_point(
        vx: float,
        vy: float,
        *,
        window_x: float = 0.0,
        window_y: float = 0.0,
        chrome_top_offset: float = 0.0,
        chrome_left_offset: float = 0.0,
        dpr: float = 1.0,
    ) -> tuple[float, float]:
        """Map one CSS-viewport point `(vx, vy)` to physical screen `(sx, sy)` (pure)."""
        scale = float(dpr) if dpr and float(dpr) > 0 else 1.0
        return (
            float(window_x) + float(chrome_left_offset or 0.0) + float(vx) * scale,
            float(window_y) + float(chrome_top_offset or 0.0) + float(vy) * scale,
        )

    def atspi_to_screen(
        self,
        bbox_atspi: list[int] | tuple[int, int, int, int],
        sway_window: dict[str, Any] | None = None,
        root_frame_bbox: list[int] | tuple[int, int, int, int] | None = None,
    ) -> tuple[list[int], bool]:
        """Map AT-SPI2 coordinates to physical screen `[sx, sy, sw, sh]`, correcting Wayland `(0,0)`."""
        ax, ay, aw, ah = (
            int(bbox_atspi[0]),
            int(bbox_atspi[1]),
            max(1, int(bbox_atspi[2])),
            max(1, int(bbox_atspi[3])),
        )
        if sway_window is not None:
            crect = sway_window.get("content_rect_screen") or sway_window.get("rect") or {}
            wx = int(crect.get("x", 0))
            wy = int(crect.get("y", 0))
            rfx = int(root_frame_bbox[0]) if root_frame_bbox and len(root_frame_bbox) >= 2 else 0
            rfy = int(root_frame_bbox[1]) if root_frame_bbox and len(root_frame_bbox) >= 2 else 0
            if (abs(wx - rfx) > 3 or abs(wy - rfy) > 3) and abs(rfx) <= 48 and abs(rfy) <= 64:
                if ax < wx - 4 or ay < wy - 4 or (rfx == 0 and rfy == 0 and (wx > 0 or wy > 0)):
                    ax += wx - rfx
                    ay += wy - rfy

        offscreen = ax + aw <= 0 or ay + ah <= 0 or ax >= self.screen_w or ay >= self.screen_h
        return ([ax, ay, aw, ah], offscreen)

    def screen_to_screen(
        self,
        bbox_or_point: list[int | float] | tuple[int | float, ...],
    ) -> list[int]:
        """Identity mapping with rounding and non-negative size enforcement."""
        if len(bbox_or_point) == 2:
            px = max(0, min(self.screen_w - 1, int(round(float(bbox_or_point[0])))))
            py = max(0, min(self.screen_h - 1, int(round(float(bbox_or_point[1])))))
            return [px, py]
        if len(bbox_or_point) == 4:
            sx = int(round(float(bbox_or_point[0])))
            sy = int(round(float(bbox_or_point[1])))
            sw = max(1, int(round(float(bbox_or_point[2]))))
            sh = max(1, int(round(float(bbox_or_point[3]))))
            return [sx, sy, sw, sh]
        raise ValueError("Expected 2-element point [x, y] or 4-element bbox [x, y, w, h]")

    def norm1000_to_screen(
        self,
        bbox_or_point: list[int | float] | tuple[int | float, ...],
        screen_size: tuple[int, int] | list[int] | None = None,
    ) -> list[int]:
        """Convert `norm1000` per-mille coordinates (0-999) into physical screen pixels.

        Point convention (inclusive): `0` maps to the first pixel and
        `NORM1000_MAX` (999) maps to the last on-screen pixel, so both
        boundaries are addressable; out-of-range input is clamped to stay
        on screen instead of producing negative/huge targets.

        Rectangle convention (half-open / exclusive far edge): a
        `[x, y, w, h]` box is converted by its two edges — `left`/`top`
        and `right = x + w` / `bottom = y + h` are each mapped through
        the edge mapping `0..1000 -> 0..span` and the size is their
        difference. The far edge `1000` therefore maps one pixel past
        the last on-screen pixel (to `span`), so a full-screen box
        `(0, 0, 1000, 1000)` measures exactly `(span_w, span_h)` instead
        of `span - 1`. The one-pixel difference from the point
        convention is deliberate: points name pixels (inclusive), rect
        far edges name the boundary after the last covered pixel.
        """
        scr_w, scr_h = (
            (int(screen_size[0]), int(screen_size[1])) if screen_size else (self.screen_w, self.screen_h)
        )
        scr_w = max(1, scr_w)
        scr_h = max(1, scr_h)

        def _norm(value: float, span: int) -> int:
            v = max(0.0, min(float(NORM1000_MAX), float(value)))
            return int(round(v / NORM1000_MAX * (span - 1)))

        def _edge(value: float, span: int) -> int:
            v = max(0.0, min(1000.0, float(value)))
            return int(round(v / 1000.0 * span))

        if len(bbox_or_point) == 2:
            return [
                max(0, min(scr_w - 1, _norm(bbox_or_point[0], scr_w))),
                max(0, min(scr_h - 1, _norm(bbox_or_point[1], scr_h))),
            ]
        if len(bbox_or_point) == 4:
            x, y = float(bbox_or_point[0]), float(bbox_or_point[1])
            w, h = max(0.0, float(bbox_or_point[2])), max(0.0, float(bbox_or_point[3]))
            left = min(_edge(x, scr_w), scr_w - 1)
            top = min(_edge(y, scr_h), scr_h - 1)
            right = _edge(x + w, scr_w)
            bottom = _edge(y + h, scr_h)
            return [
                left,
                top,
                max(1, right - left),
                max(1, bottom - top),
            ]
        raise ValueError("Expected 2-element point [x, y] or 4-element bbox [x, y, w, h] (norm1000)")

    def vlm_to_screen(
        self,
        bbox_or_point: list[int | float] | tuple[int | float, ...],
        image_size: tuple[int, int] | list[int],
        region_offset: tuple[int, int] | list[int] = (0, 0),
        source_region_size: tuple[int, int] | list[int] | None = None,
    ) -> list[int]:
        """Convert VLM downscaled image coordinates (e.g. `max_width=1280`) back to physical screen."""
        img_w = max(1, int(image_size[0]))
        img_h = max(1, int(image_size[1]))
        base_w = int(source_region_size[0]) if source_region_size else self.screen_w
        base_h = int(source_region_size[1]) if source_region_size else self.screen_h

        scale_x = float(base_w) / float(img_w)
        scale_y = float(base_h) / float(img_h)
        off_x, off_y = int(region_offset[0]), int(region_offset[1])

        if len(bbox_or_point) == 2:
            sx = int(round(off_x + float(bbox_or_point[0]) * scale_x))
            sy = int(round(off_y + float(bbox_or_point[1]) * scale_y))
            sx = max(0, min(self.screen_w - 1, sx))
            sy = max(0, min(self.screen_h - 1, sy))
            return [sx, sy]

        if len(bbox_or_point) == 4:
            sx = int(round(off_x + float(bbox_or_point[0]) * scale_x))
            sy = int(round(off_y + float(bbox_or_point[1]) * scale_y))
            sw = max(1, int(round(float(bbox_or_point[2]) * scale_x)))
            sh = max(1, int(round(float(bbox_or_point[3]) * scale_y)))
            return [sx, sy, sw, sh]

        raise ValueError("Expected 2-element point [x, y] or 4-element bbox [x, y, w, h]")
