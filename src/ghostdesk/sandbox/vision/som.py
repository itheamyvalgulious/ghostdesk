"""Set-of-Mark (`@e1..@eN`) screenshot annotator, OpenCV icon candidate detector, and `crop_zoom`."""

from __future__ import annotations

import io
import logging
from typing import Any

import numpy as np
from PIL import Image, ImageDraw, ImageFont

from ghostdesk.models import ElementSource, UIElement

logger = logging.getLogger(__name__)

# Color-coded RGB palette by perception source
SOURCE_COLORS: dict[str, tuple[int, int, int]] = {
    ElementSource.CDP_AX.value: (0, 180, 216),   # Cyan / Blue
    ElementSource.ATSPI.value: (16, 185, 129),   # Emerald Green
    ElementSource.OCR.value: (245, 158, 11),     # Amber / Orange
    ElementSource.VISION.value: (236, 72, 153),  # Magenta
}

FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
    "/usr/share/fonts/truetype/freefont/FreeSansBold.ttf",
)


def compute_iou_and_containment(
    box_a: list[int] | tuple[int, int, int, int],
    box_b: list[int] | tuple[int, int, int, int],
) -> tuple[float, float]:
    """Return `(iou, containment_of_a_in_b)` for `[x, y, w, h]` rectangles."""
    ax, ay, aw, ah = float(box_a[0]), float(box_a[1]), float(box_a[2]), float(box_a[3])
    bx, by, bw, bh = float(box_b[0]), float(box_b[1]), float(box_b[2]), float(box_b[3])
    if aw <= 0 or ah <= 0 or bw <= 0 or bh <= 0:
        return (0.0, 0.0)

    ix0 = max(ax, bx)
    iy0 = max(ay, by)
    ix1 = min(ax + aw, bx + bw)
    iy1 = min(ay + ah, by + bh)
    iw = max(0.0, ix1 - ix0)
    ih = max(0.0, iy1 - iy0)
    inter = iw * ih
    if inter <= 0.0:
        return (0.0, 0.0)

    area_a = aw * ah
    area_b = bw * bh
    union = area_a + area_b - inter
    return (inter / max(union, 1e-6), inter / max(area_a, 1e-6))


class SomAnnotator:
    """Draws color-coded Set-of-Mark overlays, detects unlabeled icon widgets, and crops 1:1 zooms."""

    def __init__(self) -> None:
        self._font_cache: dict[int, ImageFont.FreeTypeFont | ImageFont.ImageFont] = {}

    def _get_font(self, size: int = 13) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
        if size in self._font_cache:
            return self._font_cache[size]
        for path in FONT_CANDIDATES:
            try:
                f = ImageFont.truetype(path, size=size)
                self._font_cache[size] = f
                return f
            except Exception:
                continue
        f_def = ImageFont.load_default()
        self._font_cache[size] = f_def
        return f_def

    def annotate(
        self,
        screenshot_bytes: bytes,
        elements: list[UIElement],
        max_width: int | None = None,
        region_offset: tuple[int, int] = (0, 0),
    ) -> tuple[bytes, int, int]:
        """Render crisp Set-of-Mark bounding boxes and high-contrast pill tags (`@e1..@eN`).

        If `max_width` is specified and smaller than image width, scales the canvas first and draws
        crisp native-resolution labels on the target canvas so VLM text tags never blur.
        """
        with Image.open(io.BytesIO(screenshot_bytes)) as src_im:
            orig_w, orig_h = src_im.size
            base = src_im.convert("RGBA")

        scale = 1.0
        if max_width and max_width > 0 and orig_w > max_width:
            scale = float(max_width) / float(orig_w)
            out_w = int(round(orig_w * scale))
            out_h = max(1, int(round(orig_h * scale)))
            base = base.resize((out_w, out_h), Image.Resampling.LANCZOS)
        else:
            out_w, out_h = orig_w, orig_h

        overlay = Image.new("RGBA", (out_w, out_h), (0, 0, 0, 0))
        draw = ImageDraw.Draw(overlay)
        font = self._get_font(12 if out_w <= 1366 else 13)

        off_x, off_y = int(region_offset[0]), int(region_offset[1])
        placed_pills: list[tuple[int, int, int, int]] = []

        for el in elements:
            if "offscreen" in (el.states or []):
                continue
            bx, by, bw, bh = el.bbox_screen
            # Convert global screen bbox into local screenshot coordinates
            lx = int(round((bx - off_x) * scale))
            ly = int(round((by - off_y) * scale))
            lw = max(2, int(round(bw * scale)))
            lh = max(2, int(round(bh * scale)))

            if lx + lw <= 0 or ly + lh <= 0 or lx >= out_w or ly >= out_h:
                continue

            x0 = max(0, lx)
            y0 = max(0, ly)
            x1 = min(out_w - 1, lx + lw)
            y1 = min(out_h - 1, ly + lh)
            if x1 <= x0 or y1 <= y0:
                continue

            rgb = SOURCE_COLORS.get(el.source, (59, 130, 246))
            # Subtle translucent fill + crisp 2px border
            draw.rectangle([x0, y0, x1, y1], fill=(*rgb, 24), outline=(*rgb, 235), width=2)

            label = el.ref or "@e?"
            tb = draw.textbbox((0, 0), label, font=font)
            tw = (tb[2] - tb[0]) + 10
            th = (tb[3] - tb[1]) + 6

            # Candidate pill positions: top-left above box, top-right above, inside top-left, below
            candidates = [
                (x0, y0 - th - 1),
                (max(0, x1 - tw), y0 - th - 1),
                (x0 + 1, y0 + 1),
                (x0, min(out_h - th, y1 + 1)),
            ]
            px, py = candidates[0]
            for cx, cy in candidates:
                cx_c = max(0, min(out_w - tw, cx))
                cy_c = max(0, min(out_h - th, cy))
                cand_box = (cx_c, cy_c, tw, th)
                overlaps = any(
                    compute_iou_and_containment(cand_box, prev)[0] > 0.15 for prev in placed_pills
                )
                if cy >= 0 and cy + th <= out_h and not overlaps:
                    px, py = cx_c, cy_c
                    break
            else:
                px = max(0, min(out_w - tw, x0))
                py = max(0, y0 - th - 1 if y0 >= th + 1 else y0 + 1)

            placed_pills.append((px, py, tw, th))

            # High-contrast pill badge (dark shadow outline + vivid source background)
            pill_rect = [px, py, px + tw, py + th]
            try:
                draw.rounded_rectangle(
                    pill_rect,
                    radius=4,
                    fill=(*rgb, 245),
                    outline=(15, 23, 42, 245),
                    width=1,
                )
            except AttributeError:  # pragma: no cover
                draw.rectangle(pill_rect, fill=(*rgb, 245), outline=(15, 23, 42, 245))

            # Choose crisp dark or white foreground based on luminance
            lum = 0.299 * rgb[0] + 0.587 * rgb[1] + 0.114 * rgb[2]
            fg = (15, 23, 42, 255) if lum > 150 else (255, 255, 255, 255)
            draw.text((px + 5 - tb[0], py + 3 - tb[1]), label, font=font, fill=fg)

        composed = Image.alpha_composite(base, overlay).convert("RGB")
        buf = io.BytesIO()
        composed.save(buf, format="PNG")
        return (buf.getvalue(), out_w, out_h)

    def resize_image(
        self,
        screenshot_bytes: bytes,
        max_width: int | None = None,
    ) -> tuple[bytes, int, int]:
        """Downscale PNG screenshot cleanly to `max_width` if wider, preserving aspect ratio."""
        with Image.open(io.BytesIO(screenshot_bytes)) as im:
            w, h = im.size
            if not max_width or max_width <= 0 or w <= max_width:
                return (screenshot_bytes, w, h)
            scale = float(max_width) / float(w)
            nw = int(round(w * scale))
            nh = max(1, int(round(h * scale)))
            resized = im.convert("RGB").resize((nw, nh), Image.Resampling.LANCZOS)
            buf = io.BytesIO()
            resized.save(buf, format="PNG")
            return (buf.getvalue(), nw, nh)

    def crop_zoom(
        self,
        screenshot_bytes: bytes,
        bbox: list[int] | tuple[int, int, int, int],
        padding: int = 24,
        grid: bool = False,
    ) -> tuple[bytes, list[int]]:
        """Return 1:1 unscaled lossless PNG crop around `bbox = [x, y, w, h]` with `padding`.

        With `grid=True`, physical-screen X/Y ruler lines (aligned to round screen
        coordinates, labelled in pixels) are drawn along the crop edges so manual
        localisation stays anchored despite VLM image resampling.
        """
        if len(bbox) != 4:
            raise ValueError("bbox must be [x, y, w, h]")
        bx, by, bw, bh = int(bbox[0]), int(bbox[1]), max(1, int(bbox[2])), max(1, int(bbox[3]))
        pad = max(0, int(padding))

        with Image.open(io.BytesIO(screenshot_bytes)) as im:
            img_w, img_h = im.size
            x0 = max(0, min(img_w - 1, bx - pad))
            y0 = max(0, min(img_h - 1, by - pad))
            x1 = max(x0 + 1, min(img_w, bx + bw + pad))
            y1 = max(y0 + 1, min(img_h, by + bh + pad))
            cropped = im.crop((x0, y0, x1, y1)).convert("RGB")
            if grid:
                cropped = self._draw_screen_grid(cropped, origin=(x0, y0))
            buf = io.BytesIO()
            cropped.save(buf, format="PNG")
            return (buf.getvalue(), [x0, y0, x1 - x0, y1 - y0])

    def _draw_screen_grid(self, image: Image.Image, *, origin: tuple[int, int]) -> Image.Image:
        """Overlay physical-screen coordinate rulers on a crop whose top-left is `origin`."""
        ox, oy = int(origin[0]), int(origin[1])
        w, h = image.size
        draw = ImageDraw.Draw(image)
        font = self._get_font(11)
        step_x = 100 if w > 240 else 50
        step_y = 100 if h > 240 else 50
        major = (239, 68, 68)
        minor = (250, 204, 21)
        start_x = ((ox // step_x) + 1) * step_x
        sx = start_x
        while sx < ox + w:
            lx = sx - ox
            is_edge_major = sx % 500 == 0
            color = major if is_edge_major else minor
            draw.line([(lx, 0), (lx, h)], fill=color, width=1)
            label = str(sx)
            draw.rectangle([lx + 1, 1, lx + 1 + len(label) * 7 + 4, 15], fill=(0, 0, 0))
            draw.text((lx + 3, 2), label, font=font, fill=(255, 255, 0))
            sx += step_x
        start_y = ((oy // step_y) + 1) * step_y
        sy = start_y
        while sy < oy + h:
            ly = sy - oy
            is_edge_major = sy % 500 == 0
            color = major if is_edge_major else minor
            draw.line([(0, ly), (w, ly)], fill=color, width=1)
            label = str(sy)
            draw.rectangle([1, ly + 1, len(label) * 7 + 6, ly + 15], fill=(0, 0, 0))
            draw.text((3, ly + 2), label, font=font, fill=(255, 255, 0))
            sy += step_y
        # Frame the crop edge itself so the ruler origin is unambiguous.
        draw.rectangle([0, 0, w - 1, h - 1], outline=major, width=2)
        return image

    def detect_icon_candidates(
        self,
        screenshot_bytes: bytes,
        existing_elements: list[UIElement] | None = None,
        roi: list[int] | tuple[int, int, int, int] | None = None,
        max_candidates: int = 36,
    ) -> list[UIElement]:
        """Detect compact toolbar/canvas icon buttons lacking text or AX labels (`source='vision'`).

        Deduplicates by IoU & containment against existing `cdp_ax` / `atspi` / `ocr` elements so
        labeled buttons and OCR glyphs are never double-emitted.
        """
        with Image.open(io.BytesIO(screenshot_bytes)) as im:
            gray_full = im.convert("L")
            img_w, img_h = gray_full.size
            if roi is not None and len(roi) == 4:
                rx = max(0, min(img_w - 1, int(roi[0])))
                ry = max(0, min(img_h - 1, int(roi[1])))
                rw = max(1, min(img_w - rx, int(roi[2])))
                rh = max(1, min(img_h - ry, int(roi[3])))
                gray_crop = gray_full.crop((rx, ry, rx + rw, ry + rh))
            else:
                rx, ry, rw, rh = 0, 0, img_w, img_h
                gray_crop = gray_full

        arr = np.asarray(gray_crop, dtype=np.uint8)
        raw_boxes: list[tuple[int, int, int, int, float]] = []

        try:
            import cv2

            edges = cv2.Canny(arr, 45, 135)
            kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (3, 3))
            closed = cv2.morphologyEx(edges, cv2.MORPH_CLOSE, kernel, iterations=1)
            contours, _ = cv2.findContours(closed, cv2.RETR_TREE, cv2.CHAIN_APPROX_SIMPLE)

            for cnt in contours:
                x, y, w, h = cv2.boundingRect(cnt)
                if not (16 <= w <= 96 and 16 <= h <= 96):
                    continue
                aspect = float(w) / float(h)
                if not (0.45 <= aspect <= 2.4):
                    continue
                patch_edges = edges[y : y + h, x : x + w]
                edge_density = float(np.count_nonzero(patch_edges)) / float(w * h)
                if not (0.035 <= edge_density <= 0.65):
                    continue
                patch_std = float(np.std(arr[y : y + h, x : x + w]))
                if patch_std < 12.0:
                    continue
                # Score favors square-ish compact icon buttons with crisp edge contrast
                sq_bonus = 1.0 - min(0.4, abs(1.0 - aspect) * 0.35)
                conf = min(0.88, max(0.52, 0.50 + 0.25 * sq_bonus + min(0.15, patch_std / 300.0)))
                raw_boxes.append((rx + int(x), ry + int(y), int(w), int(h), round(conf, 3)))
        except ImportError:
            # Pure NumPy gradient fallback if OpenCV is absent
            gx = np.abs(np.diff(arr.astype(np.int16), axis=1, prepend=arr[:, :1]))
            gy = np.abs(np.diff(arr.astype(np.int16), axis=0, prepend=arr[:1, :]))
            mag = (gx + gy) > 48
            # Coarse 8px tile scan for isolated high-gradient square regions
            step = 8
            for ty in range(0, rh - 24, step):
                for tx in range(0, rw - 24, step):
                    sub = mag[ty : ty + 36, tx : tx + 36]
                    dens = float(np.mean(sub))
                    if 0.06 <= dens <= 0.55:
                        raw_boxes.append((rx + tx, ry + ty, 36, 36, 0.60))

        # Sort larger / higher-confidence outer button frames ahead of inner gear/glyph sub-contours
        raw_boxes.sort(key=lambda b: (round(b[4], 2), b[2] * b[3]), reverse=True)

        existing_bboxes = [
            el.bbox_screen
            for el in (existing_elements or [])
            if el.role not in ("window", "dialog") and (el.bbox_screen[2] * el.bbox_screen[3] < (rw * rh * 0.5))
        ]

        accepted: list[UIElement] = []
        accepted_boxes: list[tuple[int, int, int, int]] = []

        for sx, sy, sw, sh, conf in raw_boxes:
            cand = (sx, sy, sw, sh)
            # Deduplicate against structured / OCR elements
            dup_existing = False
            for eb in existing_bboxes:
                iou, contain_in_eb = compute_iou_and_containment(cand, eb)
                _, eb_in_cand = compute_iou_and_containment(eb, cand)
                if iou > 0.22 or contain_in_eb > 0.45 or eb_in_cand > 0.60:
                    dup_existing = True
                    break
            if dup_existing:
                continue

            # NMS deduplication among icon candidates (keep outer button frame over inner icon strokes)
            dup_self = False
            for ab in accepted_boxes:
                iou, contain_in_ab = compute_iou_and_containment(cand, ab)
                _, ab_in_cand = compute_iou_and_containment(ab, cand)
                if iou > 0.28 or contain_in_ab > 0.55 or ab_in_cand > 0.55:
                    dup_self = True
                    break
            if dup_self:
                continue

            accepted_boxes.append(cand)
            accepted.append(
                UIElement(
                    ref="",
                    source=ElementSource.VISION.value,
                    role="icon_candidate",
                    name="icon",
                    value=None,
                    states=[],
                    bbox_screen=[sx, sy, sw, sh],
                    bbox_viewport=None,
                    center=[sx + sw // 2, sy + sh // 2],
                    confidence=conf,
                    backend_handle={"detector": "som_edge_contour"},
                )
            )
            if len(accepted) >= max_candidates:
                break

        accepted.sort(key=lambda e: (e.bbox_screen[1] // 20, e.bbox_screen[0]))
        return accepted
