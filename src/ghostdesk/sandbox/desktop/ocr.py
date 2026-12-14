"""Lazy-loaded RapidOCR ONNXRuntime engine (PP-OCRv4 mobile) with ROI crop & 64-bit pHash cache."""

from __future__ import annotations

import asyncio
import collections
import hashlib
import io
import logging
import time
from dataclasses import dataclass
from typing import Any

import numpy as np
from PIL import Image

try:
    import cv2 as _cv2
except ImportError:  # pragma: no cover
    _cv2 = None  # type: ignore[assignment]

from ghostdesk.models import ElementSource, UIElement

logger = logging.getLogger(__name__)


def _area_downsample_gray(arr_in: np.ndarray, size_wh: tuple[int, int]) -> np.ndarray:
    """Area-average grayscale array down to `size_wh = (width, height)` so every pixel contributes."""
    if arr_in.ndim == 3:
        arr_in = (
            (
                arr_in[:, :, 0].astype(np.uint16) * 2
                + arr_in[:, :, 1].astype(np.uint16) * 5
                + arr_in[:, :, 2].astype(np.uint16)
            )
            >> 3
        ).astype(np.uint8)
    tw, th = max(1, int(size_wh[0])), max(1, int(size_wh[1]))
    if _cv2 is not None and arr_in.shape[0] >= th and arr_in.shape[1] >= tw:
        return _cv2.resize(arr_in, (tw, th), interpolation=_cv2.INTER_AREA)
    im = Image.fromarray(arr_in, mode="L").resize((tw, th), Image.Resampling.BOX)
    return np.asarray(im, dtype=np.uint8)


def compute_phash64(img: Image.Image | np.ndarray) -> int:
    """Compute 64-bit perceptual difference hash (dHash) using full-area block averaging."""
    if isinstance(img, np.ndarray):
        sampled = _area_downsample_gray(img, (9, 8))
    else:
        small = img.convert("L").resize((9, 8), Image.Resampling.BOX)
        sampled = np.asarray(small, dtype=np.uint8)

    diff = sampled[:, 1:] > sampled[:, :-1]
    h = 0
    for b in diff.ravel():
        h = (h << 1) | int(b)
    return h


def hamming_distance64(h1: int, h2: int) -> int:
    """Count differing bits between two 64-bit hashes."""
    return (int(h1) ^ int(h2)).bit_count()


def _decode_gray_roi(
    screenshot_bytes: bytes,
    roi: list[int] | tuple[int, int, int, int] | None,
) -> tuple[np.ndarray, tuple[int, int, int, int]]:
    """Fast 1-channel grayscale PNG decode + ROI slice for sub-millisecond pHash checks."""
    if _cv2 is not None:
        buf = np.frombuffer(screenshot_bytes, dtype=np.uint8)
        gray = _cv2.imdecode(buf, _cv2.IMREAD_GRAYSCALE)
        if gray is not None:
            img_h, img_w = gray.shape[:2]
            rx, ry, rw, rh = RapidOcrEngine._normalize_roi(img_w, img_h, roi)
            return (gray[ry : ry + rh, rx : rx + rw], (rx, ry, rw, rh))

    with Image.open(io.BytesIO(screenshot_bytes)) as full_im:
        img_w, img_h = full_im.size
        rx, ry, rw, rh = RapidOcrEngine._normalize_roi(img_w, img_h, roi)
        crop_im = (
            full_im.convert("L")
            if (rx, ry, rw, rh) == (0, 0, img_w, img_h)
            else full_im.crop((rx, ry, rx + rw, ry + rh)).convert("L")
        )
        return (np.asarray(crop_im, dtype=np.uint8), (rx, ry, rw, rh))


def _decode_rgb_roi(
    screenshot_bytes: bytes,
    roi_rect: tuple[int, int, int, int],
) -> np.ndarray:
    """Decode 3-channel RGB ROI slice only on cache miss right before ONNX inference."""
    rx, ry, rw, rh = roi_rect
    if _cv2 is not None:
        buf = np.frombuffer(screenshot_bytes, dtype=np.uint8)
        bgr = _cv2.imdecode(buf, _cv2.IMREAD_COLOR)
        if bgr is not None:
            return _cv2.cvtColor(bgr[ry : ry + rh, rx : rx + rw], _cv2.COLOR_BGR2RGB)

    with Image.open(io.BytesIO(screenshot_bytes)) as full_im:
        return np.asarray(full_im.crop((rx, ry, rx + rw, ry + rh)).convert("RGB"), dtype=np.uint8)


@dataclass
class _CachedOcrEntry:
    phash: int
    roi_size: tuple[int, int]
    items: list[tuple[int, int, int, int, str, float]]
    timestamp: float
    byte_digest: bytes = b""
    roi_origin: tuple[int, int] = (0, 0)
    grid_thumb: np.ndarray | None = None


class RapidOcrEngine:
    """Memory-conscious RapidOCR wrapper with active-window ROI cropping and pHash caching."""

    def __init__(
        self,
        min_confidence: float = 0.48,
        hamming_threshold: int = 2,
        cache_capacity: int = 16,
    ) -> None:
        self.min_confidence = float(min_confidence)
        self.hamming_threshold = int(hamming_threshold)
        self.cache_capacity = int(cache_capacity)
        self._engine: Any = None
        self._cache: collections.deque[_CachedOcrEntry] = collections.deque(maxlen=self.cache_capacity)
        self._infer_lock = asyncio.Lock()
        self.cache_hits: int = 0
        self.cache_misses: int = 0
        self.last_meta: dict[str, Any] = {}

    @property
    def is_loaded(self) -> bool:
        return self._engine is not None

    def _ensure_engine(self) -> Any:
        if self._engine is None:
            from rapidocr_onnxruntime import RapidOCR

            logger.info("Lazy-loading RapidOCR (PP-OCRv4 mobile ONNXRuntime)")
            self._engine = RapidOCR()
        return self._engine

    @staticmethod
    def _normalize_roi(
        img_w: int,
        img_h: int,
        roi: list[int] | tuple[int, int, int, int] | None,
    ) -> tuple[int, int, int, int]:
        if roi is None or len(roi) != 4:
            return (0, 0, img_w, img_h)
        rx = max(0, min(img_w - 1, int(roi[0])))
        ry = max(0, min(img_h - 1, int(roi[1])))
        rw = max(1, min(img_w - rx, int(roi[2])))
        rh = max(1, min(img_h - ry, int(roi[3])))
        return (rx, ry, rw, rh)

    def _lookup_byte_cache(
        self,
        digest: bytes,
        roi: list[int] | tuple[int, int, int, int] | None,
    ) -> _CachedOcrEntry | None:
        for entry in reversed(self._cache):
            if entry.byte_digest == digest:
                if roi is None and entry.roi_origin == (0, 0):
                    return entry
                if roi is not None and len(roi) == 4:
                    if entry.roi_origin == (int(roi[0]), int(roi[1])) and entry.roi_size == (
                        int(roi[2]),
                        int(roi[3]),
                    ):
                        return entry
        return None

    def _lookup_phash_cache(
        self,
        phash: int,
        roi_size: tuple[int, int],
        grid_thumb: np.ndarray | None = None,
    ) -> _CachedOcrEntry | None:
        best: _CachedOcrEntry | None = None
        best_dist = self.hamming_threshold + 1
        for entry in reversed(self._cache):
            if entry.roi_size != roi_size:
                continue
            dist = hamming_distance64(phash, entry.phash)
            if dist <= self.hamming_threshold and dist < best_dist:
                # Guard against localized UI button/textbox changes inside a single 9x8 pHash cell
                if (
                    grid_thumb is not None
                    and entry.grid_thumb is not None
                    and grid_thumb.shape == entry.grid_thumb.shape
                ):
                    max_cell_diff = int(
                        np.max(np.abs(grid_thumb.astype(np.int16) - entry.grid_thumb.astype(np.int16)))
                    )
                    if max_cell_diff > 3:
                        continue
                best = entry
                best_dist = dist
                if dist == 0:
                    break
        return best

    @staticmethod
    def _build_elements_from_items(
        items: list[tuple[int, int, int, int, str, float]],
        rx: int,
        ry: int,
        rw: int,
        rh: int,
    ) -> list[UIElement]:
        elements: list[UIElement] = []
        for rel_x, rel_y, bw, bh, text, score in items:
            sx = rx + rel_x
            sy = ry + rel_y
            cx = sx + bw // 2
            cy = sy + bh // 2
            elements.append(
                UIElement(
                    ref="",
                    source=ElementSource.OCR.value,
                    role="text_block",
                    name=text,
                    value=None,
                    states=[],
                    bbox_screen=[sx, sy, bw, bh],
                    bbox_viewport=None,
                    center=[cx, cy],
                    confidence=round(float(score), 3),
                    backend_handle={"roi": [rx, ry, rw, rh]},
                )
            )
        return elements

    def _record_meta(self, meta: dict[str, Any]) -> dict[str, Any]:
        if meta.get("cache_hit"):
            self.cache_hits += 1
        else:
            self.cache_misses += 1
        meta["total_cache_hits"] = self.cache_hits
        meta["total_cache_misses"] = self.cache_misses
        self.last_meta = dict(meta)
        return meta

    def _run_inference(
        self,
        screenshot_bytes: bytes,
        roi_rect: tuple[int, int, int, int],
        phash: int,
        digest: bytes,
        grid_thumb: np.ndarray,
        t0: float,
    ) -> tuple[list[UIElement], dict[str, Any]]:
        rx, ry, rw, rh = roi_rect
        np_crop_rgb = _decode_rgb_roi(screenshot_bytes, roi_rect)
        engine = self._ensure_engine()
        raw_res, _ = engine(np_crop_rgb)

        rel_items: list[tuple[int, int, int, int, str, float]] = []
        if raw_res:
            for det in raw_res:
                if not det or len(det) < 3:
                    continue
                quad, text, score_raw = det[0], str(det[1] or "").strip(), float(det[2])
                if not text or score_raw < self.min_confidence:
                    continue
                xs = [float(pt[0]) for pt in quad]
                ys = [float(pt[1]) for pt in quad]
                x0 = max(0, int(round(min(xs))))
                y0 = max(0, int(round(min(ys))))
                x1 = min(rw, int(round(max(xs))))
                y1 = min(rh, int(round(max(ys))))
                bw = x1 - x0
                bh = y1 - y0
                if bw < 3 or bh < 3:
                    continue
                rel_items.append((x0, y0, bw, bh, text, score_raw))

        rel_items.sort(key=lambda it: (it[1] // 14, it[0]))

        self._cache.append(
            _CachedOcrEntry(
                phash=phash,
                roi_size=(rw, rh),
                items=rel_items,
                timestamp=time.time(),
                byte_digest=digest,
                roi_origin=(rx, ry),
                grid_thumb=grid_thumb,
            )
        )
        els = self._build_elements_from_items(rel_items, rx, ry, rw, rh)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        meta = self._record_meta(
            {
                "cache_hit": False,
                "elapsed_ms": elapsed_ms,
                "phash": f"{phash:016x}",
                "roi": [rx, ry, rw, rh],
                "count": len(els),
            }
        )
        return (els, meta)

    def recognize_sync(
        self,
        screenshot_bytes: bytes,
        roi: list[int] | tuple[int, int, int, int] | None = None,
    ) -> tuple[list[UIElement], dict[str, Any]]:
        """Run pHash-cached OCR synchronously on `screenshot_bytes` cropped to `roi`."""
        t0 = time.perf_counter()
        digest = hashlib.blake2b(screenshot_bytes, digest_size=8).digest()
        fast_hit = self._lookup_byte_cache(digest, roi)
        if fast_hit is not None:
            rx, ry = fast_hit.roi_origin
            rw, rh = fast_hit.roi_size
            els = self._build_elements_from_items(fast_hit.items, rx, ry, rw, rh)
            meta = self._record_meta(
                {
                    "cache_hit": True,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "phash": f"{fast_hit.phash:016x}",
                    "roi": [rx, ry, rw, rh],
                    "count": len(els),
                }
            )
            return (els, meta)

        gray_roi, (rx, ry, rw, rh) = _decode_gray_roi(screenshot_bytes, roi)
        phash = compute_phash64(gray_roi)
        grid_thumb = _area_downsample_gray(gray_roi, (96, 54))
        cached = self._lookup_phash_cache(phash, (rw, rh), grid_thumb=grid_thumb)
        if cached is not None:
            els = self._build_elements_from_items(cached.items, rx, ry, rw, rh)
            meta = self._record_meta(
                {
                    "cache_hit": True,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "phash": f"{phash:016x}",
                    "roi": [rx, ry, rw, rh],
                    "count": len(els),
                }
            )
            return (els, meta)

        return self._run_inference(screenshot_bytes, (rx, ry, rw, rh), phash, digest, grid_thumb, t0)

    async def recognize(
        self,
        screenshot_bytes: bytes,
        roi: list[int] | tuple[int, int, int, int] | None = None,
    ) -> tuple[list[UIElement], dict[str, Any]]:
        """Async OCR checking both byte & 64-bit pHash cache in < 2ms before thread-pool inference."""
        t0 = time.perf_counter()
        digest = hashlib.blake2b(screenshot_bytes, digest_size=8).digest()
        fast_hit = self._lookup_byte_cache(digest, roi)
        if fast_hit is not None:
            rx, ry = fast_hit.roi_origin
            rw, rh = fast_hit.roi_size
            els = self._build_elements_from_items(fast_hit.items, rx, ry, rw, rh)
            meta = self._record_meta(
                {
                    "cache_hit": True,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "phash": f"{fast_hit.phash:016x}",
                    "roi": [rx, ry, rw, rh],
                    "count": len(els),
                }
            )
            return (els, meta)

        gray_roi, (rx, ry, rw, rh) = _decode_gray_roi(screenshot_bytes, roi)
        phash = compute_phash64(gray_roi)
        grid_thumb = _area_downsample_gray(gray_roi, (96, 54))
        cached = self._lookup_phash_cache(phash, (rw, rh), grid_thumb=grid_thumb)
        if cached is not None:
            els = self._build_elements_from_items(cached.items, rx, ry, rw, rh)
            meta = self._record_meta(
                {
                    "cache_hit": True,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "phash": f"{phash:016x}",
                    "roi": [rx, ry, rw, rh],
                    "count": len(els),
                }
            )
            return (els, meta)

        async with self._infer_lock:
            return await asyncio.to_thread(
                self._run_inference,
                screenshot_bytes,
                (rx, ry, rw, rh),
                phash,
                digest,
                grid_thumb,
                t0,
            )
