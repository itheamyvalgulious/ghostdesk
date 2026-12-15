"""Lazy-loaded RapidOCR ONNXRuntime engine (PP-OCRv4 mobile) with ROI crop & 64-bit pHash cache."""

from __future__ import annotations

import asyncio
import collections
import hashlib
import io
import logging
import os
import threading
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


_DEFAULT_DECODE_GRAY_ROI = _decode_gray_roi
_DEFAULT_DECODE_RGB_ROI = _decode_rgb_roi


@dataclass
class _CachedOcrEntry:
    phash: int
    roi_size: tuple[int, int]
    items: list[tuple[int, int, int, int, str, float]]
    timestamp: float
    byte_digest: bytes = b""
    roi_origin: tuple[int, int] = (0, 0)
    grid_thumb: np.ndarray | None = None
    # Full screenshot size the entry was cropped from (None for entries
    # constructed without it / legacy data). Lets a size-less full-screen
    # lookup verify the entry really covered the whole image.
    image_size: tuple[int, int] | None = None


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
        # Lock order: _infer_lock (asyncio.Lock, recognize() only, serializes
        # inference) may be held while a worker thread takes _cache_lock to
        # append/record; the reverse order is never taken. _cache_lock is
        # never held across inference/decode or lookup comparisons (lookups
        # snapshot the deque under the lock, then compare after release)
        # and never held while acquiring _infer_lock. The same threading.Lock
        # serves the event-loop fast path (recognize) and sync callers
        # (recognize_sync / _run_inference on worker threads).
        self._cache_lock = threading.Lock()
        # P2-15: guards the lazy one-time engine construction in
        # `_ensure_engine`. Lock order: `_infer_lock` (held by recognize
        # across the inference await) may precede `_engine_lock` in a
        # worker thread; `_engine_lock` is a leaf — `_ensure_engine` is
        # called before inference and never while holding `_cache_lock`
        # (cache lookups snapshot+release first, `_run_inference` appends
        # only after `_ensure_engine` returns), and nothing acquires
        # `_cache_lock` while `_engine_lock` is held, so the two locks are
        # never nested in reverse order.
        self._engine_lock = threading.Lock()
        self._infer_lock = asyncio.Lock()
        self.cache_hits: int = 0
        self.cache_misses: int = 0
        self.last_meta: dict[str, Any] = {}

    @property
    def is_loaded(self) -> bool:
        return self._engine is not None

    def _ensure_engine(self) -> Any:
        # Double-checked locking: concurrent first calls (e.g. threads
        # calling recognize_sync directly; the async path is already
        # serialized by _infer_lock) construct the engine exactly once.
        # Callers never hold _cache_lock here (see __init__ lock-order
        # note), so _engine_lock is never nested inside it.
        if self._engine is None:
            with self._engine_lock:
                if self._engine is None:
                    from rapidocr_onnxruntime import RapidOCR

                    logger.info("Lazy-loading RapidOCR (PP-OCRv4 mobile ONNXRuntime)")
                    threads = min(4, max(1, os.cpu_count() or 2))
                    try:
                        self._engine = RapidOCR(intra_op_num_threads=threads)
                    except TypeError:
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

    @staticmethod
    def _screenshot_size(screenshot_bytes: bytes) -> tuple[int, int] | None:
        """Cheap header-only `(width, height)` of the encoded screenshot.

        `PIL.Image.open` parses the image header without decoding pixels,
        which is all the byte-cache key needs to verify a full-screen
        request really covers the whole image. Returns `None` when the
        bytes cannot be identified (callers then skip the byte fast path
        instead of risking a wrong-size hit).
        """
        try:
            with Image.open(io.BytesIO(screenshot_bytes)) as im:
                w, h = im.size
            return (int(w), int(h))
        except Exception:
            return None

    def _cache_snapshot(self) -> list[_CachedOcrEntry]:
        """Copy the cache deque under `_cache_lock` (bounded O(n), n<=capacity).

        Callers iterate/compare the snapshot after the lock is released, so
        a concurrent append/eviction on a worker thread can no longer raise
        `RuntimeError: deque mutated during iteration`. Entry objects are
        shared (never mutated after append), so the snapshot stays coherent.
        """
        with self._cache_lock:
            return list(self._cache)

    def _append_cache(self, entry: _CachedOcrEntry) -> None:
        """Append under `_cache_lock`; deque `maxlen` eviction happens inside."""
        with self._cache_lock:
            self._cache.append(entry)

    def _lookup_byte_cache(
        self,
        digest: bytes,
        roi: list[int] | tuple[int, int, int, int] | None,
        img_size: tuple[int, int] | None = None,
    ) -> _CachedOcrEntry | None:
        """Exact byte-cache lookup keyed by `(digest, roi_origin, roi_size)`.

        With `img_size` known the request rect is normalized first
        (`roi=None` means the whole `(0, 0, img_w, img_h)` image), so a
        full-screen request only hits an entry whose origin *and* size
        cover the whole screen — a `(0, 0, 800, 600)` local crop cached
        from the same screenshot no longer masquerades as full-screen.
        Local requests likewise require the exact normalized origin+size.
        Without `img_size`, a `roi=None` request can only hit an entry
        recorded as truly full-frame (`image_size == roi_size` at origin
        `(0, 0)`); anything unverifiable is a miss, never a wrong hit.
        """
        for entry in reversed(self._cache_snapshot()):
            if entry.byte_digest != digest:
                continue
            if img_size is not None:
                erx, ery, erw, erh = self._normalize_roi(img_size[0], img_size[1], roi)
                if entry.roi_origin == (erx, ery) and entry.roi_size == (erw, erh):
                    return entry
                continue
            if roi is not None and len(roi) == 4:
                if entry.roi_origin == (int(roi[0]), int(roi[1])) and entry.roi_size == (
                    int(roi[2]),
                    int(roi[3]),
                ):
                    return entry
            elif roi is None:
                if (
                    entry.roi_origin == (0, 0)
                    and entry.image_size is not None
                    and entry.roi_size == entry.image_size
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
        for entry in reversed(self._cache_snapshot()):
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
        # Counters/last_meta are updated from both the event-loop fast path
        # and worker threads running _run_inference; guard the read-modify-
        # write under _cache_lock (never nested: callers hold no cache lock
        # here, and _run_inference appends via _append_cache which releases
        # the lock before this is called).
        with self._cache_lock:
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
        image_size: tuple[int, int] | None = None,
        rgb_crop: np.ndarray | None = None,
    ) -> tuple[list[UIElement], dict[str, Any]]:
        rx, ry, rw, rh = roi_rect
        np_crop_rgb = rgb_crop if rgb_crop is not None else _decode_rgb_roi(screenshot_bytes, roi_rect)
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

        self._append_cache(
            _CachedOcrEntry(
                phash=phash,
                roi_size=(rw, rh),
                items=rel_items,
                timestamp=time.time(),
                byte_digest=digest,
                roi_origin=(rx, ry),
                grid_thumb=grid_thumb,
                image_size=image_size,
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

    def _result_from_byte_hit(
        self,
        fast_hit: _CachedOcrEntry,
        t0: float,
    ) -> tuple[list[UIElement], dict[str, Any]]:
        """Build the `(elements, meta)` result for an exact byte-cache hit (pure-ish).

        Shared by the sync core and the async loop-thread fast path so
        the hit meta (entry phash/roi, counter recording) cannot drift
        between the two entrances.
        """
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

    def _recognize_common(
        self,
        screenshot_bytes: bytes,
        roi: list[int] | tuple[int, int, int, int] | None = None,
        t0: float | None = None,
    ) -> tuple[list[UIElement], dict[str, Any]]:
        """Synchronous OCR core shared by `recognize_sync` and the async path (R19).

        Exact-key byte lookup -> gray decode + pHash/grid -> pHash-cache
        lookup -> inference (RGB decode, engine run, cache append) ->
        meta recording. This is the single implementation both entrances
        run, so hit/miss decisions, meta fields and hit/miss counters
        are identical by construction. Lock order unchanged: cache
        lookups snapshot under `_cache_lock` and release before any
        comparison/inference, `_run_inference` appends via
        `_append_cache` (and records meta under `_cache_lock`) after
        inference — `_infer_lock` (async entrance only) -> `_cache_lock`
        is still the only nesting. Safe to call on any thread: every
        shared-state access goes through the snapshot/lock helpers.
        `t0` lets the async entrance keep the elapsed clock it started
        on the event loop before handing off to the worker thread.
        """
        if t0 is None:
            t0 = time.perf_counter()
        digest = hashlib.blake2b(screenshot_bytes, digest_size=8).digest()
        img_size = self._screenshot_size(screenshot_bytes)
        fast_hit = self._lookup_byte_cache(digest, roi, img_size=img_size)
        if fast_hit is not None:
            return self._result_from_byte_hit(fast_hit, t0)

        bgr_crop: np.ndarray | None = None
        if (
            _cv2 is not None
            and _decode_gray_roi is _DEFAULT_DECODE_GRAY_ROI
            and _decode_rgb_roi is _DEFAULT_DECODE_RGB_ROI
        ):
            buf = np.frombuffer(screenshot_bytes, dtype=np.uint8)
            bgr = _cv2.imdecode(buf, _cv2.IMREAD_COLOR)
            if bgr is not None:
                img_h, img_w = bgr.shape[:2]
                rx, ry, rw, rh = self._normalize_roi(img_w, img_h, roi)
                bgr_crop = bgr[ry : ry + rh, rx : rx + rw]
                gray_roi = _cv2.cvtColor(bgr_crop, _cv2.COLOR_BGR2GRAY)
            else:
                gray_roi, (rx, ry, rw, rh) = _decode_gray_roi(screenshot_bytes, roi)
        else:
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

        rgb_crop = (
            _cv2.cvtColor(bgr_crop, _cv2.COLOR_BGR2RGB)
            if bgr_crop is not None and _cv2 is not None
            else None
        )
        return self._run_inference(
            screenshot_bytes,
            (rx, ry, rw, rh),
            phash,
            digest,
            grid_thumb,
            t0,
            image_size=img_size,
            rgb_crop=rgb_crop,
        )

    def recognize_sync(
        self,
        screenshot_bytes: bytes,
        roi: list[int] | tuple[int, int, int, int] | None = None,
    ) -> tuple[list[UIElement], dict[str, Any]]:
        """Run pHash-cached OCR synchronously on `screenshot_bytes` cropped to `roi`."""
        return self._recognize_common(screenshot_bytes, roi)

    async def recognize(
        self,
        screenshot_bytes: bytes,
        roi: list[int] | tuple[int, int, int, int] | None = None,
    ) -> tuple[list[UIElement], dict[str, Any]]:
        """Async OCR: loop-thread byte-cache snapshot, then thread-pool core (R19).

        The exact byte-cache snapshot lookup stays on the calling
        (event-loop) thread — it is a bounded `_cache_lock` snapshot
        plus digest/header checks, and a hit returns without touching
        the thread pool or `_infer_lock`, exactly as before. On a miss
        the whole synchronous core (`_recognize_common`: gray decode,
        pHash/grid computation, pHash lookup, inference and cache
        append via `_append_cache`) runs in `asyncio.to_thread` under
        `_infer_lock`, so decoding a full PNG and hashing it can no
        longer block the event loop. Lock order is unchanged
        (`_infer_lock` -> `_cache_lock`, never the reverse); the core
        re-checks the byte cache on the worker (a concurrent append
        may have populated it meanwhile) before decoding.
        """
        t0 = time.perf_counter()
        digest = hashlib.blake2b(screenshot_bytes, digest_size=8).digest()
        img_size = self._screenshot_size(screenshot_bytes)
        fast_hit = self._lookup_byte_cache(digest, roi, img_size=img_size)
        if fast_hit is not None:
            return self._result_from_byte_hit(fast_hit, t0)

        async with self._infer_lock:
            return await asyncio.to_thread(
                self._recognize_common,
                screenshot_bytes,
                roi,
                t0,
            )
