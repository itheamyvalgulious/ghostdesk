"""Post-Action Closed-Loop Verification Engine (`VerifyEngine`).

Captures lightweight pre-action visual & structural baselines (downsampled `160x90` grayscale
thumbnail, URL, title, active Sway window, focused element, element signature set), then after an
action completes:
1. Polls `grim` frames every ~70 ms up to ~1.2 s until consecutive frame pixel diff ratio `< 0.003`
   (`settled = True`).
2. Computes total pre-vs-post `frame_diff_ratio`, structural deltas (`url_after`, `title_after`,
   `active_window_after`, `focused_after`, `added_summary`, `removed_summary`), modal/popup
   occlusion warnings, and HITL `needs_human` checks.
"""

from __future__ import annotations

import asyncio
import io
import logging
import os
import shutil
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import numpy as np
from PIL import Image

from ghostdesk.models import UIElement, VerifyResult
from ghostdesk.proc_utils import reap_after_cancel
from ghostdesk.sandbox.desktop.sway import SwayController

logger = logging.getLogger(__name__)

THUMB_SIZE = (160, 90)


def png_to_gray_thumb(image_bytes: bytes, size: tuple[int, int] = THUMB_SIZE) -> np.ndarray:
    """Decode PNG/PPM bytes into a compact `uint8` grayscale NumPy array `(H, W)` in < 1 ms."""
    with Image.open(io.BytesIO(image_bytes)) as im:
        gray = im.convert("L").resize(size, Image.Resampling.BILINEAR)
        return np.asarray(gray, dtype=np.uint8)


def _image_bytes_to_png(image_bytes: bytes) -> bytes:
    """Encode raw image bytes (e.g., PPM) to PNG once for callers/traces."""
    if image_bytes[:8] == b"\x89PNG\r\n\x1a\n":
        return image_bytes
    with Image.open(io.BytesIO(image_bytes)) as im:
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        return buf.getvalue()


def compute_frame_diff_ratio(thumb_a: np.ndarray, thumb_b: np.ndarray, pixel_tol: int = 6) -> float:
    """Compute fraction of pixels whose grayscale intensity changed by more than `pixel_tol`."""
    if thumb_a.shape != thumb_b.shape or thumb_a.size == 0:
        return 1.0
    diff = np.abs(thumb_a.astype(np.int16) - thumb_b.astype(np.int16))
    changed_pixels = int(np.count_nonzero(diff > pixel_tol))
    return float(changed_pixels) / float(thumb_a.size)


def summarize_active_window(win: dict[str, Any] | None) -> str:
    if not win:
        return ""
    app = str(win.get("app_id") or win.get("window_class") or "window")
    title = str(win.get("name") or win.get("title") or "").strip()[:80]
    return f"{app}:{title}" if title else app


def extract_focused_summary(elements: list[UIElement]) -> str:
    for el in elements:
        if "focused" in (el.states or []):
            nm = (el.name or el.value or "").strip()[:60]
            return f"{el.role}:{nm}" if nm else el.role
    return ""


def build_element_signatures(elements: list[UIElement]) -> list[str]:
    sigs: list[str] = []
    seen: set[str] = set()
    for el in elements:
        if el.role in ("inline_text",):
            continue
        nm = (el.name or "").strip()[:60]
        val = (str(el.value).strip()[:30]) if el.value else ""
        sig = f"{el.role}:{nm}" + (f"={val}" if val else "")
        if nm or val or el.role in ("button", "textbox", "checkbox", "dialog"):
            if sig not in seen:
                seen.add(sig)
                sigs.append(sig)
    return sigs


@dataclass
class PreActionState:
    """Lightweight pre-action snapshot captured right before input injection."""

    timestamp: float
    raw_png: bytes
    thumb: np.ndarray
    # `None` is the explicit unknown sentinel (URL never observed); a real
    # observed empty page keeps `""`. The two must never be conflated.
    url: str | None = ""
    # Title follows the same `None`-means-unknown口径 as `url` above.
    title: str | None = None
    active_window: str = ""
    active_window_id: int | None = None
    focused: str = ""
    signatures: list[str] = field(default_factory=list)
    # False when the pre-action probe never observed structure (e.g. a light
    # probe with no element list). An observed-empty ``signatures == []`` with
    # ``structure_known=True`` is a real signal; unknown must never be
    # compared as if it were an observed empty set.
    structure_known: bool = True


class VerifyEngine:
    """Closed-loop visual frame settling + DOM/AT-SPI/window delta verification engine."""

    def __init__(
        self,
        sway: SwayController,
        settle_threshold: float = 0.003,
        poll_interval_ms: int = 70,
        max_settle_ms: int = 2400,
    ) -> None:
        self.sway = sway
        self.settle_threshold = float(settle_threshold)
        self.poll_interval_ms = int(poll_interval_ms)
        self.max_settle_ms = int(max_settle_ms)

    async def capture_pre_state(
        self,
        browser_state: dict[str, Any] | None = None,
        active_window: dict[str, Any] | None = None,
        elements: list[UIElement] | None = None,
        *,
        structure_known: bool | None = None,
    ) -> PreActionState:
        png_bytes, _ = await self.sway.capture_screenshot(allow_placeholder=True)
        thumb = await asyncio.to_thread(png_to_gray_thumb, png_bytes)
        awin = active_window if active_window is not None else await self.sway.get_active_window()
        bstate = browser_state or {}
        els = elements or []
        # Missing/`None` URL means never observed -> keep the `None`
        # sentinel; an explicit `""` is a real empty page and stays `""`.
        _raw_url = bstate.get("url")
        captured_url: str | None = None if _raw_url is None else str(_raw_url)
        # Same unknown sentinel for title: missing/`None` means never
        # observed; an explicit `""` is a real empty title and stays `""`.
        _raw_title = bstate.get("title")
        captured_title: str | None = None if _raw_title is None else str(_raw_title)

        return PreActionState(
            timestamp=time.time(),
            raw_png=png_bytes,
            thumb=thumb,
            url=captured_url,
            title=captured_title,
            active_window=summarize_active_window(awin),
            active_window_id=awin.get("id") if awin else None,
            focused=extract_focused_summary(els),
            signatures=build_element_signatures(els),
            # An explicit element list (even empty) is an observation; no list
            # at all means structure was never probed and must stay unknown.
            structure_known=bool(structure_known) if structure_known is not None else elements is not None,
        )

    async def _capture_fast_frame(self) -> tuple[bytes, bool]:
        """Capture uncompressed PPM via `grim -t ppm -` when real SwayController is active.

        Returns `(image_bytes, is_ppm)`. Falls back to `self.sway.capture_screenshot`
        whenever running against a test double or without `grim`/Wayland.
        """
        can_fast_ppm = (
            type(self.sway).capture_screenshot is SwayController.capture_screenshot
            and bool(shutil.which("grim"))
            and bool(self.sway.resolve_wayland_display())
        )
        if can_fast_ppm:
            grim_bin = shutil.which("grim")
            wdisp = self.sway.resolve_wayland_display()
            if grim_bin and wdisp:
                env = dict(os.environ)
                env["WAYLAND_DISPLAY"] = wdisp
                proc = await asyncio.create_subprocess_exec(
                    grim_bin,
                    "-t",
                    "ppm",
                    "-",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=env,
                )
                track = getattr(self.sway, "_track_child_proc", None)
                untrack = getattr(self.sway, "_untrack_child_proc", None)
                if callable(track):
                    track(proc)
                try:
                    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
                    if proc.returncode == 0 and stdout:
                        return (stdout, True)
                except asyncio.CancelledError:
                    await asyncio.shield(reap_after_cancel(proc))
                    raise
                except Exception:
                    await reap_after_cancel(proc)
                finally:
                    if callable(untrack):
                        untrack(proc)
        png_bytes, _ = await self.sway.capture_screenshot(allow_placeholder=True)
        return (png_bytes, False)

    async def verify_post_action(
        self,
        pre: PreActionState,
        post_context_fn: Callable[[], Awaitable[tuple[dict[str, Any], list[UIElement] | None, bool, str]]] | None = None,
        expect_change: bool = True,
    ) -> tuple[VerifyResult, bytes]:
        """Wait for visual frame quietness (`< 0.003` diff) and compute post-action delta."""
        t0 = time.perf_counter()
        poll_sec = max(0.03, self.poll_interval_ms / 1000.0)
        max_sec = max(poll_sec * 2, self.max_settle_ms / 1000.0)

        # Initial short wait for compositor repaint / event delivery
        await asyncio.sleep(poll_sec)
        prev_bytes, prev_is_ppm = await self._capture_fast_frame()
        prev_thumb = await asyncio.to_thread(png_to_gray_thumb, prev_bytes)

        settled = False
        final_bytes = prev_bytes
        final_is_ppm = prev_is_ppm
        final_thumb = prev_thumb
        checks = 0

        while (time.perf_counter() - t0) < max_sec or checks < 2:
            await asyncio.sleep(poll_sec)
            curr_bytes, curr_is_ppm = await self._capture_fast_frame()
            curr_thumb = await asyncio.to_thread(png_to_gray_thumb, curr_bytes)
            step_diff = compute_frame_diff_ratio(prev_thumb, curr_thumb)
            checks += 1
            final_bytes = curr_bytes
            final_is_ppm = curr_is_ppm
            final_thumb = curr_thumb
            prev_thumb = curr_thumb
            if step_diff < self.settle_threshold:
                settled = True
                break
            if checks >= 8:
                break

        final_png = (
            await asyncio.to_thread(_image_bytes_to_png, final_bytes)
            if final_is_ppm
            else final_bytes
        )

        settle_ms = int(round((time.perf_counter() - t0) * 1000.0))
        total_diff = round(compute_frame_diff_ratio(pre.thumb, final_thumb), 5)

        awin_after_dict = await self.sway.get_active_window()
        awin_after = summarize_active_window(awin_after_dict)

        url_after: str | None = pre.url
        pre_title: str | None = getattr(pre, "title", None)
        title_after: str | None = pre_title
        focused_after = ""
        added_summary: list[str] = []
        removed_summary: list[str] = []
        needs_human = False
        needs_human_reason = ""
        warnings: list[str] = []

        if post_context_fn is not None:
            try:
                bstate_after, els_after, nh, nh_reason = await post_context_fn()
                # Missing/`None` post URL is unknown (`None`), not a real
                # empty page: it must contribute no URL-change signal.
                _raw_url_after = bstate_after.get("url")
                url_after = None if _raw_url_after is None else str(_raw_url_after)
                # Title same口径 as URL: missing/`None` post title is
                # unknown, never a real empty title to compare against pre.
                _raw_title_after = bstate_after.get("title")
                title_after = None if _raw_title_after is None else str(_raw_title_after)
                needs_human = bool(nh)
                needs_human_reason = str(nh_reason or "")

                # `els_after is None` is the explicit unknown sentinel (light
                # probe observed no structure): skip the signature/focus diff
                # entirely so `changed` is decided by URL/title/frame/window
                # signals, never by comparing against an unobserved empty set.
                # The same skip applies when the pre-state itself was unknown.
                structure_known = els_after is not None and bool(getattr(pre, "structure_known", True))
                if structure_known:
                    focused_after = extract_focused_summary(els_after)  # type: ignore[arg-type]
                    post_sigs = build_element_signatures(els_after)  # type: ignore[arg-type]
                    pre_set = set(pre.signatures)
                    post_set = set(post_sigs)
                    added_summary = [s for s in post_sigs if s not in pre_set][:8]
                    removed_summary = [s for s in pre.signatures if s not in post_set][:8]

                    # Check for newly popped modal/dialog occlusion
                    for el in els_after or []:  # type: ignore[union-attr]
                        if el.role == "dialog" and f"dialog:{(el.name or '').strip()[:60]}" not in pre_set:
                            warnings.append(f"Modal/dialog appeared: {el.name or 'unnamed dialog'}")
                            break
                else:
                    focused_after = pre.focused
            except Exception as exc:
                logger.debug("post_context_fn warning: %s", exc)

        # Check Sway floating modal/file-chooser window switch
        if (
            awin_after_dict
            and pre.active_window_id is not None
            and awin_after_dict.get("id") != pre.active_window_id
            and awin_after_dict.get("floating")
        ):
            warnings.append(f"Floating dialog/window gained focus: {awin_after}")

        # URL delta is `None` (no signal) when either side is unknown, so
        # unknown-vs-observed transitions never count as a change; two
        # known URLs (including a real `""`) still compare by value.
        url_delta: bool | None = None if (pre.url is None or url_after is None) else (url_after != pre.url)
        # Title delta is `None` (no signal) when either side is unknown,
        # mirroring the URL口径 above: unknown-vs-observed and
        # observed-vs-unknown title transitions never count as a change,
        # while two known titles (including a real `""`) compare by value.
        title_delta: bool | None = (
            None if (pre_title is None or title_after is None) else (title_after != pre_title)
        )
        changed = bool(
            total_diff >= 0.0015
            or url_delta is True
            or title_delta is True
            or awin_after != pre.active_window
            or focused_after != pre.focused
            or added_summary
            or removed_summary
        )

        if expect_change and not changed:
            warnings.append("No visual or structural delta detected after action; target may be disabled or occluded.")
        if not settled:
            warnings.append(f"Screen animation still changing after {settle_ms} ms.")

        result = VerifyResult(
            settled=settled,
            changed=changed,
            frame_diff_ratio=total_diff,
            settle_ms=settle_ms,
            url_before=pre.url,
            url_after=url_after,
            title_before=pre_title,
            title_after=title_after,
            active_window_before=pre.active_window,
            active_window_after=awin_after,
            focused_before=pre.focused,
            focused_after=focused_after,
            added_summary=added_summary,
            removed_summary=removed_summary,
            warnings=warnings,
            needs_human=needs_human,
            needs_human_reason=needs_human_reason,
        )
        return (result, final_png)
