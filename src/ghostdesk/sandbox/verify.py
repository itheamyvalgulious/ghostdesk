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
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import numpy as np
from PIL import Image

from ghostdesk.models import UIElement, VerifyResult
from ghostdesk.sandbox.desktop.sway import SwayController

logger = logging.getLogger(__name__)

THUMB_SIZE = (160, 90)


def png_to_gray_thumb(png_bytes: bytes, size: tuple[int, int] = THUMB_SIZE) -> np.ndarray:
    """Decode PNG bytes into a compact `uint8` grayscale NumPy array `(H, W)` in < 1 ms."""
    with Image.open(io.BytesIO(png_bytes)) as im:
        gray = im.convert("L").resize(size, Image.Resampling.BILINEAR)
        return np.asarray(gray, dtype=np.uint8)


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
    url: str = ""
    title: str = ""
    active_window: str = ""
    active_window_id: int | None = None
    focused: str = ""
    signatures: list[str] = field(default_factory=list)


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
    ) -> PreActionState:
        png_bytes, _ = await self.sway.capture_screenshot(allow_placeholder=True)
        thumb = png_to_gray_thumb(png_bytes)
        awin = active_window if active_window is not None else await self.sway.get_active_window()
        bstate = browser_state or {}
        els = elements or []

        return PreActionState(
            timestamp=time.time(),
            raw_png=png_bytes,
            thumb=thumb,
            url=str(bstate.get("url") or ""),
            title=str(bstate.get("title") or ""),
            active_window=summarize_active_window(awin),
            active_window_id=awin.get("id") if awin else None,
            focused=extract_focused_summary(els),
            signatures=build_element_signatures(els),
        )

    async def verify_post_action(
        self,
        pre: PreActionState,
        post_context_fn: Callable[[], Awaitable[tuple[dict[str, Any], list[UIElement], bool, str]]] | None = None,
        expect_change: bool = True,
    ) -> tuple[VerifyResult, bytes]:
        """Wait for visual frame quietness (`< 0.003` diff) and compute post-action delta."""
        t0 = time.perf_counter()
        poll_sec = max(0.03, self.poll_interval_ms / 1000.0)
        max_sec = max(poll_sec * 2, self.max_settle_ms / 1000.0)

        # Initial short wait for compositor repaint / event delivery
        await asyncio.sleep(poll_sec)
        prev_png, _ = await self.sway.capture_screenshot(allow_placeholder=True)
        prev_thumb = png_to_gray_thumb(prev_png)

        settled = False
        final_png = prev_png
        final_thumb = prev_thumb
        checks = 0

        while (time.perf_counter() - t0) < max_sec or checks < 2:
            await asyncio.sleep(poll_sec)
            curr_png, _ = await self.sway.capture_screenshot(allow_placeholder=True)
            curr_thumb = png_to_gray_thumb(curr_png)
            step_diff = compute_frame_diff_ratio(prev_thumb, curr_thumb)
            checks += 1
            final_png = curr_png
            final_thumb = curr_thumb
            prev_thumb = curr_thumb
            if step_diff < self.settle_threshold:
                settled = True
                break
            if checks >= 8:
                break

        settle_ms = int(round((time.perf_counter() - t0) * 1000.0))
        total_diff = round(compute_frame_diff_ratio(pre.thumb, final_thumb), 5)

        awin_after_dict = await self.sway.get_active_window()
        awin_after = summarize_active_window(awin_after_dict)

        url_after = pre.url
        title_after = pre.title
        focused_after = ""
        added_summary: list[str] = []
        removed_summary: list[str] = []
        needs_human = False
        needs_human_reason = ""
        warnings: list[str] = []

        if post_context_fn is not None:
            try:
                bstate_after, els_after, nh, nh_reason = await post_context_fn()
                url_after = str(bstate_after.get("url") or "")
                title_after = str(bstate_after.get("title") or "")
                focused_after = extract_focused_summary(els_after)
                needs_human = bool(nh)
                needs_human_reason = str(nh_reason or "")

                post_sigs = build_element_signatures(els_after)
                pre_set = set(pre.signatures)
                post_set = set(post_sigs)
                added_summary = [s for s in post_sigs if s not in pre_set][:8]
                removed_summary = [s for s in pre.signatures if s not in post_set][:8]

                # Check for newly popped modal/dialog occlusion
                for el in els_after:
                    if el.role == "dialog" and f"dialog:{(el.name or '').strip()[:60]}" not in pre_set:
                        warnings.append(f"Modal/dialog appeared: {el.name or 'unnamed dialog'}")
                        break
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

        changed = bool(
            total_diff >= 0.0015
            or url_after != pre.url
            or title_after != pre.title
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
            title_before=pre.title,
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
