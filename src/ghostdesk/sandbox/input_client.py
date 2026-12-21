"""Humanized Wayland input client communicating with native C `wlr-inputd`.

Implements 5-layer input realism:
1. Global cursor continuity via `get_pos` over `$XDG_RUNTIME_DIR/wlr-inputd.sock` (never teleports).
2. Fitts's Law movement duration calibrated across `fast`, `normal`, and `stealth` cadence tiers.
3. Asymmetric 3rd-order Bézier / WindMouse trajectories + Minimum-Jerk bell velocity profile
   (`10*t^3 - 15*t^4 + 6*t^5`) + distance-decaying 1/f pink-noise hand micro-tremor at 60–125 Hz,
   plus ~12% natural overshoot (3–8 px) & smooth corrective pullback on long moves (`D > 240 px`).
4. Truncated 2D Gaussian landing within the inner 60% safe zone of `bbox_screen`, pre-press hover
   (35–120 ms), log-normal hold dwell (45–135 ms) with 0–1.5 px micro-drift, and multi-phase inertial
   scroll wheel (`scroll_steps`) with micro reading pauses.
5. Ex-Gaussian keystroke timing, realistic modifier combos, and 3-tier text entry:
   - Tier 1 (<= 40 chars single-line ASCII): per-key XKB down/up with bigram/hand-alternation rhythm.
   - Tier 2 (<= 40 chars single-line Unicode/CJK/Emoji): `wlr-inputd` `"unicode"` op (fallback `wtype`).
   - Tier 3 (> 40 chars or multiline): traceless Wayland clipboard backup -> `wl-copy` -> humanized
     `Ctrl+V` -> settle (`CLIPBOARD_RESTORE_SETTLE_S`) -> original clipboard restoration
     (MIME-preserving: saved via `wl-paste --list-types`, restored with `wl-copy -t`).
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import math
import os
import random
import shutil
import sys
from collections.abc import Callable
from typing import Any

from ghostdesk.models import CadenceMode
from ghostdesk.proc_utils import ChildTrackerMixin
from ghostdesk.sandbox.subproc_log import close_subprocess_log, open_subprocess_log

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Scroll unit normalisation.
#
# `wlr-inputd` speaks raw Wayland `wl_pointer.axis` values. By protocol convention a
# compositor sends 10 axis units per physical wheel notch, and Chromium converts every
# notch into `MouseWheelEvent::kWheelDelta` (120 px):
#
#   ui/ozone/platform/wayland/host/wayland_pointer.cc::OnAxis
#     constexpr double kAxisValueScale = 10.0;
#     delta = delta / kAxisValueScale * MouseWheelEvent::kWheelDelta;   // 10 -> 120
#
# so 1 axis unit == 12 px inside Chrome, while GTK/Qt map one notch to their own line
# height. Chrome additionally clamps one oversized axis event to roughly one viewport,
# hence the per-event cap below (the planner already splits large deltas into flick bursts).
# ---------------------------------------------------------------------------
WAYLAND_AXIS_UNITS_PER_NOTCH = 10.0
CHROME_PX_PER_NOTCH = 120.0
CHROME_PX_PER_AXIS_UNIT = CHROME_PX_PER_NOTCH / WAYLAND_AXIS_UNITS_PER_NOTCH  # 12.0 px
MAX_AXIS_UNITS_PER_EVENT = 44.0

# Settle between the paste `Ctrl+V` and restoring the user's original
# clipboard in Tier-3 typing. The old fixed 125ms raced slow/high-load apps
# that had not consumed the selection yet (they then pasted the *restored*
# old content). 300ms default; overridable per `type_text` call.
CLIPBOARD_RESTORE_SETTLE_S = 0.3

SCROLL_UNIT_ALIASES: dict[str, str] = {
    "": "axis",
    "axis": "axis",
    "unit": "axis",
    "units": "axis",
    "notch": "notch",
    "notches": "notch",
    "wheel": "notch",
    "tick": "notch",
    "ticks": "notch",
    "px": "px",
    "pixel": "px",
    "pixels": "px",
    "page": "viewport",
    "pages": "viewport",
    "screen": "viewport",
    "viewport": "viewport",
}

SCROLL_UNITS: tuple[str, ...] = ("axis", "notch", "px", "viewport")


def normalize_scroll_unit(unit: str | None) -> str:
    """Map a caller-supplied unit alias onto one of `SCROLL_UNITS` (default: axis)."""
    key = str(unit or "").strip().lower()
    return SCROLL_UNIT_ALIASES.get(key, "axis")


def scroll_amount_to_axis(
    amount: float,
    unit: str = "axis",
    *,
    viewport_px: float | None = None,
) -> float:
    """Convert a scroll amount in `unit` into raw Wayland axis units.

    - ``axis``: passed through unchanged (10 units == 1 wheel notch).
    - ``notch``: amount * 10 (physical wheel clicks; ~120 px each in Chrome).
    - ``px``: Chrome-calibrated pixels / 12 (other toolkits may differ).
    - ``viewport``: fraction of the visible page (0.8 == 80% of one screen).
    """
    norm = normalize_scroll_unit(unit)
    value = float(amount or 0.0)
    if norm == "notch":
        return value * WAYLAND_AXIS_UNITS_PER_NOTCH
    if norm == "px":
        return value / CHROME_PX_PER_AXIS_UNIT
    if norm == "viewport":
        if viewport_px is None or float(viewport_px) <= 0:
            raise ValueError("viewport_px must be > 0 when unit='viewport'")
        return (value * float(viewport_px)) / CHROME_PX_PER_AXIS_UNIT
    return value


# Fitts's Law parameters per cadence tier: T = a + b * log2(D / max(W, 4) + 1) + eps
FITTS_PARAMS: dict[str, tuple[float, float, float, float, float]] = {
    # cadence: (a_ms, b_ms, noise_sigma_ms, min_ms, max_ms)
    CadenceMode.FAST.value: (45.0, 26.0, 6.0, 55.0, 220.0),
    CadenceMode.NORMAL.value: (85.0, 56.0, 12.0, 100.0, 480.0),
    CadenceMode.STEALTH.value: (125.0, 88.0, 18.0, 140.0, 750.0),
}

LEFT_HAND_CHARS = frozenset("`12345qwertasdfgzxcvb~!@#$%QWERTASDFGZXCVB")
RIGHT_HAND_CHARS = frozenset("67890-=yuiop[]\\hjkl;'nm,./^&*()_+YUIOP{}|HJKL:\"NM<>?")
FAST_BIGRAMS = frozenset(
    {
        "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd",
        "ti", "es", "or", "te", "of", "ed", "is", "it", "al", "ar",
        "st", "to", "nt", "ng", "se", "ha", "as", "ou", "io", "le",
    }
)

SHIFTED_ASCII_MAP: dict[str, str] = {
    "~": "grave",
    "!": "1",
    "@": "2",
    "#": "3",
    "$": "4",
    "%": "5",
    "^": "6",
    "&": "7",
    "*": "8",
    "(": "9",
    ")": "0",
    "_": "minus",
    "+": "equal",
    "{": "bracketleft",
    "}": "bracketright",
    "|": "backslash",
    ":": "semicolon",
    '"': "apostrophe",
    "<": "comma",
    ">": "period",
    "?": "slash",
}

UNSHIFTED_ASCII_KEYSYM: dict[str, str] = {
    " ": "space",
    "`": "grave",
    "-": "minus",
    "=": "equal",
    "[": "bracketleft",
    "]": "bracketright",
    "\\": "backslash",
    ";": "semicolon",
    "'": "apostrophe",
    ",": "comma",
    ".": "period",
    "/": "slash",
    "\t": "Tab",
    "\n": "Return",
}

KEY_ALIAS_MAP: dict[str, str] = {
    "ctrl": "Control_L",
    "control": "Control_L",
    "control_l": "Control_L",
    "control_r": "Control_R",
    "shift": "Shift_L",
    "shift_l": "Shift_L",
    "shift_r": "Shift_R",
    "alt": "Alt_L",
    "alt_l": "Alt_L",
    "alt_r": "Alt_R",
    "option": "Alt_L",
    "super": "Super_L",
    "super_l": "Super_L",
    "meta": "Super_L",
    "win": "Super_L",
    "cmd": "Super_L",
    "command": "Super_L",
    "enter": "Return",
    "return": "Return",
    "esc": "Escape",
    "escape": "Escape",
    "tab": "Tab",
    "space": "space",
    "backspace": "BackSpace",
    "bs": "BackSpace",
    "delete": "Delete",
    "del": "Delete",
    "insert": "Insert",
    "home": "Home",
    "end": "End",
    "pageup": "Prior",
    "pgup": "Prior",
    "prior": "Prior",
    "pagedown": "Next",
    "pgdn": "Next",
    "next": "Next",
    "up": "Up",
    "arrowup": "Up",
    "down": "Down",
    "arrowdown": "Down",
    "left": "Left",
    "arrowleft": "Left",
    "right": "Right",
    "arrowright": "Right",
}

MODIFIER_KEYSYMS = frozenset(
    {"Control_L", "Control_R", "Shift_L", "Shift_R", "Alt_L", "Alt_R", "Super_L", "Super_R"}
)

# Modifiers that already imply a chord (`Ctrl+A` is the control chord, not `Ctrl+Shift+A`).
NON_SHIFT_MODIFIER_KEYSYMS = frozenset(
    {"Control_L", "Control_R", "Alt_L", "Alt_R", "Super_L", "Super_R"}
)


def _is_single_ascii_letter(token: str) -> bool:
    """True for a lone ASCII letter token (`A`, `v`); excludes `F5`, `space`, `!`, etc."""
    t = token.strip()
    return len(t) == 1 and t.isascii() and t.isalpha()


def normalize_keysym(key_name: str) -> tuple[str, bool]:
    """Normalize a human key token into `(xkb_keysym, needs_shift)`."""
    raw = key_name.strip()
    if not raw:
        return ("space", False)
    low = raw.lower()
    if low in KEY_ALIAS_MAP:
        return (KEY_ALIAS_MAP[low], False)
    if low.startswith("f") and low[1:].isdigit():
        fn = int(low[1:])
        if 1 <= fn <= 24:
            return (f"F{fn}", False)
    if len(raw) == 1:
        if raw in SHIFTED_ASCII_MAP:
            return (SHIFTED_ASCII_MAP[raw], True)
        if raw in UNSHIFTED_ASCII_KEYSYM:
            return (UNSHIFTED_ASCII_KEYSYM[raw], False)
        if "A" <= raw <= "Z":
            return (raw.lower(), True)
        if "a" <= raw <= "z" or "0" <= raw <= "9":
            return (raw, False)
    return (raw, False)


def minimum_jerk(u: float) -> float:
    """Minimum-jerk bell-shaped velocity position profile s(u) = 10u^3 - 15u^4 + 6u^5."""
    if u <= 0.0:
        return 0.0
    if u >= 1.0:
        return 1.0
    u2 = u * u
    u3 = u2 * u
    return u3 * (10.0 - 15.0 * u + 6.0 * u2)


def cubic_bezier(
    p0: tuple[float, float],
    p1: tuple[float, float],
    p2: tuple[float, float],
    p3: tuple[float, float],
    s: float,
) -> tuple[float, float]:
    """Evaluate 3rd-order Bézier curve at progress s in [0, 1]."""
    om = 1.0 - s
    om2 = om * om
    om3 = om2 * om
    s2 = s * s
    s3 = s2 * s
    x = om3 * p0[0] + 3.0 * om2 * s * p1[0] + 3.0 * om * s2 * p2[0] + s3 * p3[0]
    y = om3 * p0[1] + 3.0 * om2 * s * p1[1] + 3.0 * om * s2 * p2[1] + s3 * p3[1]
    return (x, y)


def generate_pink_noise_series(n: int, rng: random.Random) -> list[float]:
    """Generate zero-mean ~1/f pink-noise samples via 4-octave Voss-McCartney / harmonic sum."""
    if n <= 0:
        return []
    phases = [rng.uniform(0.0, 2.0 * math.pi) for _ in range(4)]
    freqs = [1.0, 2.17, 4.31, 8.73]
    weights = [1.0, 0.5, 0.25, 0.125]
    norm = sum(weights)
    out: list[float] = []
    ar_state = 0.0
    for i in range(n):
        t = i / max(n - 1, 1)
        harmonic = sum(
            w * math.sin(2.0 * math.pi * f * t + ph)
            for w, f, ph in zip(weights, freqs, phases)
        ) / norm
        ar_state = 0.72 * ar_state + 0.28 * rng.gauss(0.0, 0.65)
        out.append(0.65 * harmonic + 0.35 * ar_state)
    return out


def compute_fitts_duration_ms(
    distance: float,
    target_width: float = 24.0,
    cadence: str = "normal",
    rng: random.Random | None = None,
) -> float:
    """Compute Fitts's Law movement duration in milliseconds for `fast`, `normal`, or `stealth`."""
    r = rng or random
    tier = cadence if cadence in FITTS_PARAMS else CadenceMode.NORMAL.value
    a, b, sigma, min_ms, max_ms = FITTS_PARAMS[tier]
    eff_w = max(float(target_width), 4.0)
    dist = max(float(distance), 0.0)
    raw = a + b * math.log2(dist / eff_w + 1.0) + r.gauss(0.0, sigma)
    return max(min_ms, min(max_ms, raw))


def sample_target_point(
    bbox_screen: list[int] | list[float] | tuple[float, float, float, float] | None = None,
    x: float | None = None,
    y: float | None = None,
    exact: bool = False,
    screen_size: tuple[int, int] = (1920, 1080),
    rng: random.Random | None = None,
) -> tuple[float, float]:
    """Sample humanized click landing coordinates.

    For `bbox_screen = [bx, by, bw, bh]`:
      Truncated 2D Gaussian within the inner 60% safe zone:
      `[bx + 0.2*bw, bx + 0.8*bw]` x `[by + 0.2*bh, by + 0.8*bh]`
      with `sigma_x = 0.12*bw`, `sigma_y = 0.12*bh`.
    For explicit `(x, y)` without bbox:
      Applies `+-1px` micro-jitter unless `exact=True`.
    """
    r = rng or random
    sw, sh = max(int(screen_size[0]), 1), max(int(screen_size[1]), 1)

    if bbox_screen is not None and len(bbox_screen) == 4:
        bx, by, bw, bh = (
            float(bbox_screen[0]),
            float(bbox_screen[1]),
            float(bbox_screen[2]),
            float(bbox_screen[3]),
        )
        if bw > 1.0 and bh > 1.0:
            if exact:
                tx, ty = bx + 0.5 * bw, by + 0.5 * bh
            else:
                min_x, max_x = bx + 0.2 * bw, bx + 0.8 * bw
                min_y, max_y = by + 0.2 * bh, by + 0.8 * bh
                mean_x, mean_y = bx + 0.5 * bw, by + 0.5 * bh
                sigma_x, sigma_y = 0.12 * bw, 0.12 * bh

                tx = mean_x
                for _ in range(16):
                    cand_x = r.gauss(mean_x, sigma_x)
                    if min_x <= cand_x <= max_x:
                        tx = cand_x
                        break
                else:
                    tx = max(min_x, min(max_x, r.gauss(mean_x, sigma_x)))

                ty = mean_y
                for _ in range(16):
                    cand_y = r.gauss(mean_y, sigma_y)
                    if min_y <= cand_y <= max_y:
                        ty = cand_y
                        break
                else:
                    ty = max(min_y, min(max_y, r.gauss(mean_y, sigma_y)))

            tx = max(0.0, min(float(sw - 1), tx))
            ty = max(0.0, min(float(sh - 1), ty))
            return (round(tx, 2), round(ty, 2))

    if x is None or y is None:
        raise ValueError("Either bbox_screen or explicit (x, y) must be provided")

    px, py = float(x), float(y)
    if not exact:
        px += r.uniform(-1.0, 1.0)
        py += r.uniform(-1.0, 1.0)
    px = max(0.0, min(float(sw - 1), px))
    py = max(0.0, min(float(sh - 1), py))
    return (round(px, 2), round(py, 2))


def plan_pointer_trajectory(
    x0: float,
    y0: float,
    x1: float,
    y1: float,
    target_width: float = 24.0,
    cadence: str = "normal",
    screen_size: tuple[int, int] = (1920, 1080),
    overshoot_prob: float = 0.12,
    force_overshoot: bool | None = None,
    rng: random.Random | None = None,
) -> dict[str, Any]:
    """Plan an asymmetric 3rd-order Bézier + Minimum-Jerk + 1/f pink-noise pointer path.

    Returns dict with:
      - `points`: `[[x, y, dt_ms], ...]` sampled at 60–125 Hz (`dt_ms` in 8..14 ms)
      - `duration_ms`: total planned duration
      - `distance`: Euclidean chord distance
      - `overshoot`: bool indicating whether natural 3–8 px overshoot & pullback occurred
    """
    r = rng or random
    sw, sh = max(int(screen_size[0]), 1), max(int(screen_size[1]), 1)
    dx = float(x1) - float(x0)
    dy = float(y1) - float(y0)
    dist = math.hypot(dx, dy)

    if dist < 1.5:
        dt = r.randint(8, 12)
        return {
            "points": [[round(float(x1), 2), round(float(y1), 2), dt]],
            "duration_ms": dt,
            "distance": round(dist, 2),
            "overshoot": False,
        }

    duration_ms = compute_fitts_duration_ms(dist, target_width=target_width, cadence=cadence, rng=r)

    # Decide natural overshoot for long moves (D > 240px, ~12% probability)
    if force_overshoot is not None:
        do_overshoot = bool(force_overshoot)
    else:
        do_overshoot = dist > 240.0 and (r.random() < overshoot_prob)

    ux, uy = dx / dist, dy / dist
    nx, ny = -uy, ux

    primary_end = (float(x1), float(y1))
    if do_overshoot:
        ov_mag = r.uniform(3.0, 8.0)
        ov_angle = r.uniform(-0.35, 0.35)
        cos_a, sin_a = math.cos(ov_angle), math.sin(ov_angle)
        ov_dx = (ux * cos_a - uy * sin_a) * ov_mag
        ov_dy = (ux * sin_a + uy * cos_a) * ov_mag
        ox = max(0.0, min(float(sw - 1), float(x1) + ov_dx))
        oy = max(0.0, min(float(sh - 1), float(y1) + ov_dy))
        # Ensure overshoot point actually differs if not pinned to screen edge
        if math.hypot(ox - x1, oy - y1) >= 1.5:
            primary_end = (ox, oy)
        else:
            do_overshoot = False

    # Asymmetric control points (human wrist arc bias)
    arc_sign = 1.0 if r.random() < 0.5 else -1.0
    lateral_amp = min(dist * r.uniform(0.045, 0.135), 95.0) * arc_sign
    t1 = r.uniform(0.22, 0.36)
    t2 = r.uniform(0.63, 0.82)
    # Slight S-curve (~20%) or natural asymmetric C-arc (~80%)
    second_factor = r.uniform(-0.25, 0.15) if r.random() < 0.2 else r.uniform(0.45, 0.85)

    pdx = primary_end[0] - float(x0)
    pdy = primary_end[1] - float(y0)
    p0 = (float(x0), float(y0))
    p1 = (float(x0) + pdx * t1 + nx * lateral_amp, float(y0) + pdy * t1 + ny * lateral_amp)
    p2 = (
        float(x0) + pdx * t2 + nx * lateral_amp * second_factor,
        float(y0) + pdy * t2 + ny * lateral_amp * second_factor,
    )
    p3 = primary_end

    # Build variable 60-125 Hz frame intervals (dt_ms in [8, 14] ms) summing to duration_ms
    dts: list[int] = []
    elapsed = 0.0
    while elapsed < duration_ms:
        dt = r.randint(8, 14)
        dts.append(dt)
        elapsed += dt
    if len(dts) < 4:
        while len(dts) < 4:
            dts.append(r.randint(8, 12))

    n_steps = len(dts)
    noise_x = generate_pink_noise_series(n_steps, r)
    noise_y = generate_pink_noise_series(n_steps, r)
    tremor_scale = min(1.8, max(0.35, dist * 0.004))

    points: list[list[float | int]] = []
    cum_t = 0.0
    total_primary_t = float(sum(dts))

    for idx, dt in enumerate(dts):
        cum_t += dt
        u = min(1.0, cum_t / total_primary_t)
        s = minimum_jerk(u)
        bx, by = cubic_bezier(p0, p1, p2, p3, s)
        # Distance-decaying bell tremor envelope: vanishes at start (u=0) and arrival (u=1)
        envelope = 4.0 * u * (1.0 - u) * (1.0 - 0.45 * s)
        px = bx + noise_x[idx] * tremor_scale * envelope
        py = by + noise_y[idx] * tremor_scale * envelope
        px = max(0.0, min(float(sw - 1), px))
        py = max(0.0, min(float(sh - 1), py))
        points.append([round(px, 2), round(py, 2), int(dt)])

    # Guarantee exact landing on primary_end at end of primary sweep
    points[-1][0] = round(primary_end[0], 2)
    points[-1][1] = round(primary_end[1], 2)

    # Smooth corrective pullback if overshoot occurred
    if do_overshoot:
        # Brief 18-35 ms sensory reaction pause at overshoot apex before pullback
        corr_ms = r.uniform(55.0, 105.0)
        corr_dts: list[int] = [r.randint(16, 28)]
        c_elapsed = 0.0
        while c_elapsed < corr_ms:
            cdt = r.randint(8, 13)
            corr_dts.append(cdt)
            c_elapsed += cdt

        cp0 = primary_end
        cp3 = (float(x1), float(y1))
        cdx, cdy = cp3[0] - cp0[0], cp3[1] - cp0[1]
        cp1 = (cp0[0] + cdx * 0.33 + ny * 0.6, cp0[1] + cdy * 0.33 - nx * 0.6)
        cp2 = (cp0[0] + cdx * 0.72, cp0[1] + cdy * 0.72)

        total_corr_t = float(sum(corr_dts))
        c_cum = 0.0
        for cdt in corr_dts:
            c_cum += cdt
            cu = min(1.0, c_cum / total_corr_t)
            cs = minimum_jerk(cu)
            cx, cy = cubic_bezier(cp0, cp1, cp2, cp3, cs)
            cx = max(0.0, min(float(sw - 1), cx))
            cy = max(0.0, min(float(sh - 1), cy))
            points.append([round(cx, 2), round(cy, 2), int(cdt)])

        points[-1][0] = round(float(x1), 2)
        points[-1][1] = round(float(y1), 2)

    actual_total_ms = sum(int(p[2]) for p in points)
    return {
        "points": points,
        "duration_ms": actual_total_ms,
        "distance": round(dist, 2),
        "overshoot": do_overshoot,
    }


def plan_inertial_scroll_steps(
    dx: float,
    dy: float,
    cadence: str = "normal",
    rng: random.Random | None = None,
) -> list[list[float | int]]:
    """Split large `(dx, dy)` scroll deltas into acceleration -> cruise -> deceleration wheel steps.

    Never emits a single massive scroll jump (e.g. 2000px); breaks long scrolls into human wheel
    flick bursts interspersed with micro reading pauses.
    """
    r = rng or random
    total_mag = math.hypot(dx, dy)
    if total_mag < 0.5:
        return []

    max_step = 44.0 if cadence == CadenceMode.FAST.value else (32.0 if cadence == CadenceMode.NORMAL.value else 24.0)
    # Keep every emitted axis event below Chrome's ~1-viewport clamp (see module constants).
    max_step = min(max_step, MAX_AXIS_UNITS_PER_EVENT)
    # Break very long scrolls into flick chunks (~360-540 px each) with reading pauses between flicks
    flick_budget = 480.0 if cadence != CadenceMode.STEALTH.value else 360.0
    num_flicks = max(1, math.ceil(total_mag / flick_budget))

    steps: list[list[float | int]] = []
    rem_dx = float(dx)
    rem_dy = float(dy)

    for flick_idx in range(num_flicks):
        if flick_idx == num_flicks - 1:
            fdx, fdy = rem_dx, rem_dy
        else:
            share = min(0.9, (flick_budget * r.uniform(0.88, 1.12)) / max(math.hypot(rem_dx, rem_dy), 1.0))
            fdx, fdy = rem_dx * share, rem_dy * share
            rem_dx -= fdx
            rem_dy -= fdy

        fmag = math.hypot(fdx, fdy)
        if fmag < 0.5:
            continue

        n_sub = max(4, math.ceil(fmag / max_step))
        # Envelope weights: quick ramp-up (20%), cruise (35%), exponential inertial tail (45%)
        weights: list[float] = []
        for i in range(n_sub):
            p = (i + 0.5) / n_sub
            if p < 0.22:
                w = 0.35 + 0.65 * (p / 0.22)
            elif p < 0.55:
                w = 1.0 + r.uniform(-0.08, 0.08)
            else:
                tail = (p - 0.55) / 0.45
                w = max(0.14, math.exp(-2.1 * tail))
            weights.append(w)

        w_sum = sum(weights)
        acc_x, acc_y = 0.0, 0.0
        for i, w in enumerate(weights):
            if i == n_sub - 1:
                sx = fdx - acc_x
                sy = fdy - acc_y
            else:
                sx = fdx * (w / w_sum)
                sy = fdy * (w / w_sum)
                acc_x += sx
                acc_y += sy

            p = (i + 0.5) / n_sub
            # Inertial tail widens dt slightly as wheel slows down
            base_dt = 11 if cadence == CadenceMode.FAST.value else (15 if cadence == CadenceMode.NORMAL.value else 19)
            dt_ms = int(base_dt + (10 * max(0.0, p - 0.6)) + r.randint(0, 5))
            steps.append([round(sx, 2), round(sy, 2), dt_ms])

        # Insert micro reading pause between wheel flicks
        if flick_idx < num_flicks - 1:
            pause_ms = r.randint(95, 190) if cadence != CadenceMode.FAST.value else r.randint(55, 95)
            steps[-1][2] = int(steps[-1][2]) + pause_ms

    # Envelope weights can push a single weighted share slightly past `max_step`
    # (e.g. a 44.0 cap emitting 44.6). Hard-split any oversized step so the
    # injected axis event can never hit Chrome's ~1-viewport clamp.
    return _split_oversized_scroll_steps(steps, MAX_AXIS_UNITS_PER_EVENT)


def _split_oversized_scroll_steps(
    steps: list[list[float | int]],
    cap: float = MAX_AXIS_UNITS_PER_EVENT,
) -> list[list[float | int]]:
    """Split any wheel step whose largest component exceeds `cap` into equal sub-steps."""
    if cap <= 0:
        return steps
    out: list[list[float | int]] = []
    for raw_sx, raw_sy, raw_dt in steps:
        sx, sy, dt = float(raw_sx), float(raw_sy), int(raw_dt)
        mag = max(abs(sx), abs(sy))
        if mag <= cap:
            out.append([raw_sx, raw_sy, raw_dt])
            continue
        parts = max(2, int(math.ceil(mag / cap)))
        share = 1.0 / parts
        for idx in range(parts):
            # Keep total dwell time identical while spreading it across sub-steps.
            sub_dt = dt if parts == 1 else max(4, int(round(dt * share)))
            out.append([round(sx * share, 2), round(sy * share, 2), sub_dt])
    return out


def sample_inter_key_delay_ms(
    prev_char: str | None,
    curr_char: str,
    cadence: str = "normal",
    rng: random.Random | None = None,
) -> int:
    """Sample ex-Gaussian inter-key flight delay factoring bigram frequency, hand alternation, & Shift."""
    r = rng or random
    if cadence == CadenceMode.FAST.value:
        mu, sigma, tau = 34.0, 7.0, 14.0
    elif cadence == CadenceMode.STEALTH.value:
        mu, sigma, tau = 72.0, 15.0, 34.0
    else:
        mu, sigma, tau = 52.0, 11.0, 22.0

    factor = 1.0
    if prev_char:
        bigram = (prev_char + curr_char).lower()
        if bigram in FAST_BIGRAMS:
            factor *= 0.74
        elif (prev_char in LEFT_HAND_CHARS and curr_char in RIGHT_HAND_CHARS) or (
            prev_char in RIGHT_HAND_CHARS and curr_char in LEFT_HAND_CHARS
        ):
            factor *= 0.84
        elif prev_char.lower() == curr_char.lower():
            factor *= 1.18

    if curr_char in SHIFTED_ASCII_MAP or ("A" <= curr_char <= "Z") or not curr_char.isalnum():
        factor *= 1.28

    val = (mu + r.gauss(0.0, sigma) + r.expovariate(1.0 / tau)) * factor
    return int(max(18.0, min(320.0, val)))


# ---------------------------------------------------------------------------
# Native X11 execution mode (`xdotool` + X11 clipboard).
#
# The same humanization planner is reused: only the *transport* of each planned
# pointer/key event changes (X11 helpers instead of `wlr-inputd` RPC).
# ---------------------------------------------------------------------------

X11_BACKEND = "x11"

# X11 core pointer button numbers.
X11_BUTTON_IDS: dict[str, int] = {"left": 1, "middle": 2, "right": 3}
X11_BUTTON_NAMES: dict[int, str] = {v: k for k, v in X11_BUTTON_IDS.items()}

# X11 wheel "buttons": 4/5 vertical, 6/7 horizontal (one click == one notch).
X11_WHEEL_BUTTONS: dict[str, int] = {"up": 4, "down": 5, "left": 6, "right": 7}

# Other names X clipboard tooling (`xclip`/`xsel`) and GTK accept for text.
X11_TEXT_MIME_ALIASES = frozenset(
    {"text/plain", "text/plain;charset=utf-8", "utf8_string", "string", "text"}
)

# `xdotool` modifier spellings for chord strings (`ctrl+shift+a`).
_X11_MODIFIER_CHORD_NAMES: dict[str, str] = {
    "Control_L": "ctrl",
    "Control_R": "ctrl",
    "Shift_L": "shift",
    "Shift_R": "shift",
    "Alt_L": "alt",
    "Alt_R": "alt",
    "Super_L": "super",
    "Super_R": "super",
}

# Exact X11 keysym spellings for single key down/up events. `Control_L` is sent
# as `ctrl` (xdotool's alias for the same keysym); the right-hand variants keep
# their exact keysym so a `Control_R` release never releases `Control_L`.
_X11_KEY_EVENT_NAMES: dict[str, str] = {
    "Control_L": "ctrl",
    "Control_R": "Control_R",
    "Shift_L": "shift",
    "Shift_R": "Shift_R",
    "Alt_L": "alt",
    "Alt_R": "Alt_R",
    "Super_L": "super",
    "Super_R": "Super_R",
    "Meta_L": "Meta_L",
    "Meta_R": "Meta_R",
    # A literal `+` cannot appear inside an `xdotool` chord (`ctrl++` splits on
    # `+`); the `plus` keysym is the same physical key.
    "+": "plus",
}


def x11_backend_enabled(backend: str | None = None) -> bool:
    """Whether GhostDesk should drive real X11 input instead of `wlr-inputd`."""
    explicit = str(backend or "").strip().lower()
    if explicit:
        return explicit == X11_BACKEND
    return os.environ.get("GHOSTDESK_BACKEND", "").strip().lower() == X11_BACKEND


def x11_key_event_name(keysym: str) -> str:
    """Map a GhostDesk/XKB keysym onto the `xdotool keydown`/`keyup` name."""
    raw = str(keysym or "").strip() or "space"
    return _X11_KEY_EVENT_NAMES.get(raw, raw)


def x11_chord_name(modifiers: list[str], main_keysym: str | None) -> str:
    """Build an `xdotool key` chord (`ctrl+shift+a`) from parsed keysyms."""
    parts: list[str] = []
    for mod in modifiers or []:
        name = _X11_MODIFIER_CHORD_NAMES.get(str(mod), x11_key_event_name(str(mod)))
        if name and name not in parts:
            parts.append(name)
    if main_keysym:
        chords: str = x11_key_event_name(main_keysym)
        # A literal `+` key must survive chord joining (`ctrl++` is not valid).
        parts.append(chords)
    return "+".join(parts)


def parse_x11_mouselocation(text: str) -> tuple[float, float] | None:
    """Parse `xdotool getmouselocation --shell` output into `(x, y)` (pure)."""
    found: dict[str, float] = {}
    for raw_line in str(text or "").splitlines():
        key, _, value = raw_line.strip().partition("=")
        key = key.strip().upper()
        if key not in ("X", "Y"):
            continue
        try:
            found[key] = float(value.strip())
        except ValueError:
            continue
    if "X" in found and "Y" in found:
        return (found["X"], found["Y"])
    return None


# X11 selection protocol atoms that are bookkeeping, not clipboard content.
# Filtering them out of the offered-target list keeps clipboard backup/restore
# from trying to read `TIMESTAMP`/`TARGETS` as if it were user content.
_X11_CLIPBOARD_PROTOCOL_ATOMS = frozenset(
    {
        "TIMESTAMP",
        "TARGETS",
        "SAVE_TARGETS",
        "MULTIPLE",
        "DELETE",
        "INSERT_SELECTION",
        "INSERT_PROPERTY",
    }
)


def filter_x11_clipboard_targets(names: list[str]) -> list[str]:
    """Drop X11 selection-protocol atoms, keeping only real content targets (pure)."""
    out: list[str] = []
    for raw in names or []:
        name = str(raw or "").strip()
        if not name or name.upper() in _X11_CLIPBOARD_PROTOCOL_ATOMS:
            continue
        if name not in out:
            out.append(name)
    return out


def is_x11_text_mime(mime_type: str | None) -> bool:
    """Whether a MIME type carries text that can be read/written as a string."""
    norm = str(mime_type or "").strip().lower().split(";")[0].strip()
    if not norm:
        return False
    return norm.startswith("text/") or norm in X11_TEXT_MIME_ALIASES


# Small GTK3 clipboard helper used when neither `xclip` nor `xsel` is installed.
# It is executed through `python3 -c` (never in-process) so the asyncio event
# loop is never blocked by an X11 selection round-trip, and writes keep a
# process alive to own the selection (X11 selections die with their owner).
_X11_CLIPBOARD_HELPER = r'''
import os
import sys


def fail(code, msg=""):
    if msg:
        sys.stderr.write(str(msg) + "\n")
    raise SystemExit(code)


mode = sys.argv[1] if len(sys.argv) > 1 else "read-text"
mime = sys.argv[2] if len(sys.argv) > 2 else "text/plain;charset=utf-8"
try:
    hold_s = float(sys.argv[3]) if len(sys.argv) > 3 else 0.0
except ValueError:
    hold_s = 0.0

display_name = (
    os.environ.get("GHOSTDESK_CLIPBOARD_DISPLAY")
    or os.environ.get("DISPLAY")
    or ":0"
)

try:
    import gi

    gi.require_version("Gtk", "3.0")
    from gi.repository import Gdk, GLib, Gtk
except Exception as exc:
    fail(3, "gtk-unavailable: %s" % (exc,))

try:
    Gtk.init_check([])
    display = Gdk.Display.open(display_name)
except Exception as exc:
    fail(4, "display-open-failed: %s" % (exc,))
if display is None:
    fail(4, "display-open-failed: %s" % (display_name,))

clipboard = Gtk.Clipboard.get_for_display(display, Gdk.SELECTION_CLIPBOARD)

if mode == "targets":
    try:
        ok, atoms = clipboard.wait_for_targets()
    except Exception:
        ok, atoms = False, ()
    names = []
    for atom in atoms or ():
        try:
            names.append(atom.name())
        except Exception:
            pass
    if not ok:
        fail(5)
    sys.stdout.write("\n".join(names))
    raise SystemExit(0)

if mode == "read-text":
    text = clipboard.wait_for_text()
    if text is None:
        fail(5)
    sys.stdout.buffer.write(text.encode("utf-8"))
    raise SystemExit(0)

if mode == "read":
    atom = Gdk.Atom.intern(mime, False)
    selection = clipboard.wait_for_contents(atom)
    if selection is None:
        fail(5)
    payload = selection.get_data()
    if payload is None:
        fail(5)
    sys.stdout.buffer.write(bytes(payload))
    raise SystemExit(0)

if mode == "write":
    payload = sys.stdin.buffer.read()
    text_targets = ("UTF8_STRING", "STRING", "TEXT")
    if mime.split(";")[0].strip().lower().startswith("text/") or mime in text_targets:
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError:
            text = payload.decode("utf-8", "replace")
        clipboard.set_text(text, -1)
    else:
        atom = Gdk.Atom.intern(mime, False)

        def _provide(clip, selection, info, data):
            selection.set(atom, 8, payload)

        def _clear(clip, data):
            return None

        clipboard.set_with_data([atom], _provide, _clear, payload)
    clipboard.store()
    if hold_s > 0:
        GLib.timeout_add(int(max(0.05, hold_s) * 1000), Gtk.main_quit)
    else:
        GLib.timeout_add_seconds(3600, Gtk.main_quit)
    Gtk.main()
    raise SystemExit(0)

if mode == "clear":
    clipboard.clear()
    clipboard.store()
    raise SystemExit(0)

fail(2, "unknown-mode")
'''


class HumanizedInputClient(ChildTrackerMixin):
    """Async humanized pointer & keyboard client driving `wlr-inputd` over Unix domain socket."""
    def __init__(
        self,
        socket_path: str | None = None,
        screen_size: tuple[int, int] = (1920, 1080),
        trajectory_callback: Callable[[dict[str, Any]], Any] | None = None,
        rng_seed: int | None = None,
        child_tracker: Any = None,
        backend: str | None = None,
        display: str | None = None,
    ) -> None:
        xdg_dir = os.environ.get("XDG_RUNTIME_DIR", "/tmp")
        self.socket_path = socket_path or os.environ.get(
            "GHOSTDESK_INPUTD_SOCK", os.path.join(xdg_dir, "wlr-inputd.sock")
        )
        self.backend = X11_BACKEND if x11_backend_enabled(backend) else "wayland"
        self.display = str(display or os.environ.get("DISPLAY") or ":10").strip() or ":10"
        self.screen_w, self.screen_h = int(screen_size[0]), int(screen_size[1])
        self._cur_x: float = round(self.screen_w * 0.5, 2)
        self._cur_y: float = round(self.screen_h * 0.5, 2)
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._sock_lock = asyncio.Lock()
        self.trajectory_callback = trajectory_callback
        self._rng = random.Random(rng_seed)
        # In-flight one-shot child registry (daemon-injected tracker plus
        # this client's own pid set): swaymsg/wtype/wl-paste/wl-copy spawn
        # points register on spawn and unregister once reaped so the
        # daemon subreaper never steals their exit codes.
        self.child_tracker = child_tracker
        self._inflight_child_pids: set[int] = set()
        self._held_buttons: set[str] = set()
        self._held_keys: list[str] = []
        # X11 mode state: the helper process that currently owns CLIPBOARD and
        # the cached GTK-capable interpreter probe ("" = none found).
        self._x11_clipboard_proc: asyncio.subprocess.Process | None = None
        self._x11_gtk_python_cached: str | None = None

    @property
    def is_x11(self) -> bool:
        return self.backend == X11_BACKEND

    @property
    def held_buttons(self) -> list[str]:
        return sorted(self._held_buttons)

    @property
    def held_keys(self) -> list[str]:
        return list(self._held_keys)

    def set_trajectory_callback(self, cb: Callable[[dict[str, Any]], Any] | None) -> None:
        self.trajectory_callback = cb

    async def _emit_trajectory(self, payload: dict[str, Any]) -> None:
        if self.trajectory_callback is None:
            return
        try:
            res = self.trajectory_callback(payload)
            if inspect.isawaitable(res):
                await res
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("trajectory_callback error ignored: %s", exc)

    # ------------------------------------------------------------------
    # Native X11 transport (`xdotool` + X11 clipboard)
    # ------------------------------------------------------------------

    def _x11_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["DISPLAY"] = self.display
        env["XDG_SESSION_TYPE"] = "x11"
        env.pop("WAYLAND_DISPLAY", None)
        env.pop("SWAYSOCK", None)
        return env

    async def _run_xdotool(self, args: list[str], timeout: float = 5.0) -> tuple[int, str, str]:
        """Run one `xdotool` invocation against `DISPLAY` (single choke point for tests)."""
        xdo = shutil.which("xdotool")
        if not xdo:
            return (127, "", "xdotool binary not found")
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                xdo,
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=self._x11_env(),
            )
            self._track_child_proc(proc)
            out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            return (
                proc.returncode or 0,
                out_b.decode("utf-8", errors="replace"),
                err_b.decode("utf-8", errors="replace"),
            )
        except asyncio.CancelledError:
            await asyncio.shield(self._kill_and_reap(proc))
            raise
        except asyncio.TimeoutError:
            await self._kill_and_reap(proc)
            return (124, "", "xdotool timed out")
        except Exception as exc:
            await self._kill_and_reap(proc)
            return (1, "", str(exc))
        finally:
            self._untrack_child_proc(proc)

    async def _x11_move_path(
        self,
        points: list[list[float | int]],
        duration_ms: float,
    ) -> bool:
        """Replay a planned pointer trajectory through chained `xdotool mousemove --sync` steps."""
        args: list[str] = []
        last: tuple[int, int] | None = None
        for point in points:
            px = int(round(float(point[0])))
            py = int(round(float(point[1])))
            dt_ms = float(point[2]) if len(point) > 2 else 10.0
            if (px, py) != last:
                args.extend(["mousemove", "--sync", str(px), str(py)])
                last = (px, py)
            if dt_ms > 0:
                args.extend(["sleep", f"{min(max(dt_ms, 1.0), 200.0) / 1000.0:.3f}"])
        if not args:
            return True
        timeout = max(5.0, float(duration_ms) / 1000.0 + 6.0)
        rc, _, err = await self._run_xdotool(args, timeout=timeout)
        if rc != 0:
            logger.warning("xdotool pointer path failed rc=%s: %s", rc, (err or "").strip()[:200])
        return rc == 0

    async def _x11_key_chord(self, chord: str, timeout: float = 4.0) -> bool:
        """Send one atomic key chord (`ctrl+c`) via `xdotool key --clearmodifiers`."""
        if not chord:
            return False
        rc, _, err = await self._run_xdotool(
            ["key", "--clearmodifiers", chord], timeout=timeout
        )
        if rc != 0:
            logger.warning("xdotool key %r failed rc=%s: %s", chord, rc, (err or "").strip()[:200])
        return rc == 0

    async def _x11_scroll_chain(self, steps: list[list[float | int]]) -> int:
        """Replay planned inertial scroll steps as X11 wheel button clicks."""
        args: list[str] = []
        acc_x = 0.0
        acc_y = 0.0
        clicks = 0
        max_clicks = 120
        for step in steps:
            acc_x += float(step[0]) / WAYLAND_AXIS_UNITS_PER_NOTCH
            acc_y += float(step[1]) / WAYLAND_AXIS_UNITS_PER_NOTCH
            dt_ms = float(step[2]) if len(step) > 2 else 12.0

            ticks_y = int(acc_y) if acc_y > 0 else -int(-acc_y)
            acc_y -= ticks_y
            ticks_x = int(acc_x) if acc_x > 0 else -int(-acc_x)
            acc_x -= ticks_x

            for _ in range(min(abs(ticks_y), max(0, max_clicks - clicks))):
                args.extend(["click", str(X11_WHEEL_BUTTONS["down" if ticks_y > 0 else "up"])])
                clicks += 1
            for _ in range(min(abs(ticks_x), max(0, max_clicks - clicks))):
                args.extend(["click", str(X11_WHEEL_BUTTONS["right" if ticks_x > 0 else "left"])])
                clicks += 1
            if dt_ms > 0:
                args.extend(["sleep", f"{min(max(dt_ms, 1.0), 400.0) / 1000.0:.3f}"])

        if not args:
            return 0
        rc, _, err = await self._run_xdotool(args, timeout=max(5.0, 0.02 * clicks + 6.0))
        if rc != 0:
            logger.warning("xdotool scroll failed rc=%s: %s", rc, (err or "").strip()[:200])
        return clicks

    @staticmethod
    def _x11_clipboard_tool() -> str | None:
        for name in ("xclip", "xsel"):
            path = shutil.which(name)
            if path:
                return path
        return None

    async def _run_clipboard_cmd(
        self,
        argv: list[str],
        *,
        stdin_data: bytes | None = None,
        timeout: float = 4.0,
    ) -> tuple[int, bytes, str]:
        """Run one clipboard helper command, always off the event loop thread."""
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE if stdin_data is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=self._x11_env(),
            )
            self._track_child_proc(proc)
            out_b, err_b = await asyncio.wait_for(
                proc.communicate(input=stdin_data), timeout=timeout
            )
            return (
                proc.returncode or 0,
                out_b or b"",
                (err_b or b"").decode("utf-8", errors="replace"),
            )
        except asyncio.CancelledError:
            await asyncio.shield(self._kill_and_reap(proc))
            raise
        except asyncio.TimeoutError:
            await self._kill_and_reap(proc)
            return (124, b"", "clipboard helper timed out")
        except Exception as exc:
            await self._kill_and_reap(proc)
            return (1, b"", str(exc))
        finally:
            self._untrack_child_proc(proc)

    async def _x11_gtk_python(self) -> str | None:
        """Resolve a Python interpreter that can import GTK3 for the clipboard helper."""
        cached = getattr(self, "_x11_gtk_python_cached", None)
        if cached is not None:
            return cached or None

        candidates: list[str] = []
        for cand in (sys.executable, "/usr/bin/python3", shutil.which("python3")):
            if cand and cand not in candidates:
                candidates.append(cand)
        probe = (
            "import gi;gi.require_version('Gtk','3.0');"
            "from gi.repository import Gtk,Gdk;"
            "print('ok')"
        )
        resolved = ""
        for cand in candidates:
            rc, out, _ = await self._run_clipboard_cmd(
                [cand, "-c", probe], timeout=8.0
            )
            if rc == 0 and b"ok" in out:
                resolved = cand
                break
        self._x11_gtk_python_cached = resolved
        if not resolved:
            logger.warning("No GTK3-capable python3 found for the X11 clipboard helper")
        return resolved or None

    async def _x11_kill_clipboard_holder(self) -> None:
        """Release the helper process that currently owns the X11 selection."""
        proc = getattr(self, "_x11_clipboard_proc", None)
        if proc is None:
            return
        self._x11_clipboard_proc = None
        try:
            self._untrack_child_proc(proc)
        except Exception:
            pass
        try:
            if getattr(proc, "returncode", None) is None:
                proc.kill()
                await asyncio.wait_for(proc.wait(), timeout=1.5)
        except Exception:
            pass

    async def _x11_clipboard_targets(self) -> list[str]:
        tool = self._x11_clipboard_tool()
        if tool and os.path.basename(tool) == "xclip":
            rc, out, _ = await self._run_clipboard_cmd(
                [tool, "-selection", "clipboard", "-o", "-t", "TARGETS"], timeout=3.0
            )
            if rc == 0:
                return filter_x11_clipboard_targets(
                    [line.strip() for line in out.decode("utf-8", "replace").splitlines() if line.strip()]
                )
            return []
        if tool:  # xsel
            rc, out, _ = await self._run_clipboard_cmd(
                [tool, "--clipboard", "--output"], timeout=3.0
            )
            return ["text/plain"] if rc == 0 and out else []

        py = await self._x11_gtk_python()
        if not py:
            return []
        rc, out, _ = await self._run_clipboard_cmd(
            [py, "-c", _X11_CLIPBOARD_HELPER, "targets"], timeout=5.0
        )
        if rc != 0:
            return []
        return filter_x11_clipboard_targets(
            [line.strip() for line in out.decode("utf-8", "replace").splitlines() if line.strip()]
        )

    async def _x11_clipboard_read(self, mime_type: str | None = None) -> tuple[bool, bytes]:
        """Read the X11 CLIPBOARD selection (`xclip`/`xsel`, else a GTK helper)."""
        tool = self._x11_clipboard_tool()
        if tool and os.path.basename(tool) == "xclip":
            argv = [tool, "-selection", "clipboard", "-o"]
            if mime_type:
                argv += ["-t", str(mime_type)]
            rc, out, _ = await self._run_clipboard_cmd(argv, timeout=3.0)
            return (rc == 0, out if rc == 0 else b"")
        if tool:  # xsel
            rc, out, _ = await self._run_clipboard_cmd(
                [tool, "--clipboard", "--output"], timeout=3.0
            )
            return (rc == 0, out if rc == 0 else b"")

        py = await self._x11_gtk_python()
        if not py:
            return (False, b"")
        if mime_type and not is_x11_text_mime(mime_type):
            rc, out, _ = await self._run_clipboard_cmd(
                [py, "-c", _X11_CLIPBOARD_HELPER, "read", str(mime_type)], timeout=5.0
            )
            return (rc == 0, out if rc == 0 else b"")
        rc, out, _ = await self._run_clipboard_cmd(
            [py, "-c", _X11_CLIPBOARD_HELPER, "read-text"], timeout=5.0
        )
        return (rc == 0, out if rc == 0 else b"")

    async def _x11_clipboard_write(self, data: bytes | None, mime_type: str | None = None) -> bool:
        """Write/clear the X11 CLIPBOARD selection and verify the write landed."""
        mime = str(mime_type or "text/plain;charset=utf-8")

        if data is None:
            await self._x11_kill_clipboard_holder()
            tool = self._x11_clipboard_tool()
            if tool and os.path.basename(tool) == "xclip":
                rc, _, _ = await self._run_clipboard_cmd(
                    [tool, "-selection", "clipboard", "-i"], stdin_data=b"", timeout=3.0
                )
                return rc == 0
            if tool:  # xsel
                rc, _, _ = await self._run_clipboard_cmd(
                    [tool, "--clipboard", "--input"], stdin_data=b"", timeout=3.0
                )
                return rc == 0
            py = await self._x11_gtk_python()
            if not py:
                return False
            rc, _, _ = await self._run_clipboard_cmd(
                [py, "-c", _X11_CLIPBOARD_HELPER, "clear"], timeout=5.0
            )
            return rc == 0

        tool = self._x11_clipboard_tool()
        if tool and os.path.basename(tool) == "xclip":
            rc, _, _ = await self._run_clipboard_cmd(
                [tool, "-selection", "clipboard", "-i", "-t", mime],
                stdin_data=data,
                timeout=4.0,
            )
            return rc == 0
        if tool:  # xsel: text only
            rc, _, _ = await self._run_clipboard_cmd(
                [tool, "--clipboard", "--input"], stdin_data=data, timeout=4.0
            )
            return rc == 0

        py = await self._x11_gtk_python()
        if not py:
            return False
        await self._x11_kill_clipboard_holder()
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                py,
                "-c",
                _X11_CLIPBOARD_HELPER,
                "write",
                mime,
                "0",
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
                env=self._x11_env(),
                start_new_session=True,
            )
            self._track_child_proc(proc)
            assert proc.stdin is not None
            proc.stdin.write(data)
            await proc.stdin.drain()
            proc.stdin.close()
            # The helper owns the selection for as long as it lives; give it a
            # moment to take ownership and fail fast if GTK refused to start.
            await asyncio.sleep(0.12)
            if proc.returncode is not None:
                err_b = b""
                try:
                    if proc.stderr is not None:
                        err_b = await asyncio.wait_for(proc.stderr.read(), timeout=1.0)
                except Exception:
                    pass
                logger.warning(
                    "GTK clipboard helper exited early rc=%s: %s",
                    proc.returncode,
                    err_b.decode("utf-8", errors="replace").strip()[:200],
                )
                self._untrack_child_proc(proc)
                return False
            self._x11_clipboard_proc = proc
        except Exception as exc:
            logger.debug("GTK clipboard write failed: %s", exc)
            await self._kill_and_reap(proc)
            self._untrack_child_proc(proc)
            return False

        expect = data if is_x11_text_mime(mime) else None
        for _ in range(12):
            ok, cur = await self._x11_clipboard_read(mime)
            if ok and (expect is None or cur == expect):
                return True
            await asyncio.sleep(0.04)
        return False


    async def _ensure_connected(self) -> bool:
        if self.is_x11:
            # X11 has no `wlr-inputd` socket: every X11 code path uses `xdotool`.
            return False
        if self._writer is not None and not self._writer.is_closing():
            return True
        self._reader = None
        self._writer = None
        if not os.path.exists(self.socket_path):
            return False
        try:
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_unix_connection(self.socket_path),
                timeout=1.5,
            )
            return True
        except Exception as exc:
            logger.debug("wlr-inputd socket unavailable (%s): %s", self.socket_path, exc)
            self._reader = None
            self._writer = None
            return False

    async def close(self) -> None:
        if self.is_x11:
            await self._x11_kill_clipboard_holder()
            return
        async with self._sock_lock:
            if self._writer is not None:
                try:
                    self._writer.close()
                    await self._writer.wait_closed()
                except Exception:
                    pass
            self._reader = None
            self._writer = None

    async def _rpc(self, payload: dict[str, Any], timeout: float = 15.0) -> dict[str, Any] | None:
        """Send a single line-delimited JSON op to `wlr-inputd` and await JSON response."""
        async with self._sock_lock:
            for attempt in range(2):
                if not await self._ensure_connected():
                    return None
                assert self._writer is not None and self._reader is not None
                try:
                    line = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
                    self._writer.write(line.encode("utf-8"))
                    await self._writer.drain()
                    raw = await asyncio.wait_for(self._reader.readline(), timeout=timeout)
                    if not raw:
                        raise ConnectionResetError("EOF from wlr-inputd")
                    resp = json.loads(raw.decode("utf-8"))
                    if isinstance(resp, dict):
                        if "x" in resp and "y" in resp:
                            self._cur_x = float(resp["x"])
                            self._cur_y = float(resp["y"])
                        if resp.get("width") and resp.get("height"):
                            self.screen_w = int(resp["width"])
                            self.screen_h = int(resp["height"])
                        return resp
                    return {"ok": False, "error": "invalid_response"}
                except Exception as exc:
                    logger.debug("wlr-inputd RPC attempt %d failed (%s): %s", attempt + 1, payload.get("op"), exc)
                    try:
                        if self._writer is not None:
                            self._writer.close()
                    except Exception:
                        pass
                    self._reader = None
                    self._writer = None
            return None

    async def ping(self) -> dict[str, Any]:
        if self.is_x11:
            await self.get_pos()
            return {
                "ok": True,
                "backend": X11_BACKEND,
                "display": self.display,
                "x": self._cur_x,
                "y": self._cur_y,
                "width": self.screen_w,
                "height": self.screen_h,
            }
        resp = await self._rpc({"op": "ping"}, timeout=2.0)
        if resp and resp.get("ok"):
            return resp
        return {
            "ok": False,
            "fallback": True,
            "x": self._cur_x,
            "y": self._cur_y,
            "width": self.screen_w,
            "height": self.screen_h,
        }

    async def get_pos(self) -> tuple[float, float]:
        """Query live cursor coordinates from `wlr-inputd` (never resets or teleports cursor)."""
        if self.is_x11:
            rc, out, _ = await self._run_xdotool(["getmouselocation", "--shell"], timeout=2.0)
            pos = parse_x11_mouselocation(out) if rc == 0 else None
            if pos is not None:
                self._cur_x, self._cur_y = float(pos[0]), float(pos[1])
            return (self._cur_x, self._cur_y)
        resp = await self._rpc({"op": "get_pos"}, timeout=2.0)
        if resp and resp.get("ok") and "x" in resp and "y" in resp:
            self._cur_x = float(resp["x"])
            self._cur_y = float(resp["y"])
        return (self._cur_x, self._cur_y)

    async def set_extent(self, width: int, height: int) -> dict[str, Any]:
        self.screen_w = max(1, int(width))
        self.screen_h = max(1, int(height))
        if self.is_x11:
            rc, out, _ = await self._run_xdotool(["getdisplaygeometry"], timeout=3.0)
            parts = out.split() if rc == 0 else []
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                self.screen_w = max(1, int(parts[0]))
                self.screen_h = max(1, int(parts[1]))
            return {
                "ok": True,
                "backend": X11_BACKEND,
                "display": self.display,
                "width": self.screen_w,
                "height": self.screen_h,
            }
        resp = await self._rpc({"op": "set_extent", "width": self.screen_w, "height": self.screen_h})
        return resp or {"ok": True, "fallback": True, "width": self.screen_w, "height": self.screen_h}

    async def _sway_cursor_fallback(self, args: list[str]) -> bool:
        swaymsg = shutil.which("swaymsg")
        if not swaymsg:
            return False
        cmd = [swaymsg]
        swaysock = os.environ.get("SWAYSOCK")
        if swaysock:
            cmd.extend(["-s", swaysock])
        cmd.extend(["seat", "seat0", "cursor", *args])
        proc = None
        log_fp = None
        try:
            log_fp, _ = open_subprocess_log("swaymsg")
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=log_fp,
            )
            close_subprocess_log(log_fp)
            log_fp = None
            self._track_child_proc(proc)
            await asyncio.wait_for(proc.wait(), timeout=2.0)
            return proc.returncode == 0
        except Exception:
            # Timed-out / failed helpers must be killed and reaped, never left behind.
            await self._kill_and_reap(proc)
            return False
        finally:
            close_subprocess_log(log_fp)
            self._untrack_child_proc(proc)

    async def _wtype_fallback(self, args: list[str]) -> bool:
        wtype = shutil.which("wtype")
        if not wtype:
            return False
        proc = None
        log_fp = None
        try:
            log_fp, _ = open_subprocess_log("wtype")
            proc = await asyncio.create_subprocess_exec(
                wtype,
                *args,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=log_fp,
            )
            close_subprocess_log(log_fp)
            log_fp = None
            self._track_child_proc(proc)
            await asyncio.wait_for(proc.wait(), timeout=5.0)
            return proc.returncode == 0
        except Exception:
            # Timed-out / failed helpers must be killed and reaped, never left behind.
            await self._kill_and_reap(proc)
            return False
        finally:
            close_subprocess_log(log_fp)
            self._untrack_child_proc(proc)

    async def move_to(
        self,
        target_x: float,
        target_y: float,
        target_width: float = 24.0,
        cadence: str = "normal",
        allow_overshoot: bool = True,
    ) -> dict[str, Any]:
        """Move pointer smoothly from current position to `(target_x, target_y)` along Bézier path."""
        x0, y0 = await self.get_pos()
        plan = plan_pointer_trajectory(
            x0=x0,
            y0=y0,
            x1=target_x,
            y1=target_y,
            target_width=target_width,
            cadence=cadence,
            screen_size=(self.screen_w, self.screen_h),
            force_overshoot=(False if not allow_overshoot else None),
            rng=self._rng,
        )
        points = plan["points"]
        await self._emit_trajectory(
            {
                "from": [round(x0, 2), round(y0, 2)],
                "to": [round(target_x, 2), round(target_y, 2)],
                "points": points,
                "duration_ms": plan["duration_ms"],
                "distance": plan["distance"],
                "overshoot": plan["overshoot"],
                "cadence": cadence,
            }
        )

        timeout_s = max(5.0, plan["duration_ms"] / 1000.0 + 4.0)
        if self.is_x11:
            await self._x11_move_path(points, plan["duration_ms"])
        else:
            resp = await self._rpc({"op": "path", "points": points}, timeout=timeout_s)
            if resp is None:
                # Fallback to paced swaymsg cursor moves if wlr-inputd is temporarily down
                stride = max(1, len(points) // 10)
                for idx in range(0, len(points), stride):
                    px, py, dt = points[idx]
                    await self._sway_cursor_fallback(["set", str(int(round(px))), str(int(round(py)))])
                    await asyncio.sleep(min(0.05, (dt * stride) / 1000.0))
                await self._sway_cursor_fallback(["set", str(int(round(target_x))), str(int(round(target_y)))])

        self._cur_x = round(float(target_x), 2)
        self._cur_y = round(float(target_y), 2)
        return plan

    async def _button_event(self, button: str, state: str) -> None:
        if self.is_x11:
            btn_id = X11_BUTTON_IDS.get(str(button or "left").strip().lower(), 1)
            sub = "mousedown" if state == "down" else "mouseup"
            rc, _, err = await self._run_xdotool([sub, str(btn_id)], timeout=3.0)
            if rc != 0:
                logger.warning("xdotool %s %s failed rc=%s: %s", sub, btn_id, rc, (err or "").strip()[:200])
            return
        resp = await self._rpc({"op": "button", "button": button, "state": state}, timeout=3.0)
        if resp is None:
            btn_map = {"left": "button1", "middle": "button2", "right": "button3"}
            action = "press" if state == "down" else "release"
            await self._sway_cursor_fallback([action, btn_map.get(button, "button1")])

    async def _key_event(self, keysym: str, state: str) -> None:
        if self.is_x11:
            name = x11_key_event_name(keysym)
            sub = "keydown" if state == "down" else "keyup"
            rc, _, err = await self._run_xdotool([sub, name], timeout=3.0)
            if rc != 0:
                logger.warning("xdotool %s %s failed rc=%s: %s", sub, name, rc, (err or "").strip()[:200])
            return
        resp = await self._rpc({"op": "key", "key": keysym, "state": state}, timeout=3.0)
        if resp is None and state == "down":
            # Fallback single press via wtype when socket unavailable
            await self._wtype_fallback(["-k", keysym])

    def _sample_dwell_ms(self, cadence: str = "normal") -> float:
        """Sample button hold dwell from log-normal distribution clamped to [45, 135] ms."""
        mu = 4.22 if cadence == CadenceMode.FAST.value else (4.36 if cadence == CadenceMode.NORMAL.value else 4.48)
        raw = math.exp(self._rng.gauss(mu, 0.24))
        return max(45.0, min(135.0, raw))

    async def hover(
        self,
        bbox_screen: list[int] | list[float] | None = None,
        x: float | None = None,
        y: float | None = None,
        exact: bool = False,
        cadence: str = "normal",
    ) -> dict[str, Any]:
        tx, ty = sample_target_point(
            bbox_screen=bbox_screen,
            x=x,
            y=y,
            exact=exact,
            screen_size=(self.screen_w, self.screen_h),
            rng=self._rng,
        )
        eff_w = min(bbox_screen[2], bbox_screen[3]) if bbox_screen and len(bbox_screen) == 4 else 24.0
        plan = await self.move_to(tx, ty, target_width=max(float(eff_w), 4.0), cadence=cadence)
        await asyncio.sleep(self._rng.uniform(0.045, 0.115))
        return {"x": tx, "y": ty, "duration_ms": plan["duration_ms"], "overshoot": plan["overshoot"]}

    async def click(
        self,
        bbox_screen: list[int] | list[float] | None = None,
        x: float | None = None,
        y: float | None = None,
        button: str = "left",
        clicks: int = 1,
        modifiers: list[str] | None = None,
        exact: bool = False,
        cadence: str = "normal",
    ) -> dict[str, Any]:
        """Humanized move -> arrival hover (35-120ms) -> log-normal dwell (45-135ms) + micro-drift -> release."""
        tx, ty = sample_target_point(
            bbox_screen=bbox_screen,
            x=x,
            y=y,
            exact=exact,
            screen_size=(self.screen_w, self.screen_h),
            rng=self._rng,
        )
        eff_w = min(bbox_screen[2], bbox_screen[3]) if bbox_screen and len(bbox_screen) == 4 else 24.0
        plan = await self.move_to(tx, ty, target_width=max(float(eff_w), 4.0), cadence=cadence)

        # Pre-press hover upon arrival: 35–120 ms
        hover_ms = self._rng.uniform(35.0, 120.0)
        await asyncio.sleep(hover_ms / 1000.0)

        norm_mods: list[str] = []
        for m in modifiers or []:
            ks, _ = normalize_keysym(m)
            norm_mods.append(ks)

        for mod_ks in norm_mods:
            await self._key_event(mod_ks, "down")
            await asyncio.sleep(self._rng.uniform(0.030, 0.060))

        total_clicks = max(1, min(int(clicks), 3))
        dwell_ms_last = 0.0
        try:
            for c_idx in range(total_clicks):
                await self._button_event(button, "down")
                dwell_ms = self._sample_dwell_ms(cadence)
                dwell_ms_last = dwell_ms

                # Subtle 0–1.5 px micro-drift during button hold (skip on multi-click to protect double-click radius)
                if total_clicks == 1 and not exact and self._rng.random() < 0.65:
                    await asyncio.sleep((dwell_ms * 0.55) / 1000.0)
                    drift_r = self._rng.uniform(0.0, 1.5)
                    drift_ang = self._rng.uniform(0.0, 2.0 * math.pi)
                    dx_m = max(0.0, min(float(self.screen_w - 1), tx + math.cos(drift_ang) * drift_r))
                    dy_m = max(0.0, min(float(self.screen_h - 1), ty + math.sin(drift_ang) * drift_r))
                    if self.is_x11:
                        await self._run_xdotool(
                            ["mousemove", "--sync", str(int(round(dx_m))), str(int(round(dy_m)))],
                            timeout=2.0,
                        )
                    else:
                        resp = await self._rpc(
                            {"op": "move_abs", "x": round(dx_m, 2), "y": round(dy_m, 2)}, timeout=2.0
                        )
                        if resp is None:
                            await self._sway_cursor_fallback(["set", str(int(round(dx_m))), str(int(round(dy_m)))])
                    self._cur_x, self._cur_y = round(dx_m, 2), round(dy_m, 2)
                    await asyncio.sleep((dwell_ms * 0.45) / 1000.0)
                else:
                    await asyncio.sleep(dwell_ms / 1000.0)

                await self._button_event(button, "up")
                if c_idx < total_clicks - 1:
                    await asyncio.sleep(self._rng.uniform(0.055, 0.110))
        finally:
            for mod_ks in reversed(norm_mods):
                await asyncio.sleep(self._rng.uniform(0.025, 0.055))
                await self._key_event(mod_ks, "up")

        return {
            "x": self._cur_x,
            "y": self._cur_y,
            "button": button,
            "clicks": total_clicks,
            "hover_ms": round(hover_ms, 1),
            "dwell_ms": round(dwell_ms_last, 1),
            "move_duration_ms": plan["duration_ms"],
            "overshoot": plan["overshoot"],
        }

    async def drag(
        self,
        from_bbox: list[int] | list[float] | None = None,
        from_x: float | None = None,
        from_y: float | None = None,
        to_bbox: list[int] | list[float] | None = None,
        to_x: float | None = None,
        to_y: float | None = None,
        button: str = "left",
        hold_ms: int = 80,
        cadence: str = "normal",
    ) -> dict[str, Any]:
        """Humanized drag: move to source -> hover -> press & grip settle -> drag curve -> settle -> release."""
        sx, sy = sample_target_point(
            bbox_screen=from_bbox,
            x=from_x,
            y=from_y,
            screen_size=(self.screen_w, self.screen_h),
            rng=self._rng,
        )
        ex, ey = sample_target_point(
            bbox_screen=to_bbox,
            x=to_x,
            y=to_y,
            screen_size=(self.screen_w, self.screen_h),
            rng=self._rng,
        )
        await self.move_to(sx, sy, cadence=cadence)
        await asyncio.sleep(self._rng.uniform(0.045, 0.110))
        await self._button_event(button, "down")
        self._held_buttons.add(button)
        try:
            await asyncio.sleep(max(0.045, float(hold_ms) / 1000.0))
            # Drag movement typically uses slightly steadier cadence than unencumbered move
            drag_cadence = CadenceMode.STEALTH.value if cadence == CadenceMode.NORMAL.value else cadence
            plan = await self.move_to(ex, ey, cadence=drag_cadence, allow_overshoot=False)
            await asyncio.sleep(self._rng.uniform(0.050, 0.110))
        finally:
            await self._button_event(button, "up")
            self._held_buttons.discard(button)

        return {
            "from": [sx, sy],
            "to": [ex, ey],
            "drag_duration_ms": plan["duration_ms"],
        }

    async def mouse_move(
        self,
        *,
        bbox_screen: list[int] | list[float] | None = None,
        x: float | None = None,
        y: float | None = None,
        dx: float | None = None,
        dy: float | None = None,
        exact: bool | None = None,
        cadence: str = "normal",
    ) -> dict[str, Any]:
        """Move pointer to `(x, y)` / `bbox_screen` or by relative `(dx, dy)` without altering button state."""
        x0, y0 = await self.get_pos()
        eff_w = 24.0
        if bbox_screen is not None or (x is not None and y is not None):
            use_exact = bool(exact) if exact is not None else (bbox_screen is None)
            tx, ty = sample_target_point(
                bbox_screen=bbox_screen,
                x=x,
                y=y,
                exact=use_exact,
                screen_size=(self.screen_w, self.screen_h),
                rng=self._rng,
            )
            if bbox_screen and len(bbox_screen) == 4:
                eff_w = max(float(min(bbox_screen[2], bbox_screen[3])), 4.0)
        elif dx is not None or dy is not None:
            use_exact = bool(exact) if exact is not None else True
            raw_tx = float(x0) + float(dx or 0.0)
            raw_ty = float(y0) + float(dy or 0.0)
            if not use_exact:
                raw_tx += self._rng.uniform(-1.0, 1.0)
                raw_ty += self._rng.uniform(-1.0, 1.0)
            tx = round(max(0.0, min(float(self.screen_w - 1), raw_tx)), 2)
            ty = round(max(0.0, min(float(self.screen_h - 1), raw_ty)), 2)
        else:
            raise ValueError("mouse_move requires bbox_screen, (x, y), or (dx, dy)")

        is_dragging = bool(self._held_buttons)
        move_cadence = (
            CadenceMode.STEALTH.value
            if is_dragging and cadence == CadenceMode.NORMAL.value
            else cadence
        )
        allow_overshoot = False if (is_dragging or use_exact) else True
        plan = await self.move_to(
            tx,
            ty,
            target_width=eff_w,
            cadence=move_cadence,
            allow_overshoot=allow_overshoot,
        )
        return {
            "from": [round(x0, 2), round(y0, 2)],
            "to": [self._cur_x, self._cur_y],
            "x": self._cur_x,
            "y": self._cur_y,
            "dx": round(self._cur_x - x0, 2),
            "dy": round(self._cur_y - y0, 2),
            "duration_ms": plan["duration_ms"],
            "overshoot": plan["overshoot"],
            "held_buttons": self.held_buttons,
            "held_keys": self.held_keys,
        }

    async def mouse_down(
        self,
        *,
        bbox_screen: list[int] | list[float] | None = None,
        x: float | None = None,
        y: float | None = None,
        button: str = "left",
        modifiers: list[str] | None = None,
        exact: bool = False,
        cadence: str = "normal",
    ) -> dict[str, Any]:
        """Optional move to target, then press and HOLD mouse `button` until `mouse_up`."""
        btn = str(button or "left").strip().lower()
        if btn not in ("left", "right", "middle"):
            raise ValueError(f"Unsupported mouse_down button: {button!r}")

        if bbox_screen is not None or (x is not None and y is not None):
            tx, ty = sample_target_point(
                bbox_screen=bbox_screen,
                x=x,
                y=y,
                exact=exact,
                screen_size=(self.screen_w, self.screen_h),
                rng=self._rng,
            )
            eff_w = (
                max(float(min(bbox_screen[2], bbox_screen[3])), 4.0)
                if bbox_screen and len(bbox_screen) == 4
                else 24.0
            )
            await self.move_to(tx, ty, target_width=eff_w, cadence=cadence, allow_overshoot=not exact)
            await asyncio.sleep(self._rng.uniform(0.035, 0.090))
        else:
            await self.get_pos()

        for mod in modifiers or []:
            ks, _ = normalize_keysym(mod)
            await self._key_event(ks, "down")
            if ks not in self._held_keys:
                self._held_keys.append(ks)
            await asyncio.sleep(self._rng.uniform(0.025, 0.055))

        await self._button_event(btn, "down")
        self._held_buttons.add(btn)
        return {
            "x": self._cur_x,
            "y": self._cur_y,
            "button": btn,
            "state": "down",
            "held_buttons": self.held_buttons,
            "held_keys": self.held_keys,
        }

    async def mouse_up(
        self,
        *,
        bbox_screen: list[int] | list[float] | None = None,
        x: float | None = None,
        y: float | None = None,
        dx: float | None = None,
        dy: float | None = None,
        button: str = "left",
        exact: bool | None = None,
        cadence: str = "normal",
    ) -> dict[str, Any]:
        """Optionally finish moving while held, then release `button` (`left|right|middle|all`)."""
        btn = str(button or "left").strip().lower()
        if btn not in ("left", "right", "middle", "all"):
            raise ValueError(f"Unsupported mouse_up button: {button!r}")

        if bbox_screen is not None or (x is not None and y is not None) or dx is not None or dy is not None:
            await self.mouse_move(
                bbox_screen=bbox_screen,
                x=x,
                y=y,
                dx=dx,
                dy=dy,
                exact=exact,
                cadence=cadence,
            )
            await asyncio.sleep(self._rng.uniform(0.035, 0.075))
        else:
            await self.get_pos()

        if btn == "all":
            targets = list(sorted(self._held_buttons))
            for b in targets:
                await self._button_event(b, "up")
                self._held_buttons.discard(b)
            released = targets
        else:
            await self._button_event(btn, "up")
            self._held_buttons.discard(btn)
            released = [btn]

        return {
            "x": self._cur_x,
            "y": self._cur_y,
            "button": btn,
            "released": released,
            "state": "up",
            "held_buttons": self.held_buttons,
            "held_keys": self.held_keys,
        }

    async def scroll(
        self,
        dx: float = 0.0,
        dy: float = 0.0,
        bbox_screen: list[int] | list[float] | None = None,
        x: float | None = None,
        y: float | None = None,
        cadence: str = "normal",
        unit: str = "axis",
        viewport_px: float | None = None,
        viewport_width_px: float | None = None,
    ) -> dict[str, Any]:
        """Humanized inertial wheel scroll in explicit units (`axis`/`notch`/`px`/`viewport`).

        `dx`/`dy` are expressed in `unit` (default `axis` = raw Wayland units, 10 per wheel
        notch). They are converted to axis units before planning, then split into inertial
        flick bursts so no single event exceeds `MAX_AXIS_UNITS_PER_EVENT`.

        With `unit="viewport"`, `dy` is a fraction of the viewport *height*
        (`viewport_px`, defaulting to the screen height) while `dx` is a
        fraction of the viewport *width* (`viewport_width_px`, defaulting to
        the screen width) — horizontal amounts must never be scaled by height.
        """
        requested_unit = normalize_scroll_unit(unit)
        vp_h_px = float(viewport_px) if viewport_px is not None else float(self.screen_h)
        vp_w_px = float(viewport_width_px) if viewport_width_px is not None else float(self.screen_w)
        axis_dx = scroll_amount_to_axis(dx, requested_unit, viewport_px=vp_w_px)
        axis_dy = scroll_amount_to_axis(dy, requested_unit, viewport_px=vp_h_px)

        if bbox_screen is not None or (x is not None and y is not None):
            tx, ty = sample_target_point(
                bbox_screen=bbox_screen,
                x=x,
                y=y,
                screen_size=(self.screen_w, self.screen_h),
                rng=self._rng,
            )
            await self.move_to(tx, ty, cadence=cadence)
            await asyncio.sleep(self._rng.uniform(0.035, 0.085))

        steps = plan_inertial_scroll_steps(dx=axis_dx, dy=axis_dy, cadence=cadence, rng=self._rng)
        if not steps:
            return {
                "steps": 0,
                "dx": 0.0,
                "dy": 0.0,
                "unit": "axis",
                "requested": {"dx": dx, "dy": dy, "unit": requested_unit},
                "expected_px": {"dx": 0.0, "dy": 0.0},
                "duration_ms": 0,
            }

        total_ms = sum(int(s[2]) for s in steps)
        if self.is_x11:
            await self._x11_scroll_chain(steps)
        else:
            resp = await self._rpc(
                {"op": "scroll_steps", "steps": steps},
                timeout=max(5.0, total_ms / 1000.0 + 4.0),
            )
            if resp is None:
                # Fallback discrete wheel taps via swaymsg seat cursor
                ticks_y = max(1, round(abs(axis_dy) / WAYLAND_AXIS_UNITS_PER_NOTCH)) if abs(axis_dy) >= 1 else 0
                btn = "button5" if axis_dy > 0 else "button4"
                for _ in range(min(ticks_y, 30)):
                    await self._sway_cursor_fallback(["press", btn])
                    await self._sway_cursor_fallback(["release", btn])
                    await asyncio.sleep(0.018)

        return {
            "steps": len(steps),
            "dx": axis_dx,
            "dy": axis_dy,
            "unit": "axis",
            "requested": {"dx": dx, "dy": dy, "unit": requested_unit},
            "expected_px": {
                "dx": axis_dx * CHROME_PX_PER_AXIS_UNIT,
                "dy": axis_dy * CHROME_PX_PER_AXIS_UNIT,
            },
            "px_per_axis_unit": CHROME_PX_PER_AXIS_UNIT,
            "duration_ms": total_ms,
        }

    @staticmethod
    def _parse_key_chord(keys: str) -> tuple[list[str], str | None, bool]:
        raw = keys.strip()
        if not raw:
            return ([], None, False)

        # Split on "+": a trailing "+" is the main key itself, not an empty
        # separator segment, so it must survive as a "+" token instead of
        # being filtered away. `"Ctrl++"` -> `Ctrl` + `+`, `"++"` -> `+`,
        # `"+"` -> `+`, `"Ctrl+Shift++"` -> `Ctrl`, `Shift`, `+`.
        _parts = raw.split("+")
        tokens = [t for t in _parts if t]
        if _parts and _parts[-1] == "":
            tokens.append("+")

        modifiers: list[str] = []
        main_keysym: str | None = None
        implied_shift_suppressed = False

        for idx, tok in enumerate(tokens):
            ks, needs_shift = normalize_keysym(tok)
            if ks in MODIFIER_KEYSYMS and idx < len(tokens) - 1:
                if ks not in modifiers:
                    modifiers.append(ks)
            else:
                has_explicit_shift = "Shift_L" in modifiers or "Shift_R" in modifiers
                if (
                    needs_shift
                    and not has_explicit_shift
                    and any(m in NON_SHIFT_MODIFIER_KEYSYMS for m in modifiers)
                    and (_is_single_ascii_letter(tok) or tok == "+")
                ):
                    # `Ctrl+A` / `Ctrl+V` / `Ctrl++`: literal chord key,
                    # no implicit Shift (the caller named the key itself).
                    needs_shift = False
                    implied_shift_suppressed = True
                if needs_shift and "Shift_L" not in modifiers and "Shift_R" not in modifiers:
                    modifiers.append("Shift_L")
                main_keysym = ks

        # If only modifiers were specified (e.g. press("Super_L"))
        if main_keysym is None and modifiers:
            main_keysym = modifiers.pop()
        return (modifiers, main_keysym, implied_shift_suppressed)

    async def key_down(self, keys: str, cadence: str = "normal") -> dict[str, Any]:
        """Press and hold a key or modifier chord without releasing it."""
        _ = cadence
        raw = keys.strip()
        modifiers, main_keysym, implied_shift_suppressed = self._parse_key_chord(raw)
        if main_keysym is None:
            return {
                "keys": "",
                "state": "down",
                "pressed": [],
                "held_buttons": self.held_buttons,
                "held_keys": self.held_keys,
            }

        pressed: list[str] = []
        for mod in modifiers:
            await self._key_event(mod, "down")
            if mod not in self._held_keys:
                self._held_keys.append(mod)
            pressed.append(mod)
            await asyncio.sleep(self._rng.uniform(0.025, 0.055))

        await self._key_event(main_keysym, "down")
        if main_keysym not in self._held_keys:
            self._held_keys.append(main_keysym)
        pressed.append(main_keysym)
        return {
            "keys": raw,
            "state": "down",
            "modifiers": modifiers,
            "key": main_keysym,
            "pressed": pressed,
            "implied_shift_suppressed": implied_shift_suppressed,
            "held_buttons": self.held_buttons,
            "held_keys": self.held_keys,
        }

    async def key_up(self, keys: str, cadence: str = "normal") -> dict[str, Any]:
        """Release a held key/chord, or `keys='all'` to release all held keys in LIFO order."""
        _ = cadence
        raw = keys.strip()
        if not raw:
            return {
                "keys": "",
                "state": "up",
                "released": [],
                "held_buttons": self.held_buttons,
                "held_keys": self.held_keys,
            }

        released: list[str] = []
        if raw.lower() == "all":
            targets = list(reversed(self._held_keys))
            self._held_keys.clear()
            for ks in targets:
                await self._key_event(ks, "up")
                released.append(ks)
            return {
                "keys": raw,
                "state": "up",
                "released": released,
                "held_buttons": self.held_buttons,
                "held_keys": self.held_keys,
            }

        modifiers, main_keysym, _ = self._parse_key_chord(raw)
        if main_keysym is not None:
            await self._key_event(main_keysym, "up")
            released.append(main_keysym)
            while main_keysym in self._held_keys:
                self._held_keys.remove(main_keysym)
        for mod in reversed(modifiers):
            await asyncio.sleep(self._rng.uniform(0.020, 0.045))
            await self._key_event(mod, "up")
            released.append(mod)
            while mod in self._held_keys:
                self._held_keys.remove(mod)

        return {
            "keys": raw,
            "state": "up",
            "released": released,
            "held_buttons": self.held_buttons,
            "held_keys": self.held_keys,
        }

    async def release_all_held(self) -> dict[str, Any]:
        """Best-effort release of every currently held pointer button and key (prevents stuck inputs)."""
        rel_buttons: list[str] = []
        rel_keys: list[str] = []
        for btn in list(sorted(self._held_buttons)):
            try:
                await self._button_event(btn, "up")
            except Exception:
                pass
            rel_buttons.append(btn)
        self._held_buttons.clear()

        for ks in list(reversed(self._held_keys)):
            try:
                await self._key_event(ks, "up")
            except Exception:
                pass
            rel_keys.append(ks)
        self._held_keys.clear()
        return {"released_buttons": rel_buttons, "released_keys": rel_keys}

    async def press(
        self,
        keys: str,
        hold_ms: int | None = None,
        cadence: str = "normal",
    ) -> dict[str, Any]:
        """Press a single key or modifier combination (e.g. `'Enter'`, `'Ctrl+V'`, `'Ctrl+Shift+I'`, `'Alt+F4'`, `'Ctrl++'`).

        Modifier sequence:
          `Mod1 down -> 30-65ms -> [Mod2 down -> 30-65ms ->] Key down -> hold -> Key up -> 25-55ms -> Mod up`

        Shift policy: a lone uppercase letter is shifted (`press("A")`), and an explicit `Shift`
        token is always honoured (`Ctrl+Shift+A`). But when a non-Shift modifier is present
        (`Ctrl`/`Alt`/`Super`), a single-letter main key is sent as its lowercase keysym with
        **no** implicit `Shift_L` — otherwise `Ctrl+A` becomes `Ctrl+Shift+A` (e.g. Chrome's
        "select all" turns into something else entirely).
        """
        raw = keys.strip()
        if not raw:
            return {"keys": "", "pressed": []}

        modifiers, main_keysym, implied_shift_suppressed = self._parse_key_chord(raw)
        assert main_keysym is not None
        dwell = float(hold_ms) if hold_ms is not None else self._rng.uniform(50.0, 110.0)

        if self.is_x11 and hold_ms is None:
            # One atomic X11 chord: `xdotool key --clearmodifiers ctrl+c` never
            # leaves a modifier stuck (physical/latched modifiers are cleared
            # for the duration of the event and restored afterwards).
            chord = x11_chord_name(modifiers, main_keysym)
            await asyncio.sleep(self._rng.uniform(0.020, 0.045))
            ok = await self._x11_key_chord(chord)
            await asyncio.sleep(self._rng.uniform(0.025, 0.055))
            return {
                "keys": raw,
                "modifiers": modifiers,
                "key": main_keysym,
                "hold_ms": round(dwell, 1),
                "implied_shift_suppressed": implied_shift_suppressed,
                "chord": chord,
                "atomic": True,
                "ok": ok,
            }

        for mod in modifiers:
            await self._key_event(mod, "down")
            await asyncio.sleep(self._rng.uniform(0.030, 0.065))

        try:
            await self._key_event(main_keysym, "down")
            await asyncio.sleep(max(0.020, dwell / 1000.0))
            await self._key_event(main_keysym, "up")
        finally:
            for mod in reversed(modifiers):
                await asyncio.sleep(self._rng.uniform(0.025, 0.055))
                await self._key_event(mod, "up")

        return {
            "keys": raw,
            "modifiers": modifiers,
            "key": main_keysym,
            "hold_ms": round(dwell, 1),
            "implied_shift_suppressed": implied_shift_suppressed,
        }

    @staticmethod
    async def _kill_and_reap(proc: Any) -> None:
        """Kill a still-running helper subprocess and await its exit (no orphans)."""
        if proc is None or getattr(proc, "returncode", None) is not None:
            return
        try:
            proc.kill()
        except Exception:
            pass
        try:
            await proc.wait()
        except Exception:
            pass

    async def _read_wayland_clipboard(self, mime_type: str | None = None) -> tuple[bool, bytes]:
        """Read current Wayland clipboard bytes without trailing newline (`(has_content, raw_bytes)`).

        `mime_type` pins the read to one offered type (`wl-paste --type`);
        `None` keeps the default (source-preferred) representation.
        """
        if self.is_x11:
            return await self._x11_clipboard_read(mime_type)
        wl_paste = shutil.which("wl-paste")
        if not wl_paste:
            return (False, b"")
        for attempt in range(3):
            proc = None
            try:
                paste_args = [wl_paste]
                if mime_type:
                    paste_args += ["--type", str(mime_type)]
                paste_args.append("--no-newline")
                proc = await asyncio.create_subprocess_exec(
                    *paste_args,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                self._track_child_proc(proc)
                out, err = await asyncio.wait_for(proc.communicate(), timeout=2.0)
                if proc.returncode == 0:
                    return (True, out)
                logger.debug(
                    "wl-paste attempt %d rc=%s: %s",
                    attempt + 1,
                    proc.returncode,
                    (err or b"").decode("utf-8", errors="replace").strip()[:200],
                )
            except Exception:
                # Timed-out / failed helpers must be killed and reaped, never left behind.
                await self._kill_and_reap(proc)
            finally:
                self._untrack_child_proc(proc)
            if attempt < 2:
                await asyncio.sleep(0.03)
        return (False, b"")

    async def _read_wayland_clipboard_types(self) -> list[str]:
        """Offered clipboard MIME types (`wl-paste --list-types`), best-effort.

        Returns `[]` when wl-paste is unavailable or fails; callers then
        restore without a pinned type (plain-text口径, exactly as before).
        """
        if self.is_x11:
            return await self._x11_clipboard_targets()
        wl_paste = shutil.which("wl-paste")
        if not wl_paste:
            return []
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                wl_paste,
                "--list-types",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            self._track_child_proc(proc)
            out, err = await asyncio.wait_for(proc.communicate(), timeout=2.0)
            if proc.returncode == 0:
                return [
                    line.strip()
                    for line in out.decode("utf-8", errors="replace").splitlines()
                    if line.strip()
                ]
            logger.debug(
                "wl-paste --list-types rc=%s: %s",
                proc.returncode,
                (err or b"").decode("utf-8", errors="replace").strip()[:200],
            )
        except Exception:
            await self._kill_and_reap(proc)
        finally:
            self._untrack_child_proc(proc)
        return []

    @staticmethod
    def _normalize_mime_type(mime_type: str) -> str:
        """Main MIME type for comparisons: lowercase, parameters (`;...`) dropped (pure)."""
        return str(mime_type or "").strip().lower().split(";")[0].strip()

    @staticmethod
    def _select_restore_mime(types: list[str] | None, original_bytes: bytes) -> str | None:
        """Pick the MIME type to restore `original_bytes` under (pure).

        Offered types are compared by normalized main type (lowercase,
        `;`-parameters dropped), so `text/plain;charset=utf-8` satisfies
        the `text/plain` preference instead of falling through to an
        unrelated first type such as `text/html`. Text-decodable bytes
        restore as `text/plain` when offered in any parameterised form,
        else as the first offered `text/*` main type; non-text bytes
        keep the first offered type verbatim (the source's primary
        representation, byte-for-byte). No types known -> `None`
        (restore unpinned, legacy口径).
        """
        offered = [str(t).strip() for t in (types or []) if str(t).strip()]
        if not offered:
            return None
        try:
            original_bytes.decode("utf-8")
            is_text = True
        except (UnicodeDecodeError, AttributeError):
            is_text = False
        if is_text:
            for offered_type in offered:
                if HumanizedInputClient._normalize_mime_type(offered_type) == "text/plain":
                    return "text/plain"
            for offered_type in offered:
                normalized = HumanizedInputClient._normalize_mime_type(offered_type)
                if normalized.startswith("text/"):
                    return normalized
        return offered[0]

    async def _backup_wayland_clipboard(self) -> tuple[bool, bytes, str | None]:
        """Capture the clipboard for later restore as one coherently typed read.

        Types are listed first; the bytes are then read with a single
        pinned `wl-paste --type <selected>` call, so the returned bytes
        and restore type always describe the same representation even
        if the clipboard contents change between the list and the read
        (no two-call tearing between an untyped read and a type list).

        Selection gate: when the first offered (primary) type is a
        `text/*` type, the text branch reads the preferred text
        representation (`text/plain` in any parameterised form, else
        the first `text/*`); the wire type is the exact offered string
        (real `wl-paste` matches offered types verbatim), with the
        normalized main type as fallback. When the primary type is
        non-text, the primary representation itself is read pinned and
        restored under its verbatim first offered type, preserving
        binary originals byte-for-byte. Returns
        `(has_content, bytes, restore_mime)`.
        """
        types = await self._read_wayland_clipboard_types()
        offered = [str(t).strip() for t in (types or []) if str(t).strip()]
        if not offered:
            had, data = await self._read_wayland_clipboard()
            return (had, data, None)
        first_normalized = self._normalize_mime_type(offered[0])
        if first_normalized.startswith("text/"):
            exact: str | None = None
            normalized: str | None = None
            for offered_type in offered:
                if self._normalize_mime_type(offered_type) == "text/plain":
                    exact, normalized = offered_type, "text/plain"
                    break
            if exact is None:
                for offered_type in offered:
                    candidate = self._normalize_mime_type(offered_type)
                    if candidate.startswith("text/"):
                        exact, normalized = offered_type, candidate
                        break
            if exact is not None:
                had, data = await self._read_wayland_clipboard(mime_type=exact)
                if not had and normalized is not None and normalized != exact:
                    had, data = await self._read_wayland_clipboard(mime_type=normalized)
                if had:
                    return (True, data, self._select_restore_mime(offered, data))
        else:
            had, data = await self._read_wayland_clipboard(mime_type=offered[0])
            if had:
                return (True, data, offered[0])
        # The pinned type vanished between list and read (or no usable
        # type): fall back to one default read and select the restore
        # type from those bytes.
        had, data = await self._read_wayland_clipboard()
        if had:
            return (True, data, self._select_restore_mime(offered, data))
        return (False, b"", None)

    async def _write_wayland_clipboard(self, data: bytes | None, mime_type: str | None = None) -> bool:
        """Write bytes to Wayland clipboard via `wl-copy`, or clear clipboard when `data is None`.

        `mime_type` pins the written selection's type (`wl-copy -t`); `None`
        keeps the legacy unpinned write. The read-back verification reads
        the same pinned type so typed restores verify against their own
        representation.
        """
        if self.is_x11:
            return await self._x11_clipboard_write(data, mime_type)
        wl_copy = shutil.which("wl-copy")
        if not wl_copy:
            return False

        for attempt in range(3):
            proc = None
            log_fp = None
            try:
                log_fp, _ = open_subprocess_log("wl-copy")
                if data is None:
                    proc = await asyncio.create_subprocess_exec(
                        wl_copy,
                        "--clear",
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=log_fp,
                    )
                    close_subprocess_log(log_fp)
                    log_fp = None
                    self._track_child_proc(proc)
                    await asyncio.wait_for(proc.wait(), timeout=4.0)
                    if proc.returncode == 0:
                        return True
                else:
                    copy_args = [wl_copy]
                    if mime_type:
                        copy_args += ["-t", str(mime_type)]
                    copy_args.append("--")
                    proc = await asyncio.create_subprocess_exec(
                        *copy_args,
                        stdin=asyncio.subprocess.PIPE,
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=log_fp,
                    )
                    close_subprocess_log(log_fp)
                    log_fp = None
                    self._track_child_proc(proc)
                    await asyncio.wait_for(proc.communicate(input=data), timeout=4.0)
                    if proc.returncode == 0:
                        # Wait until forked wl-copy daemon finishes Wayland set_selection
                        for _ in range(20):
                            await asyncio.sleep(0.025)
                            ok_r, cur_b = await self._read_wayland_clipboard(mime_type=mime_type)
                            if ok_r and cur_b == data:
                                return True
            except Exception as exc:
                logger.debug("wl-copy attempt %d warning: %s", attempt + 1, exc)
                # Timed-out / failed helpers must be killed and reaped, never left behind.
                await self._kill_and_reap(proc)
            finally:
                close_subprocess_log(log_fp)
                self._untrack_child_proc(proc)
            if attempt < 2:
                await asyncio.sleep(0.05)
        return False

    async def get_clipboard_text(self) -> str:
        has_clip, raw = await self._read_wayland_clipboard()
        if not has_clip:
            return ""
        return raw.decode("utf-8", errors="replace")

    async def set_clipboard_text(self, text: str) -> bool:
        return await self._write_wayland_clipboard(text.encode("utf-8"))

    @staticmethod
    def select_text_strategy(text: str, requested: str = "auto") -> str:
        """Select 3-tier typing strategy: `'key'`, `'unicode'`, or `'clipboard'`."""
        if requested in ("key", "unicode", "clipboard"):
            return requested
        if len(text) > 40 or "\n" in text or "\r" in text:
            return "clipboard"
        is_pure_ascii = all((0x20 <= ord(ch) <= 0x7E) or ch == "\t" for ch in text)
        if is_pure_ascii:
            return "key"
        return "unicode"

    async def type_text(
        self,
        text: str,
        strategy: str = "auto",
        cadence: str = "normal",
        clear_first: bool = False,
        submit: bool = False,
        preserve_clipboard: bool = True,
        restore_settle_s: float | None = None,
    ) -> dict[str, Any]:
        """Type text using the 3-tier humanized strategy (`key` | `unicode` | `clipboard`)."""
        if clear_first:
            await self.press("Ctrl+a", cadence=cadence)
            await asyncio.sleep(self._rng.uniform(0.035, 0.075))
            await self.press("BackSpace", cadence=cadence)
            await asyncio.sleep(self._rng.uniform(0.040, 0.085))

        if not text:
            if submit:
                await self.press("Return", cadence=cadence)
            return {"strategy_used": "none", "length": 0, "submitted": submit}

        chosen = self.select_text_strategy(text, requested=strategy)
        if self.is_x11 and chosen == "unicode":
            # No `wlr-inputd` unicode op on X11 and `xdotool type` only reaches
            # keysyms present in the keymap: CJK/emoji goes through the X11
            # clipboard + Ctrl+V paste instead.
            chosen = "clipboard"

        if chosen == "key" and self.is_x11:
            delay_ms = 26 if cadence == CadenceMode.FAST.value else (38 if cadence == CadenceMode.NORMAL.value else 54)
            rc, _, err = await self._run_xdotool(
                ["type", "--clearmodifiers", "--delay", str(delay_ms), "--", text],
                timeout=max(6.0, len(text) * delay_ms / 1000.0 + 5.0),
            )
            if rc != 0:
                logger.warning("xdotool type failed rc=%s: %s", rc, (err or "").strip()[:200])
        elif chosen == "key":
            prev_ch: str | None = None
            for ch in text:
                if prev_ch is not None:
                    flight_ms = sample_inter_key_delay_ms(prev_ch, ch, cadence=cadence, rng=self._rng)
                    await asyncio.sleep(flight_ms / 1000.0)
                ks, needs_shift = normalize_keysym(ch)
                dwell_ms = self._rng.uniform(50.0, 110.0)
                if cadence == CadenceMode.FAST.value:
                    dwell_ms = self._rng.uniform(42.0, 82.0)
                if needs_shift:
                    await self._key_event("Shift_L", "down")
                    await asyncio.sleep(self._rng.uniform(0.026, 0.055))
                try:
                    await self._key_event(ks, "down")
                    await asyncio.sleep(dwell_ms / 1000.0)
                    await self._key_event(ks, "up")
                finally:
                    if needs_shift:
                        await asyncio.sleep(self._rng.uniform(0.020, 0.048))
                        await self._key_event("Shift_L", "up")
                prev_ch = ch

        elif chosen == "unicode":
            delay_ms = 26 if cadence == CadenceMode.FAST.value else (38 if cadence == CadenceMode.NORMAL.value else 54)
            hold_ms = int(self._rng.uniform(22.0, 36.0))
            timeout_s = max(5.0, len(text) * (delay_ms + hold_ms + 15) / 1000.0 + 3.0)
            resp = await self._rpc(
                {"op": "unicode", "text": text, "delay_ms": delay_ms, "hold_ms": hold_ms},
                timeout=timeout_s,
            )
            if resp is None or not resp.get("ok"):
                await self._wtype_fallback(["-d", str(delay_ms), "--", text])

        else:
            # Tier 3: Traceless Wayland Clipboard Paste (`preserve_clipboard=False`
            # deliberately leaves the typed text in the clipboard, no backup/restore).
            # The backup is one pinned `wl-paste --type` read whose bytes and
            # restore MIME describe the same representation, so the restore
            # (`wl-copy -t`) writes the original back under its own type
            # instead of flattening or mislabelling it.
            restore_mime: str | None = None
            if preserve_clipboard:
                had_original, original_bytes, restore_mime = await self._backup_wayland_clipboard()
            else:
                had_original, original_bytes = False, b""
            # Once the write is attempted the clipboard may be ours: restore the
            # backup in `finally` so a failed/aborted paste (copy or press
            # failure, mid-tier exception) never strands the typed text in the
            # user's clipboard nor loses the original.
            write_attempted = False
            copied = False
            tier_failed = False
            try:
                write_attempted = True
                copied = await self._write_wayland_clipboard(text.encode("utf-8"))
                if copied:
                    await asyncio.sleep(0.030)
                    await self.press("Ctrl+v", cadence=cadence)
                    # Settle before the finally-restore: a slow app must
                    # consume our selection before the original returns.
                    _settle_s = (
                        CLIPBOARD_RESTORE_SETTLE_S
                        if restore_settle_s is None
                        else max(0.0, float(restore_settle_s))
                    )
                    if _settle_s > 0:
                        await asyncio.sleep(_settle_s)
                else:
                    # Fallback if wl-copy unavailable in minimal environment
                    if self.is_x11:
                        await self._run_xdotool(
                            ["type", "--clearmodifiers", "--delay", "18", "--", text],
                            timeout=max(8.0, len(text) * 0.05 + 5.0),
                        )
                    else:
                        resp = await self._rpc(
                            {"op": "unicode", "text": text, "delay_ms": 18, "hold_ms": 16},
                            timeout=max(8.0, len(text) * 0.05),
                        )
                        if resp is None or not resp.get("ok"):
                            await self._wtype_fallback(["--", text])
            except BaseException:
                tier_failed = True
                raise
            finally:
                if preserve_clipboard and write_attempted and (copied or tier_failed):
                    try:
                        if had_original:
                            await self._write_wayland_clipboard(original_bytes, mime_type=restore_mime)
                        else:
                            await self._write_wayland_clipboard(None)
                    except Exception as exc:  # restore failure must not mask the typing outcome
                        logger.debug("clipboard restore after type_text failed: %s", exc)

        if submit:
            await asyncio.sleep(self._rng.uniform(0.055, 0.120))
            await self.press("Return", cadence=cadence)

        return {
            "strategy_used": chosen,
            "length": len(text),
            "submitted": submit,
            "preserve_clipboard": bool(preserve_clipboard),
        }
