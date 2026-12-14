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
     `Ctrl+V` -> 120 ms settle -> original clipboard restoration.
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
from collections.abc import Callable
from typing import Any

from ghostdesk.models import CadenceMode

logger = logging.getLogger(__name__)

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

    return steps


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


class HumanizedInputClient:
    """Async humanized pointer & keyboard client driving `wlr-inputd` over Unix domain socket."""

    def __init__(
        self,
        socket_path: str | None = None,
        screen_size: tuple[int, int] = (1920, 1080),
        trajectory_callback: Callable[[dict[str, Any]], Any] | None = None,
        rng_seed: int | None = None,
    ) -> None:
        xdg_dir = os.environ.get("XDG_RUNTIME_DIR", "/tmp")
        self.socket_path = socket_path or os.environ.get(
            "GHOSTDESK_INPUTD_SOCK", os.path.join(xdg_dir, "wlr-inputd.sock")
        )
        self.screen_w, self.screen_h = int(screen_size[0]), int(screen_size[1])
        self._cur_x: float = round(self.screen_w * 0.5, 2)
        self._cur_y: float = round(self.screen_h * 0.5, 2)
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._sock_lock = asyncio.Lock()
        self.trajectory_callback = trajectory_callback
        self._rng = random.Random(rng_seed)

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

    async def _ensure_connected(self) -> bool:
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
        resp = await self._rpc({"op": "get_pos"}, timeout=2.0)
        if resp and resp.get("ok") and "x" in resp and "y" in resp:
            self._cur_x = float(resp["x"])
            self._cur_y = float(resp["y"])
        return (self._cur_x, self._cur_y)

    async def set_extent(self, width: int, height: int) -> dict[str, Any]:
        self.screen_w = max(1, int(width))
        self.screen_h = max(1, int(height))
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
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=2.0)
            return proc.returncode == 0
        except Exception:
            return False

    async def _wtype_fallback(self, args: list[str]) -> bool:
        wtype = shutil.which("wtype")
        if not wtype:
            return False
        try:
            proc = await asyncio.create_subprocess_exec(
                wtype,
                *args,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=5.0)
            return proc.returncode == 0
        except Exception:
            return False

    async def move_to(
        self,
        target_x: float,
        target_y: float,
        target_width: float = 24.0,
        cadence: str = "normal",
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
        resp = await self._rpc({"op": "button", "button": button, "state": state}, timeout=3.0)
        if resp is None:
            btn_map = {"left": "button1", "middle": "button2", "right": "button3"}
            action = "press" if state == "down" else "release"
            await self._sway_cursor_fallback([action, btn_map.get(button, "button1")])

    async def _key_event(self, keysym: str, state: str) -> None:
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
                    resp = await self._rpc({"op": "move_abs", "x": round(dx_m, 2), "y": round(dy_m, 2)}, timeout=2.0)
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
        try:
            await asyncio.sleep(max(0.045, float(hold_ms) / 1000.0))
            # Drag movement typically uses slightly steadier cadence than unencumbered move
            drag_cadence = CadenceMode.STEALTH.value if cadence == CadenceMode.NORMAL.value else cadence
            plan = await self.move_to(ex, ey, cadence=drag_cadence)
            await asyncio.sleep(self._rng.uniform(0.050, 0.110))
        finally:
            await self._button_event(button, "up")

        return {
            "from": [sx, sy],
            "to": [ex, ey],
            "drag_duration_ms": plan["duration_ms"],
        }

    async def scroll(
        self,
        dx: float = 0.0,
        dy: float = 0.0,
        bbox_screen: list[int] | list[float] | None = None,
        x: float | None = None,
        y: float | None = None,
        cadence: str = "normal",
    ) -> dict[str, Any]:
        """Humanized inertial wheel scroll (`scroll_steps` acceleration -> cruise -> deceleration)."""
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

        steps = plan_inertial_scroll_steps(dx=dx, dy=dy, cadence=cadence, rng=self._rng)
        if not steps:
            return {"steps": 0, "dx": 0.0, "dy": 0.0, "duration_ms": 0}

        total_ms = sum(int(s[2]) for s in steps)
        resp = await self._rpc(
            {"op": "scroll_steps", "steps": steps},
            timeout=max(5.0, total_ms / 1000.0 + 4.0),
        )
        if resp is None:
            # Fallback discrete wheel taps via swaymsg seat cursor
            ticks_y = max(1, round(abs(dy) / 40.0)) if abs(dy) >= 1 else 0
            btn = "button5" if dy > 0 else "button4"
            for _ in range(min(ticks_y, 30)):
                await self._sway_cursor_fallback(["press", btn])
                await self._sway_cursor_fallback(["release", btn])
                await asyncio.sleep(0.018)

        return {"steps": len(steps), "dx": dx, "dy": dy, "duration_ms": total_ms}

    async def press(
        self,
        keys: str,
        hold_ms: int | None = None,
        cadence: str = "normal",
    ) -> dict[str, Any]:
        """Press a single key or modifier combination (e.g. `'Enter'`, `'Ctrl+V'`, `'Ctrl+Shift+I'`, `'Alt+F4'`).

        Modifier sequence:
          `Mod1 down -> 30-65ms -> [Mod2 down -> 30-65ms ->] Key down -> hold -> Key up -> 25-55ms -> Mod up`
        """
        raw = keys.strip()
        if not raw:
            return {"keys": "", "pressed": []}

        if raw == "+":
            tokens = ["+"]
        else:
            tokens = [t for t in raw.split("+") if t]

        modifiers: list[str] = []
        main_keysym: str | None = None

        for idx, tok in enumerate(tokens):
            ks, needs_shift = normalize_keysym(tok)
            if ks in MODIFIER_KEYSYMS and idx < len(tokens) - 1:
                if ks not in modifiers:
                    modifiers.append(ks)
            else:
                if needs_shift and "Shift_L" not in modifiers and "Shift_R" not in modifiers:
                    modifiers.append("Shift_L")
                main_keysym = ks

        # If only modifiers were specified (e.g. press("Super_L"))
        if main_keysym is None and modifiers:
            main_keysym = modifiers.pop()

        assert main_keysym is not None
        dwell = float(hold_ms) if hold_ms is not None else self._rng.uniform(50.0, 110.0)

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

        return {"keys": raw, "modifiers": modifiers, "key": main_keysym, "hold_ms": round(dwell, 1)}

    async def _read_wayland_clipboard(self) -> tuple[bool, bytes]:
        """Read current Wayland clipboard bytes without trailing newline (`(has_content, raw_bytes)`)."""
        wl_paste = shutil.which("wl-paste")
        if not wl_paste:
            return (False, b"")
        for attempt in range(3):
            try:
                proc = await asyncio.create_subprocess_exec(
                    wl_paste,
                    "--no-newline",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                out, _ = await asyncio.wait_for(proc.communicate(), timeout=2.0)
                if proc.returncode == 0:
                    return (True, out)
            except Exception:
                pass
            if attempt < 2:
                await asyncio.sleep(0.03)
        return (False, b"")

    async def _write_wayland_clipboard(self, data: bytes | None) -> bool:
        """Write bytes to Wayland clipboard via `wl-copy`, or clear clipboard when `data is None`."""
        wl_copy = shutil.which("wl-copy")
        if not wl_copy:
            return False

        for attempt in range(3):
            try:
                if data is None:
                    proc = await asyncio.create_subprocess_exec(
                        wl_copy,
                        "--clear",
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=asyncio.subprocess.DEVNULL,
                    )
                    await asyncio.wait_for(proc.wait(), timeout=4.0)
                    if proc.returncode == 0:
                        return True
                else:
                    proc = await asyncio.create_subprocess_exec(
                        wl_copy,
                        "--",
                        stdin=asyncio.subprocess.PIPE,
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=asyncio.subprocess.DEVNULL,
                    )
                    await asyncio.wait_for(proc.communicate(input=data), timeout=4.0)
                    if proc.returncode == 0:
                        # Wait until forked wl-copy daemon finishes Wayland set_selection
                        for _ in range(20):
                            await asyncio.sleep(0.025)
                            ok_r, cur_b = await self._read_wayland_clipboard()
                            if ok_r and cur_b == data:
                                return True
            except Exception as exc:
                logger.debug("wl-copy attempt %d warning: %s", attempt + 1, exc)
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

        if chosen == "key":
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
            # Tier 3: Traceless Wayland Clipboard Paste
            had_original, original_bytes = await self._read_wayland_clipboard()
            copied = await self._write_wayland_clipboard(text.encode("utf-8"))
            if copied:
                await asyncio.sleep(0.030)
                await self.press("Ctrl+v", cadence=cadence)
                await asyncio.sleep(0.125)  # >= 120ms settle before restoring original clipboard
                if had_original:
                    await self._write_wayland_clipboard(original_bytes)
                else:
                    await self._write_wayland_clipboard(None)
            else:
                # Fallback if wl-copy unavailable in minimal environment
                resp = await self._rpc(
                    {"op": "unicode", "text": text, "delay_ms": 18, "hold_ms": 16},
                    timeout=max(8.0, len(text) * 0.05),
                )
                if resp is None or not resp.get("ok"):
                    await self._wtype_fallback(["--", text])

        if submit:
            await asyncio.sleep(self._rng.uniform(0.055, 0.120))
            await self.press("Return", cadence=cadence)

        return {
            "strategy_used": chosen,
            "length": len(text),
            "submitted": submit,
        }
