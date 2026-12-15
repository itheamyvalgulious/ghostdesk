"""ActionLock 3-state AI/Human control arbitration and batch serial-lock context."""

from __future__ import annotations

import asyncio
import contextvars
import time
from typing import Any

from ghostdesk.models import ControlMode

# Propagated across `await`s inside `GhostDeskDaemon.execute_batch` so inner
# `execute_action` steps share the batch's `serial_lock` hold without
# re-acquiring it, while concurrent actions in other tasks still queue behind.
_SERIAL_HELD_BY_BATCH: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "ghostdesk_serial_held_by_batch", default=False
)


class ActionLock:
    """Serial execution lock and 3-state AI / Human control arbitration."""

    def __init__(self, initial_mode: str = ControlMode.AI_AUTO.value) -> None:
        self.mode: str = (
            initial_mode
            if initial_mode in {m.value for m in ControlMode}
            else ControlMode.AI_AUTO.value
        )
        self.needs_human_reason: str = ""
        self.lock_origin: str | None = None
        self.locked_since: float | None = None
        self.serial_lock = asyncio.Lock()
        self.resumed_event = asyncio.Event()
        if self.mode in (ControlMode.AI_AUTO.value, ControlMode.STANDALONE.value):
            self.resumed_event.set()
        self.stale_snapshot_epoch: int = 0

    @property
    def blocks_ai_actions(self) -> bool:
        return self.mode in (ControlMode.HUMAN_TAKEOVER.value, ControlMode.NEEDS_HUMAN.value)

    @property
    def lock_diagnostics(self) -> dict[str, Any]:
        """Diagnostics for blocked/needs_human responses (mirrors host reviewer fields)."""
        locked = self.mode in (ControlMode.NEEDS_HUMAN.value, ControlMode.HUMAN_TAKEOVER.value)
        return {
            "desktop_locked_by_previous_event": locked,
            "lock_origin": self.lock_origin if locked else None,
            "locked_since": self.locked_since if locked else None,
            "unlock_hint": (
                "A human must take over on /ui (takeover) and click [Hand back to AI] before "
                "agent actions resume; do not restart the environment."
                if locked
                else None
            ),
        }

    def set_mode(
        self,
        new_mode: str,
        reason: str = "",
        *,
        origin: str | None = None,
        locked_since: float | None = None,
    ) -> dict[str, Any]:
        valid = {m.value for m in ControlMode}
        if new_mode not in valid:
            raise ValueError(f"Invalid control mode {new_mode!r}; expected one of {sorted(valid)}")

        prev = self.mode
        was_locked = prev in (ControlMode.HUMAN_TAKEOVER.value, ControlMode.NEEDS_HUMAN.value)
        self.mode = new_mode
        if new_mode in (ControlMode.NEEDS_HUMAN.value, ControlMode.HUMAN_TAKEOVER.value):
            self.needs_human_reason = reason or self.needs_human_reason or "Human operator active"
            if not was_locked or origin:
                self.lock_origin = origin or f"daemon:{new_mode}"
                self.locked_since = float(locked_since) if locked_since is not None else time.time()
            self.resumed_event.clear()
        else:
            self.needs_human_reason = ""
            self.lock_origin = None
            self.locked_since = None
            if was_locked:
                # Invalidate pre-takeover @eN snapshots so AI re-observes fresh desktop state
                self.stale_snapshot_epoch += 1
            self.resumed_event.set()

        return {
            "previous_mode": prev,
            "control_mode": self.mode,
            "needs_human": self.mode == ControlMode.NEEDS_HUMAN.value,
            "needs_human_reason": self.needs_human_reason,
            "stale_snapshot_epoch": self.stale_snapshot_epoch,
            **self.lock_diagnostics,
        }
