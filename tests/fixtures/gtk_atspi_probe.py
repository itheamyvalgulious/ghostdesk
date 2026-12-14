#!/usr/bin/env python3
"""GTK3 desktop test application for M3 AT-SPI2 verification & simulated D-Bus freeze test.

Modes:
- `--normal`: Renders a native GTK3 window with accessible buttons, text entry, and status label.
- `--hang-on-atspi`: Registers on the session bus / GTK loop and immediately freezes main loop (`SIGSTOP` self)
  after window creation so AT-SPI2 D-Bus introspection queries stall — verifying AtspiCollector's 1.5s hard timeout!
"""

from __future__ import annotations

import argparse
import os
import signal
import sys

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402


class ProbeWindow(Gtk.Window):
    def __init__(self, hang_after_ms: int = 0) -> None:
        super().__init__(title="GhostDesk GTK3 AT-SPI Probe")
        self.set_default_size(460, 260)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_margin_top(16)
        box.set_margin_bottom(16)
        box.set_margin_start(16)
        box.set_margin_end(16)
        self.add(box)

        self.status = Gtk.Label(label="GTK_STATUS: READY")
        box.pack_start(self.status, False, False, 0)

        self.entry = Gtk.Entry()
        self.entry.set_placeholder_text("输入测试内容...")
        self.entry.get_accessible().set_name("GTK输入框")
        box.pack_start(self.entry, False, False, 0)

        btn = Gtk.Button(label="提交确认 (GTK Submit)")
        btn.get_accessible().set_name("提交确认")
        btn.connect("clicked", self._on_click)
        box.pack_start(btn, False, False, 0)

        self.connect("destroy", Gtk.main_quit)

        if hang_after_ms > 0:
            GLib.timeout_add(hang_after_ms, self._freeze_loop)

    def _on_click(self, _btn: Gtk.Button) -> None:
        txt = self.entry.get_text()
        self.status.set_text(f"GTK_STATUS: SUBMITTED:{txt}")

    def _freeze_loop(self) -> bool:
        # Simulate a hung application freezing its main D-Bus/AT-SPI responder thread
        os.kill(os.getpid(), signal.SIGSTOP)
        return False


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--hang-ms", type=int, default=0, help="Freeze D-Bus loop after N ms")
    args = parser.parse_args()

    win = ProbeWindow(hang_after_ms=args.hang_ms)
    win.show_all()
    Gtk.main()


if __name__ == "__main__":
    main()
