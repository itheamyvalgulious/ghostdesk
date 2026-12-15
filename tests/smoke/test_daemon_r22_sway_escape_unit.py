"""Daemon R22 sway criteria escaping unit tests (no live desktop).

Covers the R20 P1: `control_window` built `[app_id="..."]` / `[title="..."]`
criteria escaping only quotes, so a backslash before a quote consumed the
quote escape under Sway's generic backslash parsing and let the rest of the
value break out as a second Sway command (``; exec ...``). Fixed by escaping
backslashes first, then quotes, and rejecting newlines outright (ValueError,
the same validation口径 as resolution/action in `control_window`).

Audit note (rest of sway.py, checked same-round): the other `_run_swaymsg`
call sites pass only fixed argv (`-t get_outputs/get_tree`), an `output`
resolution whose w/h are regex+bound validated ints (output name is
compositor-provided, passed as a separate argv element), fixed `cmd_map`
strings, and `[con_id=int]`/`[pid=int]` criteria; grim region values are
int-coerced. No other hand-rolled quote escaping / command concatenation
with user-controlled text exists in the file.
"""

from __future__ import annotations

import asyncio

import pytest

from ghostdesk.sandbox.desktop.sway import SwayController

# R20 probe: a backslash immediately before the quote. Old escaping produced
# `[title="a\\"; exec touch /tmp/pwned; x="]` — `\\` parses to one `\`, the
# next `"` closes the string, and `; exec ...` becomes a second command.
_PROBE = 'a\\"; exec touch /tmp/pwned; x="'


def _parse_quoted(s: str, start: int) -> tuple[str, int]:
    """Parse a double-quoted span at `start` with generic backslash escaping.

    Returns (unescaped value, index of the closing quote). Mirrors Sway's
    criteria/command parser closely enough for round-trip assertions: a
    backslash quotes the next character literally, an unescaped quote ends
    the string."""
    assert s[start] == '"'
    out: list[str] = []
    i = start + 1
    while i < len(s):
        ch = s[i]
        if ch == "\\":
            assert i + 1 < len(s), "trailing backslash escapes end of string"
            out.append(s[i + 1])
            i += 2
            continue
        if ch == '"':
            return "".join(out), i
        out.append(ch)
        i += 1
    raise AssertionError("unterminated quoted string")


def _criteria_value(command: str) -> tuple[str, str]:
    """Split `[title="<v>"] focus` into (parsed title value, remainder)."""
    start = command.index('"')
    value, end = _parse_quoted(command, start)
    return value, command[end + 1 :]


def _make_ctl(windows=None):
    ctl = SwayController()
    calls: list[list[str]] = []

    async def fake_run(args, timeout=6.0):
        calls.append(list(args))
        return (0, "[]", "")

    async def fake_list():
        return list(windows or [])

    ctl._run_swaymsg = fake_run  # type: ignore[method-assign]
    ctl.list_windows = fake_list  # type: ignore[method-assign]
    return ctl, calls


def _control(ctl, **kwargs):
    return asyncio.run(ctl.control_window(**kwargs))


def test_probe_title_quote_is_escaped_no_second_command():
    ctl, calls = _make_ctl(windows=[])
    res = _control(ctl, title=_PROBE, action="focus")
    assert res["ok"] is True
    assert len(calls) == 1
    command = calls[0][-1]
    assert res["command"] == command
    value, remainder = _criteria_value(command)
    # Whole probe (incl. the `; exec ...` text) stays *inside* the title;
    # after the closing bracket only the intended `focus` command remains.
    assert value == _PROBE
    assert remainder == "] focus"
    assert "exec touch" in value


def test_probe_app_id_quote_is_escaped_no_second_command():
    ctl, calls = _make_ctl(windows=[])
    res = _control(ctl, app_id=_PROBE, action="focus")
    assert res["ok"] is True
    command = calls[0][-1]
    assert command.startswith('[app_id="')
    value, remainder = _criteria_value(command)
    assert value == _PROBE
    assert remainder == "] focus"


@pytest.mark.parametrize(
    "title",
    [
        "foo\\",  # trailing backslash would escape the closing quote
        "foo\\bar\\",
        "\\",
        'say "hi"',
        'a"b\\c"d',
    ],
)
def test_backslash_and_quote_titles_round_trip(title):
    ctl, calls = _make_ctl(windows=[])
    _control(ctl, title=title, action="focus")
    value, remainder = _criteria_value(calls[0][-1])
    assert value == title
    assert remainder == "] focus"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"title": "a\nb"},
        {"title": "a\rb"},
        {"title": 'x"; exec touch /tmp/pwned\ny'},
        {"app_id": "a\nb"},
        {"app_id": "a\r\nb"},
        {"title": "ok", "app_id": "bad\napp"},
    ],
)
def test_newline_in_title_or_app_id_rejected_without_command(kwargs):
    ctl, calls = _make_ctl(windows=[])
    with pytest.raises(ValueError):
        _control(ctl, action="focus", **kwargs)
    assert calls == []


def test_normal_title_and_app_id_no_regression():
    ctl, calls = _make_ctl(windows=[])
    res = _control(ctl, title="Hello World", action="focus")
    assert res["command"] == '[title="Hello World"] focus'

    ctl, calls = _make_ctl(windows=[])
    res = _control(ctl, app_id="google-chrome", action="focus")
    assert res["command"] == '[app_id="google-chrome"] focus'


def test_resolved_con_id_path_unchanged():
    win = {"id": 7, "pid": 4242, "app_id": "google-chrome", "name": "Hello Page"}
    ctl, calls = _make_ctl(windows=[win])
    res = _control(ctl, title="Hello", action="focus")
    assert res["con_id"] == 7
    assert res["command"] == "[con_id=7] focus"
