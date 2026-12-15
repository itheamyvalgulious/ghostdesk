#!/usr/bin/env python3
"""Chrome RestoreOnStartup policy management for the GhostDesk entrypoint.

Moved verbatim (semantics) from the former bash helper in
``image/entrypoint.sh``; the entrypoint now invokes this file once per
run (root stage before ``exec su desktop``, or the unprivileged
``desktop`` stage in a keep-id/non-root start). All parameters arrive
via environment, exactly as the bash helper read them:

- ``GHOSTDESK_CHROME_RESTORE_ON_STARTUP``: only ``"1"`` opts in.
- ``GHOSTDESK_CHROME_POLICY_DIR``: first candidate (index 0), subject
  to the allowed-prefix + lexical-normalization check below.
- ``GHOSTDESK_CHROME_POLICY_SEED``: base-policy seed source,
  default ``/opt/ghostdesk/chrome-policy.json``.

Candidate order: the env dir, then ``/etc/opt/chrome/policies/managed``,
then ``/etc/chromium/policies/managed``. The env candidate is the
host-rendered read-only-mount signal (index 0): a non-writable dir
whose ``policy.json`` JSON-parses to ``RestoreOnStartup == 1`` writes
nothing and warns about nothing. On a writable candidate, opt-in seeds
a missing base ``policy.json`` and writes the 0644 drop-in; non-opt-in
removes any leftover drop-in and seeds the first writable *system*
candidate. Every failure warns and never blocks startup (exit 0).

One bash-only side effect stays in the entrypoint wrapper: exporting
``GHOSTDESK_CHROME_RESTORE_POLICY_MANAGED=1`` for a root start (a
subprocess cannot modify its parent's environment; every return path
of the old bash helper exported it when uid 0).

Chrome orphan process scans (R23): the entrypoint's two ``/proc``
walks -- the pre-SIGTERM transitive-descendant snapshot and the
post-daemon live orphan sweep -- also live here as the
``chrome-descendants`` / ``chrome-orphans`` subcommands. They print
one pid per line on stdout (nothing else) and always exit 0
(best-effort: any failure collects nothing, mirroring the old bash
loops ignoring per-entry errors). TERM/KILL polling and the
``--type=`` main-process guard stay in bash; bash passes the
context (its own pid ``$$``, the daemon pid, ``CHILD_PIDS`` and the
already-collected pids) as argv and only consumes the pid list.
``GHOSTDESK_PROC_ROOT`` (default ``/proc``) overrides the proc root
and exists for isolated tests against a fake proc tree; the shipped
entrypoint never sets it. ``GHOSTDESK_CHROME_BIN`` is honoured
exactly as the old bash matcher did (its basename joins the
built-in browser basename set).
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from collections import deque

_DROPIN_NAME = "ghostdesk-restore-on-startup.json"
_ALLOWED_PREFIXES = (
    "/etc/opt/",
    "/etc/chromium/",
    "/run/ghostdesk/",
    "/workspace/",
    "/tmp/",
)
_SYSTEM_CANDIDATES = (
    "/etc/opt/chrome/policies/managed",
    "/etc/chromium/policies/managed",
)
_DEFAULT_SEED = "/opt/ghostdesk/chrome-policy.json"
_DROPIN_BODY = '{\n  "RestoreOnStartup": 1\n}\n'


def _log(message: str) -> None:
    print(message, file=sys.stderr)


def _normalize(pol_dir: str) -> str:
    """Lexical POSIX normalization, replicating the old bash loop.

    Components ``""``/``"."`` are dropped, ``".."`` pops the last
    accumulated component (popping ``"/a"`` yields ``""``, popping an
    empty accumulator is a no-op), anything else is appended. An empty
    result becomes ``"/"``; a relative input is then marked with a
    ``"relative:"`` prefix so the allowed-prefix check rejects it.
    """
    out = ""
    for comp in pol_dir.split("/"):
        if comp in ("", "."):
            continue
        if comp == "..":
            if "/" in out:
                out = out.rsplit("/", 1)[0]
        else:
            out = f"{out}/{comp}"
    if not out:
        out = "/"
    if not pol_dir.startswith("/"):
        out = f"relative:{out}"
    return out


def _policy_declares_restore(policy_file: str) -> bool:
    """True iff policy.json is a JSON object with RestoreOnStartup == 1.

    Strict ``int`` comparison (``type(v) is int``): ``10``, ``1.5``,
    ``1.0``, ``"1"`` and ``true`` are all not ready, matching the old
    grep right-boundary rule ``1([^0-9.]|$)``.
    """
    try:
        with open(policy_file, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    value = data.get("RestoreOnStartup")
    return type(value) is int and value == 1


def _seed_base_policy(policy_file: str, seed_src: str) -> None:
    """Copy the baked base policy in (0644) iff missing; never overwrite."""
    if os.path.exists(policy_file) or not os.path.isfile(seed_src):
        return
    try:
        shutil.copyfile(seed_src, policy_file)
    except OSError:
        _log(
            "[ghostdesk-entrypoint] WARNING: failed to seed base Chrome policy "
            f"'{policy_file}' from '{seed_src}'"
        )
        return
    try:
        os.chmod(policy_file, 0o644)
    except OSError:
        pass


def _manage() -> None:
    restore_requested = os.environ.get("GHOSTDESK_CHROME_RESTORE_ON_STARTUP", "0") == "1"
    seed_src = os.environ.get("GHOSTDESK_CHROME_POLICY_SEED") or _DEFAULT_SEED
    candidate_dirs = [os.environ.get("GHOSTDESK_CHROME_POLICY_DIR", ""), *_SYSTEM_CANDIDATES]
    seed_done = False
    for candidate_idx, pol_dir in enumerate(candidate_dirs):
        if not pol_dir:
            continue
        if candidate_idx == 0:
            normalized = _normalize(pol_dir)
            if not any(f"{normalized}/".startswith(prefix) for prefix in _ALLOWED_PREFIXES):
                _log(
                    f"[ghostdesk-entrypoint] WARNING: GHOSTDESK_CHROME_POLICY_DIR '{pol_dir}' rejected: "
                    f"normalized path '{normalized}' is outside allowed prefixes (/etc/opt/, /etc/chromium/, "
                    "/run/ghostdesk/, /workspace/, /tmp/)"
                )
                continue
        dropin = f"{pol_dir}/{_DROPIN_NAME}"
        policy_file = f"{pol_dir}/policy.json"
        if os.path.islink(pol_dir):
            _log(
                f"[ghostdesk-entrypoint] WARNING: rejecting Chrome policy dir '{pol_dir}': "
                "directory is a symlink"
            )
            continue
        if os.path.islink(dropin):
            _log(
                f"[ghostdesk-entrypoint] WARNING: rejecting Chrome policy dir '{pol_dir}': "
                f"'{dropin}' is a symlink"
            )
            continue
        if os.path.islink(policy_file):
            _log(
                f"[ghostdesk-entrypoint] WARNING: rejecting Chrome policy dir '{pol_dir}': "
                f"'{policy_file}' is a symlink"
            )
            continue
        if not (os.path.isdir(pol_dir) and os.access(pol_dir, os.W_OK)):
            # Not writable. Index 0 is the host-rendered read-only mount
            # point: a policy.json verified to carry RestoreOnStartup=1
            # is the mount-ready signal (write nothing, warn nothing).
            if restore_requested and candidate_idx == 0 and os.path.isfile(policy_file):
                if _policy_declares_restore(policy_file):
                    return
                _log(
                    f"[ghostdesk-entrypoint] WARNING: read-only mounted Chrome policy '{policy_file}' "
                    "does not contain RestoreOnStartup=1; RestoreOnStartup=1 未生效 "
                    "(the mounted policy.json was not rendered with session restore enabled — "
                    "a manual read-only mount of the base-only policy.json does not enable it); "
                    "手动挂载请渲染最终策略（基底策略 + RestoreOnStartup 已启用）到宿主策略目录， "
                    "或改走宿主 driver — render the final host policy.json (base policy with "
                    "RestoreOnStartup enabled) in the mounted dir, or use the host driver "
                    "(chrome_restore_on_startup=true) which renders it for you"
                )
                continue
            # Exists but not writable and no policy.json: the baked base
            # policy is probably shadowed by an empty mount.
            if os.path.isdir(pol_dir) and not os.path.exists(policy_file):
                _log(
                    "[ghostdesk-entrypoint] WARNING: 系统策略目录存在但不可写且无 policy.json "
                    f"({pol_dir})，烘焙基底策略可能被空挂载遮蔽 (baked base policy may be shadowed "
                    f"by an empty mount over {pol_dir}); check for a stray chrome-policies bind "
                    "mount over the managed policy dir"
                )
            continue
        if restore_requested:
            # Manual path: writable candidate -> seed + drop-in.
            _seed_base_policy(policy_file, seed_src)
            if os.path.exists(dropin) and not os.access(dropin, os.W_OK):
                try:
                    os.unlink(dropin)
                except OSError:
                    pass
            try:
                with open(dropin, "w", encoding="utf-8") as fh:
                    fh.write(_DROPIN_BODY)
            except OSError:
                continue
            try:
                os.chmod(dropin, 0o644)
            except OSError:
                pass
            _log(f"[ghostdesk-entrypoint] Enabled Chrome RestoreOnStartup=1 via {dropin}")
            return
        # Not opted in: remove a leftover drop-in and seed a system dir.
        if os.path.exists(dropin):
            try:
                os.unlink(dropin)
            except OSError:
                _log(
                    f"[ghostdesk-entrypoint] WARNING: failed to remove leftover {dropin} "
                    "(GHOSTDESK_CHROME_RESTORE_ON_STARTUP is not 1)"
                )
        if (
            candidate_idx > 0
            and not seed_done
            and not os.path.exists(policy_file)
            and os.path.isfile(seed_src)
        ):
            seed_done = True
            _seed_base_policy(policy_file, seed_src)
    if restore_requested:
        _log(
            "[ghostdesk-entrypoint] WARNING: GHOSTDESK_CHROME_RESTORE_ON_STARTUP=1 requested but no "
            "writable Chrome managed policy dir and no host-rendered read-only policy mount; "
            "RestoreOnStartup 未生效 (session restore stays disabled). "
            "指引：启用宿主挂载策略目录或 rootful 启动 —— enable the host-mounted chrome-policies "
            "policy dir (Quadlet/Compose read-only bind mount of the host-rendered policy.json with "
            "GHOSTDESK_CHROME_POLICY_DIR set to the mounted managed dir), or start the container "
            "rootful so a system managed dir is writable"
        )


# ---------------------------------------------------------------------------
# Chrome orphan scans (former bash /proc walks in entrypoint.sh, R19/R23)
# ---------------------------------------------------------------------------

_BROWSER_BASENAMES = frozenset(
    {
        "chrome",
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
    }
)
_DEFAULT_PROC_ROOT = "/proc"


def _gnu_basename(value: str) -> str:
    """basename(1) semantics for the cases the old bash matcher hit.

    Trailing slashes are stripped (``/usr/bin/chromium/`` -> ``chromium``,
    as GNU basename does), an all-slashes value yields ``"/"``, and a
    slash-free value is returned unchanged.
    """
    stripped = value.rstrip("/")
    if not stripped:
        return "/"
    return stripped.rsplit("/", 1)[-1]


def _browser_basenames() -> set[str]:
    names = set(_BROWSER_BASENAMES)
    chrome_bin = os.environ.get("GHOSTDESK_CHROME_BIN", "")
    if chrome_bin:
        names.add(_gnu_basename(chrome_bin))
    return names


def _proc_root() -> str:
    return os.environ.get("GHOSTDESK_PROC_ROOT") or _DEFAULT_PROC_ROOT


def _parse_pid_csv(value: str) -> set[str]:
    return {part.strip() for part in value.split(",") if part.strip() and part.strip() != "-"}


def _clean_pid(value: str) -> str:
    value = value.strip()
    return "" if value == "-" else value


def _process_entries(proc_root: str) -> list[str]:
    """Numeric /proc entry names, lexicographically sorted as bash's
    ``/proc/[0-9]*`` glob ordered them."""
    try:
        names = os.listdir(proc_root)
    except OSError:
        return []
    return sorted(n for n in names if n.isascii() and n.isdigit())


def _read_stat(proc_root: str, pid: str) -> tuple[str, str, str, str] | None:
    """(state, ppid, pgrp, session) from /proc/<pid>/stat, or None when
    unreadable/empty (the old bash loops skipped such entries). Fields
    after the last ``) `` mirror the bash ``${stat##*) }`` parse, so a
    comm containing spaces/parens does not shift the fields."""
    try:
        with open(
            os.path.join(proc_root, pid, "stat"), encoding="utf-8", errors="surrogateescape"
        ) as fh:
            raw = fh.read()
    except OSError:
        return None
    if not raw:
        return None
    idx = raw.rfind(") ")
    rest = raw[idx + 2 :] if idx != -1 else raw
    parts = rest.split()
    fields = parts[:4] + [""] * (4 - len(parts))
    return fields[0], fields[1], fields[2], fields[3]


def _browser_basename_match(proc_root: str, pid: str, names: set[str]) -> bool:
    """Old _ghostdesk_browser_basename_match: argv[0] basename or /proc
    exe basename (with a trailing " (deleted)" stripped) in the set."""
    try:
        with open(os.path.join(proc_root, pid, "cmdline"), "rb") as fh:
            cmdline = fh.read()
    except OSError:
        cmdline = b""
    argv0 = cmdline.split(b"\0", 1)[0].decode("utf-8", errors="surrogateescape")
    if argv0 and _gnu_basename(argv0) in names:
        return True
    try:
        exe = os.readlink(os.path.join(proc_root, pid, "exe"))
    except OSError:
        return False
    if exe.endswith(" (deleted)"):
        exe = exe[: -len(" (deleted)")]
    return bool(exe) and _gnu_basename(exe) in names


def _chrome_descendants(main_pid: str, proc_root: str) -> list[str]:
    """Transitive descendants of main_pid (BFS over the ppid map) whose
    executable is a browser. The entrypoint itself is never included;
    zombies are included, exactly as the old snapshot collected them
    (Phase 2 reaps/filters them in bash)."""
    if not main_pid:
        return []
    ppid_of: dict[str, str] = {}
    for pid in _process_entries(proc_root):
        parsed = _read_stat(proc_root, pid)
        if parsed is None or not parsed[1]:
            continue
        ppid_of[pid] = parsed[1]
    children: dict[str, list[str]] = {}
    for pid, ppid in ppid_of.items():
        children.setdefault(ppid, []).append(pid)
    names = _browser_basenames()
    result: list[str] = []
    seen = {main_pid}
    queue: deque[str] = deque([main_pid])
    while queue:
        parent = queue.popleft()
        for child in children.get(parent, []):
            if child in seen:
                continue
            seen.add(child)
            queue.append(child)
            if _browser_basename_match(proc_root, child, names):
                result.append(child)
    return result


def _chrome_orphans(
    self_pid: str,
    main_pid: str,
    child_pids: set[str],
    exclude_pids: set[str],
    proc_root: str,
) -> list[str]:
    """Live sweep for setsid-or-parentless browser orphans, gated to
    the container-init context (self_pid == 1, or the entrypoint's
    ppid == 1) exactly as the old bash version was: outside a PID
    namespace a global scan could match unrelated host browsers, so
    any non-init caller collects nothing. self_pid is the bash
    entrypoint's $$, passed in argv -- this subprocess's own pid
    would be the wrong identity for the gate."""
    self_stat = _read_stat(proc_root, self_pid) if self_pid else None
    self_ppid = self_stat[1] if self_stat is not None else ""
    if self_pid != "1" and self_ppid != "1":
        return []
    names = _browser_basenames()
    result: list[str] = []
    for pid in _process_entries(proc_root):
        if pid == self_pid:
            continue
        if main_pid and pid == main_pid:
            continue
        if pid in child_pids:
            continue
        parsed = _read_stat(proc_root, pid)
        if parsed is None:
            continue
        state, ppid, pgrp, _session = parsed
        if state == "Z":
            continue
        orphan = (
            ppid == "1"
            or ppid == self_pid
            or (bool(main_pid) and ppid == main_pid)
            or pgrp == pid
        )
        if not orphan:
            continue
        if pid in exclude_pids:
            continue
        if _browser_basename_match(proc_root, pid, names):
            result.append(pid)
    return result


def _run_chrome_scan(args: list[str]) -> None:
    proc_root = _proc_root()
    if args[0] == "chrome-descendants":
        main_pid = _clean_pid(args[1]) if len(args) > 1 else ""
        pids = _chrome_descendants(main_pid, proc_root)
    else:  # chrome-orphans
        def _arg(index: int) -> str:
            return args[index] if len(args) > index else "-"

        pids = _chrome_orphans(
            _clean_pid(_arg(1)),
            _clean_pid(_arg(2)),
            _parse_pid_csv(_arg(3)),
            _parse_pid_csv(_arg(4)),
            proc_root,
        )
    for pid in pids:
        print(pid)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in ("chrome-descendants", "chrome-orphans"):
        try:
            _run_chrome_scan(args)
        except Exception as exc:  # best-effort: collect nothing, never block shutdown
            _log(
                f"[ghostdesk-entrypoint] WARNING: Chrome process scan helper failed ({exc}); "
                "continuing without orphan collection"
            )
        return 0
    try:
        _manage()
    except Exception as exc:  # best-effort: warn only, never block startup
        _log(
            f"[ghostdesk-entrypoint] WARNING: RestoreOnStartup policy helper failed ({exc}); "
            "continuing without managing RestoreOnStartup policy"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
