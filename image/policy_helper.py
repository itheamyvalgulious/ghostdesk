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
"""

from __future__ import annotations

import json
import os
import shutil
import sys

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


def main() -> int:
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
