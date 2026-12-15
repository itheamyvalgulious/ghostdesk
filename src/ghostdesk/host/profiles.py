"""Isolated browser/desktop ProfileManager (locks, fingerprint consistency, snapshots)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import tarfile
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

from ..proc_utils import (
    SINGLETON_FILES,
    is_pid_alive as _is_pid_alive,
    list_profile_processes,
    parse_singleton_lock as _parse_singleton_lock,
)
from ..text_sanitize import (
    RESOLUTION_RE,
    SAFE_SLUG_RE as SAFE_NAME_RE,
    validate_slug as _validate_slug,
)
from .config import GhostDeskConfig
# Backwards-compatible re-export until Wave 2 migrates callers to `.network_guard`.
from .network_guard import (
    BLOCKED_IPV4_NETWORKS,
    BLOCKED_IPV6_NETWORKS,
    CONTAINER_HOST_ALIASES,
    EMBEDDED_IPV4_RE,
    METADATA_HOSTNAMES,
    NetworkGuard,
    _try_parse_ip_literal,
)

_SNAPSHOT_EXCLUDE_DIRS = frozenset(
    {"Cache", "Code Cache", "GPUCache", "ShaderCache", "GrShaderCache"}
)

REGION_FINGERPRINT_PRESETS: dict[str, dict[str, str]] = {
    "CN": {
        "tz": "Asia/Shanghai",
        "lang": "zh_CN.UTF-8",
        "accept_language": "zh-CN,zh;q=0.9,en;q=0.8",
    },
    "HK": {
        "tz": "Asia/Hong_Kong",
        "lang": "zh_HK.UTF-8",
        "accept_language": "zh-HK,zh-TW;q=0.9,zh;q=0.8,en;q=0.7",
    },
    "TW": {
        "tz": "Asia/Taipei",
        "lang": "zh_TW.UTF-8",
        "accept_language": "zh-TW,zh;q=0.9,en;q=0.8",
    },
    "JP": {
        "tz": "Asia/Tokyo",
        "lang": "ja_JP.UTF-8",
        "accept_language": "ja-JP,ja;q=0.9,en;q=0.8",
    },
    "SG": {
        "tz": "Asia/Singapore",
        "lang": "en_SG.UTF-8",
        "accept_language": "en-SG,en;q=0.9,zh-CN;q=0.8",
    },
    "US": {
        "tz": "America/New_York",
        "lang": "en_US.UTF-8",
        "accept_language": "en-US,en;q=0.9",
    },
    "GB": {
        "tz": "Europe/London",
        "lang": "en_GB.UTF-8",
        "accept_language": "en-GB,en;q=0.9",
    },
    "DE": {
        "tz": "Europe/Berlin",
        "lang": "de_DE.UTF-8",
        "accept_language": "de-DE,de;q=0.9,en;q=0.8",
    },
    "FR": {
        "tz": "Europe/Paris",
        "lang": "fr_FR.UTF-8",
        "accept_language": "fr-FR,fr;q=0.9,en;q=0.8",
    },
}

TZ_TO_REGION: dict[str, str] = {
    "Asia/Shanghai": "CN",
    "Asia/Chongqing": "CN",
    "Asia/Harbin": "CN",
    "Asia/Urumqi": "CN",
    "Asia/Hong_Kong": "HK",
    "Asia/Taipei": "TW",
    "Asia/Tokyo": "JP",
    "Asia/Singapore": "SG",
    "America/New_York": "US",
    "America/Chicago": "US",
    "America/Denver": "US",
    "America/Los_Angeles": "US",
    "Europe/London": "GB",
    "Europe/Berlin": "DE",
    "Europe/Paris": "FR",
}


def derive_accept_language(lang: str) -> str:
    """Derive consistent HTTP Accept-Language header from POSIX LANG locale."""
    base = str(lang or "zh_CN.UTF-8").split(".")[0].strip()
    for preset in REGION_FINGERPRINT_PRESETS.values():
        if preset["lang"].split(".")[0].lower() == base.lower():
            return preset["accept_language"]
    if "_" in base:
        language, territory = base.split("_", 1)
        bcp47 = f"{language.lower()}-{territory.upper()}"
        if language.lower() == "en":
            return f"{bcp47},en;q=0.9"
        return f"{bcp47},{language.lower()};q=0.9,en;q=0.8"
    return "zh-CN,zh;q=0.9,en;q=0.8"


def infer_proxy_region(proxy: str | None) -> str | None:
    """Best-effort extraction of ISO-3166 alpha-2 country hint from proxy URL."""
    if not proxy:
        return None
    raw = str(proxy).strip()
    if not raw:
        return None
    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    qs = parse_qs(parsed.query)
    for key in ("country", "region", "cc", "geo"):
        if key in qs and qs[key]:
            code = qs[key][0].strip().upper()
            if code == "UK":
                code = "GB"
            if code in REGION_FINGERPRINT_PRESETS:
                return code

    user_and_host = f"{parsed.username or ''} {parsed.hostname or ''}".lower()
    m = re.search(r"(?:country|region|cc)[-_]([a-z]{2})\b", user_and_host)
    if m:
        code = m.group(1).upper()
        if code == "UK":
            code = "GB"
        if code in REGION_FINGERPRINT_PRESETS:
            return code

    host = (parsed.hostname or "").lower()
    for part in re.split(r"[.-]", host):
        up = "GB" if part == "uk" else part.upper()
        if up in REGION_FINGERPRINT_PRESETS and len(part) == 2:
            return up
    return None


class ProfileManager:
    """Manages isolated browser/desktop profiles, Singleton locks, fingerprint metadata, and atomic snapshots."""

    def __init__(self, cfg: GhostDeskConfig) -> None:
        self.cfg = cfg
        assert self.cfg.profiles_dir is not None
        self.profiles_dir: Path = self.cfg.profiles_dir
        self.snapshots_root: Path = self.profiles_dir / ".snapshots"
        self.profiles_dir.mkdir(parents=True, exist_ok=True)
        self.snapshots_root.mkdir(parents=True, exist_ok=True)

    def profile_path(self, name: str) -> Path:
        slug = _validate_slug(name, "profile")
        return self.profiles_dir / slug

    def _snapshot_dir(self, profile_name: str) -> Path:
        slug = _validate_slug(profile_name, "profile")
        d = self.snapshots_root / slug
        d.mkdir(parents=True, exist_ok=True)
        return d

    def ensure_profile(
        self,
        name: str,
        proxy: str | None = None,
        tz: str = "Asia/Shanghai",
        lang: str = "zh_CN.UTF-8",
        resolution: str = "1920x1080",
        proxy_region: str | None = None,
        auto_align_fingerprint: bool = True,
    ) -> dict[str, Any]:
        """Ensure profile directory exists and write `profile_meta.json` enforcing full-chain fingerprint consistency."""
        slug = _validate_slug(name, "profile")
        if not RESOLUTION_RE.match(str(resolution or "")):
            raise ValueError(f"Invalid resolution {resolution!r}; expected WIDTHxHEIGHT (e.g. 1920x1080)")

        pdir = self.profile_path(slug)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "Default").mkdir(parents=True, exist_ok=True)

        detected_region = (proxy_region or infer_proxy_region(proxy) or "").strip().upper() or None
        if detected_region == "UK":
            detected_region = "GB"

        warnings: list[str] = []
        effective_tz = str(tz or "Asia/Shanghai").strip()
        effective_lang = str(lang or "zh_CN.UTF-8").strip()

        if effective_lang.upper() in ("C", "POSIX", "C.UTF-8"):
            warnings.append("Replaced container-fingerprinted C.UTF-8 locale with zh_CN.UTF-8")
            effective_lang = "zh_CN.UTF-8"

        if detected_region and detected_region in REGION_FINGERPRINT_PRESETS:
            preset = REGION_FINGERPRINT_PRESETS[detected_region]
            tz_region = TZ_TO_REGION.get(effective_tz)
            lang_prefix = effective_lang.split(".")[0].lower()
            preset_prefix = preset["lang"].split(".")[0].lower()

            if tz_region != detected_region or lang_prefix != preset_prefix:
                if (
                    auto_align_fingerprint
                    and effective_tz == "Asia/Shanghai"
                    and effective_lang == "zh_CN.UTF-8"
                ):
                    effective_tz = preset["tz"]
                    effective_lang = preset["lang"]
                else:
                    warnings.append(
                        f"Proxy region {detected_region} differs from tz={effective_tz} / lang={effective_lang}; "
                        f"recommended tz={preset['tz']}, lang={preset['lang']}"
                    )

        effective_region = detected_region or TZ_TO_REGION.get(effective_tz, "CN")
        accept_language = derive_accept_language(effective_lang)

        # Verify TZ <-> LANG region alignment even without proxy
        tz_reg = TZ_TO_REGION.get(effective_tz)
        if tz_reg and tz_reg in REGION_FINGERPRINT_PRESETS and not detected_region:
            expected_lang = REGION_FINGERPRINT_PRESETS[tz_reg]["lang"].split(".")[0].lower()
            actual_lang = effective_lang.split(".")[0].lower()
            if expected_lang.split("_")[-1] != actual_lang.split("_")[-1]:
                warnings.append(
                    f"Timezone {effective_tz} ({tz_reg}) and locale {effective_lang} belong to different regions"
                )

        meta_path = pdir / "profile_meta.json"
        now = time.time()
        created_at = now
        if meta_path.is_file():
            try:
                prev = json.loads(meta_path.read_text(encoding="utf-8"))
                created_at = float(prev.get("created_at", now))
            except Exception:
                pass

        meta: dict[str, Any] = {
            "name": slug,
            "proxy": proxy,
            "proxy_region": effective_region,
            "tz": effective_tz,
            "lang": effective_lang,
            "accept_language": accept_language,
            "resolution": resolution,
            "fingerprint_consistent": len(warnings) == 0,
            "warnings": warnings,
            "created_at": created_at,
            "updated_at": now,
        }
        tmp_meta = pdir / ".profile_meta.json.tmp"
        tmp_meta.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp_meta, meta_path)
        return meta

    def clean_singleton_locks(
        self,
        name: str,
        terminate_active: bool = False,
        timeout_sec: float = 6.0,
    ) -> dict[str, Any]:
        """Inspect SingletonLock symlink (`hostname-pid`), optionally terminate active profile PIDs cleanly,
        and remove SingletonLock/SingletonCookie/SingletonSocket ONLY when owning PID is not alive.
        """
        pdir = self.profile_path(name)
        if not pdir.exists():
            return {
                "profile": name,
                "cleared": True,
                "removed": [],
                "owner_hostname": "",
                "owner_pid": None,
                "owner_alive": False,
                "terminated_pids": [],
            }

        lock_path = pdir / "SingletonLock"
        lock_host, lock_pid = _parse_singleton_lock(lock_path)
        local_hosts = {socket.gethostname(), socket.getfqdn(), "localhost", ""}

        active_procs = list_profile_processes(pdir)
        terminated_pids: list[int] = []

        lock_pid_alive = bool(
            lock_pid is not None
            and (lock_host in local_hosts)
            and _is_pid_alive(lock_pid)
        )

        if terminate_active and (active_procs or lock_pid_alive):
            my_pid = os.getpid()
            try:
                my_pgid = os.getpgid(my_pid)
            except OSError:
                my_pgid = my_pid

            target_pids: set[int] = {p["pid"] for p in active_procs if p["pid"] != my_pid}
            target_pgids: set[int] = {
                p["pgid"]
                for p in active_procs
                if p["pgid"] > 1 and p["pgid"] != my_pgid and p["pgid"] == p["pid"]
            }

            # Include lock_pid only if it is not our own process and looks like a browser/sandbox process
            if lock_pid is not None and lock_pid != my_pid and lock_pid_alive:
                cmdline = ""
                try:
                    cmdline = (
                        Path(f"/proc/{lock_pid}/cmdline")
                        .read_bytes()
                        .replace(b"\x00", b" ")
                        .decode("utf-8", errors="ignore")
                    )
                except OSError:
                    pass
                if any(tok in cmdline.lower() for tok in ("chrome", "chromium", str(pdir).lower())):
                    target_pids.add(lock_pid)

            for pgid in target_pgids:
                try:
                    os.killpg(pgid, signal.SIGTERM)
                except OSError:
                    pass
            for pid in target_pids:
                try:
                    os.kill(pid, signal.SIGTERM)
                    terminated_pids.append(pid)
                except OSError:
                    pass

            deadline = time.monotonic() + max(0.2, timeout_sec)
            while time.monotonic() < deadline:
                still_running = [pid for pid in target_pids if _is_pid_alive(pid)] + [
                    p["pid"] for p in list_profile_processes(pdir)
                ]
                if not still_running:
                    break
                time.sleep(0.15)

            remaining = {pid for pid in target_pids if _is_pid_alive(pid)} | {
                p["pid"] for p in list_profile_processes(pdir) if p["pid"] != my_pid
            }
            if remaining:
                for pid in remaining:
                    try:
                        os.kill(pid, signal.SIGKILL)
                        if pid not in terminated_pids:
                            terminated_pids.append(pid)
                    except OSError:
                        pass
                time.sleep(0.1)

            active_procs = list_profile_processes(pdir)
            lock_pid_alive = bool(
                lock_pid is not None
                and (lock_host in local_hosts)
                and _is_pid_alive(lock_pid)
            )

        owner_alive = bool(active_procs) or lock_pid_alive
        if owner_alive:
            return {
                "profile": name,
                "cleared": False,
                "reason": "owner_process_alive",
                "removed": [],
                "owner_hostname": lock_host,
                "owner_pid": lock_pid,
                "owner_alive": True,
                "active_pids": [p["pid"] for p in active_procs],
                "terminated_pids": terminated_pids,
            }

        removed: list[str] = []
        for fname in SINGLETON_FILES:
            fpath = pdir / fname
            if os.path.lexists(fpath):
                try:
                    fpath.unlink()
                    removed.append(fname)
                except OSError:
                    pass

        return {
            "profile": name,
            "cleared": True,
            "removed": removed,
            "owner_hostname": lock_host,
            "owner_pid": lock_pid,
            "owner_alive": False,
            "terminated_pids": terminated_pids,
        }

    def list_profiles(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if not self.profiles_dir.exists():
            return out
        for entry in sorted(self.profiles_dir.iterdir(), key=lambda p: p.name):
            if not entry.is_dir() or entry.name.startswith("."):
                continue
            meta: dict[str, Any] = {"name": entry.name}
            meta_file = entry / "profile_meta.json"
            if meta_file.is_file():
                try:
                    meta.update(json.loads(meta_file.read_text(encoding="utf-8")))
                except Exception:
                    pass
            lock_host, lock_pid = _parse_singleton_lock(entry / "SingletonLock")
            procs = list_profile_processes(entry)
            meta["has_singleton_lock"] = os.path.lexists(entry / "SingletonLock")
            meta["lock_owner_pid"] = lock_pid
            meta["lock_owner_host"] = lock_host
            meta["active_pids"] = [p["pid"] for p in procs]
            meta["snapshots_count"] = len(self.list_snapshots(entry.name))
            out.append(meta)
        return out

    def create_snapshot(
        self,
        profile_name: str,
        snapshot_name: str,
        terminate_active: bool = False,
    ) -> dict[str, Any]:
        """Create an atomic tar.gz snapshot of a profile directory."""
        p_slug = _validate_slug(profile_name, "profile")
        s_slug = _validate_slug(snapshot_name, "snapshot")
        pdir = self.profile_path(p_slug)
        if not pdir.is_dir():
            raise FileNotFoundError(f"Profile {p_slug!r} does not exist at {pdir}")

        lock_info = self.clean_singleton_locks(p_slug, terminate_active=terminate_active)
        if lock_info["owner_alive"]:
            raise RuntimeError(
                f"Cannot snapshot profile {p_slug!r} while owner PID {lock_info.get('owner_pid')} is active"
            )

        sdir = self._snapshot_dir(p_slug)
        archive_path = sdir / f"{s_slug}.tar.gz"
        meta_path = sdir / f"{s_slug}.json"
        tmp_archive = sdir / f".{s_slug}.tar.gz.tmp.{os.getpid()}"

        file_count = 0
        try:
            with tarfile.open(tmp_archive, mode="w:gz") as tf:
                for item in sorted(pdir.rglob("*")):
                    rel = item.relative_to(pdir)
                    if rel.parts and rel.parts[0] in SINGLETON_FILES:
                        continue
                    if any(part in _SNAPSHOT_EXCLUDE_DIRS for part in rel.parts):
                        continue
                    tf.add(item, arcname=str(rel), recursive=False)
                    file_count += 1
            os.replace(tmp_archive, archive_path)
        finally:
            if tmp_archive.exists():
                tmp_archive.unlink(missing_ok=True)

        digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
        size_bytes = archive_path.stat().st_size
        snap_meta = {
            "profile": p_slug,
            "snapshot": s_slug,
            "created_at": time.time(),
            "file_count": file_count,
            "size_bytes": size_bytes,
            "sha256": digest,
            "archive": archive_path.name,
        }
        tmp_meta = sdir / f".{s_slug}.json.tmp.{os.getpid()}"
        tmp_meta.write_text(json.dumps(snap_meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp_meta, meta_path)
        return snap_meta

    def rollback_snapshot(
        self,
        profile_name: str,
        snapshot_name: str,
        terminate_active: bool = True,
    ) -> dict[str, Any]:
        """Atomically restore profile directory to exact state stored in `snapshot_name`."""
        p_slug = _validate_slug(profile_name, "profile")
        s_slug = _validate_slug(snapshot_name, "snapshot")
        sdir = self._snapshot_dir(p_slug)
        archive_path = sdir / f"{s_slug}.tar.gz"
        if not archive_path.is_file():
            raise FileNotFoundError(f"Snapshot {s_slug!r} not found for profile {p_slug!r}")

        pdir = self.profile_path(p_slug)
        if pdir.exists():
            lock_info = self.clean_singleton_locks(p_slug, terminate_active=terminate_active)
            if lock_info["owner_alive"]:
                raise RuntimeError(
                    f"Cannot rollback profile {p_slug!r} while owner PID {lock_info.get('owner_pid')} is active"
                )

        stamp = f"{os.getpid()}_{int(time.time() * 1000)}"
        staging_dir = self.profiles_dir / f".rollback_stage_{p_slug}_{stamp}"
        backup_dir = self.profiles_dir / f".rollback_bak_{p_slug}_{stamp}"
        staging_dir.mkdir(parents=True, exist_ok=True)

        try:
            with tarfile.open(archive_path, mode="r:gz") as tf:
                # Pre-validate EVERY member before any extraction. A purely
                # lexical within-root check is NOT sufficient: it collapses
                # `a/../evil` textually while the kernel resolves it
                # through a planted symlink (`a -> .`, then `a/../evil`
                # physically climbs to the staging parent). So the check
                # is component-physical: ANY `..` path component in a
                # member name, and any symlink/hardlink target containing
                # a `..` component or an absolute path, rejects the whole
                # archive -- no member or link in a validated archive can
                # climb out of the staging root during extraction, because
                # no extracted component ever moves upward. (This is the
                # extent of the guarantee claimed here; extraction mode
                # below is still only reached after every member passed.)
                # Legitimate snapshots are unaffected: `create_snapshot`
                # stores members under normalised relative arcnames with
                # no `..` components. The normalised within-root checks
                # are kept as defence in depth on top of the component
                # rejection.
                staging_resolved = staging_dir.resolve()
                staging_prefix = str(staging_resolved) + os.sep

                def _within_root(normalized: str) -> bool:
                    return normalized == str(staging_resolved) or normalized.startswith(
                        staging_prefix
                    )

                def _has_dotdot_component(raw: str) -> bool:
                    return ".." in str(raw).replace("\\", "/").split("/")

                for member in tf.getmembers():
                    if Path(member.name).is_absolute() or _has_dotdot_component(member.name):
                        raise ValueError(f"Unsafe path in snapshot archive: {member.name!r}")
                    member_normalized = os.path.normpath(
                        os.path.join(str(staging_resolved), member.name)
                    )
                    if not _within_root(member_normalized):
                        raise ValueError(f"Unsafe path in snapshot archive: {member.name!r}")
                    if member.issym() or member.islnk():
                        linkname = str(member.linkname or "")
                        if (
                            not linkname
                            or Path(linkname).is_absolute()
                            or _has_dotdot_component(linkname)
                        ):
                            raise ValueError(
                                f"Unsafe link target in snapshot archive: {member.name!r} -> {member.linkname!r}"
                            )
                        if member.issym():
                            # Symlink targets are relative to the directory
                            # containing the link itself.
                            link_base = os.path.dirname(member_normalized)
                        else:
                            # Hardlink targets are relative to the archive root.
                            link_base = str(staging_resolved)
                        link_normalized = os.path.normpath(os.path.join(link_base, linkname))
                        if not _within_root(link_normalized):
                            raise ValueError(
                                f"Unsafe link target in snapshot archive: {member.name!r} -> {member.linkname!r}"
                            )
                try:
                    tf.extractall(path=staging_dir, filter="fully_trusted")
                except TypeError:
                    tf.extractall(path=staging_dir)

            if pdir.exists():
                os.replace(pdir, backup_dir)
            os.replace(staging_dir, pdir)
            if backup_dir.exists():
                shutil.rmtree(backup_dir, ignore_errors=True)
        except Exception:
            if not pdir.exists() and backup_dir.exists():
                os.replace(backup_dir, pdir)
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)
            raise

        return {
            "ok": True,
            "profile": p_slug,
            "snapshot": s_slug,
            "restored_at": time.time(),
        }

    def clone_profile(self, src_name: str, dst_name: str, overwrite: bool = False) -> dict[str, Any]:
        """Clone `src_name` profile cleanly into `dst_name` without Singleton locks."""
        src_slug = _validate_slug(src_name, "source profile")
        dst_slug = _validate_slug(dst_name, "destination profile")
        if src_slug == dst_slug:
            raise ValueError("Source and destination profile names must differ")

        src_dir = self.profile_path(src_slug)
        if not src_dir.is_dir():
            raise FileNotFoundError(f"Source profile {src_slug!r} does not exist")

        dst_dir = self.profile_path(dst_slug)
        if dst_dir.exists() and not overwrite:
            raise FileExistsError(f"Destination profile {dst_slug!r} already exists")

        stamp = f"{os.getpid()}_{int(time.time() * 1000)}"
        staging_dir = self.profiles_dir / f".clone_stage_{dst_slug}_{stamp}"

        def _ignore(directory: str, contents: list[str]) -> set[str]:
            if Path(directory).resolve() == src_dir.resolve():
                return {c for c in contents if c in SINGLETON_FILES}
            return set()

        try:
            shutil.copytree(src_dir, staging_dir, symlinks=True, ignore=_ignore)
            meta_file = staging_dir / "profile_meta.json"
            if meta_file.is_file():
                try:
                    meta = json.loads(meta_file.read_text(encoding="utf-8"))
                    meta["name"] = dst_slug
                    meta["cloned_from"] = src_slug
                    meta["updated_at"] = time.time()
                    meta_file.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                except Exception:
                    pass
            if dst_dir.exists():
                shutil.rmtree(dst_dir)
            os.replace(staging_dir, dst_dir)
        finally:
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)

        return {"ok": True, "source": src_slug, "profile": dst_slug}

    def list_snapshots(self, profile_name: str) -> list[dict[str, Any]]:
        p_slug = _validate_slug(profile_name, "profile")
        sdir = self.snapshots_root / p_slug
        if not sdir.is_dir():
            return []
        snaps: list[dict[str, Any]] = []
        for archive in sorted(sdir.glob("*.tar.gz")):
            s_name = archive.name[: -len(".tar.gz")]
            meta_path = sdir / f"{s_name}.json"
            if meta_path.is_file():
                try:
                    snaps.append(json.loads(meta_path.read_text(encoding="utf-8")))
                    continue
                except Exception:
                    pass
            st = archive.stat()
            snaps.append(
                {
                    "profile": p_slug,
                    "snapshot": s_name,
                    "created_at": st.st_mtime,
                    "size_bytes": st.st_size,
                    "archive": archive.name,
                }
            )
        snaps.sort(key=lambda s: float(s.get("created_at", 0.0)))
        return snaps

    def delete_snapshot(self, profile_name: str, snapshot_name: str) -> bool:
        p_slug = _validate_slug(profile_name, "profile")
        s_slug = _validate_slug(snapshot_name, "snapshot")
        sdir = self.snapshots_root / p_slug
        archive = sdir / f"{s_slug}.tar.gz"
        meta = sdir / f"{s_slug}.json"
        existed = archive.exists() or meta.exists()
        archive.unlink(missing_ok=True)
        meta.unlink(missing_ok=True)
        return existed
