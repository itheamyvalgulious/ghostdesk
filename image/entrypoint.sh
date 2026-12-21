#!/usr/bin/env bash
set -euo pipefail

# Chrome RestoreOnStartup policy — managed at the top of this script
# for ANY entrypoint uid (root stage in a rootful start, `desktop`
# stage in a keep-id / non-root start such as the main Quadlet
# deployment). The implementation lives in image/policy_helper.py,
# installed by the Containerfile at /opt/ghostdesk/policy_helper.py
# (0644) and run with the image venv interpreter
# /opt/ghostdesk-venv/bin/python (created in the Containerfile; the
# image PATH also leads there). Parameters are passed purely via
# environment (GHOSTDESK_CHROME_RESTORE_ON_STARTUP,
# GHOSTDESK_CHROME_POLICY_DIR, GHOSTDESK_CHROME_POLICY_SEED), exactly
# as the old bash helper read them; see policy_helper.py for the
# full contract (candidate order, idx0 read-only ready signal,
# symlink/prefix rejection, seed/drop-in semantics, WARNING texts).
#
# Degradation: if the helper (or its interpreter) is missing, warn
# loudly and skip — RestoreOnStartup management is best-effort and
# must never block startup (call sites also keep `|| true`).
#
# The one bash-side effect the Python subprocess cannot perform is
# exporting GHOSTDESK_CHROME_RESTORE_POLICY_MANAGED=1 for the parent
# shell: every return path of the old bash helper exported it when
# uid 0, so this wrapper exports it unconditionally after a root-stage
# run, keeping the post-su desktop re-exec from running it twice.
_ghostdesk_manage_restore_on_startup_policy() {
  if [ -f /opt/ghostdesk/policy_helper.py ] && [ -x /opt/ghostdesk-venv/bin/python ]; then
    /opt/ghostdesk-venv/bin/python /opt/ghostdesk/policy_helper.py || true
  else
    echo "[ghostdesk-entrypoint] WARNING: Chrome RestoreOnStartup policy helper unavailable" \
      "(/opt/ghostdesk/policy_helper.py or /opt/ghostdesk-venv/bin/python missing); skipping" \
      "RestoreOnStartup management (session restore policy unchanged)" >&2
  fi
  if [ "$(id -u)" -eq 0 ]; then
    export GHOSTDESK_CHROME_RESTORE_POLICY_MANAGED=1
  fi
  return 0
}

# If started as root inside container and `desktop` user exists, initialize runtime dirs and drop privileges.
# The RestoreOnStartup policy is managed first, while still root (the
# managed policy dirs are root-owned 0755); on the host-rendered
# read-only main path this is a read-only ready check, on the manual
# path it is the drop-in write (=1) / leftover-removal (otherwise) —
# all before `exec su desktop`. In a rootful start the helper exports
# GHOSTDESK_CHROME_RESTORE_POLICY_MANAGED=1, so the desktop re-exec below
# does not run it (or warn) a second time.
if [ "$(id -u)" -eq 0 ]; then
  _ghostdesk_manage_restore_on_startup_policy || true
fi
# Keep-id / non-root starts never enter the root stage above (the image
# default is USER desktop, and the main Quadlet deployment runs with
# --userns=keep-id as uid 1000): the entrypoint itself is the unprivileged
# desktop process, so run the same helper here, as desktop. On the
# main path it only confirms the host-rendered read-only mount is
# ready; it writes only to a candidate dir that passes validation
# and is writable (the manual compatibility path).
if [ "$(id -u)" -ne 0 ] && [ "${GHOSTDESK_CHROME_RESTORE_POLICY_MANAGED:-0}" != "1" ]; then
  _ghostdesk_manage_restore_on_startup_policy || true
fi
# On-demand recursive chown for the rootful stage below: the previous
# unconditional `chown -R desktop:desktop /workspace /profiles` walked
# both whole trees on EVERY rootful start (slow once they hold a large
# profile/workspace, and it rewrote host-visible ownership of bind-
# mounted files even when nothing needed fixing — host bind-mount
# ownership being changed as a side effect of starting the container
# is the pre-existing rootful semantic, narrowed here). Now the top
# directory's owner is stat-checked first and the recursive chown runs
# only when it differs from the target uid:gid; a matching top owner
# skips the walk entirely (inner files are then trusted to already be
# consistent with it, as they are after the first correcting chown).
_ghostdesk_chown_dir_if_needed() {
  local _target_uid="$1" _target_gid="$2" _dir="$3" _current_owner
  [ -d "${_dir}" ] || return 0
  _current_owner="$(stat -c '%u:%g' "${_dir}" 2>/dev/null || true)"
  if [ "${_current_owner}" != "${_target_uid}:${_target_gid}" ]; then
    chown -R "${_target_uid}:${_target_gid}" "${_dir}"
  fi
}
if [ "$(id -u)" -eq 0 ] && id -u desktop >/dev/null 2>&1; then
  mkdir -p "${XDG_RUNTIME_DIR:-/run/xdg}" /workspace/uploads /workspace/downloads /profiles/default
  _desktop_uid="$(id -u desktop)"
  _desktop_gid="$(id -g desktop)"
  for _chown_dir in "${XDG_RUNTIME_DIR:-/run/xdg}" /workspace /profiles; do
    _ghostdesk_chown_dir_if_needed "${_desktop_uid}" "${_desktop_gid}" "${_chown_dir}"
  done
  chmod 700 "${XDG_RUNTIME_DIR:-/run/xdg}"
  # The `--` is load-bearing and must sit between su's own options and
  # the user: util-linux su parses `su [options] [--] [user [args...]]`,
  # and without `--` it keeps scanning later argv for its own options, so
  # a container argument like `--foo` is intercepted as an (unknown) su
  # option instead of reaching the re-exec (verified against this host's
  # su: the no-`--` form fails with `su: unrecognized option '--foo'`,
  # the `--` form proceeds to authentication/shell setup). After `--`,
  # `desktop` is the user and `-c 'exec "$0" "$@"'` is passed to desktop's
  # shell (`-s /bin/bash`): inside that command string `$0` is the next
  # word, i.e. our own entrypoint path ("$0"), and "$@" is every remaining
  # container argument verbatim — including any `--foo`-style flags.
  exec su -s /bin/bash -- desktop -c 'exec "$0" "$@"' "$0" "$@"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 1. Runtime directories, locale, timezone, and AT-SPI2 environment
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/xdg}"
mkdir -p "${XDG_RUNTIME_DIR}"
chmod 700 "${XDG_RUNTIME_DIR}"

# Persistent workspace/profile dirs must NEVER silently fall back to
# ${XDG_RUNTIME_DIR} (tmpfs): a restart would then lose ALL persisted
# workspace/profile data without any warning. So: a dir that exists but
# is not writable, or that cannot be created (mkdir -p failure), is a
# FATAL startup error by default. The only escape hatch is the explicit
# GHOSTDESK_ALLOW_TMP_WORKSPACE=1 opt-in, meant solely for disposable
# local direct runs with no persistent bind mounts (no shipped driver
# sets it; the host drivers always create the workspace/profile host
# dirs before `up`). With the opt-in the tmp fallback still happens but
# prints a loud WARNING that the data is not persistent. The resolved
# dir is returned via _GHOSTDESK_RESOLVED_DIR (not a subshell, so the
# FATAL `exit` really exits this script). Extra args are subdir names
# to create under the dir (e.g. workspace uploads/downloads).
_GHOSTDESK_RESOLVED_DIR=""
_ghostdesk_ensure_persistent_dir() {
  local _label="$1" _dir="$2" _fallback="$3"
  shift 3
  local -a _targets=()
  local _sub _reason=""
  _targets=("${_dir}")
  for _sub in "$@"; do
    _targets+=("${_dir}/${_sub}")
  done
  if [ -d "${_dir}" ] && [ ! -w "${_dir}" ]; then
    _reason="exists but is not writable"
  elif ! mkdir -p "${_targets[@]}" 2>/dev/null; then
    _reason="could not be created (mkdir -p failed)"
  elif [ ! -w "${_dir}" ]; then
    _reason="exists but is not writable"
  fi
  if [ -n "${_reason}" ]; then
    if [ "${GHOSTDESK_ALLOW_TMP_WORKSPACE:-0}" = "1" ]; then
      echo "[ghostdesk-entrypoint] WARNING: ${_label} directory '${_dir}' ${_reason};" \
        "GHOSTDESK_ALLOW_TMP_WORKSPACE=1 is set, falling back to temporary '${_fallback}' —" \
        "this data is NOT persistent and will be LOST on restart" >&2
      _targets=("${_fallback}")
      for _sub in "$@"; do
        _targets+=("${_fallback}/${_sub}")
      done
      if ! mkdir -p "${_targets[@]}" 2>/dev/null; then
        echo "[ghostdesk-entrypoint] FATAL: ${_label} directory '${_dir}' ${_reason} and" \
          "the GHOSTDESK_ALLOW_TMP_WORKSPACE=1 fallback '${_fallback}' could not be created either" >&2
        exit 1
      fi
      _GHOSTDESK_RESOLVED_DIR="${_fallback}"
      return 0
    fi
    echo "[ghostdesk-entrypoint] FATAL: ${_label} directory '${_dir}' ${_reason}; refusing to" \
      "fall back to temporary '${_fallback}' (data there would be lost on restart)." \
      "修复指引 (fix): make the host bind-mounted directory writable by the container user —" \
      "check/fix the host directory ownership and permissions (宿主目录属主/权限, e.g. chown it to" \
      "the uid mapped into the container and ensure it is writable), or explicitly set" \
      "GHOSTDESK_ALLOW_TMP_WORKSPACE=1 only for a disposable local run with no persistent data" >&2
    exit 1
  fi
  _GHOSTDESK_RESOLVED_DIR="${_dir}"
}

WORKSPACE_DIR="${GHOSTDESK_WORKSPACE_DIR:-/workspace}"
PROFILE_DIR="${GHOSTDESK_PROFILE_DIR:-/profiles/default}"
_ghostdesk_ensure_persistent_dir "workspace" "${WORKSPACE_DIR}" "${XDG_RUNTIME_DIR}/workspace" uploads downloads
WORKSPACE_DIR="${_GHOSTDESK_RESOLVED_DIR}"
export GHOSTDESK_WORKSPACE_DIR="${WORKSPACE_DIR}"

_ghostdesk_ensure_persistent_dir "profile" "${PROFILE_DIR}" "${XDG_RUNTIME_DIR}/profiles/default"
PROFILE_DIR="${_GHOSTDESK_RESOLVED_DIR}"
export GHOSTDESK_PROFILE_DIR="${PROFILE_DIR}"

export LANG="${LANG:-zh_CN.UTF-8}"
export TZ="${TZ:-Asia/Shanghai}"
export GTK_MODULES="gail:atk-bridge"
export QT_ACCESSIBILITY=1
export QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1
export ACCESSIBILITY_ENABLED=1
export XDG_SESSION_TYPE=wayland
export XDG_CURRENT_DESKTOP=sway
export MOZ_ENABLE_WAYLAND=1

# 2. Configure GPU_MODE for headless wlroots / Mesa / EGL (hardware GPU default, NO software fallback)
export GHOSTDESK_LOG_DIR="${GHOSTDESK_LOG_DIR:-${XDG_RUNTIME_DIR}/logs}"
mkdir -p "${GHOSTDESK_LOG_DIR}"

export GPU_MODE="${GPU_MODE:-intel}"
export WLR_BACKENDS=headless
export WLR_LIBINPUT_NO_DEVICES=1
_GPU_PROBE_PY="${GHOSTDESK_GPU_PROBE_PYTHON:-/opt/ghostdesk-venv/bin/python}"

_ghostdesk_pin_vulkan_icds() {
  local _joined="" _p
  for _p in "$@"; do
    if [ -f "${_p}" ]; then
      _joined="${_joined:+${_joined}:}${_p}"
    fi
  done
  if [ -n "${_joined}" ]; then
    export VK_ICD_FILENAMES="${VK_ICD_FILENAMES:-${_joined}}"
    export VK_DRIVER_FILES="${VK_DRIVER_FILES:-${_joined}}"
  fi
}

# Dynamic DRM render-node discovery (dual-GPU hosts): kernel render nodes
# are not guaranteed to keep renderD128=Intel / renderD129=NVIDIA across
# reboots or extra GPUs, so when the caller did not pin
# WLR_RENDER_DRM_DEVICE explicitly, resolve it from sysfs by kernel
# driver name. Usage: _ghostdesk_find_drm_render '<driver regex>' <fallback>
# e.g. _ghostdesk_find_drm_render 'i915|xe' /dev/dri/renderD128
#      _ghostdesk_find_drm_render 'nvidia' /dev/dri/renderD129
# No sysfs entry (or unreadable uevent) -> print the fallback unchanged.
_ghostdesk_find_drm_render() {
  local _driver_regex="$1" _fallback="$2" _uevent _driver _name
  for _uevent in /sys/class/drm/renderD*/device/uevent; do
    [ -r "${_uevent}" ] || continue
    _driver="$(sed -n 's/^DRIVER=//p' "${_uevent}" 2>/dev/null | head -n 1)"
    [ -n "${_driver}" ] || continue
    if [[ "${_driver}" =~ ^(${_driver_regex})$ ]]; then
      _name="${_uevent#/sys/class/drm/}"
      _name="${_name%%/device/*}"
      printf '/dev/dri/%s\n' "${_name}"
      return 0
    fi
  done
  printf '%s\n' "${_fallback}"
  return 0
}

# NVIDIA user-space presence inside this container. With NVIDIA CDI
# attached, the host driver stack injects /dev/nvidiactl plus
# /usr/share/glvnd/egl_vendor.d/10_nvidia.json, whose glvnd priority is
# HIGHER than Mesa's 50_mesa.json. Default GL/EGL rendering must stay on
# Intel, so pin the Mesa vendor JSON whenever NVIDIA user space is
# visible (an explicit caller override always wins).
_ghostdesk_nvidia_userspace_present() {
  [ -e /dev/nvidiactl ] && return 0
  [ -f /usr/share/glvnd/egl_vendor.d/10_nvidia.json ] && return 0
  return 1
}

# Pin default GL/EGL/GLX to Intel (Mesa) so CDI-injected NVIDIA libraries
# cannot hijack Sway/Chrome rendering. Only effective when NVIDIA user
# space is actually present; explicit env overrides are preserved.
_ghostdesk_pin_mesa_gl() {
  if _ghostdesk_nvidia_userspace_present; then
    # Only pin the vendor JSON when Mesa actually ships it (libegl-mesa0);
    # pointing glvnd at a missing file would break EGL initialization.
    if [ -f /usr/share/glvnd/egl_vendor.d/50_mesa.json ]; then
      export __EGL_VENDOR_LIBRARY_FILENAMES="${__EGL_VENDOR_LIBRARY_FILENAMES:-/usr/share/glvnd/egl_vendor.d/50_mesa.json}"
    fi
    export __GLX_VENDOR_LIBRARY_NAME="${__GLX_VENDOR_LIBRARY_NAME:-mesa}"
  fi
}

_ghostdesk_reject_software_overrides() {
  if [ "${WLR_RENDERER:-}" = "pixman" ]; then
    echo "[ghostdesk-entrypoint] FATAL: WLR_RENDERER=pixman is incompatible with GPU_MODE=${GPU_MODE} (no software fallback); set GPU_MODE=cpu explicitly to force software rendering" >&2
    exit 1
  fi
  case "${GALLIUM_DRIVER:-}" in
    llvmpipe|softpipe|swrast)
      echo "[ghostdesk-entrypoint] FATAL: GALLIUM_DRIVER=${GALLIUM_DRIVER} is incompatible with GPU_MODE=${GPU_MODE} (no software fallback); set GPU_MODE=cpu explicitly" >&2
      exit 1
      ;;
  esac
}

case "${GPU_MODE}" in
  intel|hybrid)
    unset LIBGL_ALWAYS_SOFTWARE || true
    _ghostdesk_reject_software_overrides
    export WLR_RENDERER="${WLR_RENDERER:-gles2}"
    if [ -z "${WLR_RENDER_DRM_DEVICE:-}" ]; then
      WLR_RENDER_DRM_DEVICE="$(_ghostdesk_find_drm_render 'i915|xe' /dev/dri/renderD128)"
      export WLR_RENDER_DRM_DEVICE
      echo "[ghostdesk-entrypoint] GPU_MODE=${GPU_MODE}: discovered Intel render node ${WLR_RENDER_DRM_DEVICE}" >&2
    fi
    # Intel VA-API media driver (iHD) for hardware video decode/encode.
    export LIBVA_DRIVER_NAME="${LIBVA_DRIVER_NAME:-iHD}"
    # Dual-GPU: NVIDIA CDI may be attached alongside Intel. Keep default
    # GL/EGL on Intel/Mesa (see _ghostdesk_pin_mesa_gl) so Sway and Chrome
    # keep rendering on the iGPU while CUDA/Vulkan/PRIME offload stays
    # reachable through /usr/local/bin/nvidia-offload.
    _ghostdesk_pin_mesa_gl
    if [ ! -c "${WLR_RENDER_DRM_DEVICE}" ] || [ ! -r "${WLR_RENDER_DRM_DEVICE}" ] || [ ! -w "${WLR_RENDER_DRM_DEVICE}" ]; then
      echo "[ghostdesk-entrypoint] FATAL: GPU_MODE=${GPU_MODE} requires accessible DRM render device '${WLR_RENDER_DRM_DEVICE}' (refusing software fallback)." >&2
      echo "[ghostdesk-entrypoint] Diagnostic: id=$(id) dri=$(ls -la /dev/dri 2>&1 || true)" >&2
      echo "[ghostdesk-entrypoint] Fix: pass --device /dev/dri/renderD128 and --group-add=keep-groups, or explicitly set GPU_MODE=cpu" >&2
      exit 1
    fi
    _ghostdesk_pin_vulkan_icds \
      /usr/share/vulkan/icd.d/intel_icd.*.json \
      /usr/share/vulkan/icd.d/intel_icd.json \
      /usr/share/vulkan/icd.d/intel_hasvk_icd.*.json \
      /usr/share/vulkan/icd.d/intel_hasvk_icd.json \
      /etc/vulkan/icd.d/nvidia_icd*.json \
      /usr/share/vulkan/icd.d/nvidia_icd*.json
    if [ -x "${_GPU_PROBE_PY}" ] && [ "${GHOSTDESK_SKIP_GPU_PROBE:-0}" != "1" ]; then
      if ! _preflight_out="$("${_GPU_PROBE_PY}" -m ghostdesk.sandbox.gpu_probe --stage preflight --gpu-mode "${GPU_MODE}" --drm-device "${WLR_RENDER_DRM_DEVICE}" 2>&1)"; then
        echo "[ghostdesk-entrypoint] FATAL: Intel GPU preflight probe failed (refusing software fallback): ${_preflight_out}" >&2
        exit 1
      fi
    fi
    ;;
  nvidia)
    unset LIBGL_ALWAYS_SOFTWARE || true
    _ghostdesk_reject_software_overrides
    export WLR_RENDERER="${WLR_RENDERER:-gles2}"
    if [ -z "${WLR_RENDER_DRM_DEVICE:-}" ]; then
      WLR_RENDER_DRM_DEVICE="$(_ghostdesk_find_drm_render 'nvidia' /dev/dri/renderD129)"
      export WLR_RENDER_DRM_DEVICE
    fi
    if [ ! -c "${WLR_RENDER_DRM_DEVICE}" ] || [ ! -r "${WLR_RENDER_DRM_DEVICE}" ] || [ ! -w "${WLR_RENDER_DRM_DEVICE}" ]; then
      echo "[ghostdesk-entrypoint] FATAL: GPU_MODE=nvidia requires accessible DRM render device '${WLR_RENDER_DRM_DEVICE}' (refusing software fallback)." >&2
      echo "[ghostdesk-entrypoint] Diagnostic: id=$(id) dri=$(ls -la /dev/dri 2>&1 || true)" >&2
      exit 1
    fi
    _ghostdesk_pin_vulkan_icds \
      /etc/vulkan/icd.d/nvidia_icd*.json \
      /usr/share/vulkan/icd.d/nvidia_icd*.json
    if [ -x "${_GPU_PROBE_PY}" ] && [ "${GHOSTDESK_SKIP_GPU_PROBE:-0}" != "1" ]; then
      if ! _preflight_out="$("${_GPU_PROBE_PY}" -m ghostdesk.sandbox.gpu_probe --stage preflight --gpu-mode "${GPU_MODE}" --drm-device "${WLR_RENDER_DRM_DEVICE}" 2>&1)"; then
        echo "[ghostdesk-entrypoint] FATAL: NVIDIA GPU preflight probe failed (refusing software fallback): ${_preflight_out}" >&2
        exit 1
      fi
    fi
    ;;
  wsl2)
    unset LIBGL_ALWAYS_SOFTWARE || true
    _ghostdesk_reject_software_overrides
    export LD_LIBRARY_PATH="/usr/lib/wsl/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
    export GALLIUM_DRIVER=d3d12
    export WLR_RENDERER="${WLR_RENDERER:-gles2}"
    unset WLR_RENDER_DRM_DEVICE || true
    if [ ! -e /dev/dxg ] || [ ! -r /dev/dxg ] || [ ! -w /dev/dxg ]; then
      echo "[ghostdesk-entrypoint] FATAL: GPU_MODE=wsl2 requires accessible /dev/dxg (refusing software fallback)." >&2
      exit 1
    fi
    ;;
  cpu)
    unset WLR_RENDER_DRM_DEVICE || true
    export WLR_RENDERER=pixman
    export LIBGL_ALWAYS_SOFTWARE=1
    ;;
  *)
    echo "[ghostdesk-entrypoint] ERROR: Unsupported GPU_MODE='${GPU_MODE}' (expected intel|hybrid|nvidia|wsl2|cpu)" >&2
    exit 1
    ;;
esac

CHILD_PIDS=()
# Total grace budget (seconds) between SIGTERM and SIGKILL on shutdown, split
# across the two cleanup phases below: phase 1 (daemon only) gets first claim
# minus a 1s reserve, phase 2 (session processes) gets whatever ticks remain
# (the full remainder rolls over when the daemon exits early). Default total
# is 16s, so phase 1 may use ~15s. Basis: daemon shutdown first runs its
# pre-browser cleanup (trace ring-recorder stop, atspi close, wayvnc stop,
# app-launcher cleanup), then browser.stop() whose worst sequential path is
# CDP Browser.close wait ~2s + proc.wait ~3.5s + main-profile poll ~6s
# (launcher stop timeout) + SIGKILL-escalation wait ~1.5s ~= 13s, plus that
# pre-cleanup. The old 8s total (~6s phase 1) SIGKILLed the daemon inside
# that worst path, interrupting Chrome's profile flush. Chrome flushes its
# SQLite/LevelDB profile (cookies, session, site data) on SIGTERM; a hard
# kill loses logins. Poll for graceful exit instead of sleeping a fixed 0.5s.
# Ops note: the container manager's own stop timeout (e.g. systemd/Quadlet
# TimeoutStopSec, Docker --stop-timeout) may be shorter than this total
# grace and kill the entrypoint before phase 1 finishes; raise the
# deployment-side TimeoutStopSec (or equivalent) to at least
# GHOSTDESK_SHUTDOWN_GRACE_S plus a margin via env/deployment config. This
# script deliberately does not manage deployment files. The shipped
# deployment files are aligned to 25s against the 16s default total grace
# above (25s >= 16s + margin): deploy/compose.yaml `stop_grace_period: 25s`,
# the rendered/static Quadlet `TimeoutStopSec=25`, and ComposeDriver's
# `down --timeout 25` (CONTAINER_STOP_TIMEOUT_S in host/container.py) must
# all be raised together if GHOSTDESK_SHUTDOWN_GRACE_S is raised.
SHUTDOWN_GRACE_S="${GHOSTDESK_SHUTDOWN_GRACE_S:-16}"
# True only while `pid` exists and is not a zombie. `kill -0` succeeds for
# zombies (the entry lingers in the process table until its parent reaps
# it), so a kill -0-only poll would wait out the full grace period — and
# then pointlessly "SIGKILL" a corpse — for a child that already exited
# compliantly. `/proc/<pid>/stat` state is the first field after the last
# `) ` (comm may itself contain spaces/parens); state `Z` means exited-
# but-unreaped: reap it with `wait` and report it dead.
_pid_is_alive() {
  local _pid="$1"
  local _stat_content _after_state _state _rc=0
  _LAST_REAPED_RC=""
  [ -n "${_pid}" ] || return 1
  kill -0 "${_pid}" 2>/dev/null || return 1
  if [ -r "/proc/${_pid}/stat" ]; then
    IFS= read -r _stat_content < "/proc/${_pid}/stat" 2>/dev/null || _stat_content=""
    if [ -n "${_stat_content}" ]; then
      _after_state="${_stat_content##*) }"
      _state="${_after_state%% *}"
      if [ "${_state}" = "Z" ]; then
        wait "${_pid}" 2>/dev/null || _rc=$?
        _LAST_REAPED_RC="${_rc}"
        return 1
      fi
    fi
  fi
  return 0
}
# Setsid-Chrome orphan sweep: Chrome is launched by the daemon via
# os.setsid() (sandbox/browser/launcher.py _make_chrome_preexec), so when
# Phase 1 below has to SIGKILL a stubborn daemon the browser keeps
# running as an orphan (reparented to PID 1 / the container init) and
# Phase 2's CHILD_PIDS loop never sees it. Two collection paths, both
# strictly limited to browser executables (the basenames of launcher's
# CHROME_BINARY_CANDIDATES, plus the basename of an explicit
# GHOSTDESK_CHROME_BIN override, matched against argv[0] and/or the
# /proc exe link):
# 1. Descendant snapshot taken in cleanup() BEFORE the daemon is TERM'd,
#    while parentage is still intact: every transitive descendant of
#    MAIN_PID whose executable is a browser. Precise (proven daemon
#    descendants) and safe in any PID namespace.
# 2. Live /proc sweep after the daemon is gone (catches Chrome left by
#    a daemon that was already dead before cleanup ran): ppid==1,
#    reparented to this entrypoint, still parented to the (zombie/dead)
#    MAIN_PID, or a setsid session/group leader detached from the
#    daemon's process group (pgid==pid). Gated to the container-init
#    context ($$==1, or parent==1 when an init such as tini is PID 1 —
#    the shipped deployments): outside a PID namespace such a global
#    scan could match unrelated host browsers, while a container PID
#    namespace only ever contains this sandbox's own processes.
# Collected candidates are handled at the head of Phase 2 (sway still
# up, so Chrome keeps a compositor to flush against), inside the same
# total grace budget: SIGTERM goes only to browser MAIN processes (no
# --type= token; launcher.stop() relies on the same distinction so
# Chromium itself checkpoints and takes its children down), then a
# poll, then SIGKILL for any survivors (mains or lingering children).
# Non-browser orphans are never touched.
#
# Implementation (R23): both /proc walks (the Phase-1 descendant
# snapshot and the Phase-2 live sweep above) run in policy_helper.py
# (chrome-descendants / chrome-orphans subcommands, run with the image
# venv interpreter exactly like the RestoreOnStartup helper at the top
# of this script). The old bash versions forked cat/readlink/basename
# per /proc entry inside nested loops and burned ~9s of the shutdown
# grace on a busy host before the daemon was even TERM'd. Bash now
# only passes the context ($$, MAIN_PID, CHILD_PIDS, already-collected
# pids) and consumes the helper's pid-list stdout; the --type= guard
# (_ghostdesk_is_browser_main just below, one pid at a time) and all
# TERM/KILL polling stay in bash. GHOSTDESK_POLICY_HELPER_PYTHON /
# GHOSTDESK_POLICY_HELPER override the image paths (defaults:
# /opt/ghostdesk-venv/bin/python, /opt/ghostdesk/policy_helper.py) --
# they exist so isolated unit-test harnesses extracted from this
# script can point at the repo copy; no shipped deployment sets them.
# A missing/unusable helper degrades to collecting nothing (Phase 2
# still TERMs/KILLs every CHILD_PIDS member as before), never blocking
# shutdown. GHOSTDESK_PROC_ROOT is read only by the helper (default
# /proc; isolated fake-proc tests only) and is never set here.
_GHOSTDESK_CHROME_ORPHAN_PIDS=()
_ghostdesk_is_browser_main() {
  # True when the process cmdline carries no --type= token, i.e. it is
  # the browser main process rather than a renderer/gpu/utility child
  # (the same heuristic launcher.list_profile_processes uses).
  local _pid="$1" _cmdline=""
  if [ -r "/proc/${_pid}/cmdline" ]; then
    _cmdline="$(tr '\0' ' ' < "/proc/${_pid}/cmdline" 2>/dev/null || true)"
  fi
  case " ${_cmdline} " in
    *" --type="*) return 1 ;;
  esac
  return 0
}
_ghostdesk_policy_helper_scan() {
  # Run one policy_helper.py scan subcommand ($1) with the remaining
  # args as its context; pid lines on stdout are the only output bash
  # consumes. Best-effort in the cleanup path: a missing interpreter/
  # helper (or a helper failure) prints nothing and returns 0, so
  # shutdown proceeds with whatever was already collected.
  local _mode="$1"
  shift
  local _py="${GHOSTDESK_POLICY_HELPER_PYTHON:-/opt/ghostdesk-venv/bin/python}"
  local _helper="${GHOSTDESK_POLICY_HELPER:-/opt/ghostdesk/policy_helper.py}"
  if [ -f "${_helper}" ] && [ -x "${_py}" ]; then
    "${_py}" "${_helper}" "${_mode}" "$@" 2>/dev/null || true
  fi
  return 0
}
_ghostdesk_snapshot_chrome_descendants() {
  # No MAIN_PID: keep any previously collected list untouched, exactly
  # as the old bash snapshot did (it returned before clearing it).
  [ -n "${MAIN_PID:-}" ] || return 0
  _GHOSTDESK_CHROME_ORPHAN_PIDS=()
  local _pid
  while IFS= read -r _pid; do
    [ -n "${_pid}" ] || continue
    _GHOSTDESK_CHROME_ORPHAN_PIDS+=("${_pid}")
  done < <(_ghostdesk_policy_helper_scan chrome-descendants "${MAIN_PID}")
  return 0
}
_ghostdesk_collect_live_chrome_orphans() {
  # The init-context gate, self/MAIN/CHILD exclusions, zombie skip,
  # orphan conditions (ppid 1 / $$ / MAIN_PID, or pgrp==pid setsid
  # leader), browser-basename match and de-duplication against the
  # already-collected list all live in the helper's chrome-orphans
  # scan; $$ is passed explicitly because the helper subprocess's own
  # pid/ppid would be the wrong identity for the gate. Bash joins the
  # two pid lists (CHILD_PIDS, already-collected orphans) as CSV ("-"
  # when empty) and appends the helper's output -- the lists are
  # collected-size, not /proc-size, so this join is O(collected).
  local _child_pids="-" _exclude_pids="-" _joined="" _cp _pid
  _joined=""
  for _cp in "${CHILD_PIDS[@]}"; do
    [ -n "${_cp}" ] || continue
    _joined="${_joined:+${_joined},}${_cp}"
  done
  if [ -n "${_joined}" ]; then
    _child_pids="${_joined}"
  fi
  _joined=""
  for _cp in "${_GHOSTDESK_CHROME_ORPHAN_PIDS[@]}"; do
    [ -n "${_cp}" ] || continue
    _joined="${_joined:+${_joined},}${_cp}"
  done
  if [ -n "${_joined}" ]; then
    _exclude_pids="${_joined}"
  fi
  while IFS= read -r _pid; do
    [ -n "${_pid}" ] || continue
    _GHOSTDESK_CHROME_ORPHAN_PIDS+=("${_pid}")
  done < <(_ghostdesk_policy_helper_scan chrome-orphans "$$" "${MAIN_PID:-}" "${_child_pids}" "${_exclude_pids}")
  return 0
}
# Double-execution guard for cleanup (CAS-style flag): the SIGTERM/SIGINT
# trap handler below and the tail `cleanup` call (normal daemon exit) are
# separate entry points into shutdown; both funnel through this single
# guard so the service tree is torn down exactly once. The trap handler
# exits straight after cleanup (see _ghostdesk_signal_exit), so the tail
# call is reached only on the non-signal path.
_CLEANUP_DONE=0
_LAST_REAPED_RC=""
_ghostdesk_main_exited_cleanly() {
  local _main_rc=0
  if [ -n "${_LAST_REAPED_RC}" ]; then
    [ "${_LAST_REAPED_RC}" -eq 0 ]
    return $?
  elif [ -n "${EXIT_CODE:-}" ]; then
    [ "${EXIT_CODE}" = "0" ]
    return $?
  fi
  wait "${MAIN_PID}" 2>/dev/null || _main_rc=$?
  [ "${_main_rc}" -eq 0 ]
}
cleanup() {
  if [ "${_CLEANUP_DONE}" -eq 1 ]; then
    return 0
  fi
  _CLEANUP_DONE=1
  trap - SIGTERM SIGINT
  echo "[ghostdesk-entrypoint] Shutting down desktop runtime service tree..." >&2
  # Total grace budget in 0.05s ticks (default 16s), split across phases:
  # phase 1 may use at most grace_ticks - reserve_ticks (1s reserve, scaled
  # down only for budgets under 2s), and phase 2 inherits whatever ticks
  # phase 1 did not burn — so the total wait never exceeds
  # SHUTDOWN_GRACE_S, yet the session phase always keeps a slice even if
  # the daemon is stubborn. At the 16s default phase 1 gets ~15s, covering
  # daemon shutdown's worst path (pre-browser traces/atspi/wayvnc cleanup
  # plus browser.stop() ~= 2s CDP close + 3.5s proc.wait + 6s main-profile
  # poll + 1.5s post-SIGKILL wait ~= 13s); see the budget note at
  # SHUTDOWN_GRACE_S above for the deployment TimeoutStopSec caveat.
  grace_s="${SHUTDOWN_GRACE_S}"
  case "${grace_s}" in
    '' | *[!0-9]*) grace_s=16 ;;
  esac
  grace_ticks=$(( grace_s * 20 ))
  reserve_ticks=20
  if [ "${grace_ticks}" -lt 40 ]; then
    reserve_ticks=$(( grace_ticks / 2 ))
  fi
  phase1_ticks=$(( grace_ticks - reserve_ticks ))
  if [ "${phase1_ticks}" -lt 0 ]; then
    phase1_ticks=0
  fi
  # Phase 1 — daemon first, and ONLY the daemon (MAIN_PID): Chrome is a child
  # of ghostdesk-daemon, not a CHILD_PIDS member, and the daemon flushes it
  # gracefully on SIGTERM (verified in sandbox/daemon.py main(): uvicorn.run
  # turns SIGTERM into a lifespan shutdown, and GhostDeskDaemon.shutdown()
  # stops wayvnc/app-launcher then calls browser.stop(), which closes Chrome
  # via CDP Browser.close / SIGTERM to its main PID and waits for the profile
  # flush). Sway must stay alive through this phase: destroying the Wayland
  # socket first (the old all-at-once TERM) leaves Chrome no compositor to
  # shut down against. Poll (reaping zombies via _pid_is_alive) for up to
  # phase1_ticks, then SIGKILL a stubborn daemon before moving on.
  # Snapshot the daemon's browser descendants NOW, while parentage is
  # intact: a SIGKILLed daemon cannot reap its setsid Chrome, which then
  # reparents to init where no ppid walk can attribute it any more (the
  # Phase 2 live sweep below is the backstop for an already-dead daemon).
  _main_clean_exit=0
  phase1_elapsed_ticks=0
  if [ -n "${MAIN_PID:-}" ]; then
    if _pid_is_alive "${MAIN_PID}"; then
      _ghostdesk_snapshot_chrome_descendants || true
      kill -TERM "${MAIN_PID}" 2>/dev/null || true
      tick=0
      while [ "${tick}" -lt "${phase1_ticks}" ]; do
        if ! _pid_is_alive "${MAIN_PID}"; then
          if _ghostdesk_main_exited_cleanly; then
            _main_clean_exit=1
          fi
          break
        fi
        sleep 0.05
        tick=$(( tick + 1 ))
      done
      phase1_elapsed_ticks="${tick}"
      if _pid_is_alive "${MAIN_PID}"; then
        kill -KILL "${MAIN_PID}" 2>/dev/null || true
        _main_clean_exit=0
      fi
    else
      if _ghostdesk_main_exited_cleanly; then
        _main_clean_exit=1
      fi
    fi
  fi
  # Phase 2 head — orphaned-browser sweep: skip the full /proc chrome-orphans
  # walk when MAIN_PID exited cleanly (0) and no snapshotted browser
  # descendants remain alive (daemon.shutdown() already stopped Chrome).
  # Always run it if MAIN_PID was SIGKILLed or exited non-zero.
  if [ "${_main_clean_exit}" -eq 1 ] && [ "${#_GHOSTDESK_CHROME_ORPHAN_PIDS[@]}" -gt 0 ]; then
    _surviving_orphans=()
    for _opid in "${_GHOSTDESK_CHROME_ORPHAN_PIDS[@]}"; do
      if [ -n "${_opid}" ] && _pid_is_alive "${_opid}"; then
        _surviving_orphans+=("${_opid}")
      fi
    done
    if [ "${#_surviving_orphans[@]}" -gt 0 ]; then
      _GHOSTDESK_CHROME_ORPHAN_PIDS=("${_surviving_orphans[@]}")
    else
      _GHOSTDESK_CHROME_ORPHAN_PIDS=()
    fi
  fi
  if [ "${_main_clean_exit}" -eq 0 ] || [ "${#_GHOSTDESK_CHROME_ORPHAN_PIDS[@]}" -gt 0 ]; then
    _ghostdesk_collect_live_chrome_orphans || true
  fi
  phase2_ticks=$(( grace_ticks - phase1_elapsed_ticks ))
  if [ "${phase2_ticks}" -lt 0 ]; then
    phase2_ticks=0
  fi
  orphan_elapsed_ticks=0
  if [ "${#_GHOSTDESK_CHROME_ORPHAN_PIDS[@]}" -gt 0 ]; then
    for _opid in "${_GHOSTDESK_CHROME_ORPHAN_PIDS[@]}"; do
      if [ -n "${_opid}" ] && _pid_is_alive "${_opid}" && _ghostdesk_is_browser_main "${_opid}"; then
        kill -TERM "${_opid}" 2>/dev/null || true
      fi
    done
    tick=0
    while [ "${tick}" -lt "${phase2_ticks}" ]; do
      any_alive=0
      for _opid in "${_GHOSTDESK_CHROME_ORPHAN_PIDS[@]}"; do
        if [ -n "${_opid}" ] && _pid_is_alive "${_opid}"; then
          any_alive=1
        fi
      done
      if [ "${any_alive}" -eq 0 ]; then
        break
      fi
      sleep 0.05
      tick=$(( tick + 1 ))
    done
    orphan_elapsed_ticks="${tick}"
    for _opid in "${_GHOSTDESK_CHROME_ORPHAN_PIDS[@]}"; do
      if [ -n "${_opid}" ] && _pid_is_alive "${_opid}"; then
        kill -KILL "${_opid}" 2>/dev/null || true
      fi
    done
  fi
  # Phase 2 — session processes (sway, dbus-daemon, at-spi, pipewire stack,
  # wlr-inputd): only now, with the daemon (and therefore Chrome) already
  # gone, is it safe to tear down the compositor/bus. These hold no browser
  # profile state, so they TERM/poll within the ticks phase 1 left over
  # (at least the reserve), then SIGKILL; _pid_is_alive reaps zombies on
  # every poll tick so compliant exits end the wait immediately.
  for (( idx=${#CHILD_PIDS[@]}-1 ; idx>=0 ; idx-- )); do
    pid="${CHILD_PIDS[idx]}"
    if [ "${pid}" = "${MAIN_PID:-}" ]; then
      continue
    fi
    if [ -n "${pid}" ] && _pid_is_alive "${pid}"; then
      kill -TERM "${pid}" 2>/dev/null || true
    fi
  done
  # Session poll gets whatever the orphan sweep did not burn of the
  # ticks Phase 1 left over (still at least 0; the SIGKILL loop below
  # runs regardless, and session processes hold no profile state).
  phase2_ticks=$(( phase2_ticks - orphan_elapsed_ticks ))
  if [ "${phase2_ticks}" -lt 0 ]; then
    phase2_ticks=0
  fi
  tick=0
  while [ "${tick}" -lt "${phase2_ticks}" ]; do
    any_alive=0
    for pid in "${CHILD_PIDS[@]}"; do
      if [ "${pid}" = "${MAIN_PID:-}" ]; then
        continue
      fi
      # No early break: every child is reaped (if zombie) on each tick.
      if [ -n "${pid}" ] && _pid_is_alive "${pid}"; then
        any_alive=1
      fi
    done
    if [ "${any_alive}" -eq 0 ]; then
      break
    fi
    sleep 0.05
    tick=$(( tick + 1 ))
  done
  for (( idx=${#CHILD_PIDS[@]}-1 ; idx>=0 ; idx-- )); do
    pid="${CHILD_PIDS[idx]}"
    if [ "${pid}" = "${MAIN_PID:-}" ]; then
      continue
    fi
    if [ -n "${pid}" ] && _pid_is_alive "${pid}"; then
      kill -KILL "${pid}" 2>/dev/null || true
    fi
  done
  wait 2>/dev/null || true
}
# Signal trap: run cleanup, then exit 128+signum (143 for SIGTERM, 130 for
# SIGINT) instead of merely returning from the trap. Returning would let a
# signal received during startup (the steps below, before the tail `wait`)
# resume the script and launch MORE services on top of the tree cleanup
# just tore down; exiting here aborts startup in place. During runtime the
# tail `wait "${MAIN_PID}"` is interrupted by the signal, this handler runs
# cleanup once (guarded; cleanup itself removes the traps first, so a
# second signal cannot re-enter) and exits with the same 128+signum code
# the interrupted `wait` would have reported — the tail cleanup/exit below
# simply never runs on the signal path.
_ghostdesk_signal_exit() {
  local _signum="$1"
  cleanup
  exit $((128 + _signum))
}
trap '_ghostdesk_signal_exit 15' SIGTERM
trap '_ghostdesk_signal_exit 2' SIGINT

# 3. Start D-Bus session bus
DBUS_SOCK="${XDG_RUNTIME_DIR}/bus"
rm -f "${DBUS_SOCK}"
dbus-daemon --session --address="unix:path=${DBUS_SOCK}" --nofork --nopidfile &
CHILD_PIDS+=("$!")
for _ in $(seq 1 100); do
  [ -S "${DBUS_SOCK}" ] && break
  sleep 0.05
done
if [ ! -S "${DBUS_SOCK}" ]; then
  echo "[ghostdesk-entrypoint] ERROR: D-Bus session socket failed to start at ${DBUS_SOCK}" >&2
  cleanup
  exit 1
fi
export DBUS_SESSION_BUS_ADDRESS="unix:path=${DBUS_SOCK}"

# 4. Start AT-SPI2 accessibility bus launcher
ATSPI_BIN=""
for cand in \
  "$(command -v at-spi-bus-launcher 2>/dev/null || true)" \
  /usr/libexec/at-spi-bus-launcher \
  /usr/lib/at-spi2-core/at-spi-bus-launcher \
  /usr/lib/x86_64-linux-gnu/at-spi2-core/at-spi-bus-launcher \
  /usr/lib/aarch64-linux-gnu/at-spi2-core/at-spi-bus-launcher; do
  if [ -n "${cand}" ] && [ -x "${cand}" ]; then
    ATSPI_BIN="${cand}"
    break
  fi
done
if [ -n "${ATSPI_BIN}" ]; then
  "${ATSPI_BIN}" --launch-immediately &
  CHILD_PIDS+=("$!")
else
  echo "[ghostdesk-entrypoint] WARNING: at-spi-bus-launcher not found" >&2
fi

# 5. Start PipeWire / WirePlumber / PipeWire-Pulse and create null audio sink (best-effort)
if command -v pipewire >/dev/null 2>&1; then
  pipewire >> "${GHOSTDESK_LOG_DIR}/pipewire.log" 2>&1 &
  _pw_pid="$!"
  CHILD_PIDS+=("${_pw_pid}")
  for _ in $(seq 1 20); do
    [ -S "${XDG_RUNTIME_DIR}/pipewire-0" ] && break
    kill -0 "${_pw_pid}" 2>/dev/null || break
    sleep 0.05
  done
  if command -v wireplumber >/dev/null 2>&1; then
    wireplumber >> "${GHOSTDESK_LOG_DIR}/wireplumber.log" 2>&1 &
    CHILD_PIDS+=("$!")
  fi
  if command -v pipewire-pulse >/dev/null 2>&1; then
    pipewire-pulse >> "${GHOSTDESK_LOG_DIR}/pipewire-pulse.log" 2>&1 &
    _pwp_pid="$!"
    CHILD_PIDS+=("${_pwp_pid}")
    if command -v pactl >/dev/null 2>&1; then
      for _ in $(seq 1 20); do
        [ -S "${XDG_RUNTIME_DIR}/pulse/native" ] && break
        kill -0 "${_pwp_pid}" 2>/dev/null || break
        sleep 0.05
      done
      pactl load-module module-null-sink \
        sink_name=ghostdesk_null \
        sink_properties=device.description=GhostDesk_Null_Audio >> "${GHOSTDESK_LOG_DIR}/pipewire-pulse.log" 2>&1 || true
      pactl set-default-sink ghostdesk_null >> "${GHOSTDESK_LOG_DIR}/pipewire-pulse.log" 2>&1 || true
    fi
  fi
fi

# 6. Render sway.conf and start headless Sway compositor
export GHOSTDESK_RESOLUTION="${GHOSTDESK_RESOLUTION:-1920x1080}"
# Validate strictly BEFORE the value reaches sed (or the fallback
# heredoc below): the sed replacement is unescaped, so characters such
# as `&`, `/` (the delimiter) or a newline would corrupt/inject the
# rendered sway.conf. After this check the value can only contain
# digits, `x`, `@` and `.`, none of which is special to sed's
# replacement side or to sway's `resolution` directive, so the sed
# substitution below is safe without further escaping. Unset/empty
# keeps the existing default above (:-) and never reaches the check
# as empty.
if ! [[ "${GHOSTDESK_RESOLUTION}" =~ ^[0-9]+x[0-9]+(@[0-9.]+)?$ ]]; then
  echo "[ghostdesk-entrypoint] FATAL: invalid GHOSTDESK_RESOLUTION '${GHOSTDESK_RESOLUTION}';" \
    "expected ^[0-9]+x[0-9]+(@[0-9.]+)?$ (e.g. 1920x1080 or 1920x1080@60)" >&2
  # D-Bus / AT-SPI2 / PipeWire are already running by this point (the
  # validation deliberately stays at its established site, just before
  # the sway.conf render that consumes the value): route through the
  # guarded cleanup() so those services are TERM'd/reaped instead of
  # being left running against a dead entrypoint. The _CLEANUP_DONE
  # guard keeps this single-execution even if a signal races the exit.
  cleanup
  exit 1
fi
SWAY_TMPL="${GHOSTDESK_SWAY_TMPL:-}"
if [ -z "${SWAY_TMPL}" ]; then
  for cand in /etc/ghostdesk/sway.conf.tmpl "${SCRIPT_DIR}/sway.conf.tmpl"; do
    if [ -f "${cand}" ]; then
      SWAY_TMPL="${cand}"
      break
    fi
  done
fi

SWAY_CONF="${XDG_RUNTIME_DIR}/sway.conf"
if [ -n "${SWAY_TMPL}" ] && [ -f "${SWAY_TMPL}" ]; then
  sed "s|\${GHOSTDESK_RESOLUTION}|${GHOSTDESK_RESOLUTION}|g" "${SWAY_TMPL}" > "${SWAY_CONF}"
else
  cat > "${SWAY_CONF}" <<EOF
focus_follows_mouse no
mouse_warping none
xwayland enable
default_border normal 2
output * bg #1e1e2e solid_color
output HEADLESS-1 resolution ${GHOSTDESK_RESOLUTION} position 0,0 scale 1
EOF
fi

rm -f "${XDG_RUNTIME_DIR}"/wayland-* "${XDG_RUNTIME_DIR}"/sway-ipc.*.sock 2>/dev/null || true

# sway 通过扫描 /proc/modules 判断专有 NVIDIA 驱动并直接退出。容器与宿主共享内核，
# 只要宿主加载了 nvidia 模块就会误判，即使实际渲染设备是 Intel (i915) / Mesa。
# 非 nvidia（主渲染）模式下显式传入官方逃生参数 --unsupported-gpu，保留误判告警但不阻断启动。
# Dual-GPU（GPU_MODE=intel/hybrid + NVIDIA CDI）下 /dev/nvidiactl 也可能存在而模块
# 表尚未出现在 /proc/modules 里，所以两处都检查。
SWAY_EXTRA_ARGS=()
if [ "${GPU_MODE}" != "nvidia" ] \
  && { grep -qE '^nvidia ' /proc/modules 2>/dev/null || [ -e /dev/nvidiactl ]; }; then
  echo "[ghostdesk-entrypoint] host proprietary nvidia module/device detected but GPU_MODE=${GPU_MODE};" \
    "passing --unsupported-gpu to sway (requested_renderer=${WLR_RENDERER}, requested_drm_device=${WLR_RENDER_DRM_DEVICE:-none})" >&2
  SWAY_EXTRA_ARGS+=("--unsupported-gpu")
fi

sway -c "${SWAY_CONF}" "${SWAY_EXTRA_ARGS[@]}" &
SWAY_PID="$!"
CHILD_PIDS+=("${SWAY_PID}")

WAYLAND_SOCK_PATH=""
SWAY_SOCK_PATH=""
for _ in $(seq 1 300); do
  for s in "${XDG_RUNTIME_DIR}"/wayland-*; do
    case "${s}" in
      *.lock) continue ;;
    esac
    if [ -S "${s}" ]; then
      WAYLAND_SOCK_PATH="${s}"
      break
    fi
  done
  for s in "${XDG_RUNTIME_DIR}"/sway-ipc.*.sock; do
    if [ -S "${s}" ]; then
      SWAY_SOCK_PATH="${s}"
      break
    fi
  done
  if [ -n "${WAYLAND_SOCK_PATH}" ] && [ -n "${SWAY_SOCK_PATH}" ]; then
    break
  fi
  kill -0 "${SWAY_PID}" 2>/dev/null || break
  sleep 0.05
done

if [ -z "${WAYLAND_SOCK_PATH}" ] || [ -z "${SWAY_SOCK_PATH}" ]; then
  echo "[ghostdesk-entrypoint] ERROR: Sway failed to expose WAYLAND_DISPLAY / SWAYSOCK in ${XDG_RUNTIME_DIR}" >&2
  cleanup
  exit 1
fi

export WAYLAND_DISPLAY="$(basename "${WAYLAND_SOCK_PATH}")"
export SWAYSOCK="${SWAY_SOCK_PATH}"

if [ -x "${_GPU_PROBE_PY}" ] && [ "${GHOSTDESK_SKIP_GPU_PROBE:-0}" != "1" ]; then
  if ! _verify_json="$("${_GPU_PROBE_PY}" -m ghostdesk.sandbox.gpu_probe \
    --stage verify \
    --gpu-mode "${GPU_MODE}" \
    --drm-device "${WLR_RENDER_DRM_DEVICE:-}" \
    --sway-pid "${SWAY_PID}" \
    --status-file "${XDG_RUNTIME_DIR}/gpu-status.json" 2>&1)"; then
    echo "[ghostdesk-entrypoint] FATAL: Hardware GPU verification failed after Sway startup (refusing software fallback): ${_verify_json}" >&2
    cleanup
    exit 1
  fi
  echo "[ghostdesk-entrypoint] GPU runtime verified: ${_verify_json}" >&2
fi
if [ -z "${DISPLAY:-}" ]; then
  _x_sock=""
  for _ in $(seq 1 10); do
    if [ -S /tmp/.X11-unix/X0 ]; then
      _x_sock="/tmp/.X11-unix/X0"
      break
    fi
    for _xs in /tmp/.X11-unix/X*; do
      if [ -S "${_xs}" ]; then
        _x_sock="${_xs}"
        break
      fi
    done
    [ -n "${_x_sock}" ] && break
    kill -0 "${SWAY_PID}" 2>/dev/null || break
    sleep 0.05
  done
  if [ -n "${_x_sock}" ]; then
    _x_num="${_x_sock##*/X}"
    case "${_x_num}" in
      '' | *[!0-9]*) ;;
      *) export DISPLAY=":${_x_num}" ;;
    esac
  fi
fi

# 7. Start wlr-inputd virtual pointer & keyboard daemon
export GHOSTDESK_INPUTD_SOCK="${XDG_RUNTIME_DIR}/wlr-inputd.sock"
rm -f "${GHOSTDESK_INPUTD_SOCK}"
wlr-inputd --socket "${GHOSTDESK_INPUTD_SOCK}" &
INPUTD_PID="$!"
CHILD_PIDS+=("${INPUTD_PID}")

for _ in $(seq 1 100); do
  [ -S "${GHOSTDESK_INPUTD_SOCK}" ] && break
  kill -0 "${INPUTD_PID}" 2>/dev/null || break
  sleep 0.05
done
if [ ! -S "${GHOSTDESK_INPUTD_SOCK}" ]; then
  echo "[ghostdesk-entrypoint] ERROR: wlr-inputd failed to bind ${GHOSTDESK_INPUTD_SOCK}" >&2
  cleanup
  exit 1
fi

# 8. Start ghostdesk-daemon (wayvnc is NOT started by default; daemon manages wayvnc on demand)
# (Chrome RestoreOnStartup is handled at the top of this script —
# see _ghostdesk_manage_restore_on_startup_policy: as root before the
# `exec su desktop` drop in a rootful start, or as `desktop` right at
# entry in a keep-id / non-root start. On the main path the host has
# already rendered the final policy.json into the read-only mounted
# chrome-policies dir, so there is deliberately nothing to write
# here, after the desktop runtime is already up.)
export GHOSTDESK_DAEMON_HOST="${GHOSTDESK_DAEMON_HOST:-127.0.0.1}"
export GHOSTDESK_DAEMON_PORT="${GHOSTDESK_DAEMON_PORT:-44780}"

if [ "$#" -gt 0 ]; then
  "$@" &
  MAIN_PID="$!"
else
  ghostdesk-daemon --host "${GHOSTDESK_DAEMON_HOST}" --port "${GHOSTDESK_DAEMON_PORT}" &
  MAIN_PID="$!"
fi
CHILD_PIDS+=("${MAIN_PID}")

echo "[ghostdesk-entrypoint] Desktop runtime ready (GPU_MODE=${GPU_MODE}, WAYLAND_DISPLAY=${WAYLAND_DISPLAY}, daemon=${GHOSTDESK_DAEMON_HOST}:${GHOSTDESK_DAEMON_PORT})" >&2

# 9. Wait on main daemon process; clean service tree shutdown on daemon
# exit (SIGTERM/SIGINT exit via the trap handler above, code 128+signum)
set +e
wait "${MAIN_PID}"
EXIT_CODE=$?
set -e

cleanup
exit "${EXIT_CODE}"
