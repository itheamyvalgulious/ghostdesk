#!/usr/bin/env bash
set -euo pipefail

# If started as root inside container and `desktop` user exists, initialize runtime dirs and drop privileges.
if [ "$(id -u)" -eq 0 ] && id -u desktop >/dev/null 2>&1; then
  mkdir -p "${XDG_RUNTIME_DIR:-/run/xdg}" /workspace/uploads /workspace/downloads /profiles/default
  chown -R desktop:desktop "${XDG_RUNTIME_DIR:-/run/xdg}" /workspace /profiles
  chmod 700 "${XDG_RUNTIME_DIR:-/run/xdg}"
  exec su -s /bin/bash desktop -c 'exec "$0" "$@"' "$0" "$@"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 1. Runtime directories, locale, timezone, and AT-SPI2 environment
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/xdg}"
mkdir -p "${XDG_RUNTIME_DIR}"
chmod 700 "${XDG_RUNTIME_DIR}"

WORKSPACE_DIR="${GHOSTDESK_WORKSPACE_DIR:-/workspace}"
PROFILE_DIR="${GHOSTDESK_PROFILE_DIR:-/profiles/default}"
if mkdir -p "${WORKSPACE_DIR}/uploads" "${WORKSPACE_DIR}/downloads" 2>/dev/null; then
  export GHOSTDESK_WORKSPACE_DIR="${WORKSPACE_DIR}"
else
  export GHOSTDESK_WORKSPACE_DIR="${XDG_RUNTIME_DIR}/workspace"
  mkdir -p "${GHOSTDESK_WORKSPACE_DIR}/uploads" "${GHOSTDESK_WORKSPACE_DIR}/downloads"
fi

if mkdir -p "${PROFILE_DIR}" 2>/dev/null; then
  export GHOSTDESK_PROFILE_DIR="${PROFILE_DIR}"
else
  export GHOSTDESK_PROFILE_DIR="${XDG_RUNTIME_DIR}/profiles/default"
  mkdir -p "${GHOSTDESK_PROFILE_DIR}"
fi

export LANG="${LANG:-zh_CN.UTF-8}"
export TZ="${TZ:-Asia/Shanghai}"
export GTK_MODULES="gail:atk-bridge"
export QT_ACCESSIBILITY=1
export QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1
export ACCESSIBILITY_ENABLED=1
export XDG_SESSION_TYPE=wayland
export XDG_CURRENT_DESKTOP=sway
export MOZ_ENABLE_WAYLAND=1

# 2. Configure GPU_MODE for headless wlroots / Mesa / EGL
export GPU_MODE="${GPU_MODE:-intel}"
export WLR_BACKENDS=headless
export WLR_LIBINPUT_NO_DEVICES=1

case "${GPU_MODE}" in
  intel)
    export WLR_RENDERER="${WLR_RENDERER:-gles2}"
    export WLR_RENDER_DRM_DEVICE="${WLR_RENDER_DRM_DEVICE:-/dev/dri/renderD128}"
    if [ ! -e "${WLR_RENDER_DRM_DEVICE}" ]; then
      echo "[ghostdesk-entrypoint] WARNING: ${WLR_RENDER_DRM_DEVICE} not present; falling back to pixman software renderer" >&2
      unset WLR_RENDER_DRM_DEVICE || true
      export WLR_RENDERER=pixman
      export LIBGL_ALWAYS_SOFTWARE=1
    fi
    ;;
  nvidia)
    export WLR_RENDERER="${WLR_RENDERER:-gles2}"
    export WLR_RENDER_DRM_DEVICE="${WLR_RENDER_DRM_DEVICE:-/dev/dri/renderD129}"
    if [ ! -e "${WLR_RENDER_DRM_DEVICE}" ]; then
      echo "[ghostdesk-entrypoint] WARNING: ${WLR_RENDER_DRM_DEVICE} not present; falling back to pixman software renderer" >&2
      unset WLR_RENDER_DRM_DEVICE || true
      export WLR_RENDERER=pixman
      export LIBGL_ALWAYS_SOFTWARE=1
    fi
    ;;
  wsl2)
    export LD_LIBRARY_PATH="/usr/lib/wsl/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
    export GALLIUM_DRIVER=d3d12
    export WLR_RENDERER="${WLR_RENDERER:-gles2}"
    unset WLR_RENDER_DRM_DEVICE || true
    ;;
  cpu)
    unset WLR_RENDER_DRM_DEVICE || true
    export WLR_RENDERER=pixman
    export LIBGL_ALWAYS_SOFTWARE=1
    ;;
  *)
    echo "[ghostdesk-entrypoint] ERROR: Unsupported GPU_MODE='${GPU_MODE}' (expected intel|nvidia|wsl2|cpu)" >&2
    exit 1
    ;;
esac

CHILD_PIDS=()
cleanup() {
  trap - SIGTERM SIGINT
  echo "[ghostdesk-entrypoint] Shutting down desktop runtime service tree..." >&2
  for (( idx=${#CHILD_PIDS[@]}-1 ; idx>=0 ; idx-- )); do
    pid="${CHILD_PIDS[idx]}"
    if [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null; then
      kill -TERM "${pid}" 2>/dev/null || true
    fi
  done
  sleep 0.5
  for (( idx=${#CHILD_PIDS[@]}-1 ; idx>=0 ; idx-- )); do
    pid="${CHILD_PIDS[idx]}"
    if [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null; then
      kill -KILL "${pid}" 2>/dev/null || true
    fi
  done
  wait 2>/dev/null || true
}
trap cleanup SIGTERM SIGINT

# 3. Start D-Bus session bus
DBUS_SOCK="${XDG_RUNTIME_DIR}/bus"
rm -f "${DBUS_SOCK}"
dbus-daemon --session --address="unix:path=${DBUS_SOCK}" --nofork --nopidfile &
CHILD_PIDS+=("$!")
for _ in $(seq 1 50); do
  [ -S "${DBUS_SOCK}" ] && break
  sleep 0.1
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
  pipewire >/dev/null 2>&1 &
  CHILD_PIDS+=("$!")
  sleep 0.2
  if command -v wireplumber >/dev/null 2>&1; then
    wireplumber >/dev/null 2>&1 &
    CHILD_PIDS+=("$!")
  fi
  if command -v pipewire-pulse >/dev/null 2>&1; then
    pipewire-pulse >/dev/null 2>&1 &
    CHILD_PIDS+=("$!")
    sleep 0.3
    if command -v pactl >/dev/null 2>&1; then
      pactl load-module module-null-sink \
        sink_name=ghostdesk_null \
        sink_properties=device.description=GhostDesk_Null_Audio >/dev/null 2>&1 || true
      pactl set-default-sink ghostdesk_null >/dev/null 2>&1 || true
    fi
  fi
fi

# 6. Render sway.conf and start headless Sway compositor
export GHOSTDESK_RESOLUTION="${GHOSTDESK_RESOLUTION:-1920x1080}"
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
# 非 nvidia 模式下显式传入官方逃生参数 --unsupported-gpu，保留误判告警但不阻断启动。
SWAY_EXTRA_ARGS=()
if [ "${GPU_MODE}" != "nvidia" ] && grep -qE '^nvidia ' /proc/modules 2>/dev/null; then
  echo "[ghostdesk-entrypoint] host proprietary nvidia module detected but GPU_MODE=${GPU_MODE};" \
    "passing --unsupported-gpu to sway (rendering on ${WLR_RENDER_DRM_DEVICE:-pixman})" >&2
  SWAY_EXTRA_ARGS+=("--unsupported-gpu")
fi

sway -c "${SWAY_CONF}" "${SWAY_EXTRA_ARGS[@]}" &
SWAY_PID="$!"
CHILD_PIDS+=("${SWAY_PID}")

WAYLAND_SOCK_PATH=""
SWAY_SOCK_PATH=""
for _ in $(seq 1 150); do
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
  sleep 0.1
done

if [ -z "${WAYLAND_SOCK_PATH}" ] || [ -z "${SWAY_SOCK_PATH}" ]; then
  echo "[ghostdesk-entrypoint] ERROR: Sway failed to expose WAYLAND_DISPLAY / SWAYSOCK in ${XDG_RUNTIME_DIR}" >&2
  cleanup
  exit 1
fi

export WAYLAND_DISPLAY="$(basename "${WAYLAND_SOCK_PATH}")"
export SWAYSOCK="${SWAY_SOCK_PATH}"
if [ -S /tmp/.X11-unix/X0 ]; then
  export DISPLAY="${DISPLAY:-:0}"
fi

# 7. Start wlr-inputd virtual pointer & keyboard daemon
export GHOSTDESK_INPUTD_SOCK="${XDG_RUNTIME_DIR}/wlr-inputd.sock"
rm -f "${GHOSTDESK_INPUTD_SOCK}"
wlr-inputd --socket "${GHOSTDESK_INPUTD_SOCK}" &
INPUTD_PID="$!"
CHILD_PIDS+=("${INPUTD_PID}")

for _ in $(seq 1 50); do
  [ -S "${GHOSTDESK_INPUTD_SOCK}" ] && break
  sleep 0.1
done
if [ ! -S "${GHOSTDESK_INPUTD_SOCK}" ]; then
  echo "[ghostdesk-entrypoint] ERROR: wlr-inputd failed to bind ${GHOSTDESK_INPUTD_SOCK}" >&2
  cleanup
  exit 1
fi

# 8. Start ghostdesk-daemon (wayvnc is NOT started by default; daemon manages wayvnc on demand)
export GHOSTDESK_DAEMON_HOST="${GHOSTDESK_DAEMON_HOST:-127.0.0.1}"
export GHOSTDESK_DAEMON_PORT="${GHOSTDESK_DAEMON_PORT:-44780}"

if [ "$#" -gt 0 ]; then
  "$@" &
  MAIN_PID="$!"
else
  if ghostdesk-daemon --help 2>&1 | grep -q -- '--port'; then
    ghostdesk-daemon --host "${GHOSTDESK_DAEMON_HOST}" --port "${GHOSTDESK_DAEMON_PORT}" &
  else
    ghostdesk-daemon &
  fi
  MAIN_PID="$!"
fi
CHILD_PIDS+=("${MAIN_PID}")

echo "[ghostdesk-entrypoint] Desktop runtime ready (GPU_MODE=${GPU_MODE}, WAYLAND_DISPLAY=${WAYLAND_DISPLAY}, daemon=${GHOSTDESK_DAEMON_HOST}:${GHOSTDESK_DAEMON_PORT})" >&2

# 9. Wait on main daemon process and perform clean service tree shutdown on exit/signal
set +e
wait "${MAIN_PID}"
EXIT_CODE=$?
set -e

cleanup
exit "${EXIT_CODE}"
