"""Hardware GPU verification & runtime status probe for GhostDesk sandbox."""

from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Any

SOFTWARE_RENDERER_TOKENS = (
    "llvmpipe",
    "softpipe",
    "swrast",
    "swiftshader",
    "pixman",
    "microsoft basic render",
)

_EGL_PLATFORM_GBM_KHR = 0x31D7
_EGL_PLATFORM_WAYLAND_KHR = 0x31D8
_EGL_OPENGL_ES_API = 0x30A0
_EGL_RENDERABLE_TYPE = 0x3040
_EGL_OPENGL_ES2_BIT = 0x0004
_EGL_CONTEXT_CLIENT_VERSION = 0x3098
_EGL_NONE = 0x3038
_EGL_VENDOR = 0x3053

_GL_VENDOR = 0x1F00
_GL_RENDERER = 0x1F01
_GL_VERSION = 0x1F02


def is_software_renderer(renderer: str | None, vendor: str | None = "") -> bool:
    """Return True if the GL/EGL renderer or vendor string identifies a CPU software renderer."""
    combined = f"{renderer or ''} {vendor or ''}".strip().lower()
    if not combined:
        return False
    return any(tok in combined for tok in SOFTWARE_RENDERER_TOKENS)


def default_gpu_status_path() -> Path:
    xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip() or "/tmp"
    return Path(xdg) / "gpu-status.json"


def write_gpu_status(status: dict[str, Any], path: Path | str | None = None) -> Path:
    target = Path(path) if path else default_gpu_status_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp-{os.getpid()}")
    tmp.write_text(json.dumps(status, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, target)
    return target


def read_gpu_status(path: Path | str | None = None) -> dict[str, Any] | None:
    target = Path(path) if path else default_gpu_status_path()
    if not target.is_file():
        return None
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _read_fdinfo_drm(pid: int | str, fd: int | str) -> tuple[str, str]:
    driver = ""
    pdev = ""
    try:
        text = Path(f"/proc/{pid}/fdinfo/{fd}").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return driver, pdev
    for line in text.splitlines():
        if line.startswith("drm-driver:"):
            driver = line.split(":", 1)[1].strip()
        elif line.startswith("drm-pdev:"):
            pdev = line.split(":", 1)[1].strip()
    return driver, pdev


def read_drm_driver(drm_device: str) -> str:
    """Read kernel DRM driver name from sysfs uevent for `/dev/dri/<node>`."""
    name = Path(drm_device).name
    if not name:
        return ""
    uevent = Path(f"/sys/class/drm/{name}/device/uevent")
    try:
        if uevent.is_file():
            for line in uevent.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("DRIVER="):
                    return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


def _decode_cstr(raw: bytes | None) -> str:
    if not raw:
        return ""
    return raw.decode("utf-8", errors="replace").strip()


def _query_egl_display(platform: int, native_display: int | ctypes.c_void_p) -> dict[str, Any]:
    egl = ctypes.CDLL("libEGL.so.1")
    gl = ctypes.CDLL("libGLESv2.so.2")

    egl.eglGetPlatformDisplay.restype = ctypes.c_void_p
    egl.eglGetPlatformDisplay.argtypes = [ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
    egl.eglInitialize.restype = ctypes.c_uint
    egl.eglInitialize.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    egl.eglTerminate.restype = ctypes.c_uint
    egl.eglTerminate.argtypes = [ctypes.c_void_p]
    egl.eglBindAPI.restype = ctypes.c_uint
    egl.eglBindAPI.argtypes = [ctypes.c_uint]
    egl.eglChooseConfig.restype = ctypes.c_uint
    egl.eglChooseConfig.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
    ]
    egl.eglCreateContext.restype = ctypes.c_void_p
    egl.eglCreateContext.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    egl.eglDestroyContext.restype = ctypes.c_uint
    egl.eglDestroyContext.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    egl.eglMakeCurrent.restype = ctypes.c_uint
    egl.eglMakeCurrent.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    egl.eglQueryString.restype = ctypes.c_char_p
    egl.eglQueryString.argtypes = [ctypes.c_void_p, ctypes.c_int]
    egl.eglGetError.restype = ctypes.c_int
    gl.glGetString.restype = ctypes.c_char_p
    gl.glGetString.argtypes = [ctypes.c_uint]

    dpy = egl.eglGetPlatformDisplay(platform, ctypes.c_void_p(native_display), None)
    if not dpy:
        return {"ok": False, "error": f"eglGetPlatformDisplay failed (eglError=0x{egl.eglGetError():x})"}

    maj, minv = ctypes.c_int(), ctypes.c_int()
    if not egl.eglInitialize(dpy, ctypes.byref(maj), ctypes.byref(minv)):
        return {"ok": False, "error": f"eglInitialize failed (eglError=0x{egl.eglGetError():x})"}

    ctx = None
    try:
        if not egl.eglBindAPI(_EGL_OPENGL_ES_API):
            return {"ok": False, "error": f"eglBindAPI failed (eglError=0x{egl.eglGetError():x})"}
        cfg = ctypes.c_void_p()
        ncfg = ctypes.c_int()
        cfg_attrs = (ctypes.c_int * 3)(_EGL_RENDERABLE_TYPE, _EGL_OPENGL_ES2_BIT, _EGL_NONE)
        if not egl.eglChooseConfig(dpy, cfg_attrs, ctypes.byref(cfg), 1, ctypes.byref(ncfg)) or ncfg.value < 1:
            return {"ok": False, "error": f"eglChooseConfig failed (eglError=0x{egl.eglGetError():x})"}
        ctx_attrs = (ctypes.c_int * 3)(_EGL_CONTEXT_CLIENT_VERSION, 2, _EGL_NONE)
        ctx = egl.eglCreateContext(dpy, cfg, None, ctx_attrs)
        if not ctx:
            return {"ok": False, "error": f"eglCreateContext failed (eglError=0x{egl.eglGetError():x})"}
        if not egl.eglMakeCurrent(dpy, None, None, ctx):
            return {"ok": False, "error": f"eglMakeCurrent failed (eglError=0x{egl.eglGetError():x})"}

        egl_vendor = _decode_cstr(egl.eglQueryString(dpy, _EGL_VENDOR))
        gl_vendor = _decode_cstr(gl.glGetString(_GL_VENDOR))
        gl_renderer = _decode_cstr(gl.glGetString(_GL_RENDERER))
        gl_version = _decode_cstr(gl.glGetString(_GL_VERSION))
        soft = is_software_renderer(gl_renderer, gl_vendor)
        return {
            "ok": bool(gl_renderer),
            "egl_vendor": egl_vendor,
            "gl_vendor": gl_vendor,
            "gl_renderer": gl_renderer,
            "gl_version": gl_version,
            "software_renderer": soft,
            "hardware_gpu": bool(gl_renderer) and not soft,
            "error": "" if gl_renderer else "GL_RENDERER is empty",
        }
    finally:
        if ctx:
            egl.eglMakeCurrent(dpy, None, None, None)
            egl.eglDestroyContext(dpy, ctx)
        egl.eglTerminate(dpy)


def probe_gbm_egl(drm_device: str) -> dict[str, Any]:
    """Open `drm_device`, bind GBM + EGL/GLES2, and verify hardware GPU rendering."""
    out: dict[str, Any] = {
        "ok": False,
        "drm_device": drm_device,
        "drm_driver": read_drm_driver(drm_device),
        "drm_pdev": "",
        "egl_vendor": "",
        "gl_vendor": "",
        "gl_renderer": "",
        "gl_version": "",
        "hardware_gpu": False,
        "software_renderer": False,
        "error": "",
    }
    if not drm_device or not os.path.exists(drm_device):
        out["error"] = f"DRM device {drm_device!r} does not exist"
        return out

    fd = -1
    gdev = None
    try:
        gbm = ctypes.CDLL("libgbm.so.1")
        gbm.gbm_create_device.restype = ctypes.c_void_p
        gbm.gbm_create_device.argtypes = [ctypes.c_int]
        gbm.gbm_device_destroy.restype = None
        gbm.gbm_device_destroy.argtypes = [ctypes.c_void_p]

        fd = os.open(drm_device, os.O_RDWR | os.O_CLOEXEC)
        drv, pdev = _read_fdinfo_drm("self", fd)
        if drv:
            out["drm_driver"] = drv
        if pdev:
            out["drm_pdev"] = pdev

        gdev = gbm.gbm_create_device(fd)
        if not gdev:
            out["error"] = f"gbm_create_device failed for {drm_device}"
            return out

        res = _query_egl_display(_EGL_PLATFORM_GBM_KHR, gdev)
        out.update(res)
        return out
    except OSError as exc:
        out["error"] = f"open/probe {drm_device} failed: {exc}"
        return out
    except Exception as exc:
        out["error"] = f"GBM/EGL probe exception: {type(exc).__name__}: {exc}"
        return out
    finally:
        if gdev:
            try:
                ctypes.CDLL("libgbm.so.1").gbm_device_destroy(ctypes.c_void_p(gdev))
            except Exception:
                pass
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def probe_wayland_egl(wayland_display: str | None = None) -> dict[str, Any]:
    """Connect to the active Wayland compositor and verify EGL/GLES2 renderer."""
    out: dict[str, Any] = {
        "ok": False,
        "wayland_display": wayland_display or os.environ.get("WAYLAND_DISPLAY", ""),
        "egl_vendor": "",
        "gl_vendor": "",
        "gl_renderer": "",
        "gl_version": "",
        "hardware_gpu": False,
        "software_renderer": False,
        "error": "",
    }
    wdpy = None
    try:
        wl = ctypes.CDLL("libwayland-client.so.0")
        wl.wl_display_connect.restype = ctypes.c_void_p
        wl.wl_display_connect.argtypes = [ctypes.c_char_p]
        wl.wl_display_disconnect.restype = None
        wl.wl_display_disconnect.argtypes = [ctypes.c_void_p]

        disp_arg = wayland_display.encode("utf-8") if wayland_display else None
        wdpy = wl.wl_display_connect(disp_arg)
        if not wdpy:
            out["error"] = f"wl_display_connect failed (WAYLAND_DISPLAY={out['wayland_display']!r})"
            return out

        res = _query_egl_display(_EGL_PLATFORM_WAYLAND_KHR, wdpy)
        out.update(res)
        return out
    except Exception as exc:
        out["error"] = f"Wayland EGL probe exception: {type(exc).__name__}: {exc}"
        return out
    finally:
        if wdpy:
            try:
                ctypes.CDLL("libwayland-client.so.0").wl_display_disconnect(ctypes.c_void_p(wdpy))
            except Exception:
                pass


def inspect_process_dri_fds(pid: int, expected_device: str = "") -> dict[str, Any]:
    """Inspect `/proc/<pid>/fd` and `fdinfo` for open `/dev/dri/*` render/card descriptors."""
    fd_dir = Path(f"/proc/{int(pid)}/fd")
    dri_devices: list[str] = []
    drm_drivers: list[str] = []
    drm_pdevs: list[str] = []
    expected_real = os.path.realpath(expected_device) if expected_device else ""

    if not fd_dir.is_dir():
        return {
            "pid": int(pid),
            "dri_fd_count": 0,
            "dri_devices": [],
            "drm_drivers": [],
            "drm_pdevs": [],
            "matches_expected": False,
        }

    try:
        entries = list(fd_dir.iterdir())
    except OSError:
        entries = []

    for entry in entries:
        try:
            target = os.readlink(entry)
        except OSError:
            continue
        if not target.startswith("/dev/dri/"):
            continue
        if target not in dri_devices:
            dri_devices.append(target)
        drv, pdev = _read_fdinfo_drm(int(pid), entry.name)
        if drv and drv not in drm_drivers:
            drm_drivers.append(drv)
        if pdev and pdev not in drm_pdevs:
            drm_pdevs.append(pdev)

    dri_fd_count = 0
    for entry in entries:
        try:
            target = os.readlink(entry)
        except OSError:
            continue
        if target.startswith("/dev/dri/"):
            dri_fd_count += 1

    matches_expected = True
    if expected_real:
        matches_expected = any(os.path.realpath(d) == expected_real for d in dri_devices)

    return {
        "pid": int(pid),
        "dri_fd_count": dri_fd_count,
        "dri_devices": sorted(dri_devices),
        "drm_drivers": sorted(drm_drivers),
        "drm_pdevs": sorted(drm_pdevs),
        "matches_expected": bool(dri_fd_count > 0 and matches_expected),
    }


def find_nvidia_render_node() -> str:
    """Return the ``/dev/dri/renderD*`` node driven by the NVIDIA kernel module."""
    try:
        entries = sorted(Path("/sys/class/drm").glob("renderD*"))
    except OSError:
        entries = []
    for entry in entries:
        uevent = entry / "device" / "uevent"
        try:
            if not uevent.is_file():
                continue
            for line in uevent.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.strip().lower() == "driver=nvidia":
                    return f"/dev/dri/{entry.name}"
        except OSError:
            continue
    return ""


def _libcuda_available() -> bool:
    """True when the CUDA driver library is loadable (or listed by ldconfig)."""
    try:
        ctypes.CDLL("libcuda.so.1")
        return True
    except OSError:
        pass
    except Exception:
        pass
    try:
        res = subprocess.run(
            ["ldconfig", "-p"], capture_output=True, text=True, timeout=5
        )
        return "libcuda.so.1" in (res.stdout or "")
    except Exception:
        return False


def _nvidia_smi_gpu_name(binary: str) -> str:
    try:
        res = subprocess.run(
            [binary, "--query-gpu=name", "--format=csv,noheader"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except Exception:
        return ""
    if res.returncode != 0:
        return ""
    for line in (res.stdout or "").splitlines():
        name = line.strip()
        if name:
            return name
    return ""


def probe_nvidia_offload() -> dict[str, Any]:
    """Probe secondary NVIDIA availability for CUDA/compute/Vulkan/PRIME offload.

    This is purely informational: a missing NVIDIA runtime/driver must NOT
    fail the primary (Intel) verifier, so every step degrades gracefully.
    """
    out: dict[str, Any] = {
        "available": False,
        "nvidiactl": Path("/dev/nvidiactl").exists(),
        "nvidia_smi": False,
        "libcuda": False,
        "render_node": "",
        "gpu_name": "",
    }
    try:
        nvidia_smi_bin = shutil.which("nvidia-smi") or ""
        out["nvidia_smi"] = bool(nvidia_smi_bin)
        out["libcuda"] = _libcuda_available()
        out["render_node"] = find_nvidia_render_node()
        if nvidia_smi_bin:
            out["gpu_name"] = _nvidia_smi_gpu_name(nvidia_smi_bin)
        out["available"] = bool(
            out["nvidiactl"]
            or out["nvidia_smi"]
            or out["libcuda"]
            or out["render_node"]
        )
    except Exception as exc:  # never break the primary GPU verification
        out["error"] = f"{type(exc).__name__}: {exc}"
    return out


def run_preflight(gpu_mode: str, drm_device: str) -> tuple[bool, dict[str, Any]]:
    mode = (gpu_mode or "intel").strip().lower()
    if mode == "cpu":
        return True, {
            "stage": "preflight",
            "gpu_mode": "cpu",
            "hardware_gpu": False,
            "software_renderer": True,
            "gl_renderer": "pixman",
            "verified": True,
            "software_fallback": False,
        }
    if mode == "wsl2":
        dxg = Path("/dev/dxg")
        ok = dxg.exists() and os.access(dxg, os.R_OK | os.W_OK)
        return ok, {
            "stage": "preflight",
            "gpu_mode": "wsl2",
            "drm_device": "/dev/dxg",
            "hardware_gpu": ok,
            "verified": ok,
            "error": "" if ok else "/dev/dxg missing or not accessible",
        }
    probe = probe_gbm_egl(drm_device)
    ok = bool(probe.get("ok") and probe.get("hardware_gpu") and not probe.get("software_renderer"))
    return ok, {
        "stage": "preflight",
        "gpu_mode": mode,
        **probe,
        "verified": ok,
    }


def run_verify(
    gpu_mode: str,
    drm_device: str,
    sway_pid: int | None,
    status_file: Path | str | None = None,
) -> tuple[bool, dict[str, Any]]:
    mode = (gpu_mode or "intel").strip().lower()
    ts = round(time.time(), 3)
    if mode == "cpu":
        status = {
            "stage": "verify",
            "timestamp": ts,
            "gpu_mode": "cpu",
            "drm_device": "",
            "drm_driver": "",
            "gl_vendor": "",
            "gl_renderer": "pixman",
            "gl_version": "",
            "hardware_gpu": False,
            "software_renderer": True,
            "software_fallback": False,
            "nvidia_offload": probe_nvidia_offload(),
            "sway_pid": sway_pid,
            "sway_dri_fds": 0,
            "sway_dri_devices": [],
            "verified": True,
            "error": "",
        }
        if status_file is not None:
            write_gpu_status(status, status_file)
        return True, status

    wl_probe = probe_wayland_egl()
    sway_dri = (
        inspect_process_dri_fds(
            sway_pid,
            expected_device=drm_device if mode in ("intel", "nvidia", "hybrid") else "",
        )
        if sway_pid
        else {
            "pid": None,
            "dri_fd_count": 0,
            "dri_devices": [],
            "drm_drivers": [],
            "drm_pdevs": [],
            "matches_expected": False,
        }
    )

    errors: list[str] = []
    if not wl_probe.get("ok"):
        errors.append(str(wl_probe.get("error") or "Wayland EGL probe failed"))
    elif wl_probe.get("software_renderer") or not wl_probe.get("hardware_gpu"):
        errors.append(
            f"Software renderer detected ({wl_probe.get('gl_renderer')!r}) in GPU_MODE={mode}"
        )

    if mode in ("intel", "nvidia", "hybrid") and sway_pid:
        if sway_dri["dri_fd_count"] <= 0:
            errors.append(f"sway pid={sway_pid} holds 0 /dev/dri file descriptors")
        elif drm_device and not sway_dri["matches_expected"]:
            errors.append(
                f"sway pid={sway_pid} dri devices {sway_dri['dri_devices']} do not match {drm_device!r}"
            )

    verified = len(errors) == 0
    drm_driver = (
        (sway_dri["drm_drivers"][0] if sway_dri["drm_drivers"] else "")
        or read_drm_driver(drm_device)
    )
    status = {
        "stage": "verify",
        "timestamp": ts,
        "gpu_mode": mode,
        "drm_device": drm_device,
        "drm_driver": drm_driver,
        "egl_vendor": wl_probe.get("egl_vendor", ""),
        "gl_vendor": wl_probe.get("gl_vendor", ""),
        "gl_renderer": wl_probe.get("gl_renderer", ""),
        "gl_version": wl_probe.get("gl_version", ""),
        "hardware_gpu": bool(wl_probe.get("hardware_gpu")) and verified,
        "software_renderer": bool(wl_probe.get("software_renderer")),
        "software_fallback": False,
        # Secondary GPU: INTEL remains the verified primary renderer; this
        # object only reports whether NVIDIA CDI/offload is usable.
        "nvidia_offload": probe_nvidia_offload(),
        "sway_pid": sway_pid,
        "sway_dri_fds": sway_dri["dri_fd_count"],
        "sway_dri_devices": sway_dri["dri_devices"],
        "sway_drm_drivers": sway_dri["drm_drivers"],
        "verified": verified,
        "error": "; ".join(errors),
    }
    if status_file is not None:
        write_gpu_status(status, status_file)
    return verified, status


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GhostDesk Hardware GPU Probe")
    parser.add_argument("--stage", choices=("preflight", "verify"), required=True)
    parser.add_argument("--gpu-mode", default=os.environ.get("GPU_MODE", "intel"))
    parser.add_argument("--drm-device", default=os.environ.get("WLR_RENDER_DRM_DEVICE", ""))
    parser.add_argument("--sway-pid", type=int, default=None)
    parser.add_argument("--status-file", default="")
    args = parser.parse_args(argv)

    if args.stage == "preflight":
        ok, payload = run_preflight(args.gpu_mode, args.drm_device)
    else:
        status_target = Path(args.status_file) if args.status_file else default_gpu_status_path()
        ok, payload = run_verify(
            args.gpu_mode,
            args.drm_device,
            args.sway_pid,
            status_file=status_target,
        )

    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
