# `computer_auto` 完整实现计划

> 目标：构建一套基于容器的纯后台图形界面 Computer Use 工具，面向 AI 代理提供**真实浏览器（结构化优先 + 图形兜底）**、**通用桌面 GUI（`swaymsg` → AT-SPI2 → OCR → 视觉兜底）**、**防风控与输入真实化改造**、**远程 OAuth 2.1 Streamable HTTP MCP 网关**，以及内置于同一控制面的**轻量浏览器桌面前端（Web Desktop Console）**。

## 已拍板技术基线总表

| 维度 | 最终决策 | 说明与跨平台边界 |
|---|---|---|
| **目标工作区** | `/dat/projects/computer_auto` | 与 `/home/ithea/projects/computer_auto` 解析至同一 inode，当前为空白绿地仓库 |
| **容器与编排体系** | 主力复用 `/dat/projects/gemini-task-local-agent` 的 **Rootless Podman + Quadlet**；镜像与编排同时兼容 **Docker / Windows WSL2** | OCI `Containerfile` 100% 通用；Host 控制面通过薄抽象同时支持 Linux Quadlet 与 Docker/Podman Compose（含 WSL2 GPU overlay） |
| **默认 GPU 方案** | 默认 **Intel 核显 `/dev/dri/renderD128`**（Mesa 硬件渲染，零占 GTX 1650 4GB 显存） | 通过 `GPU_MODE` 配置项一键切换 `intel` / `nvidia`（`renderD129` + CDI）/ `wsl2`（`/dev/dxg` + Mesa D3D12）/ `cpu` |
| **对外 AI 协议** | **远程 OAuth 2.1 + Streamable HTTP MCP**（对齐 [MCP.md](file:///dat/projects/gemini-task-local-agent/docs/MCP.md)） | 提供 `/.well-known/oauth-protected-resource`、`/.well-known/oauth-authorization-server`、`/oauth/authorize`（PKCE）、`/oauth/token`（`authorization_code` / `client_credentials` / `refresh_token`）、`/mcp`、`/healthz`，支持 Cloudflare Tunnel / Tailscale Funnel；同网关下托管鉴权后的浏览器桌面前端（`/ui`、`/ws/vnc`、`/ws/events`），并保留本地 Stdio MCP 适配器 |
| **拟人输入守护进程** | **C 语言**原生实现 `wlr-inputd` | 基于 `libwayland-client` + `xkbcommon` + 仓库自带两份 wlroots 协议 XML，零工具链膨胀、构建秒级 |
| **浏览器桌面前端** | **前置到 M0 落地**，零前端构建工具链 | 纯静态 HTML/ES Module + `novnc` `core/rfb.js` + FastAPI 原生 `/ws/vnc` 转发（免 `websockify`），支持 AI/人类三态控制权仲裁 |

---

## 一、本机现状盘点与复用地基

### 1.1 权威复用源（严格避开旧副本）

> 警告：`/dat/projects/mediaposter/repos/` 下存在 `gemini-task-local-agent` 与 `Gemini-Task-Auto` 的历史快照副本，**严禁将其作为代码基线**，所有复用一律以上游权威路径为准。

| 权威源项目 | 可直接复用的成熟资产 | 已知缺口与改造点 |
|---|---|---|
| [gemini-task-local-agent](file:///dat/projects/gemini-task-local-agent/image/Containerfile) | 1. [Containerfile](file:///dat/projects/gemini-task-local-agent/image/Containerfile)：Ubuntu 24.04 + `sway` headless + `grim` + `wf-recorder` + `xwayland` + GPU EGL<br>2. [agent-dev.container](file:///dat/projects/gemini-task-local-agent/deploy/agent-dev.container)：Rootless Podman Quadlet + `NoNewPrivileges` + `PidsLimit` + CDI 模板<br>3. [nvidia-cdi-podman-fix](file:///dat/projects/gemini-task-local-agent/src/gemini_task_agent/data/nvidia-cdi-podman-fix)：Podman 4.9 CDI 兼容修复脚本<br>4. [oauth.py](file:///dat/projects/gemini-task-local-agent/src/gemini_task_agent/bridge/oauth.py) 与 [mcp_app.py](file:///dat/projects/gemini-task-local-agent/src/gemini_task_agent/bridge/mcp_app.py)：OAuth 2.1 + Streamable HTTP MCP 网关范式 | 镜像内无真实浏览器、无 AT-SPI2 / OCR、无拟人输入服务；[CLIENT.md](file:///dat/projects/gemini-task-local-agent/docs/CLIENT.md#L66-L84) 说明目前靠人工敲命令操作图形环境 |
| [Gemini-Task-Auto](file:///dat/projects/Gemini-Task-Auto/daemon/cdp-client.js) | 1. [cdp-client.js](file:///dat/projects/Gemini-Task-Auto/daemon/cdp-client.js)：零依赖原生 RFC6455 CDP 客户端，刻意**永不发送 `Runtime.enable`**<br>2. [browser-worker.js](file:///dat/projects/Gemini-Task-Auto/daemon/browser-worker.js)：干净首次登录与持久化 Profile 复用设计<br>3. [process-utils.js](file:///dat/projects/Gemini-Task-Auto/daemon/process-utils.js)：Profile 进程树与 `Singleton*` 锁清理<br>4. [reviewer.js](file:///dat/projects/Gemini-Task-Auto/daemon/reviewer.js)：fail-closed 高危动作 LLM 审核器 | 当前运行在宿主机 Flatpak Chrome 且落回 SwiftShader CPU 渲染；DOM 脚本耦合 Gemini 站点；缺少 CDP `Input.*` / AXTree / 多 Tab / iframe 支持 |
| [mpc.py](file:///dat/projects/mediaposter/mpc.py) | 实证本机容器内 `sway`（输出名 `HEADLESS-1`）+ `grim` + `wf-recorder -o HEADLESS-1` 链路跑通 | 暴露出 Chrome 容器运行时的 4 个实战暗坑（见第四章 A 节），需在本项目彻底根治 |

### 1.2 已核实的宿主机硬件与系统条件

- **CPU / 内存**：Intel Core i5-9300H（4C/8T）；19 GiB RAM（常规剩余可用 ~8.6 GiB），决定容器需控制 OCR 模型与 Chrome 内存预算。
- **双显卡**：
  - Intel UHD 630：`/dev/dri/card0`、`/dev/dri/renderD128`（`i915`，默认桌面/浏览器硬件渲染目标，零占独立显卡显存）。
  - NVIDIA GTX 1650（4 GB VRAM）：`/dev/dri/card1`、`/dev/dri/renderD129`，已配置 `/etc/cdi/nvidia.yaml`。
- **容器引擎**：`podman 4.9.3` 与 `docker 29.8.1` 共存。
- **输入设备权限与内核用户命名空间**：
  - `/dev/uinput` 为 `root:root 0600`：Rootless 容器**不得**穿透宿主机 `/dev/uinput`，所有虚拟输入统一收敛在容器内 `sway` Wayland 合成器协议层。
  - 宿主机内核 `user.max_user_namespaces = 69613`，且无 `apparmor_restrict_unprivileged_userns` 封禁——满足在容器内以非 root 用户运行完整 Chrome User Namespace 沙箱的内核条件。
- **Ubuntu 24.04 apt 源实测可用包**：
  - `wayvnc`（`0.7.2-1build2`）、`novnc`（`1:1.3.0-2`）、`wtype`（`0.4-3`）
  - `at-spi2-core`、`python3-pyatspi`、`gir1.2-atspi-2.0`
  - `libwayland-dev`、`wayland-protocols`、`libxkbcommon-dev`
  - `pipewire`、`wireplumber`、`pipewire-pulse`
  - `fonts-noto-color-emoji`、`fonts-liberation`、`fonts-crosextra-carlito`（配套 `fonts-noto-cjk`、`fonts-dejavu`）
  - **缺失项处理**：`wlr-protocols` 不在 Ubuntu 24.04 apt 源中，将在仓库 `native/wlr-inputd/protocols/` 目录自带 `wlr-virtual-pointer-unstable-v1.xml` 与 `virtual-keyboard-unstable-v1.xml` 进行编译期协议代码生成。

---

## 二、总体架构与统一工作流

### 2.1 系统分层架构

```text
┌────────────────────────────────────────────────────────────────────────────┐
│  外部接入层                                                                 │
│  ├─ AI Client（远程/本地 MCP 客户端：OAuth 2.1 Bearer -> POST /mcp）        │
│  └─ 人类运维/接管（浏览器打开 /ui -> Cookie 鉴权 -> /ws/vnc & /ws/events）  │
└───────────────────────────────────────┬────────────────────────────────────┘
                                        │ HTTPS (Cloudflare Tunnel / Funnel) 或 127.0.0.1
┌───────────────────────────────────────▼────────────────────────────────────┐
│  Host Control Plane (`computer_auto.host`)                                 │
│  ├─ gateway.py：统一 FastAPI 服务（OAuth 2.1 + Streamable HTTP MCP + Web UI）│
│  ├─ container.py：RuntimeDriver（PodmanQuadletDriver / DockerComposeDriver）│
│  ├─ profiles.py：Profile 卷管理、快照回滚、Singleton 锁清理与代理绑定        │
│  └─ reviewer.py：fail-closed 高危动作安全拦截与 HITL 审批路由               │
└───────────────────────────────────────┬────────────────────────────────────┘
                                        │ 127.0.0.1 Loopback API + Token / Unix Socket
┌───────────────────────────────────────▼────────────────────────────────────┐
│  Container Sandbox (`computer-auto-sandbox`: Ubuntu 24.04 + 2GB /dev/shm)  │
│                                                                            │
│  ┌──────────────────── Agent Runtime Daemon (Python) ────────────────────┐ │
│  │ 1. Coordinator & ActionLock（AI/人类三态仲裁 + 串行执行锁 + Trace 录制）│ │
│  │ 2. CoordinateMapper（CDP 视口 / AT-SPI 窗口 / 屏幕 / VLM 缩放四套换算） │ │
│  │ 3. VerifyEngine（动作后帧稳定检测 + DOM/URL/AT-SPI 焦点增量验证）       │ │
│  │ 4. PerceptionEngine（结构化优先 → 视觉兜底，统一签发 @eN + snapshot_id）│ │
│  │    ├─ Browser L0  ：Stealth Pipe CDP（无 Runtime.enable，AX+DOM+Iframe）│ │
│  │    ├─ Browser L0z ：Zero-CDP（零调试标志，AT-SPI2 + 视觉）              │ │
│  │    ├─ Desktop L1  ：`swaymsg -t get_tree` 窗口/焦点/全局矩形            │ │
│  │    ├─ Desktop L2  ：AT-SPI2 隔离超时采集器 + Wayland 坐标偏移修正       │ │
│  │    ├─ Fallback L3 ：RapidOCR ONNXRuntime（PP-OCRv4，ROI 裁剪 + pHash） │ │
│  │    └─ Fallback L4 ：`grim` 截图 + SoM 标注 + OpenCV 候选 + `crop_zoom`  │ │
│  │ 5. Humanized Input Client（Fitts/Bézier/击键动力学/中文分层策略）      │ │
│  └────────────────────────────────────┬──────────────────────────────────┘ │
│                                       │ Unix Socket (/run/xdg/wlr-inputd.sock)
│  ┌────────────────────────────────────▼──────────────────────────────────┐ │
│  │ `wlr-inputd` (C 守护进程：zwlr_virtual_pointer_v1 + zwp_virtual_keyboard)│ │
│  └────────────────────────────────────┬──────────────────────────────────┘ │
│                                       │ Wayland Protocol                   │
│  ┌────────────────────────────────────▼──────────────────────────────────┐ │
│  │ Headless Real Desktop (`desktop` UID 1000)                            │ │
│  │ ├─ `sway`（WLR_BACKENDS=headless, GPU EGL: renderD128/D129/dxg）       │ │
│  │ ├─ Real Google Chrome Stable（正常有头窗口，非 --headless）             │ │
│  │ ├─ XWayland（兼容 Qt / 旧 Electron / X11 应用）                        │ │
│  │ ├─ D-Bus Session + `at-spi-bus-launcher` + PipeWire Null Audio Sink   │ │
│  │ └─ `wayvnc`（127.0.0.1:5900，无前端连接时自动关闭，零空闲占用）         │ │
│  └───────────────────────────────────────────────────────────────────────┘ │
└────────────────────────────────────────────────────────────────────────────┘
```

### 2.2 统一执行闭环与元素契约

所有桌面与浏览器操作统一遵循 **`Perceive → Ground (@eN) → Act (拟人化) → Verify`** 四步闭环：

1. **Perceive**：按当前目标优先级采集元素，合并去重后签发短生命周期快照 `snapshot_id` 与紧凑元素编号 `@e1 .. @eN`。
2. **Ground**：AI 优先通过 `ref="@eN"` 或语义文本定位；执行前通过 `CoordinateMapper` 将目标映射至全局屏幕物理像素坐标，并校验目标位置是否发生显著漂移。
3. **Act**：由 `Humanized Input Client` 规划拟人路径与时序，交由 `wlr-inputd` 通过合成器协议注入真实输入。
4. **Verify**：等待帧稳定并采集动作前后差量（URL、标题、焦点元素、DOM/AT-SPI 节点变化、帧差分比率），直接作为动作返回结果，避免 AI 盲目重试。

统一元素模型 `UIElement` 定义如下：

| 字段 | 类型 | 说明 |
|---|---|---|
| `ref` | `str` | 本次快照内唯一句柄（如 `"@e12"`），绑定 `snapshot_id` |
| `source` | `enum` | `cdp_ax` \| `atspi` \| `ocr` \| `vision` |
| `role` | `str` | 归一化角色（`button` / `textbox` / `link` / `menuitem` / `checkbox` / `window` / `text_block` / `icon_candidate`） |
| `name` | `str` | 可访问名称 / OCR 文本 / 标签摘要 |
| `value` | `str \| None` | 当前输入值或选中状态文本 |
| `states` | `list[str]` | `focused` / `disabled` / `checked` / `expanded` / `offscreen` |
| `bbox_screen` | `[x, y, w, h]` | 统一全局屏幕物理像素坐标（所有执行动作的最终基准） |
| `bbox_viewport` | `[x, y, w, h] \| None` | 浏览器视口坐标（仅 `cdp_ax` 来源提供） |
| `center` | `[cx, cy]` | 默认参考中心点（实际点击时在该框安全区域内做高斯采样） |
| `confidence` | `float` | 置信度（结构化源固定 `1.0`，OCR/Vision 返回模型或启发式分数） |
| `backend_handle` | `dict` | 可选后端重定位线索（`backendNodeId`、`frameId`、`atspi_path`、`window_id`），用于动作前漂移复核与高亮 |

---

## 三、六大核心子系统详细设计

### 子系统 1：容器与纯后台 GPU 图形基座（含 Windows / Docker 兼容设计）

#### 1.1 真实有头桌面与进程编排
- **基础镜像**：`FROM ubuntu:24.04`，安装官方 `.deb` 版 **Google Chrome Stable**（替代 Chrome for Testing 或 Flatpak），在 `sway` headless 合成器中以**正常有头窗口**启动，彻底消除 `--headless` 特征（保证 `window.outerHeight > window.innerHeight`、真实窗口装饰/失焦/遮挡行为、真硬件 WebGL 渲染）。
- **容器内非 root 用户运行桌面**：创建普通用户 `desktop`（UID 1000，加入 `video`、`render`、`audio` 组）。Chrome 与 `sway` 均以 `desktop` 身份运行，配合定制 `deploy/chrome-seccomp.json`（仅在 Docker/Podman 默认 seccomp 基础上精确放行 Chrome renderer userns 沙箱所需 `clone`/`unshare`/`setns` 系统调用，无需 `--privileged`），**彻底移除 `--no-sandbox` 与 `--test-type`**。
- **完整桌面运行时服务树**：容器入口 `image/entrypoint.sh` 按顺序拉起并守护以下基础服务：
  1. `dbus-daemon --session`
  2. `at-spi-bus-launcher --launch-immediately`
  3. `pipewire` + `wireplumber` + `pipewire-pulse`（加载 `module-null-sink` 虚拟音频设备，确保 WebAudio 与媒体测试不报无设备异常）
  4. `sway -c /run/xdg/sway.conf`（支持环境变量选择 GPU render node 与初始分辨率）
  5. `wlr-inputd`（常驻 C 虚拟键鼠守护进程，监听 `$XDG_RUNTIME_DIR/wlr-inputd.sock`）
  6. `computer-auto-daemon`（容器内 Agent Runtime 守护进程，默认绑 `127.0.0.1:44780`）
  7. `wayvnc`：**默认不启动**，仅当宿主机网关有活跃 `/ws/vnc` 客户端连接时按需拉起，断开超空闲阈值（默认 60s）后自动退出。
- **真实系统环境补齐**：
  - 共享内存强制 `ShmSize=2g`（彻底消除 `--disable-dev-shm-usage`）。
  - 安装 `fonts-noto-cjk`、`fonts-noto-color-emoji`、`fonts-liberation`、`fonts-dejavu`、`fonts-crosextra-carlito`。
  - 默认 `LANG=zh_CN.UTF-8`、`TZ=Asia/Shanghai`（可按 Profile 与代理出口动态覆盖，**绝不硬编码 `C.UTF-8`**）。
  - 写入 `/etc/opt/chrome/policies/managed/policy.json`：配置 `WebRtcIPHandlingPolicy = "disable_non_proxied_udp"` 防局域网/真实 IP 泄漏，并关闭首次运行欢迎流、默认浏览器弹窗、自动后台更新检查等噪声。
- **宿主机隔离与资源上限（匹配本机 19GB RAM / 4GB VRAM）**：
  - 沿用 `NoNewPrivileges=true`、`PidsLimit=4096`、`--cpus=4 --memory=6g`（按本机可用 ~8.6GB 内存留足余量）。
  - 仅挂载项目隔离 `/workspace`（含 `uploads/`、`downloads/`）与 `/profiles/<name>`，**严禁挂载宿主机家目录、`/dat`、`docker.sock`、宿主机 `ssh-agent` 或 `/dev/uinput`**。

#### 1.2 Windows 与 Docker 跨平台兼容方案

镜像（`image/Containerfile`）完全遵守标准 OCI 规范，与 `Dockerfile` **100% 通用**。决定能否兼容 Windows（WSL2）的关键不在于镜像本身，而在于两点：**宿主机进程拉起方式**（Linux `systemd` Quadlet vs Docker/Podman Compose）与 **GPU 透传机制**（Linux `/dev/dri` 与 NVIDIA CDI vs Windows WSL2 `/dev/dxg` + Mesa D3D12）。为此控制面设计如下兼容层：

1. **`RuntimeDriver` 薄抽象（`src/computer_auto/host/container.py`）**：
   - `PodmanQuadletDriver`（Linux 主力）：直接复用 `gemini-task-local-agent` 的 `agentdev` Rootless Podman + Quadlet 体系（生成 `~/.config/containers/systemd/computer-auto-<env>.container`，配合 `loginctl enable-linger` 开机自启与 `nvidia-cdi-podman-fix`）。
   - `DockerComposeDriver` / `PodmanComposeDriver`（Windows WSL2 + Docker Desktop / 通用 Linux / macOS）：统一调用 `docker compose` / `podman compose`，通过 `deploy/compose.yaml` + GPU overlay 管理生命周期，不依赖 `systemd`。
2. **`GPU_MODE` 跨平台配置矩阵**：

| `GPU_MODE` | 适用平台 | 设备与宿主机挂载 | 关键容器环境变量 | 渲染管线与 WebGL 特征 |
|---|---|---|---|---|
| `intel`（默认） | Linux（本机主力） | 透传 `/dev/dri/renderD128`（可选挂 `/dev/dri/card0`） | `WLR_BACKENDS=headless`、`WLR_RENDERER=gles2`、`WLR_RENDER_DRM_DEVICE=/dev/dri/renderD128` | Mesa Iris/i965 EGL；真硬件 `Mesa Intel(R) UHD Graphics 630`，零占 GTX 1650 显存 |
| `nvidia` | Linux（高性能显卡） | CDI `nvidia.com/gpu=all` + `/dev/dri/renderD129` | `WLR_BACKENDS=headless`、`WLR_RENDERER=gles2`、`WLR_RENDER_DRM_DEVICE=/dev/dri/renderD129` | NVIDIA EGL/Vulkan；真硬件 GeForce GTX 1650 指纹 |
| `wsl2` | Windows 10/11 + Docker Desktop (WSL2) | 挂载 `/dev/dxg`、只读挂载 `/usr/lib/wsl/lib` | `LD_LIBRARY_PATH=/usr/lib/wsl/lib`、`GALLIUM_DRIVER=d3d12`、`WLR_BACKENDS=headless`、`WLR_RENDERER=gles2` | 通过 WSL2 Direct3D 12 Gallium 桥接宿主机物理 GPU，避免纯软件渲染 |
| `cpu` | 无核显/无直通环境（兜底） | 无 GPU 设备 | `WLR_BACKENDS=headless`、`WLR_RENDERER=pixman`、`LIBGL_ALWAYS_SOFTWARE=1` | 仅作测试兜底（会暴露软件渲染，风控站点不建议） |

3. **编排文件矩阵**：
   - `deploy/computer-auto.container`：Linux Rootless Podman Quadlet 模板（参考 [agent-dev.container](file:///dat/projects/gemini-task-local-agent/deploy/agent-dev.container)，补齐 `ShmSize=2g` 与 `SeccompProfile=...`）。
   - `deploy/compose.yaml`：跨平台基础 Compose（`shm_size: 2g`、`security_opt: ["seccomp:./chrome-seccomp.json", "no-new-privileges:true"]`、ports 严格绑定 `127.0.0.1`）。
   - `deploy/compose.wsl2.yaml`：Windows WSL2 叠加文件（`devices: ["/dev/dxg:/dev/dxg"]`、volumes `["/usr/lib/wsl/lib:/usr/lib/wsl/lib:ro"]`、WSL2 GPU 环境变量）。
   - `deploy/compose.intel.yaml` / `deploy/compose.nvidia.yaml`：Linux Docker 环境对应叠加文件。

---

### 子系统 2：真实浏览器驱动（三级结构化与兜底架构）

| 层级与模式 | 启动与连接机制 | 感知能力（读） | 交互方式（写） | 适用场景 |
|---|---|---|---|---|
| **L0：Stealth CDP（默认）** | 启动真 Chrome 时仅传 `--remote-debugging-pipe`（**不监听 TCP 端口**）+ `--disable-blink-features=AutomationControlled` + 持久化 `--user-data-dir` | 复用 [cdp-client.js](file:///dat/projects/Gemini-Task-Auto/daemon/cdp-client.js) 理念重构为持久化 Pipe CDP 客户端：**永不发送 `Runtime.enable` / `Debugger.enable`**；组合 `Accessibility.getFullAXTree` + `DOM.getDocument(pierce=true)` + `DOMSnapshot.captureSnapshot` + `Target.setAutoAttach(flatten=true)` 打通 Shadow DOM、跨域 iframe 与多 Tab | **默认走合成器拟人化输入**：把 CDP 视口坐标经 `CoordinateMapper` 转为物理屏幕坐标后，由 `wlr-inputd` 触发真实鼠标键盘事件；仅显式 `input_backend="cdp"`（极低风控纯速度测试）时走 `Input.dispatch*` | 90% 以上日常与中高风控网页任务，兼顾结构化高精度与强隐蔽性 |
| **L0z：Zero-CDP 极净模式** | **零任何调试参数**（无 port、无 pipe、无 automation 标记），仅按需加 `--force-renderer-accessibility` 暴露桌面无障碍树 | 通过系统级 **AT-SPI2** 提取 Chrome 页面与地址栏结构，辅以 RapidOCR 与截图 | 100% 合成器拟人化输入 | 极度敏感风控站点、金融/支付控制台、首次干净人工登录初始化 Profile |
| **L1：视觉 / OCR 兜底** | 承接 L0 / L0z 会话，无需重启浏览器 | `grim` 截屏 + RapidOCR 文本定位 + OpenCV 控件候选 + SoM 标注 + `crop_zoom` 局部放大 | 合成器拟人化坐标点击 / 拖拽 / 滚动 | `<canvas>`、WebGL、Flutter Web、加密混淆 DOM、自定义滑块/绘图组件 |

**Browser 子系统严格工程约束**：
- **禁止低级 JS 指纹注入**：明确不使用容易被检测原型链篡改的 `puppeteer-extra-plugin-stealth` 类脚本；反检测能力建立在“真 `.deb` Linux Chrome + 正常有头窗口 + 真硬件 GPU + 真合成器输入 + 持久化真实 Profile”之上。
- **视口 → 屏幕高精度坐标映射**：结合 `swaymsg -t get_tree` 获得的 Chrome 窗口外框、CDP `Page.getLayoutMetrics`（`layoutViewport` / `visualViewport`）、`devicePixelRatio` 与 Chrome 顶栏/书签栏实时高度校准值，并累加嵌套 `iframe` 链偏移，保证 L0 结构化定位转为 `wlr-inputd` 点击的误差 $\le 1\text{ px}$。
- **原生与多 Tab 统一接管**：自动追踪 `Target.targetCreated` / `Target.attachedToTarget`（新窗口、OAuth 弹窗、PDF 预览 Tab），并内置 `/workspace/downloads` 下载监控（不再漏掉下载完成状态与文件名）。

---

### 子系统 3：桌面 GUI 驱动（`swaymsg` → AT-SPI2 → OCR → 视觉兜底）

针对非浏览器应用（GTK、Qt、Electron、Java Swing/FX、Wine、游戏、系统原生文件选择框等），按从快到稳的四级链路逐级降级：

1. **L1 窗口与布局层（`swaymsg -t get_tree`）**：
   - 实时读取所有容器/浮动窗口的 `id`、`pid`、`app_id`、`name`、`focused`、`rect`、`deco_rect` 与当前工作区。
   - 切窗、聚焦、最大化、平铺/浮动切换、关闭窗口直接走 `swaymsg` IPC，不靠像素盲点标题栏。
2. **L2 结构化层（AT-SPI2 协议与三大实操坑治理）**：
   - 容器会话统一注入 `GTK_MODULES=gail:atk-bridge`、`QT_ACCESSIBILITY=1`、`QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1`、`ACCESSIBILITY_ENABLED=1`。
   - **坑 1 治理（卡死阻塞 D-Bus 25 秒）**：AT-SPI2 采集器必须在独立隔离 worker 子进程运行，对单个节点和整树施加硬超时（单次采集上限 `1.5s`），并执行最大深度与节点数预算裁剪，仅采集 `showing` + `visible` + 可交互/含文本节点。
   - **坑 2 治理（Wayland 下窗口坐标返回相对值或 `(0, 0)`）**：通过应用 `pid`/窗口标题将 AT-SPI2 节点关联至 `swaymsg` 窗口 `rect`；若检测到坐标处于窗口相对系或异常偏移，自动加上 `rect.(x, y)` 与装饰栏偏移修正还原真实全局坐标。
   - **坑 3 治理（Qt 在 Wayland 下无障碍桥接不完整）**：复刻并落实 [DEVELOPMENT.md](file:///dat/projects/gemini-task-local-agent/docs/DEVELOPMENT.md#L301-L307) 经验，桌面应用启动包装器按应用白名单/参数自动为 Qt / 老版本 Electron 注入 `QT_QPA_PLATFORM=xcb` 或 `--ozone-platform=x11`，使其通过 XWayland 暴露完整 AT-SPI2 树，同时 `grim` 照常整屏截取。
3. **L3 本地 OCR 兜底层（RapidOCR ONNXRuntime）**：
   - 当 L2 返回空树、可交互节点低于阈值（例如 $< 3$），或目标属于声明为 OCR 优先的应用（Canvas / SDL / Godot / Wine / 图像编辑工具）时自动触发。
   - 选用 **`rapidocr-onnxruntime`（PP-OCRv4 mobile 中英模型）**：权重仅 ~20 MB、常驻内存 ~200 MB（严格匹配 19 GB 总内存宿主）。
   - 性能优化：默认仅裁剪**当前活跃窗口 ROI** 送入识别，并计算区域 pHash 缓存；界面未变化时直接复用上一帧 OCR `@eN` 结果，单次未命中耗时控制在 150–350 ms。
4. **L4 图形与视觉兜底层**：
   - 使用 `grim` 抓取原生 PNG 截图，按需叠加 **Set-of-Mark（SoM）** 编号框（融合 AT-SPI2 节点 + OCR 文本框 + 轻量 OpenCV 边缘/图标候选区）。
   - 提供 `crop_zoom(ref_or_bbox)` 1:1 局部高清放大接口，解决密集工具栏与微小图标识别不清问题。

---

### 子系统 4：防风控与输入真实化改造（C 原生 `wlr-inputd` + 五层体系）

**核心架构决策：弃用每次操作 `fork` 子进程 `wlrctl` / `xdotool` 的方案。** CLI 进程启动会带来不可控的 20–60 ms 抖动且无法维持连续光标状态与高频路径节拍。本项目在 `native/wlr-inputd/` 用 **C 语言**实现常驻轻守护进程（直接连接 `sway` 的 `zwlr_virtual_pointer_v1` 与 `zwp_virtual_keyboard_v1` 协议），通过 Unix Socket 接收来自 Python 的微步轨迹或高阶动作指令，以稳定 60–125 Hz 节拍向合成器投递硬件级事件，且全程不依赖宿主机 `/dev/uinput`。

真实化改造分 5 层落地：

1. **鼠标运动动力学（Pointer Kinematics）**：
   - **全局坐标连续性**：`wlr-inputd` 持久维护光标当前位置 `(x_cur, y_cur)`，禁止跨屏瞬移。
   - **Fitts 律运动时长**：由移动距离 $D$ 与目标控件等效宽度 $W$ 计算基础时间 $T = a + b \log_2(D / W + 1) + \epsilon$（典型范围 120–750 ms，`stealth` 档），支持 `fast` / `normal` / `stealth` 三档速率曲线。
   - **路径与速度剖面**：三阶 Bézier / WindMouse 曲线生成非对称自然弧线，配合 Minimum-Jerk 钟形速度曲线（慢起 → 中段加速 → 临近减速收敛）与随距离衰减的微幅粉红噪声手部微抖；长距离快速移动约 12% 概率产生 3–8 px 过冲再自然回拉。
   - **落点与按压真实化**：禁止每次点在矩形正中心 `(w/2, h/2)`，改为在元素内部 60% 安全区域按截断二维高斯分布采样；到达目标后先悬停 35–120 ms 再按下，按住时长（dwell）服从对数正态分布（45–135 ms）并允许 0–2 px 微小漂移。
   - **惯性滚轮**：长距离滚动拆分为加速、巡航、减速多步滚轮序列，穿插阅读微停顿，禁止单事件跳动 2000 px。

2. **键盘动力学与中文 / Unicode 分层策略**：
   - **击键时序**：严格拆分为 `key_down` 与 `key_up`，模拟单键停留时间（50–110 ms）与键间飞行时间（同手/交替手指、常见双字母组合更快，标点与 Shift 切换稍慢，服从 ex-Gaussian 分布）；组合键严格遵循 `Ctrl↓ → 30-65ms → V↓ → hold → V↑ → 25-55ms → Ctrl↑`。
   - **中文 / Emoji / 长文本三段式输入**：
     - **短 ASCII / 快捷键 / URL**：由 `wlr-inputd` 拟人逐键注入原生 XKB keycode。
     - **中文 / Unicode 短文本**：利用动态 XKB keymap 映射（同 `wtype` 原理集成进 `wlr-inputd` 或调用 `wtype` 单字符微间隔流）或容器内 `fcitx5` 输入法逐字/逐词上屏。
     - **长段落文本（$> 40$ 字或跨行富内容）**：执行 **剪贴板无痕粘贴**（读取并备份原剪贴板 → `wl-copy` 写入目标文本 → 拟人化 `Ctrl+V` → 延时还原原剪贴板），既保速度与零乱码，也完全符合真实人类长文输入习惯。

3. **环境指纹全链路一致性**：
   - 确保 **代理出口 IP 所在国家/地区 ↔ 系统 `TZ` ↔ `LANG` ↔ Chrome `Accept-Language` ↔ 字体集 ↔ 屏幕分辨率（如 `1920x1080` / `1440x900`）** 高度自洽。
   - 支持每个 Profile 绑定独立 HTTP / SOCKS5 代理（DNS 经代理解析防泄漏），配合真硬件 GPU WebGL、PipeWire Null Audio Sink、WebRTC Managed Policy 防局域网探测。

4. **行为节律（Session Cadence）**：
   - 点击视口外元素前先拟人滚动使其进入可见区，禁止对 `offscreen` 坐标直接发点击。
   - 页面大面积刷新/跳转后，根据视口可见文字密度插入自适应阅读停顿后再执行下一次操作。

5. **合规边界与风控降级（HITL）**：
   - **严禁集成任何 CAPTCHA / reCAPTCHA / hCaptcha / Cloudflare Turnstile 自动破解或绕过代码**。
   - 当感知引擎检测到人机挑战页、2FA、Passkey、短信验证或首次登录界面时，主动挂起并返回 `status: "needs_human"`，同步向 Web Desktop Console 推送接管告警；人工完成后会话状态持久化入 Profile 复用。

---

### 子系统 5：内置浏览器桌面前端（Web Desktop Console，前置到 M0）

> 定位：作为整个后台桌面的“伴生监视器与应急驾驶舱”前置到 **M0** 阶段交付——零前端构建依赖（无需 Node/Webpack/Vite 编译），闲时零资源消耗，与 AI 控制锁紧密协同。

#### 5.1 轻量传输链路
- **WebSocket VNC 转发（`/ws/vnc`）**：容器内 `wayvnc` 仅监听容器回环 `127.0.0.1:5900`；宿主机 FastAPI 控制面直接桥接浏览器 WebSocket 与 `wayvnc` TCP（**免除额外的 `websockify` 进程**）。无任何浏览器客户端连接时，控制面通知容器挂起/停止 `wayvnc`，彻底归零后台编码 CPU 占用。
- **实时状态与调试信道（`/ws/events`）**：推送 AI/人类控制权状态、当前正在执行的动作、目标 `@eN` 框坐标、鼠标规划轨迹点、`needs_human` 提醒与最新 Trace 日志。
- **纯静态前端（`src/computer_auto/host/static/`）**：基于 Ubuntu `novnc` 包提取的最小 `core/rfb.js` ES Module，在 `<canvas>` 上叠放一层透明 `<svg>` 调试叠加层。

#### 5.2 三态控制权仲裁（`ActionLock`）

| 控制模式 | 前端画布状态 | AI 侧行为 | 典型使用场景 |
|---|---|---|---|
| **自由桌面模式**（`standalone`） | `viewOnly = false`，人类全权自由键鼠操作 | 空闲态（未调用或仅在调用时拒绝并发冲突） | 当普通隔离浏览器/桌面使用：手动登录账号、装扩展、打理初始 Profile |
| **旁观模式**（`ai_auto`） | 默认 `viewOnly = true` 仅观看；可一键开启 **SVG 调试叠加层**（实时显示 `@eN` 框、L0/L2/L3/L4 来源色标、AI 拟人鼠标路径） | 持有执行锁正常工作 | 实时监控 AI 操作、肉眼验收点击精度与拟人曲线 |
| **人工接管模式**（`human_takeover`） | 用户点顶部 **[接管桌面]**，或 AI 触发 `needs_human` 时页面高亮横幅并自动解除 `viewOnly` | 主动挂起等待，不抢键鼠、不抛致命报错 | 人工完成 Passkey/2FA/验证码/高危确认后，点 **[交还 AI]**，AI 重新 `observe()` 无缝续跑 |

#### 5.3 解决 Web VNC 四大体验痛点 & 安全约束
1. **中文直输条**：顶栏提供 `[中文输入]` 快捷框，用户在本地输入法打好中文回车，后端经 `unicode_type` / `wl-copy` + `Ctrl+V` 无痕输入当前焦点框，绕过 VNC XKB 中文丢字坑。
2. **剪贴板双向同步**：顶栏一键读写容器剪贴板（直通容器内 `wl-copy` / `wl-paste`），避免 VNC CutText 编码乱码。
3. **缩放自适应但锁定实际分辨率**：前端画布按浏览器窗口等比缩放（`scaleViewport = true`），绝不因拖动浏览器窗口而高频篡改容器真实分辨率（防止破坏 AI 坐标快照与风控指纹）；需要改变物理分辨率时由顶栏下拉选择预设（`1280x720` / `1440x900` / `1920x1080`）。
4. **文件抽屉与快捷栏**：可折叠极简顶栏包含 `[接管/交还]`、`[感知框叠加开关]`、`[启停 Chrome]`、`[开终端]`、`[中文输入]`、`[剪贴板]`、`[分辨率]`、`[截图]`、`[文件抽屉]`（双向直通 `/workspace/uploads` 与 `/workspace/downloads`）、`[Trace 侧栏]`。
5. **严格默认边界**：网关默认仅绑定 `127.0.0.1`，访问 `/ui` 与 `/ws/*` 强制鉴权（CLI `computer-auto ui` 输出带一次性入口令牌的本地 URL，兑换 `HttpOnly` Session Cookie 后使用），需要远程访问时与 MCP 共用显式配置的隧道或内网穿透。

---

### 子系统 6：远程 OAuth 2.1 Streamable HTTP MCP 网关、闭环验证与安全审核

#### 6.1 OAuth 2.1 + Streamable HTTP MCP（对齐 `gemini-task-local-agent`）
完全遵循 [MCP.md](file:///dat/projects/gemini-task-local-agent/docs/MCP.md) 与 [oauth.py](file:///dat/projects/gemini-task-local-agent/src/gemini_task_agent/bridge/oauth.py) 安全模型，在同一 FastAPI 网关（默认单端口同时提供 `/mcp` + `/oauth/*` + `/ui`）实现：
- `GET /.well-known/oauth-protected-resource` 与 `/.well-known/oauth-protected-resource/mcp`（未授权请求返回 `401` 并携带 `WWW-Authenticate` 指引）。
- `GET /.well-known/oauth-authorization-server`（声明 `authorization_code` + `client_credentials` + `refresh_token`，`code_challenge_methods_supported: ["S256", "plain"]`）。
- `GET/POST /oauth/authorize`（供支持浏览器登录的远端 MCP 客户端完成 PKCE 授权确认）。
- `POST /oauth/token`（支持 `client_credentials`、`authorization_code` + PKCE、以及 `refresh_token` 续期）。
- **最小权限与零明文落盘**：CLI 预置签发 `client_id` / `client_secret`（关闭公开自注册），每个 `client_id` 硬绑定单一沙箱环境（不可跨环境越权）；数据库仅存盐值哈希；支持吊销命令立即失效全部衍生令牌。
- 同时保留 `computer-auto mcp-stdio` 本地 Stdio 入口，方便宿主机本地 CLI/IDE 客户端零配置调试。

#### 6.2 AI 工具清单（高语义、低 Token、自带验证）

| 工具族 | MCP 工具名 | 关键参数与返回值设计 |
|---|---|---|
| **感知** | `observe` | `mode="auto"\|"browser"\|"desktop"\|"ocr"\|"visual"`、`include_screenshot=false`、`som=false`；返回 `snapshot_id`、活跃窗口/Tab 摘要及紧凑文本元素表（典型 **1k–3k tokens**） |
| **视觉细看** | `screenshot` / `crop_zoom` | `screenshot(region?, som?, max_width=1280)` 返回标准 MCP Image 内容块；`crop_zoom(ref_or_bbox)` 返回 1:1 无缩放局部裁片 |
| **交互** | `click` / `type` / `press` / `scroll` / `drag` / `hover` | 支持 `ref`（优先，带漂移复核）\| `text` \| `x,y`；`cadence="fast"\|"normal"\|"stealth"`；返回 **Post-Action Verify** 结果（`settled`、`changed`、`url`、焦点变化、新增/消失摘要） |
| **浏览器** | `browser_open` / `browser_tabs` / `browser_switch_tab` / `browser_nav` / `browser_wait` / `browser_downloads` | 管理多 Tab、历史前进/后退/刷新、等待网络/DOM 收敛、列举下载物 |
| **桌面与文件** | `window_list` / `window_focus` / `app_launch` / `clipboard_get` / `clipboard_set` / `file_stage` | 控制 `sway` 窗口与桌面程序，读写剪贴板，宿主机↔容器安全文件上传/下载 |
| **接管与会话** | `request_human` / `profile_list` / `session_snapshot` | 触发前端 HITL 接管告警并阻塞/返回接管状态；Profile 切换与状态快照回滚 |

#### 6.3 闭环验证、安全审核与可观测排障
- **Post-Action Verify**：每次点击/按键后，异步检测连续两帧桌面图像差异是否低于静默阈值（帧稳定），并同步采样 URL / 标题 / 活跃窗口 / 焦点节点 / 周边文本差异，若页面发生意外弹窗遮挡或目标无响应立即显式汇报给 AI。
- **Fail-Closed 安全审核器（`reviewer.py`）**：借鉴 [reviewer.js](file:///dat/projects/Gemini-Task-Auto/daemon/reviewer.js) 思路，对敏感域动作（下载可执行文件后运行、表单提交支付/转账/删库指令、发送外部邮件或发帖、敏感凭据操作）做规则与可选 LLM 双重策略拦截，高危动作强制降级挂起为 `needs_human`。
- **Trace + 环形录屏（`wf-recorder`）**：每一步记录紧凑 JSON Trace（请求、命中层级、耗费毫秒、前后小图）；可选开启后台 `wf-recorder -o HEADLESS-1` 分段环形录屏（仅保留最近 60 秒内存/临时环形片段），动作异常或失败时自动封存最近 60 秒 MP4 供前端 Trace 侧栏回放定位。

---

## 四、实战暗坑与查漏补缺汇总

### A. 来自本机原型 `mpc.py` 的 4 个实战暗坑与根治方案

| # | 实战暗坑（来自 [mpc.py](file:///dat/projects/mediaposter/mpc.py#L8)） | 现象与根因 | 风控与稳定性后果 | 本项目根治方案 | 验收标准 |
|---|---|---|---|---|---|
| 1 | `--no-sandbox` + `--test-type` 连环妥协 | 容器默认以 UID 0 + `NoNewPrivileges` + 默认 seccomp 启动，Chrome 禁用 root 沙箱且 userns 被拦 → 被迫加 `--no-sandbox` → 触发大黄条警告 → 再被迫加 `--test-type` 遮掩 | 浏览器自身网页隔离被废除；`--test-type` 成为显眼的自动化测试指纹，且不加时黄条遮挡 UI 并污染截图 | 容器内切换非 root 用户 `desktop`（UID 1000）运行桌面与 Chrome + 配套最小化 `deploy/chrome-seccomp.json` 放行 Chrome userns 沙箱 | Chrome 启动零 `--no-sandbox`、零 `--test-type`；访问 `chrome://sandbox` 页面显示沙箱各层（Namespace / Seccomp-BPF）全绿启用 |
| 2 | `--disable-dev-shm-usage` 临时绕路 | 容器默认 `/dev/shm` 仅 64 MB，真实 Chrome 多标签页/大图/WebGL 极易撑爆内存映射导致标签页崩溃 | 强制落盘 `/tmp` 拖慢渲染与磁盘 I/O，同时命令行带出典型容器调试标志 | Quadlet 与 Compose 全部强制设置 `ShmSize=2g`，命令行彻底去掉 `--disable-dev-shm-usage` | 容器内 `df -h /dev/shm` 显示 2.0G；连续打开 6 个重型图文/WebGL 页不崩溃 |
| 3 | `--disable-gpu --use-gl=swiftshader` | 容器有硬件 DRM 节点却关闭 GPU 加速，使 Chrome 退回 CPU 软渲染器 SwiftShader | WebGL 暴露极其罕见的 `Google SwiftShader` 强机器人指纹；4 核 i5 在软渲染 + 视频编码下极易 CPU 打满卡顿 | 直通默认 Intel 核显 `/dev/dri/renderD128`（或切换 NVIDIA/WSL2）走真硬件 EGL/GLES2，彻底去掉这两个参数 | 浏览器控制台/检测页读取 `UNMASKED_RENDERER_WEBGL` 显示真实硬件型号（如 `Mesa Intel(R) UHD Graphics 630`），严禁出现 `SwiftShader` |
| 4 | 固定 `--remote-debugging-port=9222` + `pkill -f` | 固定 TCP 端口易被本机脚本或网页端口扫描探知；异常退出后 `SingletonLock` 残留，暴力 `pkill -f` 伤及同机多实例且易损坏 Profile 数据库 | 调试端口指纹暴露；Profile 损坏导致登录态丢失与重启卡死 | 默认改用 `--remote-debugging-pipe`（零 TCP 监听）或 Zero-CDP；由 Profile 管理器精确按 PID 组优雅关闭并清理残留锁 | `ss -tlnp` 在容器内看不到 `9222` 调试端口监听；优雅重启 10 次 Chrome Profile 零报错、Cookie 全保留 |

### B. 容易遗漏的 10 个系统级盲区与补齐方案

| # | 盲区 | 潜在风险 | 本计划应对策略 |
|---|---|---|---|
| 1 | **协议名纠正与 AT-SPI2 三大实操坑** | 误称为 `AI-SPI` 实为 **AT-SPI2**；卡死进程拖垮 D-Bus 25 秒、Wayland 下坐标相对偏移、Qt Wayland 桥接不全 | 独立子进程 1.5s 硬超时 + `swaymsg` 窗口矩形偏移修正 + Qt/旧 Electron 启动器按需走 XWayland (`QT_QPA_PLATFORM=xcb`) |
| 2 | **纯后台遇强风控/登录的人工接管通道（HITL）** | 无界面环境中一遇首次登录、Passkey、2FA、验证码或支付确认即死锁 | 将轻量 Web Desktop Console 前置到 M0；`needs_human` 自动高亮提示，通过 `/ui` 一键接管完成后交还 AI |
| 3 | **动作后状态收敛与闭环验证（Verify）** | 动作刚发完网页动画或异步请求尚未落稳就截屏，或点击被浮层吞掉导致盲目重试 | `VerifyEngine` 组合“帧差分静默检测 + URL/焦点/DOM 增量变化报告”随动作直接返回 |
| 4 | **中文 / Emoji / 长文本输入与剪贴板链路** | Wayland 虚拟键盘直接发字符对非 ASCII 失效、VNC CutText 中文易乱码 | 三段式策略（短 ASCII 走键码、中文走动态 XKB/`fcitx5`、长文走 `wl-copy` 备份-粘贴-恢复）+ 前端中文直输条 |
| 5 | **四套坐标系混乱与元素漂移** | CDP 视口（含顶栏/DPR/iframe）、AT-SPI 窗口坐标、物理屏幕坐标、VLM 缩放图坐标错位导致点偏 | `CoordinateMapper` 统一归算至物理屏幕坐标；`@eN` 句柄点击前执行可见性与坐标漂移复核 |
| 6 | **真实桌面运行态与 19GB/4GB 硬件约束** | 缺虚拟音频设备致 WebAudio 异常；`C.UTF-8` 暴露容器；WebRTC 漏内网 IP；大模型 OCR 吃光内存 | PipeWire Null Sink + 完整桌面字体与匹配代理的 `TZ/LANG` + Chrome Managed Policy 禁非代理 UDP + ~200MB 内存 RapidOCR mobile + 默认核显省 4GB 显存 |
| 7 | **原生系统文件弹窗与双向文件桥接** | `<input type="file">` 弹出原生 GTK 文件框，纯浏览器 CDP 完全够不到 | AT-SPI2/OCR 直接驱动原生文件框 + 固定 `/workspace/uploads` 与 `/workspace/downloads` 双向接口与前端文件抽屉 |
| 8 | **Profile 并发锁、克隆与多并发隔离** | 同 Profile 双开冲突、异常中断锁死、多个 AI 请求抢同一个鼠标 | 单容器内串行 `ActionLock`；Host 层 Profile 快照/克隆与锁清理；多任务并发通过多容器实例水平扩展 |
| 9 | **黑盒排障、Trace 与环形录屏** | 纯后台跑飞后无从复盘当时屏幕上的遮挡或失败瞬间 | 每步记录结构化 Trace + 前后缩略图；`wf-recorder -o HEADLESS-1` 环形缓存最近 60s，失败自动持久化 |
| 10 | **Token 预算爆炸与 Prompt Injection / 出网安全** | 整页 DOM/AT-SPI 塞满数万 Token；网页隐藏文字诱导 AI 读取宿主机或探测内网 | `@eN` 紧凑列表控在 1–3k tokens；不可信页面文本强制隔离标记；fail-closed 高危拦截；容器防火墙拦截宿主机私有网段（RFC1918/链路本地） |

---

## 五、完整目录结构规划（`/dat/projects/computer_auto`）

```text
/dat/projects/computer_auto/
├── PLAN.md                                 # 本实现计划文档
├── pyproject.toml                          # Python 包管理与 CLI 入口 (computer-auto)
├── image/
│   ├── Containerfile                       # OCI 标准镜像 (Ubuntu 24.04 + sway + Chrome Stable + AT-SPI2 + PipeWire + RapidOCR + wayvnc)
│   ├── chrome-policy.json                  # /etc/opt/chrome/policies/managed/policy.json (WebRTC 防泄漏等)
│   ├── sway.conf.tmpl                      # HEADLESS-1 分辨率、DPI、窗口规则与快捷键模板
│   └── entrypoint.sh                       # desktop 用户会话守护启动：dbus -> at-spi -> pipewire -> sway -> wlr-inputd -> daemon
├── deploy/
│   ├── chrome-seccomp.json                 # 最小化 Chrome 沙箱兼容 seccomp 策略（允许 renderer userns）
│   ├── computer-auto.container             # Linux Rootless Podman Quadlet 模板（参考 agent-dev.container）
│   ├── compose.yaml                        # 通用 Docker / Podman Compose 编排（含 ShmSize=2g 与 seccomp）
│   ├── compose.intel.yaml                  # Linux Intel 核显 /dev/dri/renderD128 overlay（默认）
│   ├── compose.nvidia.yaml                 # Linux NVIDIA CDI + renderD129 overlay
│   └── compose.wsl2.yaml                   # Windows WSL2 Docker Desktop overlay (/dev/dxg + /usr/lib/wsl/lib)
├── native/
│   └── wlr-inputd/
│       ├── Makefile
│       ├── main.c                          # C 常驻虚拟指针/键盘守护进程 (60-125Hz 节拍，Unix Socket)
│       └── protocols/                      # 仓库自带协议 XML（因 Ubuntu 24.04 apt 无 wlr-protocols）
│           ├── wlr-virtual-pointer-unstable-v1.xml
│           └── virtual-keyboard-unstable-v1.xml
├── src/computer_auto/
│   ├── host/                               # 宿主机控制面 & 统一远程网关
│   │   ├── cli.py                          # up / down / ui / mcp-client / profile / snapshot / doctor
│   │   ├── config.py                       # 环境配置、GPU_MODE、OAuth/端口/隧道参数
│   │   ├── container.py                    # RuntimeDriver (PodmanQuadletDriver / ComposeDriver)
│   │   ├── profiles.py                     # Profile 目录、克隆/快照回滚、Singleton 锁清理、代理配置
│   │   ├── oauth.py                        # OAuth 2.1 授权服务器（PKCE + client_credentials + refresh + 环境绑定）
│   │   ├── gateway.py                      # FastAPI 统一入口（/mcp + /oauth/* + /.well-known/* + /ui + /ws/vnc + /ws/events）
│   │   ├── mcp_tools.py                    # MCP JSON-RPC 工具分发与镜像内容块封装
│   │   ├── reviewer.py                     # fail-closed 高危动作拦截器与 HITL 审批流
│   │   └── static/                         # 零构建纯静态浏览器桌面前端
│   │       ├── index.html                  # 极简顶栏 + Canvas + SVG 叠加层 + 文件抽屉 + Trace 侧栏
│   │       ├── app.js                      # noVNC RFB 控制、三态接管仲裁、中文直输、叠加框渲染
│   │       ├── style.css
│   │       └── vendor/novnc/               # 提取自 Ubuntu novnc 包的最小 core/rfb.js 模块
│   └── sandbox/                            # 容器内 Agent Runtime Daemon
│       ├── daemon.py                       # 容器内 Loopback 服务、ActionLock、健康检查、wayvnc 按需管理
│       ├── coords.py                       # 四套坐标系统一换算 + 漂移复核
│       ├── verify.py                       # 帧差分稳定检测 + DOM/URL/焦点增量校验
│       ├── trace.py                        # 步级结构化 Trace 与 wf-recorder 60s 环形录屏落盘
│       ├── input_client.py                 # 连接 wlr-inputd + Fitts/Bézier/击键动力学/中文三段式输入
│       ├── browser/
│       │   ├── launcher.py                 # 真有头 Chrome 启动器（Stealth Pipe CDP / Zero-CDP 双模式）
│       │   ├── cdp.py                      # 零 Runtime.enable 原生 Pipe CDP 客户端（AXTree+DOM+DOMSnapshot+Target）
│       │   └── adapter.py                  # 浏览器感知汇总、@eN 签发、iframe/多Tab/下载跟踪
│       ├── desktop/
│       │   ├── sway.py                     # swaymsg 窗口树 IPC + grim 截图 + 分辨率切换
│       │   ├── atspi.py                    # 隔离 1.5s 超时 AT-SPI2 采集器 + 坐标纠正 + XWayland 启动规则
│       │   └── ocr.py                      # RapidOCR (ONNXRuntime PP-OCRv4 mobile) + ROI 裁剪 + pHash 缓存
│       └── vision/
│           └── som.py                      # Set-of-Mark 编号叠加 + OpenCV 图标候选 + crop_zoom 放大
└── tests/
    ├── smoke/                              # M0–M2 冒烟（sandbox/WebGL/wlr-inputd/Pipe CDP/Web Desktop）
    ├── e2e/                                # M3–M5 端到端（GTK 文件框/OCR/SoM/OAuth2.1 MCP/HITL 闭环/内网隔离）
    └── fixtures/                           # 指纹自检页、Canvas/SDL 靶标测试程序、恶意提示注入测试页
```

---

## 六、分阶段实施路线图与可量化验收标准（M0 → M5）

| 阶段 | 核心交付 | 可量化验收标准（Definition of Done） |
|---|---|---|
| **M0：容器 GPU 桌面基座 + 跨平台编排 + 基础浏览器桌面前端** | `image/Containerfile`、`deploy/chrome-seccomp.json`、`deploy/computer-auto.container`、`deploy/compose*.yaml`、`image/entrypoint.sh`、`desktop` UID 1000、`2GB /dev/shm`、Chrome Managed Policy；Host 网关 `/ui` + `/ws/vnc`（`wayvnc` 按需拉起/空闲退出）与静态前端（画面、键鼠、中文输入条、剪贴板同步、预设分辨率、文件抽屉基础） | 1. 宿主机浏览器打开 `http://127.0.0.1:<port>/ui` 可流畅操作后台桌面与有头 Chrome，关闭页面 60s 后容器内 `wayvnc` 进程自动退出；<br>2. 容器内 `df -h /dev/shm` 显示 2.0G，Chrome 命令行零 `--no-sandbox`、`--test-type`、`--disable-dev-shm-usage`、`--disable-gpu`；<br>3. 访问 `chrome://sandbox` 沙箱状态正常；WebGL `UNMASKED_RENDERER_WEBGL` 显示硬件 GPU（默认 Intel UHD 630，非 `SwiftShader`），`outerHeight > innerHeight`；<br>4. 重启容器后持久化 Profile 登录态完整保留；`docker compose -f deploy/compose.yaml -f deploy/compose.wsl2.yaml config` 校验无误 |
| **M1：C 原生拟人化输入引擎 `wlr-inputd`** | `native/wlr-inputd/main.c`（`zwlr_virtual_pointer_v1` + `zwp_virtual_keyboard_v1`）、`input_client.py`（Fitts 律 + Bézier/WindMouse + Minimum-Jerk + 粉红噪声 + 60% 截断高斯落点 + 过冲回拉 + 惯性滚轮 + ex-Gaussian 击键 + 中文/剪贴板三段式策略） | 1. 在前端桌面肉眼可见连续平滑指针移动；测试页采样 `pointermove` 呈连续 60–125 Hz 曲线、零瞬移、`event.isTrusted === true`；<br>2. 随机 50 次点击同一按钮落点呈分散分布而非固定中心点；<br>3. ASCII 打字、组合键（`Ctrl+A/C/V`）、中文短语、长段落文本（原剪贴板自动恢复）、鼠标拖拽、惯性滚轮全部实测通过 |
| **M2：真实浏览器驱动（Stealth Pipe CDP + Zero-CDP）** | `browser/launcher.py`、`browser/cdp.py`（零 `Runtime.enable` Pipe CDP）、`browser/adapter.py`、`coords.py`（四套坐标系与顶栏/DPR/iframe 校准） | 1. `ss -tlnp` 验证容器内无任何调试端口监听，协议抓包日志验证未发送 `Runtime.enable` / `Debugger.enable`；<br>2. 打通 Shadow DOM、跨域 iframe 与多 Tab 切换及下载监控；<br>3. `@eN` 结构化元素转合成器点击在 1920×1080 实测平均误差 $\le 1\text{ px}$；<br>4. 切换 `mode="zero_cdp"` 可在无调试标志下继续通过 AT-SPI2 + 拟人输入完成基础操作 |
| **M3：桌面 GUI 三级链路 + 前端调试叠加层** | `desktop/sway.py`、`desktop/atspi.py`（1.5s 超时隔离 + Wayland 偏移修正 + XWayland 规则）、`desktop/ocr.py`（RapidOCR mobile + ROI + pHash）、`vision/som.py`；前端 SVG `@eN` 感知叠加层上线 | 1. 三类靶标全通：GTK/Chrome 原生文件框走 AT-SPI2 成功选择文件上传；无无障碍树的 Canvas/SDL 示例走 RapidOCR 点击成功；纯图标按钮走 SoM + `crop_zoom` 点击成功；<br>2. 构造一个模拟 D-Bus 假死的恶意窗口，AT-SPI2 在 1.5s 内超时熔断不影响主链路；<br>3. 前端开启叠加层可实时显示 `@eN` 框及 `cdp_ax`/`atspi`/`ocr`/`vision` 来源标记 |
| **M4：远程 OAuth 2.1 Streamable HTTP MCP、三态接管与闭环验证** | `host/oauth.py`、`host/gateway.py`、`host/mcp_tools.py`、`host/reviewer.py`、`sandbox/verify.py`、`sandbox/trace.py`（含 `wf-recorder -o HEADLESS-1` 60s 环形录屏）；前端 `ActionLock` 三态仲裁与 `needs_human` 接管流 | 1. 完整跑通 OAuth 2.1 `authorization_code`（PKCE）与 `client_credentials` + `refresh_token` 鉴权，并验证环境硬绑定与 `401` 发现端点；<br>2. 远端 MCP 客户端完整跑通“打开页面 → `observe`（$< 3\text{k}$ tokens）→ 拟人输入/点击 → `VerifyEngine` 校验状态变化 → 遇敏感确认/登录触发 `needs_human` → 前端高亮接管完成 → 交还 AI `observe` 续跑”；<br>3. 故意制造一次点击失败，系统自动保存结构化 Trace 与最近 60s MP4 回放 |
| **M5：安全加固、网络隔离与长跑压测** | 容器出网屏蔽宿主机私有网段（RFC1918/链路本地）、Profile 快照/克隆/回滚、fail-closed 高危拦截与提示注入防御测试、200 步长跑回归 | 1. 容器内探测宿主机局域网段与未授权本地服务全部被拒；恶意网页隐藏 Prompt Injection 文本无法驱动高危操作或泄漏凭据；<br>2. 连续 200 步浏览器 + 桌面混合任务无僵尸 Chrome / AT-SPI 进程，容器内存稳态 $< 4\text{ GB}$；<br>3. 验证 `Profile` 快照创建、污染测试后一键回滚完全恢复初始态 |
