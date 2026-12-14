# GhostDesk

基于容器的纯后台硬件渲染图形界面 **Computer Use** 平台，面向 AI 代理提供**真实有头浏览器（Stealth Pipe CDP + Zero-CDP）**、**通用桌面 GUI 四级感知链路（`swaymsg` → AT-SPI2 → RapidOCR → Set-of-Mark 视觉兜底）**、**C 原生 Wayland 拟人化输入守护进程（`wlr-inputd`）**、**远程 OAuth 2.1 + Streamable HTTP MCP 网关**，以及**零构建浏览器桌面前端（Web Desktop Console `/ui`）**。

完整架构设计与 M0–M5 验收标准见 [`PLAN.md`](./PLAN.md)。

## 核心特性

- **真实有头桌面与跨平台 GPU 基座**：基于 Ubuntu 24.04 + `sway` (`WLR_BACKENDS=headless`) + XWayland + PipeWire Null Sink + `2GB /dev/shm` + 定制 `deploy/chrome-seccomp.json`；非 root `desktop` 用户运行真实有头 Chrome（零 `--headless`、`--no-sandbox`、`--test-type`、`--disable-dev-shm-usage`、`--disable-gpu`）；一键切换 `GPU_MODE=intel|nvidia|wsl2|cpu`，同时支持 Linux Rootless Podman Quadlet 与 Docker / Podman Compose（含 Windows WSL2 `/dev/dxg` overlay 與 Wine Windows 应用）。
- **C 原生拟人输入引擎 `wlr-inputd`**：直接对接 `zwlr_virtual_pointer_v1` 与 `zwp_virtual_keyboard_v1`（无需宿主机 `/dev/uinput`），内置 Fitts 定律耗时、三次 Bézier + Minimum-Jerk + 粉红噪声 60–125Hz 连续轨迹、60% 安全框截断二维高斯落点、惯性滚轮、ex-Gaussian 击键时序，以及 ASCII 键码 / Unicode 动态 XKB（含 CJK 与 Emoji）/ 剪贴板备份-粘贴-恢复三段式输入策略。
- **结构化优先 + 视觉兜底统一 `@eN` 闭环**：统一遵循 `Perceive → Ground (@eN) → Act → Verify`，签发 1k–3k token 紧凑 `@e1..@eN` 快照：
  - **Browser L0 / L0z**：`--remote-debugging-pipe` 原生客户端（零 TCP 9222 端口监听、永不发送 `Runtime.enable` / `Debugger.enable`），支持 Shadow DOM、多 Tab、iframe 与下载魔数嗅探，或切换 `zero_cdp` 零调试标志模式。
  - **Desktop L1 → L4**：`swaymsg` 窗口树 → 1.5s 独立子进程熔断隔离 AT-SPI2（含 Wayland 相对坐标修正）→ pHash 缓存 RapidOCR（PP-OCRv4 mobile）→ Set-of-Mark 叠加、`crop_zoom` 局部高分放大与 `batch_actions` 低延迟宏动作序列。
- **OAuth 2.1 Streamable HTTP MCP & Web Desktop Console**：同一 FastAPI 网关托管 OAuth 2.1（PKCE `authorization_code`、`client_credentials`、`refresh_token`、环境硬绑定）、`POST /mcp`（Streamable HTTP）与 `/ui`（零构建 noVNC ES Module、AI/人类三态控制权仲裁、`needs_human` 高亮接管、SVG `@eN` 实时感知叠加层、中文直输条、双向文件抽屉、步级 Trace 与 `wf-recorder` 60s 环形 MP4 回放），同时支持 `ghostdesk mcp-stdio` 与内置 OpenAI 兼容多模态代理执行器 `ghostdesk agent-run`。MCP 内置环境管理：`env_list` 列出容器、端口与在线状态，`env_create` 新建独立环境（自动分配端口、独立 Profile/workspace，可选立即启动），`env_select` 换发目标环境的短期 Bearer token 实现无状态切换。
- **安全隔离与持久化 Profile**：fail-closed `SafetyReviewer` 高危动作拦截、不可信屏幕文本边界隔离、宿主机 RFC1918/链路本地网段出网屏蔽，以及 Profile 原子快照、克隆与一键回滚。

## 快速开始

### 1. 编译原生输入守护进程与安装 Python 包

```bash
make -C native/wlr-inputd
pip install -e ".[dev]"
```

### 2. 容器镜像构建与启动

- **Rootless Podman + Quadlet（Linux 默认 Intel 核显）**：

```bash
podman build -t localhost/ghostdesk-sandbox:latest -f image/Containerfile .
ghostdesk up --driver podman-quadlet --gpu intel
```

- **Docker / Podman Compose（Linux / Windows WSL2）**：

```bash
# Linux Intel 核显
docker compose -f deploy/compose.yaml -f deploy/compose.intel.yaml up -d --build

# Windows WSL2 (/dev/dxg + Mesa D3D12)
docker compose -f deploy/compose.yaml -f deploy/compose.wsl2.yaml up -d --build
```

- **宿主机统一网关与 Web Desktop Console**：

```bash
ghostdesk gateway --host 127.0.0.1 --port 18765
# 打开 http://127.0.0.1:18765/ui 进行实时观察或 HITL 人工接管
```

### 3. 注册 MCP 客户端与运行多模态 AI 代理

```bash
# 创建绑定到 default 沙箱环境的 OAuth 2.1 客户端凭据
ghostdesk mcp-client create --name my-agent --env default

# 直接使用内置 OpenAI 兼容多模态 Agent Runner 通过 MCP 驱动桌面/浏览器任务
ghostdesk agent-run \
  --mcp-url http://127.0.0.1:18765/mcp \
  --api-base https://api.openai.com/v1 \
  --model gpt-4.1 \
  --task "打开浏览器搜索今日热点并整理摘要"
```

## 目录结构

- `native/wlr-inputd/`：C 原生 Wayland 虚拟键鼠守护进程与自带 wlroots 协议 XML
- `image/` & `deploy/`：OCI `Containerfile`、Chrome Managed Policy、`entrypoint.sh`、最小化 Chrome userns `chrome-seccomp.json`、Podman Quadlet 与多平台 Compose 编排
- `src/ghostdesk/sandbox/`：容器内 Agent Runtime Daemon、四套坐标系 `CoordinateMapper`、`VerifyEngine`、`TraceManager`、无 `Runtime.enable` Pipe CDP 浏览器驱动、Sway/AT-SPI2/RapidOCR/SoM 感知引擎
- `src/ghostdesk/host/`：宿主机控制面 CLI、OAuth 2.1 授权服务、Streamable HTTP/Stdio MCP 工具网关、`SafetyReviewer`、Profile 快照管理、`GhostDeskAgentRunner` 与零构建静态前端 `static/`
- `tests/`：M0–M5 冒烟与端到端实机验证套件（含 200 步压测、AT-SPI2 假死熔断、Prompt Injection 拦截与 Wine Windows GUI 兼容测试）

## 运行测试

```bash
pytest tests/smoke tests/e2e -v
```
