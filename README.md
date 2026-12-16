# GhostDesk

基于容器的纯后台硬件渲染图形界面 **Computer Use** 平台，面向 AI 代理提供**真实有头浏览器（Stealth Pipe CDP + Zero-CDP）**、**通用桌面 GUI 四级感知链路（`swaymsg` → AT-SPI2 → RapidOCR → Set-of-Mark 视觉兜底）**、**C 原生 Wayland 拟人化输入守护进程（`wlr-inputd`）**、**远程 OAuth 2.1 + Streamable HTTP MCP 网关**，以及**零构建浏览器桌面前端（Web Desktop Console `/ui`）**。

完整架构设计与分阶段实施现状见 [`plan.md`](./plan.md)：Phase 1（环境治理与高危止血）、Phase 2（观测/检索重构与提速）、Phase 3（双轨执行：`browser_eval` + 原生 `ui_action`）均已落地；早期 M0–M5 仅为历史验收口径，不再作为当前验收标准。

## 核心特性

- **真实有头桌面与跨平台 GPU 基座**：基于 Ubuntu 24.04 + `sway` (`WLR_BACKENDS=headless`) + XWayland + PipeWire Null Sink + `2GB /dev/shm` + 定制 `deploy/chrome-seccomp.json`；非 root `desktop` 用户运行真实有头 Chrome（零 `--headless`、`--no-sandbox`、`--test-type`、`--disable-dev-shm-usage`、`--disable-gpu`）；一键切换 `GPU_MODE=intel|nvidia|wsl2|cpu`，同时支持 Linux Rootless Podman Quadlet 与 Docker / Podman Compose（含 Windows WSL2 `/dev/dxg` overlay 與 Wine Windows 应用）。
- **C 原生拟人输入引擎 `wlr-inputd`**：直接对接 `zwlr_virtual_pointer_v1` 与 `zwp_virtual_keyboard_v1`（无需宿主机 `/dev/uinput`），内置 Fitts 定律耗时、三次 Bézier + Minimum-Jerk + 粉红噪声 60–125Hz 连续轨迹、60% 安全框截断二维高斯落点、惯性滚轮、ex-Gaussian 击键时序，以及 ASCII 键码 / Unicode 动态 XKB（含 CJK 与 Emoji）/ 剪贴板备份-粘贴-恢复三段式输入策略。
- **结构化优先 + 视觉兜底统一 `@eN` 闭环**：统一遵循 `Perceive → Ground (@eN) → Act → Verify`，签发 1k–3k token 紧凑 `@e1..@eN` 快照：
  - **Browser L0 / L0z**：`--remote-debugging-pipe` 原生客户端（零 TCP 9222 端口监听、永不发送 `Runtime.enable` / `Debugger.enable`），支持 Shadow DOM、多 Tab、iframe 与下载魔数嗅探，或切换 `zero_cdp` 零调试标志模式。
  - **Desktop L1 → L4**：`swaymsg` 窗口树 → 常驻 AT-SPI worker（1.5s 硬超时 SIGKILL 自愈，含 Wayland 相对坐标修正）→ pHash 缓存 RapidOCR（PP-OCRv4 mobile）→ Set-of-Mark 叠加、`crop_zoom` 局部高分放大与 `batch_actions` 低延迟宏动作序列。
- **OAuth 2.1 Streamable HTTP MCP & Web Desktop Console**：同一 FastAPI 网关托管 OAuth 2.1（PKCE `authorization_code`、`client_credentials`、`refresh_token`）、`POST /mcp`（Streamable HTTP）与 `/ui`（零构建 noVNC ES Module、AI/人类三态控制权仲裁、`needs_human` 高亮接管、SVG `@eN` 实时感知叠加层、中文直输条、双向文件抽屉、步级 Trace 与 `wf-recorder` 60s 环形 MP4 回放），同时支持 `ghostdesk mcp-stdio` 与内置 OpenAI 兼容多模态代理执行器 `ghostdesk agent-run`。OAuth Bearer 仅作连接级鉴权；MCP 内置环境管理：`env_list` 列出容器、端口与在线状态（按调用方 `allowed_envs` 过滤，并带排他锁信息），`env_create` 新建独立环境（自动分配端口、独立 Profile/workspace，可选立即启动与预上锁），`env_select` 上排他锁后签发 10 位短 `lock_token`（库内仅存哈希，可凭它续期），操作类工具每次调用必须携带 `lock_token` 直接路由到对应环境——多并行 subagent 共用同一条 MCP Bearer 连接也可凭各自 `lock_token` 隔离操作；另有 `env_unlock` / `env_stop`（默认释放锁）/ `env_delete`。
- **安全隔离与持久化 Profile**：fail-closed `SafetyReviewer` 高危动作拦截、不可信屏幕文本边界隔离、宿主机 RFC1918/链路本地网段出网屏蔽，以及 Profile 原子快照、克隆与一键回滚。

## 环境治理、观测与双轨执行

### 环境治理与排他锁

- `env_list` / `env_create` / `env_select` / `env_unlock` / `env_stop` / `env_delete`：`env_select` 必填 `agent_name`+`purpose` 并返回 10 位短 `lock_token`（库内仅存哈希，可凭它续期并用于后续每次操作类工具路由）；`env_stop` 默认释放锁（`release_lock=false` 可保留所有权，锁定时仅持锁者可停）；宿主机 CLI `ghostdesk env stop <env>` 与之不同：无 `--force` 时默认保留锁（运维保护，容器停但不放锁，需由持锁者以 MCP `env_unlock` 释放、或宿主机再次以 `--force` 强制释放），加 `--force` 才在停容器后强制释放锁；`env_delete` 须 `confirm == env`、禁止删默认环境，停容器并清理 config/Quadlet/锁/OAuth token 及 `state_dir/envs/<name>` 下的 workspace，**保留 profile 与 `.snapshots`**。
- `allowed_envs` 控制 MCP 客户端可见及可锁定的环境范围（支持 `["*"]` 全环境）；除 `ENV_MANAGEMENT_TOOLS`（`env_*`）外，所有操作类工具（包括 `profile_list`/`session_snapshot`/`file_stage`/`request_human`）均必填并携带 `lock_token`：未传回 `lock_token_required`、无效或已过期回 `invalid_lock_token`、跨客户端盗用回 `lock_not_owned`、尝试抢占已被他人锁定的环境调 `env_select` 回 `env_locked`+`locked_by`。`/ui` 人类通道不受锁阻塞。

### 统一观测与检索

- `observe(mode=...)`：`auto|markdown|browser|desktop|ocr|visual`（`text` 为 `markdown` 别名），`scope/view=main|viewport|document|desktop`（markdown 默认 `main` 去噪、browser 默认 `viewport`、desktop 默认活跃窗口，`scope="desktop"` 才跨窗概览），另有 `window_id`、`region=[x,y,w,h]`、`diff`+`base_snapshot_id`、`query`、`include_controls`。Browser 的 markdown 模式回填实时表单态并内联 `@eN`，browser 模式保留语义分组、侧边栏预算 ≤20%、真实 `scroll_y` 与 `|SCROLL|`；Native 走常驻 AT-SPI worker（1.5s 硬超时 SIGKILL 自愈），默认只扫活跃窗口。
- `ui_find`：全页/全窗检索（`text` 子串、`pattern` 正则、`role`、`selector`（仅 Browser）、`checked`、`near_text` 消歧），不受 observe 显示预算限制，返回结构化 JSON（含 `total`、`matches`、`elements`、`snapshot_id`、`untrusted_content`），命中即注册为当前快照的 `@eN`；`scroll` 默认 `unit="viewport"`（`amount=0.8` 滚 80% 屏），`scroll_to` 按 `ref`/`selector`/`text`/`percent` 滚动到位；`batch_actions(verify="end")` 整批只在末尾验一次（上限 80 步），单步工具的 `verify=full|light|none` 控制动作后校验深度；`terminal_exec(background=true)` 支持以 `job_id` 轮询后台任务（前台上限 120s、后台上限 600s）；`file_stage` 支持 128 MiB 双向文件传输。
- 坐标：`click`/`hover`/`drag`/`type` 的 `coord_space` 默认 `screen`（物理像素），也可显式用 `norm1000`（0–999 屏幕千分比）免疫截图缩放。

### 双轨执行：`browser_eval` 与 `ui_action`

- **高风控轨道（默认）**：零 JS，用 `observe(mode="markdown")` + `ui_find` + `batch_actions` 完成读页与操作。
- **低风控轨道 `browser_eval`**：无 JS 内容拦截、agent 完全控制——仅 env 排他锁与桌面 ActionLock（`needs_human` 接管）通过后即可执行任意表达式（cookie/storage 读取、绝对/私网 `fetch`、`eval`/`Function`、HTML 载体等均可用）。默认在隔离世界执行（`Page.createIsolatedWorld` 后 `Runtime.evaluate`，**永不** `Runtime.enable`；`world="main"` 才走主世界），`timeout_s` 默认 10s、上限 30s（host HTTP 超时随之放宽）；返回值经 `sanitize_untrusted_text` 与 `[UNTRUSTED_PAGE_CONTENT]` 隔离并截断至 12KB，JS 异常结构化回传。
- **原生语义动作 `ui_action`**：`action="invoke"` 调 AT-SPI 默认动作（或 `action_name` 指定动作），`action="set_value"` 经 EditableText/Value 写控件值；用 `ref`（优先）或 `text` 子串+`index` 在活跃窗口全树定位，动作后 light verify（`verify=full|light|none`，默认 `light`）。控件无 Action/Value 接口时回结构化错误（含 role/actions 清单），不会假成功。
- **分层 `SafetyReviewer`**：仅保留高危防御与边界隔离——`NetworkGuard` 阻断控制面/内网 SSRF 与沙箱逃逸，`terminal_exec`/`app_launch` 拦截 Chrome 凭据库访问（单次 `block`，不锁死桌面）与高危破坏性命令，`click`/`ui_action` 仅对高危支付/删库等触发 `needs_human` 确认；不对网页/表单打字（`type`）或观察到的页面文本施加粘性反越狱锁死，亦不对未配置 LLM Reviewer 的中风控通信标签误锁桌面。

### 错误语义：503 vs 504

- `503 env_offline`：连不上 daemon（连接错误），按提示携带已持有的 `lock_token` 调用 `env_select(..., lock_token=..., start_if_down=true)` 拉起后重试原调用一次，不要对失败调用死循环重试。
- `504 action_timeout`：daemon 仍在线、长操作可能仍在执行——先 `observe`/`screenshot` 核查现状，**不要重启环境**，确认无变化后再重试。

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
ghostdesk up --driver podman_quadlet --gpu intel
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
ghostdesk gateway --host 127.0.0.1 --port 18080
# 在宿主机执行 `ghostdesk ui` 获取一次性入口链接（bootstrap token 600s，登录后 session cookie 12h），
# 再打开该链接（http://127.0.0.1:18080/ui）进行实时观察或 HITL 人工接管
```

### 3. 注册 MCP 客户端与运行多模态 AI 代理

```bash
# 创建绑定到 default 沙箱环境的 OAuth 2.1 客户端凭据
ghostdesk mcp-client create --label my-agent --env default

# 直接使用内置 OpenAI 兼容多模态 Agent Runner 通过 MCP 驱动桌面/浏览器任务
ghostdesk agent-run \
  --gateway-url http://127.0.0.1:18080 \
  --api-base https://api.openai.com/v1 \
  --model gpt-4.1 \
  --prompt "打开浏览器搜索今日热点并整理摘要"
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
