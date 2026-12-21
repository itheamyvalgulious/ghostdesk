# AGENTS.md — GhostDesk 架构与开发参考

面向 AI 代理与开发者的技术参考：架构细节、环境治理与排他锁协议、观测/执行语义、安全策略、目录结构与测试指南。

面向人类用户的特性介绍与快速开始见 [`README.md`](./README.md)；分阶段实施现状与设计取舍见 [`plan.md`](./plan.md)。

## 1. 定位与当前状态

GhostDesk 是基于容器的纯后台硬件渲染图形界面 **Computer Use** 平台，面向 AI 代理提供真实有头浏览器、通用桌面 GUI 四级感知链路、C 原生 Wayland 拟人化输入守护进程、远程 OAuth 2.1 + Streamable HTTP MCP 网关，以及零构建浏览器桌面前端（Web Desktop Console `/ui`）。

`plan.md` 中的 Phase 1（环境治理与高危止血）、Phase 2（观测/检索重构与提速）、Phase 3（双轨执行：`browser_eval` + 原生 `ui_action`）均已落地；早期 M0–M5 仅为历史验收口径，不再作为当前验收标准。

## 2. 核心架构

### 2.1 基座

- Ubuntu 24.04 + `sway`（`WLR_BACKENDS=headless`）+ XWayland + PipeWire Null Sink + `2GB /dev/shm` + 定制 `deploy/chrome-seccomp.json`。
- 非 root `desktop` 用户运行真实有头 Chrome：零 `--headless`、`--no-sandbox`、`--test-type`、`--disable-dev-shm-usage`、`--disable-gpu`。
- 一键切换 `GPU_MODE=intel|nvidia|hybrid|wsl2|cpu`；同时支持 Linux Rootless Podman Quadlet 与 Docker / Podman Compose（含 Windows WSL2 `/dev/dxg` overlay 与 Wine Windows 应用）。
- 后备驱动 `host_x11` / `host_wayland`：纳管宿主机已有 X11 / Wayland 桌面（用于 `:10` 等真实桌面环境）。

### 2.2 拟人输入引擎 `native/wlr-inputd/`

- C 原生 Wayland 守护进程，直接对接 `zwlr_virtual_pointer_v1` 与 `zwp_virtual_keyboard_v1`（无需宿主机 `/dev/uinput`）。
- 内置 Fitts 定律耗时、三次 Bézier + Minimum-Jerk + 粉红噪声 60–125Hz 连续轨迹、60% 安全框截断二维高斯落点、惯性滚轮、ex-Gaussian 击键时序。
- 输入策略：ASCII 键码 / Unicode 动态 XKB（含 CJK 与 Emoji）/ 剪贴板备份-粘贴-恢复三段式。

### 2.3 结构化优先 + 视觉兜底 `@eN` 闭环

统一遵循 `Perceive → Ground (@eN) → Act → Verify`，签发 1k–3k token 紧凑 `@e1..@eN` 快照。

- **Browser L0 / L0z**：`--remote-debugging-pipe` 原生客户端（零 TCP 9222 端口监听、永不发送 `Runtime.enable` / `Debugger.enable`），支持 Shadow DOM、多 Tab、iframe 与下载魔数嗅探；或切换 `zero_cdp` 零调试标志模式。
- **Desktop L1 → L4**：`swaymsg` 窗口树 → 常驻 AT-SPI worker（1.5s 硬超时 SIGKILL 自愈，含 Wayland 相对坐标修正）→ pHash 缓存 RapidOCR（PP-OCRv4 mobile）→ Set-of-Mark 叠加、`crop_zoom` 局部高分放大与 `batch_actions` 低延迟宏动作序列。

### 2.4 网关与前端

- 同一 FastAPI 网关托管：OAuth 2.1（PKCE `authorization_code`、`client_credentials`、`refresh_token`）、`POST /mcp`（Streamable HTTP）与 `/ui`（零构建 noVNC ES Module）。
- `/ui` 提供：AI/人类三态控制权仲裁、`needs_human` 高亮接管、SVG `@eN` 实时感知叠加层、中文直输条、双向文件抽屉、步级 Trace 与 `wf-recorder` 60s 环形 MP4 回放。
- OAuth Bearer 仅作连接级鉴权；MCP 层另有环境排他锁（见第 3 节）。
- 亦可使用 `ghostdesk mcp-stdio`（本地 Stdio JSON-RPC）与内置 OpenAI 兼容多模态代理执行器 `ghostdesk agent-run`。

## 3. 环境治理与排他锁协议

### 3.1 环境工具

- `env_list`：列出环境、端口与在线状态，按调用方 `allowed_envs` 过滤，并附带排他锁信息。
- `env_create`：新建独立环境（自动分配端口、独立 Profile/workspace，可选立即启动与预上锁）。
- `env_select`：必填 `agent_name` + `purpose`，上排他锁后签发 10 位短 `lock_token`（库内仅存 SHA-256 哈希，可凭它续期）。
- `env_unlock` / `env_stop`（默认释放锁，`release_lock=false` 可保留所有权；锁定时仅持锁者可停）/ `env_delete`。

### 3.2 锁语义

- 所有桌面/锁定类操作工具（含 `profile_list` / `session_snapshot` / `file_stage` / `request_human`）每次调用必须携带 `lock_token`，直接路由到对应环境。错误码：未传 `lock_token_required`、无效/过期 `invalid_lock_token`、跨客户端盗用 `lock_not_owned`、抢占他人已锁环境 `env_locked` + `locked_by`。
- `terminal_exec` 为无锁工具：可选 `env` 直接指定目标，无需 `env_select` / `lock_token`，也不被桌面锁或人工接管阻塞。
- 多并行 subagent 共用同一条 MCP Bearer 连接，也可凭各自 `lock_token` 隔离操作。
- `/ui` 人类通道不受锁阻塞。

### 3.3 `allowed_envs` 与删除保护

- `allowed_envs` 控制 MCP 客户端可见及可锁定的环境范围（支持 `["*"]` 全环境）。
- `env_delete` 须 `confirm == env`；仅当环境 `protected=true` 时拒绝删除。`default` 环境**可删除**，内置宿主机桌面环境 `desktop10` 才是受保护环境。
- 删除动作：停容器并清理 config / Quadlet / 锁 / OAuth token 及 `state_dir/envs/<name>` 下的 workspace，**保留 profile 与 `.snapshots`**。
- 宿主机 CLI `ghostdesk env stop <env>` 与 MCP 语义不同：默认保留锁（运维保护，容器停但不放锁，需持锁者以 MCP `env_unlock` 释放，或宿主机 `--force` 强制释放）；加 `--force` 才在停容器后强制释放锁。

## 4. 统一观测与检索

- `observe(mode=...)`：`auto|markdown|browser|desktop|ocr|visual`（`text` 为 `markdown` 别名）。
- `scope/view`：`main|viewport|document|desktop`（markdown 默认 `main` 去噪、browser 默认 `viewport`、desktop 默认活跃窗口，`scope="desktop"` 才跨窗概览）。
- 其余参数：`window_id`、`region=[x,y,w,h]`、`diff` + `base_snapshot_id`、`query`、`include_controls`。
- Browser markdown 模式回填实时表单态并内联 `@eN`；browser 模式保留语义分组、侧边栏预算 ≤20%、真实 `scroll_y` 与 `|SCROLL|`。
- Native 走常驻 AT-SPI worker（1.5s 硬超时 SIGKILL 自愈），默认只扫活跃窗口。
- `ui_find`：全页/全窗检索（`text` 子串、`pattern` 正则、`role`、`selector`（仅 Browser）、`checked`、`near_text` 消歧），不受 observe 显示预算限制，返回结构化 JSON（含 `total`、`matches`、`elements`、`snapshot_id`、`untrusted_content`），命中即注册为当前快照的 `@eN`。
- `scroll` 默认 `unit="viewport"`（`amount=0.8` 滚 80% 屏）；`scroll_to` 按 `ref` / `selector` / `text` / `percent` 滚动到位。
- `batch_actions(verify="end")` 整批只在末尾验一次（上限 80 步）；单步工具的 `verify=full|light|none` 控制动作后校验深度。
- `terminal_exec(background=true)` 支持以 `job_id` 轮询后台任务（前台上限 120s、后台上限 600s）；`file_stage` 支持 128 MiB 双向文件传输。
- 坐标：`click` / `hover` / `drag` / `type` 的 `coord_space` 默认 `screen`（物理像素），也可显式用 `norm1000`（0–999 屏幕千分比）免疫截图缩放。

## 5. 双轨执行

- **高风控轨道（默认）**：零 JS，用 `observe(mode="markdown")` + `ui_find` + `batch_actions` 完成读页与操作。
- **低风控轨道 `browser_eval`**：无 JS 内容拦截、agent 完全控制——仅 env 排他锁与桌面 ActionLock（`needs_human` 接管）通过后即可执行任意表达式（cookie/storage 读取、绝对/私网 `fetch`、`eval` / `Function`、HTML 载体等均可用）。
  - 默认在隔离世界执行（`Page.createIsolatedWorld` 后 `Runtime.evaluate`，**永不** `Runtime.enable`；`world="main"` 才走主世界）。
  - `timeout_s` 默认 10s、上限 30s（host HTTP 超时随之放宽）。
  - 返回值经 `sanitize_untrusted_text` 与 `[UNTRUSTED_PAGE_CONTENT]` 隔离并截断至 12KB，JS 异常结构化回传。
- **原生语义动作 `ui_action`**：`action="invoke"` 调 AT-SPI 默认动作（或 `action_name` 指定动作），`action="set_value"` 经 EditableText / Value 写控件值；用 `ref`（优先）或 `text` 子串 + `index` 在活跃窗口全树定位，动作后 light verify（`verify=full|light|none`，默认 `light`）。控件无 Action / Value 接口时回结构化错误（含 role / actions 清单），不会假成功。

## 6. 安全策略（当前实现）

分层 `SafetyReviewer` 仅保留高危防御与边界隔离，`verdict` 只有 `approve` / `block` 两种；**不会**自动把桌面切到 `needs_human`。人工接管/交还仅由 `/ui` 接管按钮或显式 `request_human` 触发。

### 6.1 `NetworkGuard`

- **回环地址在任何端口、任何路径上无条件放行**：`127.0.0.0/8`、`::1`、IPv4-mapped `::ffff:127.0.0.0/104`、`localhost`、`*.localhost`，以及解析到回环的通配 DNS（`*.localtest.me` / `*.lvh.me` / `127.0.0.1.nip.io`）。不再按端口白名单或 gateway UI 例外进行门控。
- **仍然阻断**：RFC1918 私网（`10/8`、`172.16/12`、`192.168/16`）、链路本地与 CGNAT（`169.254/16`、`100.64/10`）、IPv6 ULA / link-local（`fc00::/7`、`fe80::/10`）、容器宿主别名（`host.docker.internal`、`host.containers.internal`、`gateway.docker.internal`）、云元数据端点（`169.254.169.254`、`100.100.100.200`、`fd00:ec2::254` 及 metadata 主机名，恒定阻断，不受 `block_private_networks` 影响）。
- 其他阻断：`file://` 指向 `/workspace` 之外的路径、`javascript:` / `vbscript:` 协议。
- 另含 DNS rebinding 下发（`nip.io` / `sslip.io` / `xip.io` 内嵌私网 IP）与整数/十六进制/八进制 IPv4 混淆字面量识别。

### 6.2 主机逃逸与命令拦截

`terminal_exec` / `app_launch` 拦截沙箱逃逸与高危破坏性命令，特征涵盖：`/etc/shadow`、`/etc/sudoers`、SSH 私钥、`docker.sock` / `podman.sock` / `containerd.sock`、`/proc/1/root`、`/proc/sysrq-trigger`、`nsenter`、原始块设备与 `/dev/uinput` / `/dev/mem`。

### 6.3 明确不在拦截范围

- **Chrome 凭证库读取不被 `SafetyReviewer` 拦截**：`Cookies` / `Login Data` / `Web Data` / `Local State` 不在拦截规则内。唯一的隔离手段是沙箱挂载布局——`/profiles` 不应被 `terminal_exec` 的执行 UID 读取（属于挂载层的待改进项，当前未在此处实现）。
- `click` / `ui_action` 仅对高危支付/删库等返回单次 `block`，不施加粘性锁。
- 不对网页/表单打字（`type`）或观察到的页面文本施加粘性反越狱锁死；Prompt-Injection 标记与桌面锁诊断仅作 advisory/diagnostic。
- 不可信屏幕文本另经 `sanitize_untrusted_text` + `[UNTRUSTED_PAGE_CONTENT]` 边界隔离。

## 7. 错误语义：503 vs 504

- `503 env_offline`：连不上 daemon（连接错误）。按提示携带已持有的 `lock_token` 调用 `env_select(..., lock_token=..., start_if_down=true)` 拉起后重试原调用一次，不要对失败调用死循环重试。
- `504 action_timeout`：daemon 仍在线、长操作可能仍在执行——先 `observe` / `screenshot` 核查现状，**不要重启环境**，确认无变化后再重试。

## 8. 目录结构

- `native/wlr-inputd/`：C 原生 Wayland 虚拟键鼠守护进程与自带 wlroots 协议 XML。
- `image/`：OCI `Containerfile`、Chrome Managed Policy、`entrypoint.sh`、`sway.conf.tmpl`。
- `deploy/`：最小化 Chrome userns `chrome-seccomp.json`、Podman Quadlet `ghostdesk.container`、多平台 Compose 编排（`compose.yaml` + `intel` / `nvidia` / `intel-nvidia` / `wsl2` / `restore`）、`nvidia-cdi-podman-fix`。
- `src/ghostdesk/sandbox/`：容器内 Agent Runtime Daemon、四套坐标系 `CoordinateMapper`、`VerifyEngine`、`TraceManager`、无 `Runtime.enable` Pipe CDP 浏览器驱动、Sway/AT-SPI2/RapidOCR/SoM 感知引擎。
- `src/ghostdesk/host/`：宿主机控制面 CLI、OAuth 2.1 授权服务、Streamable HTTP/Stdio MCP 工具网关、`SafetyReviewer`、`NetworkGuard`、环境锁、Profile 快照管理、`GhostDeskAgentRunner` 与零构建静态前端 `static/`。
- `tests/`：`smoke/` 单元与契约测试、`e2e/` 实机验证（含压测、AT-SPI2 假死熔断、Prompt Injection 拦截与 Wine Windows GUI 兼容）。

## 9. 测试与开发

```bash
pip install -e ".[dev]"
pytest tests/smoke tests/e2e -v
```

宿主机网关常驻为 `ghostdesk-gateway.service`（user systemd unit）：

```bash
systemctl --user status ghostdesk-gateway.service
journalctl --user -u ghostdesk-gateway.service -f
```

### 9.1 `README.md` 文档不变量（有测试守护）

`README.md` 内容改动必须满足以下两条，否则 `tests/smoke/` 中的文档契约测试会失败：

1. 必须包含字符串 `podman_quadlet`（驱动名），且**不得**出现 `podman-quadlet`。
2. 必须包含 `localhost/ghostdesk-sandbox:latest`，且**不得**出现其他形如 `localhost/ghostdesk*:<tag>` 的镜像名（例如 `localhost/ghostdesk:latest`）。

对应测试：

```bash
pytest -q tests/smoke/test_host_r29_governance_unit.py -k readme
pytest -q tests/smoke/test_image_deploy_unit.py -k test_deployment_files_image_names_match_config_default
```

镜像名默认值定义在 `GhostDeskConfig.image_name`，被 `deploy/compose.yaml`、`deploy/ghostdesk.container`、`image/Containerfile` 与 `README.md` 共同引用。
