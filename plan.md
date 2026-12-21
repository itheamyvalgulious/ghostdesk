# GhostDesk 完整优化与重构方案

> 本文整合三部分输入并全部回溯至源码级根因：
> 1. **多 Agent 环境治理需求**：`env_stop` / `env_delete` / 排他锁（`env_lock`）与 OAuth 可见范围收敛；
> 2. **60 题 Canvas 实战踩坑复盘**：长表单读题/勾选/回读、坐标偏移、快捷键异常、超时误报离线、安全拦截连带锁死与高延迟；
> 3. **行业架构调研 + 原生桌面侧源码审计**：吸收 DeepSeek Harness (`deepseek-ai/deepseek-harness` 2026-12-14 CUA)、OpenAI Codex、Perplexity Comet、Dia、browser-use、Crawl4AI 的观测范式，打通 Browser 与 Native Desktop（Sway / AT-SPI2 / RapidOCR / SoM）两端。

---

## 一、已拍板的关键决策

| 决策项 | 最终决定 |
|---|---|
| 环境上锁入口 | `env_select` 时上锁，必填 `agent_name`、`purpose`，返回明文 `lock_token`（仅返回一次，库内仅存哈希） |
| 锁释放与续期 | 新增 `env_unlock(lock_token)`；TTL 到期惰性失效；同持有者带 `lock_token` 调 `env_select` 续期 |
| `env_stop` 行为 | 停容器并**默认释放锁**（`release_lock=true`），可选传 `release_lock=false` 保留所有权；锁定时仅持锁者可停 |
| `env_delete` 范围 | 停容器 + 删 config / workspace / quadlet / 锁 / 该 env 全部 OAuth/UI token，**保留 profile 与 snapshots**；禁止删 `default_env`；需 `confirm == env` |
| OAuth 边界 | `allowed_envs` 只控制可见范围，**取消「未锁放行」**——所有非 env 管理工具必须先经 `env_select` 持锁 |
| `scroll` 默认单位 | **直接切换**为 `unit="viewport"`（`amount=0.8` = 80% 屏），不再以反直觉的 `axis` 作为默认值 |
| `browser_eval` 策略 | **无 JS 内容拦截、agent 完全控制**：`browser_eval` 直接可用（隔离世界，仍永不调用 `Runtime.enable`），仅受 env 排他锁与桌面 ActionLock 约束，不做任何表达式审查/开关门禁；零 JS 的 `observe`/`ui_find`/`batch_actions` 轨道仍保留 |
| 登录持久化定位 | 修复 [entrypoint.sh](file:///home/ithea/projects/ghostdesk/image/entrypoint.sh#L89-L106) `0.5s` 粗暴 `SIGKILL`（改为 16s 轮询宽限，部署侧 `TimeoutStopSec`/`stop_grace_period` 已对齐 25s）+ 靠 `env_lock` 杜绝抢占重启；`RestoreOnStartup` 作为可选配置项，不强行承诺服务端 Session Cookie 跨重启永久有效 |

---

## 二、整体架构总览（Browser + Native 一体化）

```mermaid
flowchart TD
    Agent["MCP Client / Agent"] --> Gate["Host Gateway / MCP Dispatcher"]
    Gate --> EnvGov["模块 1: 环境治理与排他锁\nenv_list/create/select/unlock/stop/delete\nSQLite env_locks + allowed_envs"]
    Gate --> Review["模块 4: 分层 SafetyReviewer\nblock(单次拒) vs needs_human(桌面锁)\n503 env_offline vs 504 action_timeout"]
    Review --> Daemon["Sandbox Daemon (127.0.0.1:44780)"]

    Daemon --> Browser["Browser 通道 (Pipe CDP, 零 Runtime.enable)"]
    Daemon --> Native["Native Desktop 通道 (Sway + 常驻 AT-SPI2)"]

    Browser --> B1["observe(markdown): DOMSnapshot 主内容去噪 + 内联控件 @eN"]
    Browser --> B2["observe(browser): 语义分组 + diff + 侧边栏<=20% + |SCROLL|"]
    Browser --> B3["ui_find: 零 JS 全页 grep / CSS / role / checked"]
    Browser --> B4["browser_eval (IsolatedWorld, 无内容拦截)"]

    Native --> N1["observe(markdown/text): AT-SPI 全文 Text -> OCR 段落回退"]
    Native --> N2["observe(desktop): 默认 active_window / window_id + 常驻 worker + diff"]
    Native --> N3["内容区覆盖率驱动 RapidOCR + SoM 图标补盲"]
    Native --> N4["ui_find(全窗树) + ui_action(AT-SPI invoke / set_value)"]

    Daemon --> Input["模块 3: 精准交互与极速 Verify\n修复 Ctrl+A/V Shift bug | screen_px & norm1000\nscroll(viewport) & scroll_to | 轻量 Verify & batch(end)"]
```

---

## 三、模块 1：多 Agent 环境治理与排他锁

### 1.1 锁存储（新建 `src/ghostdesk/host/env_lock.py`）
复用 `cfg.oauth_db_path`（SQLite `oauth.db`），跨进程（网关与 stdio）共享原子互斥：

```sql
CREATE TABLE IF NOT EXISTS env_locks (
    env TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    purpose TEXT NOT NULL,
    lock_token_hash TEXT NOT NULL,   -- SHA-256 哈希，明文仅 acquire 时返回一次
    acquired_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
```

- **原子抢锁**：`BEGIN IMMEDIATE` → 删除 `expires_at <= now` 的过期行 → `INSERT`，主键约束防并发竞态。
- **同持有者续期**：同 `client_id` 且 `lock_token` 哈希匹配时仅延长 `expires_at`（不换发 token）。
- **信息脱敏**：对外公开视图仅含 `{agent_name, purpose, acquired_at, expires_at}`，绝不返回 `lock_token_hash`。
- **身份边界**：锁身份以 OAuth `client_id` 为准（stdio 记为 `local-stdio`），`agent_name` 仅作展示用途；约定每 agent 分配独立 `mcp-client`。

### 1.2 OAuth 可见范围（[oauth.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/host/oauth.py)）
- 客户端默认**全局/环境无关**：`mcp_clients.env` 存空串，`allowed_envs` 默认 `["*"]`（所有环境），不再绑定 home env，`client_id` 形如 `gd-xxxxxxxxxxxx`。
- `allowed_envs TEXT`（JSON 数组）显式传入时按原样去重保存（不做 home env 注入）；启动时经 `PRAGMA table_info` 自动 `ALTER TABLE` 迁移，老行仍按 `[env]` 解释。
- `redirect_uris` 支持精确 URI 及安全前缀通配 `https://host/path/*`（host 不得含通配、无 query/fragment/`..`，匹配时要求同 scheme=https、同 netloc 且路径前缀命中），用于 `https://oauth-redirect.googleusercontent.com/r/*` 等云端回调。
- `list_clients` 默认只返回启用中的客户端（`include_disabled=True` 才含已 revoke 行）；新增 `delete_client`（永久删除，拒绝 `local-stdio`）与 `prune_disabled_clients`（批量清理 disabled 行及其 tokens/codes/refresh）。
- 新增 `revoke_env_credentials(cfg, env)`：撤销该 env 的 `mcp_tokens`、`oauth_codes`、refresh 及 `ui_tokens/ui_sessions`。
- CLI `mcp-client {create,list,revoke,delete,prune}`：`create` 用可选 `--allow-env a,b`（省略即 `["*"]`）与可重复 `--redirect-uri`；`list --all` 才显示 disabled；移除 `--env`。

### 1.3 MCP 环境工具契约（[mcp_tools.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/host/mcp_tools.py)）

| 工具 | 关键行为 |
|---|---|
| `env_list` | 按调用方 `allowed_envs` 过滤（stdio 看全部）；每项新增 `lock`（未锁为 `null`）；`allow_js_eval` 为 deprecated 恒 `true` 兼容字段 |
| `env_create` | 新增可选 `agent_name`+`purpose`（成对提供则在启动前先上锁并返回 `lock_token`）、deprecated/no-op 的 `allow_js_eval`（仅兼容落盘、不门禁）；创建成功后自动将新 env 加入调用方 `allowed_envs` |
| `env_select` | 必填 `env`、`agent_name`、`purpose`，可选 `lock_token`（续期）、`lock_ttl`（上限 86400）。顺序：校验 `allowed_envs` → 尝试上锁（被他人锁定时**不拉起容器**，直接回 `env_locked` + `locked_by`）→ 成功后 `start_if_down` → 签发 Bearer，返回 `lock_token` 与 `lock_expires_in` |
| `env_unlock`（新） | 必填 `env`、`lock_token`；验哈希删行；未锁时返回 `ok: true, was_locked: false` |
| `env_stop`（新） | 参数 `env`、`lock_token`（锁定时必填）、`release_lock=true`（**默认释放锁**）。调用 `asyncio.to_thread(driver.down)`，停容器成功后按 `release_lock` 删锁 |
| `env_delete`（新） | 参数 `env`、`confirm`（须等于 `env`）、`lock_token`（锁定时必填）。拒绝删 `cfg.default_env`；依次执行：`driver.down()` → `driver.remove(env)`（[container.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/host/container.py)，Quadlet 同步清理 `.container` + `daemon-reload`）→ `revoke_env_credentials` → 删锁 → `config.delete_env(name)`（[config.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/host/config.py)）→ 仅当 workspace 位于 `state_dir/envs/<name>` 下时 `rmtree`；**保留 profile 与 `.snapshots`** |

### 1.4 统一持锁门禁 & 下游适配
- `dispatch_mcp_tool` 中，除 `env_list/create/select/unlock/stop/delete` 外的所有工具（含 `profile_list`/`session_snapshot`/`file_stage`/`request_human`）在进入 `SafetyReviewer` 前统一校验锁：无锁/过期回 `env_not_locked`，他人持锁回 `env_locked` + `locked_by`。`/ui` 人类通道不受此锁阻塞。
- [agent_runner.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/host/agent_runner.py) 接入开跑前 `env_select` 上锁 + 结束尽力 `env_unlock`。
- [cli.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/host/cli.py) 新增宿主机运维兜底：`ghostdesk env {list, stop, delete --confirm, unlock --force}`。

---

## 四、模块 2：统一观测与检索重构（Browser + Native 一体化）

解决当前 `observe` 最大的结构性问题——**不再用一张拍平、无状态、按文档头截断的 120 行表硬扛所有任务**。

### 2.1 `observe` 统一接口升级

新增/规范化参数（同时作用于 Browser 与 Native）：
- `mode`: `"auto" | "markdown" | "browser" | "desktop" | "ocr" | "visual" | "text"`（`text` 保留作 `markdown` 的兼容别名）
- `scope` / `view`: `"main" | "viewport" | "document" | "desktop"`（`markdown` 默认 `"main"` 去噪；`browser` 默认 `"viewport"`；`desktop` 默认聚焦当前活跃窗口）
- `window_id`: 原生桌面指定目标窗口 ID（不必先抢焦点才能观察）
- `region`: `[x, y, w, h]` 物理屏幕区域裁剪观测
- `diff`: `bool = false` + `base_snapshot_id`（增量 diff，仅返回相对基线新增 `+`、状态变化 `~`、移除 `-` 的节点）
- `query`: 可选关键词过滤（用于 `markdown` 模式按相关性筛块，类似 Crawl4AI `BM25ContentFilter`）
- `include_controls`: `bool = true`（`markdown` 模式是否在正文中内联表单态与 `@eN` 句柄）

### 2.2 Browser 侧实现（[adapter.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/sandbox/browser/adapter.py)，严格零 `Runtime.enable`）

1. **`mode="markdown"`（网页阅读模式 / Crawl4AI `fit_markdown` 级）**：
   - 基于 `DOMSnapshot`（含 computed styles、layout bounds、node tree、attrs、text nodes）在 Python 侧执行 **主内容裁剪**：自动剔除 `<nav>`/`<aside>`/`<header>`/`<footer>`、`role="navigation|banner|complementary"`、`position: fixed|sticky` 导航栏，以及高链接/低正文密度的目录列表（如左侧导航 + 右侧 60 题索引）。
   - 按块级标签（`H1–H6 / P / LI / TR / FIELDSET / BLOCKQUOTE / PRE`）输出结构化 Markdown 换行，彻底告别当前 `join(" ")` 压成单行。
   - **回填实时表单态并内联 `@eN`**：从 `DOMSnapshot` 读取最新 `checked`/`value`，输出如 `- [ ] (@e41 radio) True` / `- [x] (@e42 radio) False`，并注册到当前 snapshot 供直接点击或交前回读。
   - 真正实现 `scope="viewport"` 与 `offset`/`max_chars` 分页 + `query` 关键词块过滤。

2. **`mode="browser"`（交互树升级）**：
   - **修复 AX 无名控件 bug**：[adapter.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/sandbox/browser/adapter.py#L1351-L1363) 在 AX 节点 `name` 为空时补调 `_label_text_for(b_id)`。
   - **保留最小语义分组**：输出保留 `heading / fieldset / radiogroup / dialog` 分组标题或给每个 radio/checkbox 附带所属题干/组名，避免 60 个 `"False"` 失去归属。
   - **侧边栏预算上限**：`fixed/sticky` 或 `<nav>/<aside>` 元素至多占 `max_elements` 的 20%，绝不挤掉主视口表单。
   - **修复 `scroll_y` 恒 0 与内嵌滚动容器**：主文档优先取 `cssLayoutViewport.pageY` / `cssVisualViewport.pageY`（而非 `offsetY`）；同时识别 `overflow-y: auto|scroll` 且内容溢出的内嵌滚动容器，标注 `|SCROLL|` 并汇报其 `scroll_y` / `scroll_height`（供 `scroll` 与视口判定使用）。
   - **去无谓 AT-SPI 冷启**：[daemon.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/sandbox/daemon.py#L700) 仅在 Sway 窗口树存在 `floating` 窗口时才调用 AT-SPI 检测文件弹窗（砍掉每次 `observe(mode="browser")` 200–350ms 固定税）。

### 2.3 Native Desktop 侧实现（[atspi.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/sandbox/desktop/atspi.py)、[daemon.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/sandbox/daemon.py)）

1. **常驻隔离 AT-SPI2 Worker**：
   - 将一次性 `fork+exec python3` 改为常驻独立辅助子进程（stdin/stdout NDJSON-RPC）；单次调用仍强制 `1.5s` 硬超时，卡死即 `SIGKILL` 并下次懒重启。正常查询冷启从 200–350ms 降至 **10–30ms**。
2. **默认聚焦活跃窗口 + `window_id` 作用域**：
   - `observe(mode="desktop")` 默认只采集 `active_window`（按 `target_pid` / `window_id` 过滤），杜绝后台应用从 `app_idx=0` 吃光 250 节点和 1.5s 超时；传 `scope="desktop"` 时才跨窗口概览。
3. **穿透深层树 + 修复角色 + 分组输出**：
   - 无名布局容器（`filler`/`panel`/`section`/`grouping`/`scroll pane`/`viewport`）**不消耗 `max_depth` 预算**，保证 GTK4/Qt6/Electron/LibreOffice 深层控件可见；
   - 修复 `"radio button" -> "radio"`（原错误归为 `"checkbox"`，[atspi.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/sandbox/desktop/atspi.py#L39)）；
   - 输出保留窗口/菜单栏/工具栏/面板/对话框分组缩进，并记录每个控件支持的原生 `actions`（如 `click`/`activate`/`toggle`），支持 `diff=true`。
4. **原生精确正文阅读（`mode="markdown" | "text"`）**：
   - 解除 [atspi.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/sandbox/desktop/atspi.py#L707) 的 200 字符硬截断，优先通过 AT-SPI `Text` 接口提取窗口内多段文本并分页；仅当目标窗口无 AT-SPI 文本（如自绘/Wine/PDF 图像）时回退 RapidOCR 并按行纵坐标聚类重建段落换行。
5. **智能视觉补盲（替代僵硬的 `interactive_cnt < 3`）**：
   - [daemon.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/sandbox/daemon.py#L732) 改为按**主体内容区覆盖率**判断：排除窗口顶部 ~80px 标题/菜单/工具栏后，若主体区域内 AT-SPI 控件稀少或覆盖率极低，自动对该主体 ROI 触发 **RapidOCR + `SomAnnotator.detect_icon_candidates`** 并去重融合，解决 Electron/Qt/Wine 仅暴露外框按钮导致内容区全盲的问题。

### 2.4 新增统一全范围检索工具：`ui_find`（Browser + Native 通用）

参考 `browser-use` (`search_page` / `find_elements`) 与 Dia (`locator.find`)，**不滚动、不受 120 显示预算限制**，1 次调用定位全页/全窗目标：
- **参数**：`text`（子串）、`pattern`（正则）、`role`、`selector`（Browser CSS）、`checked`（`true|false|any`）、`near_text`（就近消歧，如 `text="False", near_text="Question 17"`）、`in_viewport`、`window_id`、`offset`、`limit`（默认 20）。
- **Browser 端**：零 JS 遍历 `DOMSnapshot` / `DOM.querySelectorAll` / `AXTree`，返回 `total` 总数、匹配列表（含前后文片段、滚动进度百分比、`checked`/`value`、附近控件 `@eN` 并注册进当前 snapshot）。
- **Native 端**：在目标窗口全量 AT-SPI 树中检索（突破 250 渲染上限），未命中时回退当前视口 OCR，同样返回 `total` + 匹配项 + `@eN`。

### 2.5 快照时效明确化与 `crop_zoom` 标尺
- [daemon.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/sandbox/daemon.py#L1739) `screenshot` 返回体明确区分 `latest_observe_snapshot_id`、`snapshot_age_ms`、`snapshot_stale: bool`（发生导航/滚动/窗口变化即标 `true`），不再误导 agent 复用过期引用。
- `crop_zoom` 新增可选 `grid: bool = false`：在裁剪图边缘叠加**物理屏幕 X/Y 刻度线**，即使人工看图定位也不受 VLM 重采样缩放干扰。

---

## 五、模块 3：精准交互、双轨执行与延迟压降 5–10x

### 3.1 快捷键大小写 Bug 修复（[input_client.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/sandbox/input_client.py#L1144-L1156)）
- 组合键中只要包含非 Shift 修饰键（`Ctrl`/`Alt`/`Super`），单字母主按键（如 `Ctrl+A`、`Ctrl+V`、`Ctrl+L`、`Ctrl+C`）一律按小写 keysym 发送，**不再因大写自动附加 `Shift_L`**；只有显式写出 `Shift`（如 `Ctrl+Shift+A`）或无修饰键的单独大写字符（`press("A")`）才加 Shift。

### 3.2 坐标系彻底统一（物理像素 + 千分比）
- `click` / `hover` / `drag` / `type` 的默认 `coord_space` 改为 **`"screen"`**（物理屏幕像素）；移除默认 `"auto"` 按历史 `observe(include_screenshot=True)` 1280px 截图偷偷缩放物理坐标的隐患（[daemon.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/sandbox/daemon.py#L870), [L1017](file:///home/ithea/projects/ghostdesk/src/ghostdesk/sandbox/daemon.py#L1017)）。
- 新增 **`coord_space="norm1000"`**（0–999 屏幕千分比，借鉴 DSH CUA `relative: true`），彻底免疫任何 VLM 客户端对截图的缩放。
- `observe` 中 `[offscreen]` 元素不再输出误导性超大/负坐标，改标 `@[offscreen]` 并提示用 `ref` 自动滚入。

### 3.3 `scroll` 默认切换 + `scroll_to` + 精准 `click(text)`
- **`scroll` 默认切为 `unit="viewport"`**（`amount=0.8` 滚 80% 屏；显式支持 `px` / `notch` / `axis`）；原生非 Chrome 窗口按窗口高度估算或推荐使用 `unit="notch"`；自动识别视口中心的首个可滚动祖先容器；返回值新增真实 `scroll_y_before` / `scroll_y_after` / `doc_height` / `at_top` / `at_bottom`。
- **新增 `scroll_to`**：支持 `ref` / `selector` / `text` / `percent`（0.0–1.0），Browser 端复用 `DOM.scrollIntoViewIfNeeded`，Native 端支持滚入/分页定位。
- **`click(text=...)` 增强**：支持 `role`、`index`、`near_text` 消歧；若 `latest_snapshot` 未命中自动调用一次 `ui_find` 兜底。
- **`type` 增加 `preserve_clipboard: bool = true`**：避免与目标页剪贴板操作抢时序。

### 3.4 双轨执行：高风控零-JS vs 低风控 `browser_eval` + 原生 `ui_action`

1. **低风控轨道 — `browser_eval`（无 JS 内容拦截、agent 完全控制）**：
   - 无 `allow_js_eval` 开关门禁（该配置键仅 deprecated 兼容解析/落盘）：仅 env 排他锁与桌面 ActionLock 通过后即可执行任意表达式；零-JS 的 `observe(mode="markdown")` + `ui_find` + `batch_actions` 轨道仍可选用。
   - **严格保持零 `Runtime.enable`**：默认调用 `Page.createIsolatedWorld` 获取 `executionContextId`，再调 `Runtime.evaluate(contextId=..., returnByValue=True, awaitPromise=True)`（仅显式 `world="main"` 时走主世界）；默认超时 10s。
   - 不做任何 JS 表达式静态审查/拦截/改写；返回值经 `sanitize_untrusted_text` + `[UNTRUSTED_PAGE_CONTENT]` 隔离并限长（默认 12KB）。
2. **原生语义动作 — 新增 `ui_action`**：
   - 支持 `action="invoke"`（调用 AT-SPI `do_action` 触发默认动作，可选 `action_name`）和 `action="set_value"`（通过 AT-SPI `EditableText`/`Value` 写入控件值），用于高准确度操作原生复选框、菜单项、树节点、滑块和输入框。

### 3.5 延迟压降 5–10x（[daemon.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/sandbox/daemon.py#L1024-L1034), [L1836-L1892](file:///home/ithea/projects/ghostdesk/src/ghostdesk/sandbox/daemon.py#L1836-L1892)）
- **瘦身 `_post_verify_context()`**：停止在每次动作后调用完整 `browser.observe(max_elements=80)`（砍掉每步 1–3 秒的 `DOM.getDocument(pierce=True)` + `DOMSnapshot` + 上百次 `getBoxModel`）与原生全量 AT-SPI 扫描；改为轻量探针（`get_browser_state` + Sway 活跃窗口 + 帧差，仅 URL/标题/窗口变化时才补充增量结构与 HITL 复检）。
- 单步交互工具新增 `verify: "full" | "light" | "none"`（`hover`/`scroll` 默认 `"light"`）。
- **`batch_actions` 优化**：新增 `verify: "end" | "each" | "none"`（**默认 `"end"`**，整批连续执行后仅做一次 Verify），步数上限由 25 扩至 80，60 题批量勾选可从数分钟压到秒级。

---

## 六、模块 4：稳定性、门禁去粘性与桌面几何

1. **拆分 503 离线与 504 超时**（[mcp_tools.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/host/mcp_tools.py#L718-L753)）：
   - `ConnectError` / `ConnectTimeout` → `503 env_offline`（提示 `env_select(start_if_down=true)`）；
   - `ReadTimeout` / `WriteTimeout` → **`504 action_timeout`**（明确提示 daemon 仍在线、长操作可能仍在执行，先 `observe` 检查，**勿重启环境**）；
   - 动态超时：`type(strategy="key")` 按 `max(65, len(text)*0.35 + 15)`，`batch_actions` 按 `max(90, len(steps)*4 + 20)`。
2. **安全拦截分层，消除「连带锁死」**（[reviewer.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/host/reviewer.py#L363-L375), [mcp_tools.py](file:///home/ithea/projects/ghostdesk/src/ghostdesk/host/mcp_tools.py#L1021-L1064)）：
   - `CREDENTIAL_STORE_ACCESS`（`terminal_exec` 碰 Chrome `Cookies/Login Data/Local State`）由 `needs_human` 改为 **`verdict="block"`**——拒掉该次命令并给出 `steering_prompt`，**不触发桌面级 `needs_human` 锁**；
   - 桌面 `ActionLock` 记录 `lock_origin` 与 `locked_since`；当因人工协助请求或高危确认处于 `needs_human` 锁态时，后续被拒操作显式返回 `desktop_locked_by_previous_event: true`、`lock_origin` 与解锁指引，彻底消除排障误导。
3. **优雅关机与窗口稳定**：
   - [image/entrypoint.sh](file:///home/ithea/projects/ghostdesk/image/entrypoint.sh#L89-L106)：`SIGTERM → SIGKILL` 宽限由 `0.5s` 升至**最长 16s 轮询等待**（部署侧 `TimeoutStopSec`/`stop_grace_period` 已对齐 25s），保障 Chrome SQLite/LevelDB 刷盘；[image/chrome-policy.json](file:///home/ithea/projects/ghostdesk/image/chrome-policy.json) 支持通过环境变量/配置可选启用 `RestoreOnStartup=1`。
   - [image/sway.conf.tmpl](file:///home/ithea/projects/ghostdesk/image/sway.conf.tmpl)：增加 `for_window [app_id="foot"] floating enable, resize set 900 600`，避免终端将 Chrome 挤到左半屏导致视口与坐标基准跳变。

---

## 七、分阶段实施路线与主要涉及文件

| 阶段 | 范围 | 核心文件 |
|---|---|---|
| **Phase 0：基线整理** | 核验并按主题提交工作区已有的 12 个未提交改动与 4 个新单测 | 现有 diff 文件 |
| **Phase 1：环境治理 + 高危止血** | `env_lock` / `env_unlock` / `env_stop`(默认解锁) / `env_delete` / `allowed_envs` + `agent_runner` / `cli env`；修复 `Ctrl+A/V` 误加 Shift、`ReadTimeout` 拆 504、`CREDENTIAL_STORE` 改 `block` + 锁态诊断、`coord_space` 默认 `screen` + `norm1000`、`entrypoint.sh` 16s 关机（部署侧 25s 宽限）、`sway.conf.tmpl` 浮动终端 | `host/env_lock.py`(新), `host/oauth.py`, `host/config.py`, `host/container.py`, `host/mcp_tools.py`, `host/reviewer.py`, `host/agent_runner.py`, `host/cli.py`, `sandbox/input_client.py`, `sandbox/daemon.py`, `image/entrypoint.sh`, `image/sway.conf.tmpl` |
| **Phase 2：观测/检索重构 + 提速** | Browser `observe(mode="markdown")` 主内容去噪与内联表单、`observe(mode="browser")` 分组/侧边栏上限/真实 `scroll_y`/`\|SCROLL\|`/diff/radio label 修复；Native 常驻 AT-SPI worker、`window_id`/默认聚焦活跃窗、无名容器免深度、全文 `Text`、内容区覆盖率 OCR+SoM；统一 `ui_find`；`scroll` 切默认 `viewport` + `scroll_to`；轻量 Verify + `batch_actions(verify="end")` + `screenshot` 时效 + `crop_zoom(grid)` | `sandbox/browser/adapter.py`, `sandbox/desktop/atspi.py`, `sandbox/daemon.py`, `sandbox/verify.py`, `sandbox/vision/som.py`, `sandbox/input_client.py`, `host/mcp_tools.py`, `models.py` |
| **Phase 3：双轨 `browser_eval` + 原生 `ui_action`** | 无 `Runtime.enable` 隔离世界 `browser_eval`（无 JS 内容拦截、agent 完全控制，仅锁门禁）；原生 AT-SPI `ui_action`（`invoke`/`set_value`）；文档与 README 同步 | `sandbox/browser/cdp.py`, `sandbox/browser/adapter.py`, `sandbox/desktop/atspi.py`, `sandbox/daemon.py`, `host/config.py`, `host/reviewer.py`, `host/mcp_tools.py`, `README.md` |

---

## 八、验证矩阵

| 验证维度 | 关键用例与断言 |
|---|---|
| **环境锁与停删**（`test_env_lock_unit.py`） | 双 agent 抢锁第二个回 `env_locked`（含 `locked_by`、无 token、且不调 `driver.up`）；同持有者带 token 续期成功、错 token 拒绝；TTL 过期后他人接管；未锁调非管理工具有 `env_not_locked`；`env_stop` 默认释放锁、`release_lock=false` 保留锁；`env_delete` 拒删 `default`/confirm 不符/他人锁，删后 config/锁/token/workspace 清理完毕且 profile/snapshots 完好、端口可复用；`allowed_envs` 隔离；DB 内无明文 token |
| **快捷键与坐标/超时/门禁** | `press("Ctrl+A")` / `press("Ctrl+V")` 不发 `Shift_L`，`press("Ctrl+Shift+A")` 发 `Shift_L`；`click(x,y)` 默认 `screen` 不受 1280px 截图缩放影响，`norm1000` 正确换算；`ReadTimeout` 返 `504 action_timeout` 而非 `503 env_offline`；`ls Cookies` 返回 `blocked` 且后续 `hover`/`click` 不被锁死 |
| **Browser 观测与双轨执行** | 含固定侧边栏（60 题目录）+ 主体 60 题单选的模拟页面：`observe(mode="markdown")` 滤掉侧边栏并保留题干与 `[x]/[ ] (@eN)`；`ui_find(text="False", near_text="Q17")` 精准消歧；`observe(diff=true)` 仅返回变化项；内嵌 `overflow:auto` 容器 `scroll_y` 非 0；`browser_eval` 无内容拦截直接隔离世界执行且 `sent_cdp_methods` **严格不含 `Runtime.enable`**（`allow_js_eval` 仅 deprecated 兼容字段，不门禁） |
| **Native Desktop 观测与动作** | 常驻 AT-SPI worker 热查询延迟低且卡死时 1.5s 内 `SIGKILL` 自愈；默认只扫 `active_window` 不被后台应用挤爆；20 层无名 `panel/filler` 嵌套下深层按钮仍可见；`radio button` 归一化为 `radio`；>200 字文本控件可完整分页读取；外框 3 按钮 + 空内容区触发内容区 OCR+SoM 补盲；`ui_find` 与 `ui_action(invoke/set_value)` 闭环通过 |
| **性能与回归** | `batch_actions(verify="end")` 20 步批处理仅调用 1 次 Verify；现有 smoke 与 M4 OAuth e2e 回归全绿 |
