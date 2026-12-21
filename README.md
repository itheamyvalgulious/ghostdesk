# GhostDesk

## 项目简介

GhostDesk 是一个**给 AI 代理用的真实桌面与浏览器操作平台**。它在容器里跑起一套完整、有头的桌面和 Chrome，却完全不占用你的实体屏幕——AI 在里面像人一样点鼠标、敲键盘、读页面；你随时可以在浏览器里观看它的操作，需要时接管，再交还给它。

它既可以开一个隔离沙箱从零开始，也可以直接纳管你已有的宿主机桌面。

---

## 核心功能

### 🖥️ 真实有头桌面与浏览器

不是无头渲染、不是伪浏览器，而是货真价实的桌面会话：完整 Chrome、完整桌面应用、真实 GPU 渲染。

- 支持 Intel / NVIDIA / 双显卡混合 / WSL2 / 纯 CPU 多种硬件加速模式，按机器一键切换。
- 沙箱默认零调试端口、零无头标志，页面看到的和你看到的完全一致。
- 也可以把已有的宿主机桌面（X11 或 Wayland）直接接进来，AI 在真实桌面上操作。

### 🖱️ 拟人化键鼠交互

移动、点击、输入都按真实人类的行为模型来，而不是瞬移和瞬间填表。

- 符合人类习惯的鼠标轨迹、加速减速与落点散布。
- 自然的击键间隔与滚动惯性，不是机械式匀速。
- 支持中文、英文、Emoji 输入，以及快捷键、拖拽、按住拖动多段操作。
- 剪贴板读写，以及把一长串操作打包成批量动作一次下发。

### 👁️ 结构化感知 + 视觉兜底

先读懂页面和界面，读不懂再看图，两条路都走得通。

- 网页可直接读成干净 Markdown 或语义 DOM，保留表单实时状态。
- 全页/全窗检索控件，不受显示长度限制，命中即可直接操作。
- 桌面端读取真实的原生控件树，取不到时用 OCR 与高清截图识别。
- 支持局部高倍放大查看细节，也支持直接执行页面 JS 或调用原生控件语义动作。

### 🧩 多环境隔离与并行协作

一个平台管理任意多个互不干扰的桌面。

- 按需创建、启动、停止、删除独立沙箱，各自拥有独立工作区与浏览器 Profile。
- 每个环境独占锁，多个 AI 代理并行工作也不会互相抢桌面。
- 环境可以在后台常驻，AI 断线重连后接着用。

### 🪟 Web 桌面控制台与人工接管

打开一个网页就能看它工作。

- 实时画面观看、页面元素标注、操作步骤录像回放。
- 与 AI 双向传输文件，直接把素材丢进去、把结果取回来。
- 遇到登录、扫码、验证码这类只能人来做的步骤，一键接管；做完点一下交还 AI，它会从当前状态继续。

### 🔑 浏览器登录态与快照管理

不用每次都重新登录。

- 把登录凭证（Cookie、localStorage 等）保存下来，跨环境复用。
- 浏览器 Profile 支持原子快照、克隆与一键回滚，实验失败随时还原。

### 🔌 标准 MCP 接入与公网穿透

用你惯用的 AI 客户端直接连。

- 远程 Streamable HTTP + OAuth 2.1，或本地 Stdio 两种接入方式。
- 内置多模态 Agent 运行器，不接外部客户端也能直接派任务。
- 内置 Cloudflare Tunnel / Tailscale Funnel 支持，安全地把网关暴露到公网。

---

## MCP 能力一览

共 44 个 MCP 工具，覆盖 7 个能力方向：

| 能力方向 | 代表性能力 |
| --- | --- |
| 感知与检索 | 多模式观察页面/桌面、全页检索、逐次差异对比 |
| 视觉截图 | 全屏截图、区域裁剪、局部高倍放大 |
| 拟人交互 | 点击、悬停、拖拽、输入、按键、滚动、批量动作 |
| 浏览器控制 | 打开/切换标签页、导航、等待、下载管理、页面 JS 执行 |
| 桌面终端与文件 | 窗口管理、应用启动、终端命令、剪贴板、文件传输 |
| 环境与人工协作 | 环境创建/选择/停止/删除、排他锁、请求人工接管、Profile 快照 |
| 凭证管理 | 凭证保存、注入、查询、更新与删除 |

---

## 快速开始

### 1. 安装依赖

```bash
# 编译原生输入守护进程
make -C native/wlr-inputd

# 安装 Python 包与开发依赖
pip install -e ".[dev]"
```

### 2. 构建镜像并启动沙箱

**Podman（Linux，推荐，无需 root）**

```bash
podman build -t localhost/ghostdesk-sandbox:latest -f image/Containerfile .
ghostdesk up --driver podman_quadlet --gpu intel
```

**Docker Compose（Linux / Windows WSL2）**

```bash
# Linux Intel 核显
docker compose -f deploy/compose.yaml -f deploy/compose.intel.yaml up -d --build

# Windows WSL2（/dev/dxg + Mesa D3D12）
docker compose -f deploy/compose.yaml -f deploy/compose.wsl2.yaml up -d --build
```

> 其他 GPU 组合可替换对应的 `deploy/compose.*.yaml`，例如 `compose.nvidia.yaml`、`compose.intel-nvidia.yaml`。

### 3. 启动网关并打开 Web 控制台

```bash
ghostdesk gateway --host 127.0.0.1 --port 18080

# 另开一个终端，获取一次性登录链接
ghostdesk ui
```

你会拿到一个带临时令牌的链接（10 分钟内有效），在浏览器打开即可看到实时桌面画面。登录后会话保持 12 小时。

### 4. 接入 MCP 客户端，或直接运行内置 Agent

```bash
# 创建一个 OAuth 客户端凭据（默认可访问所有环境）
ghostdesk mcp-client create --label my-agent

# 或者不用外部客户端，直接让内置多模态 Agent 干活
ghostdesk agent-run \
  --gateway-url http://127.0.0.1:18080 \
  --api-base https://api.openai.com/v1 \
  --model gpt-4.1 \
  --prompt "打开浏览器搜索今日热点并整理成摘要"
```

---

## 常用 CLI 命令

| 命令 | 作用 |
| --- | --- |
| `ghostdesk up` / `down` | 启动 / 停止沙箱（可按 `--driver`、`--gpu` 指定） |
| `ghostdesk status` | 查看运行时状态与守护进程健康度 |
| `ghostdesk doctor` | 一键体检：宿主环境、容器、GPU、端口可用性 |
| `ghostdesk gateway` | 启动 OAuth 2.1 MCP 网关与 Web 控制台 |
| `ghostdesk ui` | 生成一次性 Web 控制台登录链接 |
| `ghostdesk tunnel` | 配置公网穿透（Cloudflare / Tailscale） |
| `ghostdesk env` | 环境列表、新增、停止、删除、解锁 |
| `ghostdesk profile` | 管理桌面/浏览器 Profile 与残留锁清理 |
| `ghostdesk snapshot` | Profile 快照：创建、回滚、克隆、删除 |
| `ghostdesk cred` | 跨环境复用浏览器登录凭证 |
| `ghostdesk mcp-client` | 管理 MCP OAuth 客户端凭据 |
| `ghostdesk mcp-stdio` | 以本地 Stdio 方式运行 MCP 服务 |
| `ghostdesk agent-run` | 用内置多模态 Agent 执行任务 |

---

## 进阶与开发文档

- [`AGENTS.md`](./AGENTS.md)：架构细节、目录结构、协议约定、安全策略与测试指南。
- [`plan.md`](./plan.md)：设计取舍与分阶段实施现状。
