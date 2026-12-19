# let-dot-watch 安装与部署手册（Agent 可执行 Runbook + 人类速查）

本文档是 `let-dot-watch` 在 **macOS / Windows / Linux / NAS (Docker)** 上的唯一权威安装规范。AI Agent（Codex / Claude Code / Cursor / Antigravity / OpenClaw / ChatGPT Dot）按以下步骤顺序执行即可实现零猜测、可验收的自动化安装。

---

## 第 0 步：执行能力自检（Capability Gate）

在采取任何动作前，先确认你当前是否具备**在目标机器上执行本机终端命令**的能力：

- **具备本机 Shell 执行能力**（如 Codex / Claude Code / Cursor / Antigravity / OpenClaw）：继续执行第 1 步，并始终携带 `--json`（PowerShell 用 `-Json`）获取机器可读的验收结果。
- **不具备本机 Shell 执行能力**（如纯云端对话版 ChatGPT Dot、网页聊天窗口）：**严禁声称已完成安装**。立即停止执行，直接把第 1 步中对应用户操作系统（macOS / Windows / Linux / NAS Docker）的**一行安装命令**发给用户在本机终端运行，待用户粘贴结果后再协助后续步骤。

> **完成条件**：已明确处于「本机执行分支」或已向用户给出对应 OS 的一行安装命令。

---

## 第 1 步：三端一键安装命令

所有安装脚本都会把自身日志与子进程输出重定向到 `stderr`，当携带 `--json` / `-Json` 时，`stdout` 保持 **100% 纯 JSON**，便于 Agent 直接解析验收。

### 1. macOS / Linux（默认接入 ChatGPT Dot，无需 `sudo`）

```bash
# 远程一键安装（默认启用 --dot；Agent 推荐加 --json）
curl -fsSL https://raw.githubusercontent.com/x9ggg/let-dot-watch/main/scripts/install.sh | bash -s -- --json

# 如暂不接入 ChatGPT Dot，追加 --no-dot：
curl -fsSL https://raw.githubusercontent.com/x9ggg/let-dot-watch/main/scripts/install.sh | bash -s -- --no-dot --json

# 若已在克隆好的仓库根目录中：
bash scripts/install.sh --json
```

> **Linux 系统依赖提示**：安装脚本不会触发 `sudo` 密码阻塞。若本机缺少 `ffmpeg`（或小红书/抖音无头扫码所需的 `xvfb`），脚本会在 `stderr` 给出提示，请引导用户手动执行：
> ```bash
> sudo apt-get update && sudo apt-get install -y ffmpeg xvfb
> ```

### 2. Windows（PowerShell 5.1 & 7+，默认接入 ChatGPT Dot，无需管理员权限、无需预先装 Git）

```powershell
# 人类最简一行安装（默认接入 ChatGPT Dot）：
irm https://raw.githubusercontent.com/x9ggg/let-dot-watch/main/scripts/install.ps1 | iex

# Agent 推荐（默认接入 ChatGPT Dot，带 -Json 获取结构化验收结果；如暂不接入追加 -NoDot）：
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/x9ggg/let-dot-watch/main/scripts/install.ps1))) -Json

# 若已在克隆好的仓库根目录中：
.\scripts\install.ps1 -Json
# 如暂不接入 ChatGPT Dot：
.\scripts\install.ps1 -NoDot -Json
```

### 3. NAS Docker Compose 部署

```bash
git clone https://github.com/x9ggg/let-dot-watch.git && cd let-dot-watch
docker compose -f docker/compose.yml run --rm -it let-dot-watch let-dot-watch setup --dot
docker compose -f docker/compose.yml run --rm let-dot-watch let-dot-watch download-model
docker compose -f docker/compose.yml --profile dot up -d
docker compose -f docker/compose.yml exec let-dot-watch let-dot-watch doctor --json --strict
```

### 常用可选参数与轻量化开关

| 需求 | 参数 / 环境变量 |
|---|---|
| 跳过接入 ChatGPT Dot（仅本机模式） | `--no-dot`（PowerShell：`-NoDot`）；安装脚本默认开启 `--dot` |
| 指定数据目录 | `--data-dir <PATH>`（PowerShell：`-DataDir <PATH>`）或 `LET_DOT_WATCH_DATA_DIR` |
| 指定监听地址/端口 | `--host 127.0.0.1 --port 8000`（PowerShell：`-Port 8000`）或 `LET_DOT_WATCH_HOST` / `LET_DOT_WATCH_PORT` |
| 跳过离线语音模型下载 | `--no-install-model`（PowerShell：`-NoModel`）；安装前设 `LET_DOT_WATCH_INSTALL_ASR=0` 会同时跳过 `asr` 扩展与模型下载 |
| 跳过 Playwright 浏览器安装 | `--no-install-browser`（PowerShell：`-NoBrowser`）；安装前设 `LET_DOT_WATCH_INSTALL_LOGIN=0` 会同时跳过 `login` 扩展与 Chromium 下载 |
| 跳过后台自启服务注册 / 不立即启动 | `--no-install-service` / `--no-start`（PowerShell：`-NoService` / `-NoStart`） |
| 跳过 `tunnel-client` 下载 | `--no-install-tunnel`（PowerShell：`-NoTunnel`） |

> **Windows 退出行为**：以脚本文件运行或携带 `-Json` 时，安装器以 bootstrap 的退出码结束进程；`irm ... | iex` 人类模式不会关闭当前 PowerShell 窗口，只设置 `$LASTEXITCODE`。

> **完成条件**：安装命令执行完毕，获得退出码及（在 `--json` 模式下）`stdout` 单行/单个 JSON 对象。

---

## 第 2 步：`let-dot-watch bootstrap --non-interactive --json` 契约

安装脚本完成环境准备后，会移交至内置命令执行全流程初始化与验收：

```text
let-dot-watch bootstrap
  [--data-dir PATH] [--host 127.0.0.1] [--port 8000]
  [--dot / --no-dot]
  [--install-model / --no-install-model]
  [--install-browser / --no-install-browser]
  [--install-tunnel / --no-install-tunnel]
  [--install-service / --no-install-service]
  [--start / --no-start]
  [--non-interactive] [--json]
```

### 退出码语义与 Agent 决策表

| 退出码 | 含义 | 关键字段 | Agent 应对策略 |
|---:|---|---|---|
| `0` | 全部请求组件已安装、运行并通过自检（若启用 `--dot` 且凭据已配置，则隧道也就绪） | `local_ready: true` | **安装完成**。向用户汇报 `server_url`、`data_dir` 与服务状态，进入第 5 步收尾。 |
| `10` | 本机安装与自检均已通过（若请求了后台服务则服务也已启动），仅剩必须由人类完成的动作（Dot 凭据或平台扫码/绑定收藏夹） | `status: "needs_user_action"`, `local_ready: true`, `fully_connected: false` | **视为本机安装成功，严禁死循环重试**。直接把 `next_actions` 清晰呈现给用户完成人工步骤。 |
| `20` | 网络不可达或外部依赖缺失（PyPI / GitHub / FFmpeg 缺失） | `steps` 含具体失败项 | 先查第 3 步代理/镜像环境变量或缺失依赖提示；配置后最多重试 1 次，仍失败则把错误原文和解决命令交给用户。 |
| `30` | 需要用户权限或人工消歧（如 Linux 检测到多个旧数据目录） | `next_actions` 含选项 | 停止自动执行，把明确选项或所需命令呈现给用户确认（如指定 `--data-dir`）。 |
| `40` | 安全检查失败（SHA-256 校验不匹配、目录/密钥权限过宽、端口被非 `let-dot-watch` 进程占用） | `doctor` / `steps` 含失败原因 | **严禁绕过校验或强杀未知进程**。停止并向用户报告具体冲突端口、权限或校验错误。 |
| `50` | 服务启动失败或运行态功能自检未通过 | `doctor` 含日志路径与检查项 | 读取 `<data_dir>/logs/` 中的非敏感报错日志定位原因；若为端口/依赖问题按上表处理，否则回报给用户。 |

### `--json` 输出结构说明

启用 `--json` 时，`stdout` 仅输出**单个 JSON 对象**（人类可读进度日志全部输出到 `stderr`），固定包含以下顶层字段：

- `schema_version`：契约版本号
- `status`：总体状态，仅三种取值：`"ready"`（退出码 `0`）/ `"needs_user_action"`（`10`）/ `"failed"`（`20 / 30 / 40 / 50`）
- `local_ready`：布尔值，本机核心服务与本地检查是否就绪
- `fully_connected`：布尔值，是否已连同外部 Dot 隧道/平台处于完整连通态
- `platform` / `arch`：宿主机系统与架构（如 `darwin`/`windows`/`linux`，`arm64`/`amd64`）
- `data_dir`：实际使用的数据目录绝对路径
- `server_url`：本地 HTTP 服务地址（默认 `http://127.0.0.1:8000`）
- `steps`：按固定顺序 `storage_and_keys → ffmpeg → asr_model → browser → tunnel_client → service → doctor` 记录的步骤列表，每项含 `name`、`status`（`ok` / `skipped` / `warn` / `fail`）、`detail`、`duration_ms`，可选 `data`
- `doctor`：内嵌的全链路体检结构化结果（与 `doctor --json` 同构；未执行时为 `null`）
- `next_actions`：剩余待办清单（供 Agent 直接转述给用户），每项含 `code`（如 `DOT_CREDENTIALS_REQUIRED` / `PLATFORM_LOGIN_OPTIONAL` / `MULTIPLE_INSTALLATIONS`）、`actor`、`title`、`command_or_hint`
- `exit_code`：与进程退出码一致的整数（`0 / 10 / 20 / 30 / 40 / 50`）

---

## 第 3 步：国内网络与代理环境变量

如遇到 PyPI、GitHub Release、Playwright 或 SenseVoiceSmall 模型下载超时（退出码 `20`），在运行安装命令前按需设置以下环境变量：

| 环境变量 | 用途 | 常用示例 |
|---|---|---|
| `HTTP_PROXY` / `HTTPS_PROXY` | 代理地址（`curl`/`uv`/`httpx`/模型下载均自动遵循） | `http://127.0.0.1:7890` |
| `NO_PROXY` | 避免本机回环探活误走代理（**强烈建议与代理一起设置**） | `127.0.0.1,localhost,::1` |
| `UV_DEFAULT_INDEX` | Python 包 PyPI 国内镜像源 | `https://pypi.tuna.tsinghua.edu.cn/simple` |
| `PLAYWRIGHT_DOWNLOAD_HOST` | Playwright Chromium 下载镜像 | `https://npmmirror.com/mirrors/playwright` |
| `LET_DOT_WATCH_ASR_MODEL_URL` | SenseVoiceSmall INT8 离线权重 HTTPS 镜像地址 | `https://<你的镜像>/.../sherpa-onnx-sense-voice-zh-en-ja-ko-yue-int8-2024-07-17.tar.bz2` |
| `LET_DOT_WATCH_ALLOW_FAKE_IP_PROXY` | 若使用 Clash/mihomo fake-ip TUN（`198.18.0.0/15`）设为 `1` | `1` |

### 设置示例

**macOS / Linux（Bash / Zsh）**：

```bash
export HTTP_PROXY="http://127.0.0.1:7890"
export HTTPS_PROXY="http://127.0.0.1:7890"
export NO_PROXY="127.0.0.1,localhost,::1"
export UV_DEFAULT_INDEX="https://pypi.tuna.tsinghua.edu.cn/simple"
export PLAYWRIGHT_DOWNLOAD_HOST="https://npmmirror.com/mirrors/playwright"
# 可选：覆盖离线语音模型 HTTPS 镜像地址
# export LET_DOT_WATCH_ASR_MODEL_URL="https://..."
```

**Windows（PowerShell）**：

```powershell
$env:HTTP_PROXY = "http://127.0.0.1:7890"
$env:HTTPS_PROXY = "http://127.0.0.1:7890"
$env:NO_PROXY = "127.0.0.1,localhost,::1"
$env:UV_DEFAULT_INDEX = "https://pypi.tuna.tsinghua.edu.cn/simple"
$env:PLAYWRIGHT_DOWNLOAD_HOST = "https://npmmirror.com/mirrors/playwright"
# 可选：覆盖离线语音模型 HTTPS 镜像地址
# $env:LET_DOT_WATCH_ASR_MODEL_URL = "https://..."
```

---

## 第 4 步：自动化边界与安全红线

### Agent 自动完成 vs 人类亲自完成

| 类别 | Agent 全自动完成 | 必须人类亲自完成 |
|---|---|---|
| 运行环境与依赖 | 检测 OS/架构；安装 `uv`、Python 3.12、`let-dot-watch`；macOS 用 Homebrew / Windows 用 `winget` 安装 FFmpeg | Linux 执行 `sudo apt-get install -y ffmpeg xvfb`；响应 macOS Gatekeeper / 防火墙 / Windows SmartScreen / UAC 弹窗 |
| 模型与浏览器 | 下载并安全解压 SenseVoiceSmall INT8 模型；安装 Playwright Chromium | — |
| 密钥与数据目录 | 初始化数据目录、生成隔离的 `master.key` / `mcp.key` / `ingest.key` 并锁定权限（POSIX `0700`/`0600` 或 Windows 私有 NTFS DACL） | 运行 `let-dot-watch setup --dot` 亲手输入 **OpenAI Runtime Key** 与 **Tunnel ID** |
| 后台服务与自检 | 若 `--dot` 下载并校验 SHA-256 官方 `tunnel-client`；注册并启动用户级后台服务；执行 `doctor --json --strict` 验收 | 在 ChatGPT Connectors UI 中选择 **No Auth** 绑定 MCP，并粘贴 Dot 对话指令 |
| 四平台账号与收藏夹 | — | 运行 `let-dot-watch login <platform>` 亲自完成 **B 站/小红书/抖音扫码与滑块** 或 **YouTube Google OAuth**；确认要绑定的专用收藏夹并运行 `let-dot-watch bind` |

### 强制安全红线（不可违反）

1. **零密钥外泄**：**严禁**读取、打印、转述、摘要或要求用户在聊天中发送 `<data_dir>/secrets/*`（包括 `master.key`、`mcp.key`、`ingest.key`、`openai.key`、`auth_*.enc`、`tunnel.env`）、任何浏览器 Cookie 或 `let-dot-watch login` 产生的一次性登录 Token。
2. **零校验绕过**：**严禁**跳过或篡改 SHA-256 校验、HTTPS 协议校验、文件权限/NTFS DACL 检查，**严禁**使用 `xattr -d com.apple.quarantine` 等方式绕过 macOS Gatekeeper 或 Windows SmartScreen。
3. **诚实汇报状态**：当 `bootstrap` 返回退出码 `10`（`local_ready: true, fully_connected: false`）时，只汇报「本机已就绪，等待完成以下人工步骤」，**严禁**声称已连通 ChatGPT Dot 或已完成平台扫码登录。
4. **保持服务隔离**：`mcp.key` 与 `ingest.key` 严格分离；遇到端口被未知进程占用（退出码 `40`）时，汇报冲突端口或改用 `--port <PORT>`，绝不随意终止无关进程。

---

## 第 5 步：安装后日常控制与验收

### 最终验收命令

```bash
let-dot-watch doctor --json --strict
```

- 返回退出码 `0` 且 `ok: true` 表示全部关键检查通过；离线排查可追加 `--offline`。
- 如需排查特定数据目录，追加 `--data-dir <PATH>`。

### 日常启停与后台服务管理

```bash
# 一键启停（默认接管后台服务；加 --foreground 在当前终端前台运行）
let-dot-watch up [--data-dir PATH] [--host 127.0.0.1] [--port 8000] [--dot] [--foreground]
let-dot-watch down [--data-dir PATH]

# 精细管理用户级后台服务（支持 --json 输出结构化状态）
# 每个子命令均支持 [--data-dir PATH] [--host HOST] [--port PORT] [--dot] [--json]
let-dot-watch service install
let-dot-watch service start
let-dot-watch service stop
let-dot-watch service restart
let-dot-watch service status
let-dot-watch service uninstall
```

### 各平台默认数据目录与后台服务机制

| 平台 | 默认数据目录（可用 `LET_DOT_WATCH_DATA_DIR` 或 `--data-dir` 覆盖） | 用户级后台服务机制（无需管理员/`sudo`） |
|---|---|---|
| **macOS** | `~/Library/Application Support/let-dot-watch` | LaunchAgent（`~/Library/LaunchAgents/io.github.x9ggg.let-dot-watch.plist`） |
| **Windows** | `%LOCALAPPDATA%\let-dot-watch` | 任务计划程序（`\let-dot-watch\Server`，`LeastPrivilege` / `InteractiveToken`） |
| **Linux（原生）** | `~/.local/share/let-dot-watch`（遵循 `XDG_DATA_HOME`） | `systemd --user`（`~/.config/systemd/user/let-dot-watch.service`） |
| **Docker / NAS** | 容器内 `/data`（映射宿主机 `./data`） | Docker Compose（`docker/compose.yml`） |

> **完成条件**：`let-dot-watch doctor --json --strict`（或 `bootstrap --json` 返回 `0`/`10`）已确认 `local_ready: true`，服务状态正常，且未在输出或对话中暴露任何密钥。
