# let-dot-watch 安装与验收

本手册供 ChatGPT Dot、其他 AI 助手和手动安装的用户使用。默认在电脑或 NAS 上运行服务，接入 Dot 并开启新内容通知。平台登录、收藏夹和分享入口按需配置。

## 0. 助手先确认执行能力

- **能操作目标设备**。确认终端确实在用户的电脑或 NAS 上，再检查环境、执行安装、修复能处理的问题。云端沙箱里的终端不能代替目标设备。
- **只能聊天**。先确认系统和部署方式，给出第 2 节对应的一行命令。NAS 用第 3 节分步执行。每次只索取退出码、状态字段或脱敏后的错误摘要，收到结果再继续。
- **需要用户接手**。只在需要权限、选择、密钥或账号操作时暂停相关步骤。能独立完成的工作继续做。用下面的格式，写清命令、操作位置和成功标志。

> **【需要你操作】在本机配置 Dot 隧道**
>
> 1. 在你自己的终端运行 `let-dot-watch setup --dot`。
> 2. 按提示输入 Runtime Key 和 Tunnel ID。只在本机输入。
> 3. 看到配置已保存后回复「继续」。我会启动隧道并检查连接。

用户回复后先验证上一步，再从中断处继续。**禁止读取、展示或索取** `secrets/*`、Cookie、临时登录链接和令牌。不要让用户粘贴完整终端记录或带密钥的截图。不要跳过下载校验、权限检查或系统安全提示。

## 1. 检查环境与已有安装

1. 确认目标系统、架构、当前用户和部署方式。Linux 先检查 `systemctl --user status` 能否连接用户服务管理器。NAS 先运行 `docker compose version` 和 `docker info`。
2. 原生安装用 `command -v let-dot-watch` 或 PowerShell 的 `Get-Command let-dot-watch` 查找程序。有现成实例就先检查 `let-dot-watch service status --json` 和 `let-dot-watch doctor --json --strict`。NAS 用第 3 节的容器命令。
3. 确认数据目录和服务地址。发现多套实例时让用户选择。已正常运行就跳过安装，缺少授权就从第 4 节继续。不要为了重试清空目录、覆盖已有源码或结束占用端口的未知进程。

后文示例使用默认地址 `http://127.0.0.1:8000`。更换目录或端口后，优先用 `next_actions` 返回的同一实例命令。换终端后也要保留设置，见[自定义参数](#自定义参数)。

## 2. 在电脑上安装

按系统只选一条。脚本默认启用 Dot、安装离线模型和 Chromium、注册并启动用户级服务。只在本机使用时见[自定义参数](#自定义参数)。

### macOS / Linux

```bash
script=$(curl -fsSL https://raw.githubusercontent.com/x9ggg/let-dot-watch/main/scripts/install.sh) && test -n "$script" && bash -c "$script" -- --json
```

已有可信源码时在仓库根目录运行 `bash scripts/install.sh --json`。macOS 缺少 FFmpeg 时脚本会尝试使用 Homebrew。Debian / Ubuntu 缺少系统依赖时，请用户在本机运行 `sudo apt-get update && sudo apt-get install -y ffmpeg xvfb`。其他发行版使用对应的包管理器。

### Windows PowerShell

在独立的 PowerShell 进程中执行，保留当前窗口和退出码。

```powershell
powershell.exe -NoProfile -Command "& ([scriptblock]::Create((Invoke-RestMethod -ErrorAction Stop https://raw.githubusercontent.com/x9ggg/let-dot-watch/main/scripts/install.ps1))) -Json"
```

已有可信源码时可运行 `.\scripts\install.ps1 -Json`。脚本会尝试用 WinGet 安装 FFmpeg。系统弹窗由用户确认。命令结束后立即查看 `$LASTEXITCODE`，Bash / Zsh 用 `echo $?`。

### 如何处理安装结果

机器模式分别读取 stdout 和 stderr。只有 stdout 能解析出单个 JSON 对象，且 `exit_code` 与进程退出码一致，才能采用结果。空输出、下载中断、JSON 损坏或未识别的返回码均不能报成功。

| 退出码 | 含义 | 下一步 |
|---|---|---|
| `0` | 本次请求的安装步骤已完成 | 可选登录不阻塞。按第 7 节核对各项，尤其是 Dot 和通知。 |
| `10` | 本机已就绪，仍有必做步骤 | **不要重装**。按顺序完成 `next_actions`，凭据配置后由助手接手启动隧道。 |
| `20` | 依赖、模型或浏览器未就绪 | 找到失败项，修复依赖或网络后按原参数重试一次。 |
| `30` | 需要权限、目录选择或有效源码路径 | 列出选项，等用户确认后继续。 |
| `40` | 安全检查失败或端口冲突 | 停止受影响的操作。恢复可信文件和私有权限，或确认实例后改用空闲端口。 |
| `50` | 服务、MCP、平台或投递检查失败 | 检查 `steps` 和 `doctor.checks` 的失败项。先处理具体原因，保留数据库和投递记录。 |

- `stage=launcher` 表示启动脚本在进入 `bootstrap` 前失败。此时没有完整体检，检查脱敏后的 stderr。
- 完整结果含 `schema_version`、`status`、`exit_code`、`platform`、`arch`、`data_dir`、`server_url`、`local_ready`、`fully_connected`、`steps`、`doctor` 和 `next_actions`。未运行体检时 `doctor` 可为 `null`。
- 逐项看 `steps[].status` 的 `ok / skipped / warn / fail`。跳过的项目标为「未验证」或「按需跳过」。旧版本没有 `actor` 或 `required` 时按本手册判断，不能把缺失字段当作成功。
- `next_actions[]` 中 `required=false` 只作可选提示。`actor=agent` 由助手执行，`actor=user` 用【需要你操作】说明。`command_or_hint` 可能是说明文字，核对命令和目标后再执行，不要把整段交给 Shell。

## 3. NAS Docker Compose 部署

在 NAS 的终端执行。需要支持可选 `env_file` 的 Docker Compose。首次部署在目标目录运行以下命令，已有仓库直接进入根目录。

```bash
git clone https://github.com/x9ggg/let-dot-watch.git && cd let-dot-watch
```

[Compose 文件](docker/compose.yml) 把仓库的 `docker/data/` 挂载到容器的 `/data`。新目录可用 `mkdir -m 700 docker/data` 创建。容器默认使用 UID/GID `1000:1000`。先用 `id` 和 `ls -ldn docker/data` 核对写权限。需要调整时，在构建和后续命令中保持相同的非 root `LET_DOT_WATCH_UID` 和 `LET_DOT_WATCH_GID`。不要放宽目录权限。

**助手准备本机服务**。逐条运行，失败时停止后续依赖步骤。

```bash
docker compose -f docker/compose.yml build let-dot-watch
docker compose -f docker/compose.yml run --rm -T let-dot-watch let-dot-watch setup --non-interactive
docker compose -f docker/compose.yml run --rm -T let-dot-watch let-dot-watch download-model
docker compose -f docker/compose.yml up -d --wait let-dot-watch
docker compose -f docker/compose.yml exec -T let-dot-watch let-dot-watch doctor --json --strict
```

**【需要你操作】** 按第 4 节准备凭据，再在 NAS 的交互式终端运行以下命令。只用本机模式时跳过此步和隧道启动。

```bash
docker compose -f docker/compose.yml run --rm -it let-dot-watch let-dot-watch setup --dot
```

**助手继续**。确认用户已保存凭据后，启动隧道并检查容器状态。

```bash
docker compose -f docker/compose.yml --profile dot up -d --wait
docker compose -f docker/compose.yml --profile dot ps
```

完成第 4 节的连接器和通知配置后，再执行容器内的严格自检。Compose 有自己的退出码，不套用原生安装器的退出码表。后续 CLI 命令前加 `docker compose -f docker/compose.yml exec let-dot-watch`，机器读取 JSON 时在 `exec` 后加 `-T`。

**远程扫码**。默认只监听 NAS 回环地址。可在自己的电脑上建立 SSH 本地转发 `ssh -L 8000:127.0.0.1:8000 用户名@NAS地址`，保持连接，在电脑浏览器打开个人终端生成的登录页。不要把登录页发给助手。需要手机访问时，只在可信私网或 VPN 内配置 `LET_DOT_WATCH_BIND` 和 `LET_DOT_WATCH_PUBLIC_BASE_URL`，重新创建主服务，不要向公网开放端口。

## 4. 接入 ChatGPT Dot

### 准备隧道和凭据

1. **【需要你操作】** 打开 [OpenAI Platform 隧道设置](https://platform.openai.com/settings/organization/tunnels)，确认组织。优先复用合适的隧道，或创建新隧道并关联目标 ChatGPT 工作区。记下 Tunnel ID。
2. 在同一组织准备受限的 Runtime Key。创建或编辑隧道需要 `Tunnels Read + Manage`，运行客户端的密钥和选择隧道的账号需要 `Tunnels Read + Use`。缺少权限时由管理员授予。详见 [OpenAI 隧道指南](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels)。
3. 在自己的电脑终端运行 `let-dot-watch setup --dot`，按提示输入 Runtime Key 和 Tunnel ID。NAS 用第 3 节的交互命令。不要把值放在聊天、命令行参数、日志或截图里。
4. **助手继续**。电脑运行 `let-dot-watch up --dot` 和 `let-dot-watch service status --dot --json`，NAS 按第 3 节启动。运行 `let-dot-watch doctor --json --strict` 检查 `tunnel`。如果隧道已通过而缺少订阅，继续下面的操作。

### 连接器与通知

1. **【需要你操作】** 打开 [ChatGPT 插件](https://chatgpt.com/plugins)，选择添加自定义 MCP 服务器。连接方式选 **Tunnel**，选择刚才的隧道。此项目由隧道转发时注入鉴权信息，连接器选 **No Auth**。核对权限提示后创建。找不到隧道时检查工作区关联和账号权限。
2. 在 Dot 中启用 `item.ready` 通知，将 [DOT_PROMPT.md](DOT_PROMPT.md) 复制到任务说明。若当前账号没有对应入口，标为「待开通」或「未验证」，其他功能可以继续检查。
3. **助手继续**。重新执行严格自检，然后通过目标 ChatGPT 连接器调用 `list_recent(limit=1)`。空列表也是有效响应。若助手无权使用该连接器，请用户在 Dot 中执行并只确认调用是否成功。

## 5. 可选的平台登录与收藏夹

直接分享公开链接可以先跳过这一步。只为用户选择的平台配置。每个平台可跟踪一个专用收藏夹，首次扫描只记录已有条目。

**【需要你操作】** 在自己的终端运行登录命令并自行打开一次性链接。B 站用官方 App 扫码，小红书和抖音按页面完成扫码或滑块。若显示「离线预览」，先检查服务和地址，再重新生成在线链接。不要将链接或二维码发到聊天里。

```bash
let-dot-watch login bilibili
```

用户确认收藏夹后，助手可用用户提供的非敏感链接或 ID 绑定。私密链接由用户在终端输入。将 `bilibili` 换成 `xhs`、`douyin` 或 `youtube` 即可切换平台。

```bash
let-dot-watch bind bilibili "收藏夹链接或 ID"
let-dot-watch status --json
```

核对对应平台的绑定、启用和首次扫描状态。暂停跟踪用 `let-dot-watch unbind bilibili`。YouTube 需自建播放列表，不支持「稍后观看」和「赞过的视频」。

### YouTube 私有播放列表

公开或不公开列出的自建列表可直接绑定。私有列表需要用户完成以下操作。

1. 在 [Google Cloud](https://console.cloud.google.com/) 为项目启用 YouTube Data API v3，配置 OAuth 同意屏幕。测试模式下把登录账号加入测试用户。
2. 创建 **Web 应用** 类型的 OAuth 客户端。登记固定回调地址 `http://127.0.0.1:8000/login/oauth/callback`。必须与浏览器实际使用的协议、主机名和端口完全匹配。NAS 建议使用第 3 节的 SSH 转发。详见 [Google OAuth 指南](https://developers.google.com/identity/protocols/oauth2/web-server)。
3. 在自己的交互式终端运行 `let-dot-watch setup --youtube`，按提示输入 Client ID 和 Client Secret。两者在本地加密保存，无需交给助手。NAS 用第 3 节的 `exec` 前缀。
4. 运行 `let-dot-watch login youtube`，在浏览器完成只读授权。确认成功后用 `let-dot-watch bind youtube "播放列表链接或 ID"` 绑定。若提示回调地址不匹配，核对上一步登记的地址后重新登录。

## 6. 可选的分享入口

按 [Chrome 扩展和 iOS 快捷指令说明](README.md#试一条链接)配置。助手可指导加载扩展、设置服务地址和请求格式。**【需要你操作】** 仅在自己的设备上填写分享专用的 `ingest.key`，确认浏览器访问权限。不要使用 `mcp.key`。提交一条用户选择的链接后核对队列状态。

## 7. 最终验收

```bash
let-dot-watch doctor --json --strict
let-dot-watch status --json
```

严格自检通过需退出码为 `0` 且 `ok=true`。按 `checks[].id` 查看明细。以下各项分别报告，不能只报一个「安装成功」。

| 项目 | 验收依据 |
|---|---|
| 本机服务 | 在线严格检查的 `local_ready=true`、`mcp=pass`。后台自启另看 `service status --json` 或 Compose 状态。 |
| 离线转写与浏览器 | 对照请求检查 `asr` 和 `browser`。检查通过说明依赖和文件可用，实际转写或扫码需要另行验证。 |
| Dot 与工具 | `tunnel=pass`、`details.dot_enabled=true`，并由目标连接器实际完成只读工具调用。 |
| 主动通知 | `fully_connected=true`、`events=pass`、`details.active_subscriptions>0` 说明本地检查通过。收到实际通知才报告「投递已验证」。 |
| 各平台 | 分别看 `platform.*` 的 `has_auth`、`auth_state`、`enabled`、`baseline_done`。有凭据不代表在线授权仍有效，未选择的平台写「未配置」。 |

如需验证完整流程，使用用户同意的一条新链接运行 `let-dot-watch ingest "链接"`，跟踪同一 `item_id` 到 `ready`，再确认 Dot 是否收到对应通知。失败时注明卡在哪一步、谁来处理以及下一条命令。仅本机模式允许 `fully_connected=false`。

## 8. 参数与故障排查

### 自定义参数

| 需求 | Bash | PowerShell |
|---|---|---|
| 仅本机 | `--no-dot` | `-NoDot` |
| 数据目录 | `--data-dir PATH` | `-DataDir PATH` |
| 端口 | `--port 18001` | `-Port 18001` |
| 跳过模型或浏览器 | `--no-install-model` / `--no-install-browser` | `-NoModel` / `-NoBrowser` |
| 不注册服务或暂不启动 | `--no-install-service` / `--no-start` | `-NoService` / `-NoStart` |
| 不下载隧道客户端 | `--no-install-tunnel` | `-NoTunnel` |

参数追加在安装脚本参数列表里。PowerShell 的远程命令要放在最后的双引号内。设置 `LET_DOT_WATCH_INSTALL_ASR=0` 或 `LET_DOT_WATCH_INSTALL_LOGIN=0` 会连同对应扩展一起跳过。

原生命令均可通过 `LET_DOT_WATCH_DATA_DIR`、`LET_DOT_WATCH_HOST`、`LET_DOT_WATCH_PORT` 指定同一实例。自定义端口时给 `setup` 和 `up` 传 `--port`，给 `doctor`、`login`、`ingest` 传 `--server-url`。CLI 不在 PATH 时用 `uv tool dir --bin` 定位。

### 排障

- **依赖下载**。确认网络后按需设置 `HTTP_PROXY`、`HTTPS_PROXY` 和 `NO_PROXY=127.0.0.1,localhost,::1`。可配置可信的 `UV_DEFAULT_INDEX`、`PLAYWRIGHT_DOWNLOAD_HOST`、`LET_DOT_WATCH_ASR_MODEL_URL`。不要把带认证信息的地址贴到聊天里。
- **模型与浏览器**。模型可单独运行 `let-dot-watch download-model`。若 login 扩展已安装但 Chromium 下载失败，修复网络后用原实例参数运行 `let-dot-watch bootstrap --dot --non-interactive --json`，保留原先的跳过选项。缺少扩展则修复对应安装选项。不要将下载失败改报为主动跳过。
- **隧道未就绪**。核对 Runtime Key 权限、Tunnel ID 所属组织和出站网络。连接器可调用但不推送时，检查 `events` 和 `outbox_counts`。不要为了消除错误删除订阅、数据库或投递记录。
- **服务异常**。检查 `let-dot-watch service status --json`，需要时查看数据目录 `logs/` 中的非敏感错误。用 `let-dot-watch down` 停止自己的服务，用 `let-dot-watch up --dot` 启动。仅本机运行时去掉 `--dot`。`doctor --json --offline` 仅供离线排查。
- **数据目录**。macOS 默认 `~/Library/Application Support/let-dot-watch`，Windows 默认 `%LOCALAPPDATA%\let-dot-watch`，Linux 使用 `$XDG_DATA_HOME/let-dot-watch` 或 `~/.local/share/let-dot-watch`。凭据保存在 `secrets/`，POSIX 目录和文件分别为 `0700`、`0600`，Windows 使用私有 NTFS DACL。主密钥缺失时保留现场，从可信备份恢复。
