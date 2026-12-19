# let-dot-watch

**分享链接或绑定收藏夹，让 ChatGPT Dot 和你一起看视频、读图文。**

> “这期测评说续航翻倍了。帮我看一下对比图，两次测试的屏幕亮度一样吗？”

支持 **YouTube、B 站、小红书、抖音**。电脑或 NAS 优先提取正文和字幕，缺少可用字幕时用 SenseVoice 在本地转写。出稿后，Dot 可以读全文、核对画面，也能从内容库里找出旧视频做对比。

## 安装

### 让 AI 帮你安装

把下面整段复制给 **ChatGPT Dot 或任意 AI Agent**。

```text
请按这份手册帮我安装 let-dot-watch 并接入 ChatGPT Dot。
https://github.com/x9ggg/let-dot-watch/blob/main/INSTALL.md

先确认你能否在我的电脑或 NAS 上运行命令。
能执行就按手册用 JSON 模式安装，自动配好依赖、离线模型、浏览器、后台服务和隧道。
不能执行就先确认我的系统，给我可复制的安装命令，再根据结果逐步指导。

退出码 10 表示本机已就绪，不要重装。按 next_actions 的 actor 和 required 继续。
凡是需要我亲自操作的步骤，请单独标出【需要你操作】。
写清在哪里操作、点什么或运行哪条命令、怎样算成功。密钥和扫码授权由我在本机完成。
不要读取、展示或索要密钥、Cookie 或临时登录链接。
我完成后请继续配置并自检。分别报告本机、转写、浏览器、Dot、通知和平台状态。
```

### 手动安装

**macOS / Linux**

```bash
script=$(curl -fsSL https://raw.githubusercontent.com/x9ggg/let-dot-watch/main/scripts/install.sh) && test -n "$script" && bash -c "$script" --
```

**Windows PowerShell**

```powershell
irm https://raw.githubusercontent.com/x9ggg/let-dot-watch/main/scripts/install.ps1 | iex
```

[NAS 部署（Docker Compose）](INSTALL.md#3-nas-docker-compose-部署) · [完整安装手册](INSTALL.md)

退出码 `10` 表示**本机已就绪**。按提示继续配置即可，无需重装。

## 接入 ChatGPT Dot

密钥只在本机填写。已按 NAS 指南用 Docker 启动隧道的用户，可以直接从第 3 步开始。

1. 按[隧道指南](INSTALL.md#4-接入-chatgpt-dot)准备 Runtime Key 和 Tunnel ID，在本机运行 `let-dot-watch setup --dot` 输入。
2. 运行 `let-dot-watch up --dot` 启动隧道。
3. 在 ChatGPT 中通过该隧道添加 MCP 连接器，认证选 **No Auth**。
4. 在 Dot 中启用 `item.ready` 通知，把 [对话指令](DOT_PROMPT.md) 复制到任务说明。
5. 运行 `let-dot-watch doctor --json --strict`，确认 `fully_connected` 为 `true`，再让 Dot 调用一次 `list_recent`。

## 试一条链接

直接分享的内容会优先处理。下面以一段 YouTube 短片为例，你也可以换成自己的链接或分享文案。

```bash
let-dot-watch ingest "https://youtu.be/jNQXAC9IVRw"
let-dot-watch status
```

视频状态变成 `ready` 后，问问 Dot「镜头里有什么动物？讲解的人觉得它最酷的地方是什么？」

<details>
<summary>用 Chrome 扩展或 iOS 快捷指令分享</summary>

- **Chrome** 在 `chrome://extensions/` 打开开发者模式，加载已解压的 [extension/](extension/)，在「交给 Dot」设置中填入服务地址和 `ingest.key`。
- **iOS** 新建快捷指令，从共享表单接收 URL 或文本。用「获取 URL 内容」向 `http://<手机可访问的主机地址>:8000/api/ingest` 发送 POST 请求，标头设为 `Authorization: Bearer <ingest.key>`，JSON 字段 `url` 选择「快捷指令输入」。

分享只用 `ingest.key`。请勿把密钥、Cookie 或临时登录链接发到聊天里。

</details>

<details>
<summary>自动跟踪收藏夹，只处理新增内容</summary>

每个平台可绑定一个收藏夹。首次扫描只记录已有条目，之后才处理新收藏。以 B 站为例，先按提示扫码，再绑定收藏夹。

```bash
let-dot-watch login bilibili
let-dot-watch bind bilibili "收藏夹链接或 ID"
```

暂停跟踪用 `let-dot-watch unbind bilibili`。其他平台将 `bilibili` 换成 `youtube`、`xhs` 或 `douyin`。YouTube 请用自建播放列表，私有列表需先[配置 Google 授权](INSTALL.md#youtube-私有播放列表)。

</details>

<details>
<summary>Linux、NAS 与 MCP 配置参考</summary>

- **Linux** 安装脚本用 `uv tool install` 安装程序，通过 `systemd --user` 管理后台服务。需要 FFmpeg，缺少离线模型时运行 `let-dot-watch download-model`。
- **NAS** 可用零刻 ME mini（N200）或 N100 小主机。在仓库根目录运行容器内命令时，加上前缀 `docker compose -f docker/compose.yml exec let-dot-watch`。
- **MCP** 提供 5 个工具，包括 `list_recent`、`get_item`、`get_transcript`、`get_frames` 和 `search_library`。

**[docker/compose.yml](docker/compose.yml) 锁定的隧道镜像**

```text
ghcr.io/openai/tunnel-client:v0.0.23@sha256:6142bf2ce43d806076f2feaeb1517c526117febd68a6b458b7b9dc9d3225a1b7
```

</details>
