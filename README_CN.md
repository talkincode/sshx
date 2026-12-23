<!-- markdownlint-disable MD033 MD036 MD040 MD041 -->

```
 $$$$$$\   $$$$$$\  $$\   $$\ $$\   $$\
$$  __$$\ $$  __$$\ $$ |  $$ |$$ |  $$ |
$$ /  \__|$$ /  \__|$$ |  $$ |\$$\ $$  |
\$$$$$$\  \$$$$$$\  $$$$$$$$ | \$$$$  /
 \____$$\  \____$$\ $$  __$$ | $$  $$<
$$\   $$ |$$\   $$ |$$ |  $$ |$$  /\$$\
\$$$$$$  |\$$$$$$  |$$ |  $$ |$$ /  $$ |
 \______/  \______/ \__|  \__|\__|  \__|


面向智能体的主机与设备执行工具集
```

<div align="center">

[![Go Version](https://img.shields.io/github/go-mod/go-version/talkincode/sshx?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Release](https://img.shields.io/github/v/release/talkincode/sshx?style=flat-square&logo=github)](https://github.com/talkincode/sshx/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://github.com/talkincode/sshx/blob/main/LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/talkincode/sshx?style=flat-square)](https://goreportcard.com/report/github.com/talkincode/sshx)
[![Coverage](https://img.shields.io/badge/coverage-48.4%25-yellowgreen?style=flat-square&logo=go)](https://github.com/talkincode/sshx)

[![GitHub Stars](https://img.shields.io/github/stars/talkincode/sshx?style=flat-square&logo=github)](https://github.com/talkincode/sshx/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/talkincode/sshx?style=flat-square&logo=github)](https://github.com/talkincode/sshx/network/members)
[![GitHub Issues](https://img.shields.io/github/issues/talkincode/sshx?style=flat-square&logo=github)](https://github.com/talkincode/sshx/issues)
[![GitHub Pull Requests](https://img.shields.io/github/issues-pr/talkincode/sshx?style=flat-square&logo=github)](https://github.com/talkincode/sshx/pulls)

[![GitHub Downloads](https://img.shields.io/github/downloads/talkincode/sshx/total?style=flat-square&logo=github)](https://github.com/talkincode/sshx/releases)
[![GitHub Contributors](https://img.shields.io/github/contributors/talkincode/sshx?style=flat-square&logo=github)](https://github.com/talkincode/sshx/graphs/contributors)
[![Last Commit](https://img.shields.io/github/last-commit/talkincode/sshx?style=flat-square&logo=github)](https://github.com/talkincode/sshx/commits/main)
[![Repo Size](https://img.shields.io/github/repo-size/talkincode/sshx?style=flat-square&logo=github)](https://github.com/talkincode/sshx)

[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-blue?style=flat-square&logo=linux&logoColor=white)](https://github.com/talkincode/sshx/releases)
[![Made with Go](https://img.shields.io/badge/Made%20with-Go-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=flat-square)](https://github.com/talkincode/sshx/pulls)

[English](./README.md) | 简体中文

</div>

---

# SSHX

> **SSH 是通道，X 代表执行。**

`sshx` 是**面向智能体的主机与设备执行工具集**。通过 SSH/SFTP 操作主机，通过本地串口或 Serial over SSH 调试硬件，通过本机 ADB 操作 Android 设备。本地串口和 ADB 可以独立使用，无需配置 SSH 主机。

## 选择目标

| 目标 | 起步命令 | 关注结果 |
| --- | --- | --- |
| 已配置的主机 | `sshx run --target=web --json -- "uname -s"` | 退出状态和标准输出 |
| 本地串口 | `sshx console list --json` | 可用端口和 USB 身份 |
| 已配置主机上的串口 | `sshx console list --on=lab --json` | SSH 主机和连接的端口 |
| Android 设备 | `sshx android list --json` | ADB 服务、设备身份和授权状态 |

执行前用 `--dry-run` 预览。执行后结合 `completion`、`executed`、`verification` 和各通道的专用结果判断下一步。例如，点击成功说明 Android 接受了动作，界面是否按预期变化可用 `android wait` 回读。详见[执行契约](docs/zh/execution-contract.md#设备执行结果)。

## 项目结构

- `internal/execution` 定义公共执行元数据与主机运行契约。
- `internal/console` 和 `internal/android` 分别实现串口与 ADB 操作。
- `cmd/sshx`: 主二进制入口点，负责命令行参数解析和密码管理功能。
- `internal/sshclient`: 核心 SSH/SFTP/脚本执行逻辑和命令安全验证。
- `internal/app`: CLI 命令路由、主机配置管理和密码管理。

## 核心特性

1. Agent 友好的 JSON/JSONL、稳定退出码、stdout/stderr 分离和错误分类。
2. 规范 `sshx run` 契约：严格选择器、脚本字节保真、有界多主机并发执行。
3. dry-run 执行计划预览，以及默认启用、自动脱敏的本地结构化审计。
4. 命名主机管理（groups/tags）和 OpenSSH config 选择性导入。
5. 严格 host-key 校验、危险命令护栏和显式安全绕过语义。
6. 系统密钥链或显式本地保险库密码管理，SSH 登录与 sudo 凭据角色分离。
7. 跨平台 SSH/SFTP 命令与文件动作。
8. 服务器到服务器直接文件传输，数据经本机流式中转而不落地。
9. 单次主机环境探测：内置系统/网络能力，应用级插件归 sshx 本地运行目录管理，
   支持摘要信任和有有效期的观察快照。
10. 受控单文件 apply：哈希前置条件、备份和原子替换。
11. 内置 stdio MCP 服务提供部分主机操作。串口与 Android 操作使用 CLI。
12. 人类专用的 `sshx login`：登录已配置主机，可选 `--sudo` 进入特权壳。不属于 Agent/MCP 契约。
13. 源地址绑定（`--bind=<ip|iface>`），对齐 OpenSSH `-b` / `BindAddress` / `BindInterface`。
14. 会话内跳板（`via` / `--via=`）：嵌套 SSH 进入私网目标，每跳独立信任与审计，不在本机开隧道。
15. `sshx text`：有界远端日志/文本解剖（异常块、preset、行窗），经 SFTP 或 sshx 持有的 journalctl；读取走并发流水线，扫描进度写 stderr，宽窗口不再像卡死。
16. Agent skill（`skills/sshx/SKILL.md`）：`npx skills add talkincode/sshx` 或 `sshx skill install`。

## v0.20 执行安全升级

sudo 认证与脚本/SQL 输入改为独立的 prompt/ready 阶段，不再无条件拼接口令。
`login --sudo` 改由人类 TTY 完成认证，不预填 keyring 密码。RouterOS raw 保留原文、
设备错误明确失败，文件动作复用受控 SFTP；主机测试继承超时，传输使用有界流水线。
`apply --sudo --stage-dir=/data/sshx-stage` 可指定独立私有暂存目录，备份目录与最终
原子发布语义不变。升级后必须重新预览计划（execution semantics v2）。
详情与兼容边界见 [执行安全说明](docs/execution-safety.md)。

## 安装

### 安装 Agent skill

技能文件是 [`skills/sshx/SKILL.md`](skills/sshx/SKILL.md)。

```bash
# skills.sh / skills CLI：发现本仓库中的 skills/*/SKILL.md
npx skills add talkincode/sshx

# 已安装的 sshx 二进制：把内嵌 skill 写入 ~/.agents/skills/sshx/SKILL.md
sshx skill install
```

### 使用 Go 快速安装（推荐 Go 用户）

如果您已安装 Go 1.21+，可以使用 Go 的内置工具：

#### 直接运行无需安装（类似 npx）

```bash
# 运行最新版本
go run github.com/talkincode/sshx/cmd/sshx@latest --help

# 运行指定版本
go run github.com/talkincode/sshx/cmd/sshx@v0.0.6 -h=192.168.1.100 "uptime"
```

#### 全局安装

```bash
# 安装最新版本到 $GOPATH/bin
go install github.com/talkincode/sshx/cmd/sshx@latest

# 然后可以在任何地方使用
sshx --help
sshx -h=192.168.1.100 "uptime"

# 从二进制安装匹配版本的 Agent skill
sshx skill install
```

**注意：** 确保 `$GOPATH/bin`（通常是 `~/go/bin`）在您的 PATH 中。

### Homebrew（macOS / Linux）

```bash
brew install talkincode/tap/sshx
sshx skill install
```

该命令会从 [talkincode/homebrew-tap](https://github.com/talkincode/homebrew-tap) 仓库拉取预编译二进制文件，每次打 tag 发布时自动更新。
二进制内嵌了匹配版本的 Agent skill；第二条命令无需再次联网，即可将它安装到
`~/.agents/skills/sshx/SKILL.md`。

### 一键安装脚本

#### Linux / macOS

```bash
curl -fsSL https://raw.githubusercontent.com/talkincode/sshx/main/install.sh | bash
```

安装脚本会校验 Release 校验和、安装二进制，并调用
`sshx skill install --force` 将内嵌的匹配版本 Agent skill 安装到
`~/.agents/skills/sshx/SKILL.md`。

或下载后运行：

```bash
wget https://raw.githubusercontent.com/talkincode/sshx/main/install.sh
chmod +x install.sh
./install.sh
```

安装特定版本：

```bash
./install.sh v0.0.2
```

#### Windows

以管理员身份打开 PowerShell 并运行：

```powershell
irm https://raw.githubusercontent.com/talkincode/sshx/main/install.ps1 | iex
```

或下载后运行：

```powershell
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/talkincode/sshx/main/install.ps1" -OutFile "install.ps1"
.\install.ps1
```

安装特定版本：

```powershell
.\install.ps1 -Version v0.0.2
```

### 手动安装

从 [Releases](https://github.com/talkincode/sshx/releases) 下载预编译二进制文件：

**Linux / macOS:**

```bash
# 下载并解压（将 <platform>-<arch> 替换为您的系统）
tar -xzf sshx-<platform>-<arch>.tar.gz

# 移动到系统路径
sudo mv sshx /usr/local/bin/

# 添加执行权限
sudo chmod +x /usr/local/bin/sshx

# 验证安装
sshx --help
```

**Windows:**

1. 下载 `sshx-windows-amd64.zip`
2. 解压文件
3. 将 `sshx.exe` 移动到 PATH 中的目录（例如 `C:\Program Files\sshx`）
4. 或将解压目录添加到系统 PATH

### 从源代码构建

```bash
# 克隆仓库
git clone https://github.com/talkincode/sshx.git
cd sshx

# 构建命令行工具
go build -o bin/sshx ./cmd/sshx

# 查看版本号（也可通过二进制的 --version 参数查看）
make version

# 安装到系统（可选）
# 将二进制安装到 ~/.local/bin，并将 agent 技能安装到 ~/.agents/skills/sshx
make install

# 查看已安装的版本
sshx --version
```

## 快速开始

```bash
# 执行远程命令
sshx -h=192.168.1.100 -u=root "uptime"

# 保存密码以便更轻松访问（交互式输入）
sshx --password-set=root

# 或者为特定主机设置密码
sshx --password-set=192.168.1.100-root

# 执行 sudo 命令时自动使用已保存的 sudo 密码
sshx -h=192.168.1.100 -u=root "sudo df -h"

# 一次性测试所有已配置的主机（每台主机 10 秒拨号超时），并在报告中标注认证方式
sshx --host-test-all

# 从 ~/.ssh/config 选择性导入主机（交互式勾选；--host-import=<名称> 可非交互按名导入）
sshx --host-import

# 服务器到服务器直接传输文件（流式中转，不落本地磁盘）
sshx --transfer=192.168.1.100:/var/log/app.log --to=192.168.1.101:/backup/app.log
```

## 串口控制台

支持 macOS、Linux 和 Windows。先用 `list` 查看实际路径，枚举期间不打开串口。
macOS 使用系统自带的 `/usr/sbin/ioreg`。别名保存在 `settings.json` 的
`consoles` 中，与 SSH 主机独立。USB 优先匹配 VID、PID、序列号和可用的接口号，
缺少序列号时还要求路径一致。身份发生变化或匹配多个端口时拒绝连接。
USB 信息只能识别转接器，不能证明线缆另一端的设备身份。

```bash
sshx console list --json
sshx console add board --serial=/dev/ttyUSB0 --baud=115200 --framing=8N1
sshx console capture board --duration=5s --json
sshx console expect board --match=READY --timeout=20s --json
sshx console capture board --duration=3s --format=raw > capture.bin
sshx console open board
sshx console remove board
```

一次性使用可把别名换为 `--serial=路径`，例如 Windows 的 `--serial=COM3`。
默认 115200、8N1、无流控。交互模式 `open` 仅供 macOS/Linux 人工终端使用，
按 Ctrl+] 退出。`capture` 和 `expect` 不发送数据。打开串口时驱动可能改变
控制线并触发复位。请先关闭其他串口工具，系统支持时会申请独占。

以下请求仅演示已知 AT 模组和二进制测试设备。按实际协议选择发送内容，默认不加换行。

```bash
sshx console request modem --send=AT --eol=cr --until=OK --timeout=2s --json
sshx console request fixture --send-hex=0102 --read-bytes=6 --format=hex --json
sshx console request fixture --send-hex=0102 --length-prefix=u32le --format=hex --dry-run --json
```

`sshx.console.v1` 提供实际端口参数、收发字节数和数据。`write_state=sent`
只说明驱动接受了写入。文本可能命中回显或半帧，需要按设备协议核验回复。
长度前缀表示后续载荷长度，返回值保留前缀。默认接收上限 1 MiB，最大 16 MiB。
默认收发窗口为开口后 10 秒。静默采集可以成功返回 0 字节。
条件未满足、断线或达到接收上限时返回失败并保留已收数据。
结合 `error_kind` 和 `bytes_sent` 判断后续操作，不自动重连或重发。
二进制 JSON 建议使用 hex，无效 UTF-8 自动转 hex。raw 需重定向且不能配合 JSON。
审计不记录收发内容，勿在命令行传入秘密。详见 `sshx console --help`。

### 通过 SSH 操作远程串口

用 `--on=主机名`、`-h=主机名` 或 `--host=主机名` 选择已配置的 sshx 主机。
远端支持 Linux 和 macOS，需要 SSH 非交互命令能找到 Python 3，且登录用户有串口读写权限。
每次调用沿用主机的认证、主机密钥校验和跳板设置，在一个无 PTY 的 SSH 会话中运行内置脚本。
无需在远端安装 sshx、开放新端口或使用 sudo。

```bash
sshx console list -h=lab --json
sshx console add lab-board --on=lab --serial=/dev/ttyUSB0 --baud=115200
sshx console capture lab-board --duration=5s --format=hex --json
sshx console expect --on=lab --serial=/dev/ttyUSB0 --match=READY --timeout=10s --json
sshx console open lab-board
```

`list` 每次只列一台主机的端口和别名，默认列本机。别名全局唯一，在本地保存所属主机名和
串口身份。`capture`、`expect`、`request` 和 `open` 都可直接使用别名。指定其他主机会报错，
远端连接失败也不会打开本机同名端口。`remove` 可以离线删除别名。
加 `--dry-run --json` 可离线确认 `ssh_host` 和 `via`。

若写入确认丢失，结果为 `write_state=unknown`。即使 `bytes_sent` 为零，设备也可能已收到
数据，请先回读设备状态。SSH 会话结束后脚本释放串口，链路静默中断时，远端连续 30 秒
未收到客户端心跳或输入也会退出。

## 通过本机 ADB 调试 Android 设备

安装 Android SDK Platform-Tools，在手机上开启 USB 调试并授权电脑。sshx 依次从
PATH、`ANDROID_HOME` 和 `ANDROID_SDK_ROOT` 查找 `adb`。将示例中的
`SERIAL` 换成 `list` 返回的序列号。

```bash
sshx android doctor --json
sshx android list --json
sshx android add phone --serial=SERIAL
sshx android info phone --json
sshx android shell phone --json -- "getprop ro.build.version.release"
sshx android install phone ./app-debug.apk --dry-run --json
sshx android install phone ./app-debug.apk
sshx android launch phone com.example.app
sshx android logcat phone --package=com.example.app --duration=5s --json
sshx android crash phone --lines=50
sshx android memory phone --package=com.example.app
sshx android battery phone
sshx android screenshot phone --output=screen.png
sshx android push phone ./sample.txt /sdcard/Download/sample.txt
sshx android pull phone /sdcard/Download/sample.txt ./copy.txt
sshx android remove phone
```

每次操作都要指定别名或 `--serial=序列号`。默认使用本机 5037 端口。如果其他开发工具
正在使用手机，可以先运行 `doctor`。有 `lsof` 时，它会提示本机其他 ADB 监听端口。
给 `list` 和 `add` 传入相同的 `--adb-port=端口号` 即可。别名在
`settings.json` 的 `android_devices` 中保存端口、序列号、机型和产品代号。
离线、未授权、重复匹配或身份变化都会停止操作，不自动换手机或切换服务。
`remove` 只删除本地别名。Android 工具可能启动自己的本地 ADB 服务。

`install` 默认要求全新安装，显式传 `--replace` 才允许更新已有应用。
`launch` 自动解析桌面启动入口。使用 `shell` 时将 sshx 参数放在 `--` 之前。
分隔符后单个字符串按手机端脚本执行，多个参数按独立字面值传递。只执行可信命令，
勿在参数中传入秘密。写入超时后应先确认设备状态再决定是否重试。

`logcat` 默认读取最近 100 行，可用 `--lines=N` 或 `--duration=5s` 指定行数或采集时间。
按包名过滤时在采集开始前解析一次主进程 PID。`crash` 读取全机崩溃日志。
Shell、内存和日志默认最多返回 1 MiB，可用 `--max-bytes` 调至最高 16 MiB。
截图和单文件拉取要求本机目标文件尚不存在，推送可能覆盖手机端文件。注意保护截图和日志隐私。

`--dry-run` 离线检查参数和别名。`--json` 输出 `sshx.android.v1`，包含设备状态与操作结果。
审计省略序列号、命令、日志和截图内容。详见 `sshx android --help`。

### Android 界面自动化

适用于支持 ADB shell 界面自动化的 Android 8 及以上系统。请解锁手机并串行执行命令。
每次通过本机 ADB 运行临时辅助程序，无需安装 APK、获取 root 或切换输入法。

```bash
sshx android ui phone --package=com.example.app --json
sshx android tap phone --package=com.example.app --id=message
printf '%s' 'Hello 世界' | sshx android input phone --package=com.example.app --id=message --stdin
sshx android tap phone --package=com.example.app --text=Send
sshx android wait phone --package=com.example.app --id=status --text=Sent --timeout=10s
sshx android swipe phone --package=com.example.app --direction=up --duration=350ms
```

- `ui` 输出缩进控件树。使用 `--json` 时，`ui.nodes` 按先序排列，包含节点索引、
  父索引（根为 -1）、层级、屏幕像素边界、文本和状态。自绘界面可能没有可访问控件。
  密码框隐藏文本和描述，其他控件仍可能包含隐私信息。
- `--id`（短名或完整资源名）、`--text`、`--desc`、`--class` 组合精确匹配。
  点击需要唯一可见目标，必要时点击其可点击的父控件。也可使用坐标
  `tap phone 300 600` 和 `swipe phone 400 1500 400 500`。方向表示手指移动方向。
  `--package` 在操作前检查当前窗口包名。转场或有遮挡时应避免坐标操作。
- `input` 替换唯一可编辑控件的全部内容，默认使用当前焦点框。三选一使用
  `--text=内容`、`--clear` 或 `--stdin`（UTF-8，最多 16 KiB，保留换行），拒绝写密码框。
- 用 `wait` 回读结果，默认超时 10 秒、间隔 `--interval=250ms`。支持
  `--state=present`（默认）、`gone`、`enabled`、`disabled`、`focused`、
  `checked`、`unchecked`、`selected`。只传 `--package` 可等待应用进入前台。
  窗口缺失或包名不符时不会判定控件消失。操作超时后先确认当前界面再决定是否重试。

## Agent / 脚本模式

`sshx` 不仅面向人类终端，也专为脚本和 AI agent 调用而设计，命令执行路径提供稳定、可被机器解析的契约。

默认行为：

- **stdout 与 stderr 分离**并实时流式输出（不使用 PTY，不混入终端控制字符）。
- **透传远程命令的退出码**，作为 `sshx` 自身的进程退出码。

### 命令输入与脚本参数

```bash
sshx run --target=web --stdin-file=./query.txt --json -- 'cat'
sshx run --target=web --script-file=./check.sh --script-arg='/srv/my app' --json
sshx run --target=web --sudo --json -- 'id -u'
```

管道和文件重定向会把数据传给远端命令的 stdin。可用 `--stdin-file=-`
显式选择本机 stdin。连接前读取至 EOF，大小受 `--max-payload-bytes` 限制。
脚本的每个位置参数各用一个 `--script-arg`。`--sudo` 为脚本解释器或执行整条命令的
shell 提权；命令本身以 `sudo` 开头时，保留其显式选项和外层 shell 操作符。
仅在远端 sudo 要求密码时读取凭据。
内嵌 sudo 跳过自动填密时，可检查 `action.sudo_autofill_skipped`。

PostgreSQL 的 SELECT 可用 `sshx sql --json --rows` 获取
`row_set.columns` 和 `row_set.rows`。保留列顺序和重名列，
结果值使用 PostgreSQL 文本，SQL NULL 表示为 JSON `null`。
EXPLAIN 无法提供可用估算时不返回 `estimated_rows`，而不是把它当成零行。
数据变更可用 `--backup-dir` 将备份写入远端空间充足的目录；失败或未确认的备份不能用于恢复。

### 退出码

| 退出码    | 含义                                                       |
| -------- | --------------------------------------------------------- |
| `0`      | 命令成功                                                   |
| `1..254` | 远程命令的退出码，原样透传                                  |
| `255`    | `sshx` 层面的失败（连接 / 认证 / 主机密钥 / 超时 / 被拦截） |

被安全策略拦截时，除 stdout 的 JSON 外，stderr 也会给出人类可读的原因，只打印两个流的调用方不会把拦截误读成「静默拒绝」：

```text
$ sshx -h=prod-db --json "docker exec pg exec -U app -d app -c 'select 1'"
sshx: blocked by safety policy (phase=admission, error_kind=blocked, executed=false, exit_code=-1); no remote command ran
sshx: block reason: ⚠️  Dangerous command blocked | ... | Reason: Direct PostgreSQL client execution ("psql") bypasses the guarded SQL pipeline. Use: sshx sql -h=<host> --db=<name> [--docker=<container>] "<SQL>" ...
```

拦截判定是机器可读的，四个字段同时出现：`exit_code=-1`、`error_kind=blocked`、`phase=admission`、`executed=false`。被拦截的命令不会触网。请改用受管路径：`sshx sql -h=<host> --db=<name> [--docker=<container>] "<SQL>"`。stdout 仍只有一份 JSON 文档，stderr 的两行是补充信息。

### `--json` 结构化输出

单目标执行加 `--json` 后，stdout 只有一个 JSON 对象；多目标 `run` 输出 JSONL。
请独立解析 stdout。人类诊断走 stderr，`--quiet` 可静默进度、sudo 提示和审计写入警告，
不改变执行结果或结构化的 `audit_status`：

```bash
sshx -h=prod-web --json "systemctl is-active nginx"
```

```json
{
  "host": "192.168.1.100",
  "port": "22",
  "user": "root",
  "command": "systemctl is-active nginx",
  "exit_code": 0,
  "success": true,
  "stdout": "active\n",
  "stderr": "",
  "duration_ms": 142,
  "auth_method": "key"
}
```

当发生 `sshx` 层面的失败时，对象中 `exit_code` 为 `-1` 且 `error_kind` 非空（取值为
`timeout`、`auth`、`host_key`、`connect`、`blocked`、`exit_missing`、`config`、`error`
之一），因此始终可以与"远程命令恰好退出 255"区分开来。

### 核验回执丢失的文件发布

覆盖已有文件前，记录远端的 `observed_sha256` 和待发布文件的 SHA-256。如果 apply 或上传回执丢失，重新读取同一个目的文件，比对这两个摘要。

```bash
sshx file verify -h=prod-web --path=/srv/app/settings.json --json
sshx file verify -h=prod-web --path=/srv/app/settings.json \
  --before-sha256="$BEFORE" --after-sha256="$AFTER" --json
```

第一条不带摘要，采集发布前的基线。第二条用 `file_state` 区分预期新内容（`new`）、原内容（`old`）、两者均不匹配（`diverged`）和当前读不到（`unreadable`）。核验使用 SSH 用户本身的读取权限，目标文件保持只读。[摘要计算与完整示例](docs/zh/sftp.md#独立核验已发布的文件)

### 直传 Docker 镜像、部署和核验 Compose 服务

```bash
sshx docker push -h=prod-web myapp:git-a1b2c3d --json
sshx docker deploy -h=prod-web myapp:git-a1b2c3d \
  --compose=/srv/myapp/compose.yaml --service=api --json
```

push 或 deploy 前，先将单平台镜像构建或拉取到本机 Docker。目标主机需要匹配镜像架构
（Linux amd64 或 arm64），SSH 用户需要有 Docker 权限，也可以用 `--sudo` 走已有提权执行路径。
SSH 直接传镜像流，慢链路可选 `--compression=gzip`。目标机已有相同镜像
时跳过传输。建议使用独立的版本标签，标签指向另一个镜像时会报冲突。
不传输镜像索引（包括带 Buildx attestations 的索引）。若本次传输不需要这些证明文件，
可用 `docker buildx build --platform=linux/amd64 --load --provenance=false --sbom=false -t myapp:git-a1b2c3d .`
构建单平台镜像；ARM64 目标改用 `linux/arm64`。不要关闭工作流要求的 attestations。

部署使用远端已有的 Compose 项目，目标服务解析出的镜像引用须与命令指定的一致。
如果服务配置使用 `${APP_IMAGE}`，可用 `--image-var=APP_IMAGE` 为本次执行赋值。
后续独立运行 Compose 时，需要使用同一版本配置。命令只更新选定服务并校验
容器实际使用的镜像。所有容器都通过健康检查时报告 `healthy`，全部运行且至少
一个未配置健康检查时报告 `running`。

`--dry-run --json` 可以查看计划，预览不调用 Docker。若要绑定已审阅的计划，
用 `--image-id` 指定预期的镜像配置摘要，再传入 `--expect-plan`。push/deploy 也接受本地
单镜像 manifest 摘要，但必须能验证其对应的配置摘要。`docker.outcome.image_id` 始终是
配置摘要。计划绑定指定摘要、远端 Compose 路径和服务名，不绑定远端文件内容。
传输字节、阶段耗时和部署状态见 `docker.outcome`。向同一目标标签发布或部署到同一 Compose 项目时，应串行执行。

部署回执丢失或需要判断能否重试时，另起一次只读核验。将 `EXPECTED_IMAGE_ID` 设为构建或部署记录中预期的镜像配置摘要（`sha256:` 加 64 位小写十六进制字符）。核验无需本地 Docker。containerd 镜像库要求 Docker Engine API 1.48 或更新版本以读取 descriptor；在远端证明 manifest 与配置摘要的对应关系时，还需要 `tar`。

```bash
sshx docker verify -h=prod-web myapp:git-a1b2c3d --image-id="$EXPECTED_IMAGE_ID" \
  --compose=/srv/myapp/compose.yaml --service=api --json
```

若部署时用了 `--image-var`，核验时传入同一选项，以便按相同 Compose 配置找到服务。`docker.outcome.runtime_image_status` 比较各容器的实际镜像和预期摘要。全部匹配且服务为 `healthy` 或 `running` 时，`deploy_verified` 为真。`application_readiness=not_probed` 表示业务就绪仍需调用方验证。

`compose_image_status` 另行检查项目在去掉临时 `--image-var` 覆盖后解析出的镜像引用，可发现容器仍运行正确版本、项目配置却已指向别处的情况。本次核验单独写入审计，原部署保留当时记录的完成状态。三个 Docker 动作均通过 CLI 调用。

### 规范契约 `sshx run`

严格别名、复杂脚本和有界多主机执行请优先使用：

```bash
sshx run --target=prod-web --json -- "systemctl is-active nginx"
sshx run --group=prod-web --tag=env=prod --concurrency=4 --jsonl -- "uptime"
sshx run --target=prod-web --script-file=./check.sh --json
```

脚本模式下，`--sudo` 会以 sudo 运行所选解释器。若 sshx 检测到脚本含有嵌套
`sudo` 命令但未指定 `--sudo`，会在连接前向 stderr 提示：脚本占用了 stdin，
sshx 无法向嵌套进程注入已保存的 sudo 密码。`--quiet` 可以静默此提示。

多主机退出码：`0` 全部成功，`1` 部分失败/跳过/不确定，`255` 请求级失败。

### `--dry-run` 执行计划预览

加上 `--dry-run` 可以在真正连接 SSH、执行命令、执行 SFTP 操作、读取 keyring 明文、
更新 `known_hosts` 或写入配置前，查看 `sshx` 如何解释这次调用。与 `--json` 搭配时
会输出适合 agent 解析的执行计划：

```bash
sshx -h=prod-web --dry-run --json "sudo systemctl restart nginx"
```

dry-run 只是本地计划预览。它会说明主机解析、模式/动作、sudo key 选择、安全检查结果，
以及真实执行时是否会连接、执行、读取 secret 或修改状态；它不承诺远程命令一定成功。

### 绑定审核计划并判断副作用

远端、Console 和 Android 预览增加嵌套 `sshx.plan.v1`、`plan_hash` 和标量 `risk`
（`read|mutation|privileged|destructive`）。审核可绑定的预览后，以相同输入加
`--expect-plan="$reviewed_hash"` 执行；哈希格式为 `sha256:` 加 64 位小写十六进制。
command/run、apply、SQL、SFTP、transfer、inspect 均支持；不匹配时在 secret/
网络操作前拒绝，即使使用 `--force` 也不能绕过。

设备命令先检查 `plan.bindable` 和 `plan.unresolved`。绑定串口读取和请求时，使用保存了 USB 序列号的别名。Android 绑定本地 ADB 端口、设备身份和动作输入。预览会读取 APK、push 源文件和管道输入，执行时需提供相同字节。详见[设备计划绑定](docs/zh/execution-contract.md#设备计划绑定)。

SSH 绑定要求明确 IP、key 认证时可用的公钥 sidecar，以及严格可用的主机信任。
DNS-only、缺少身份 pin、放宽信任和依赖远端发现的 SQL 身份不能绑定。
当前哈希包含排序后的整个信任记录快照，因此修改无关 `known_hosts` 记录也会
保守地使旧计划失效。计划不冻结远端状态。

结果增加 `execution_id`、`parent_execution_id`、`execution_fingerprint`、
`effects`、`change_state`、可空 `executed`、`verified`、`verification` 与条件数组。
未知命令/脚本默认 mutation 且副作用未知，调用方 `intent=read` 不是只读证明。
成功不等于已验证，未知不等于“未改变”；重试前先检查部分/未知结果。
原始输出和秘密值不纳入指纹。详见[计划、结果与安全重试](docs/zh/execution-contract.md)。

### 本地审计日志

每次非 dry-run 调用都会默认写入一条 JSONL 审计事件：

```text
~/.sshx/audit/sshx-YYYY-MM-DD.jsonl
```

可以使用 `--audit-output=<目录>` 把审计事件保存到项目目录、运维记录或事故目录旁边：

```bash
sshx -h=prod-web --audit-output=./.sshx-audit "systemctl reload nginx"
```

审计事件记录模式/动作、主机解析、sudo/keyring 决策、安全检查状态、认证方式、退出码和错误类型等元数据。
它不会记录明文密码、私钥内容或 stdout/stderr。命令文本会作为溯源信息写入，但会对常见 password/token
类参数做尽力脱敏。可以用 `--no-audit` 或 `SSHX_NO_AUDIT=true` 禁用单次调用或当前环境的审计写入。

可用 `sshx audit query --execution-id=<id> --json` 关联执行；损坏行诊断区分记录
损坏与空查询。审计是尽力写入，持久化状态与执行成功分开：不能为补日志重复成功的变更。

### `--timeout` 与 `--pty`

```bash
# 将命令等待时间限制为 30 秒（也支持 2m 等写法，纯数字按秒处理）
sshx -h=prod-web --timeout=30s "apt-get update"

# 对必须要终端的命令重新启用 PTY
# （注意：PTY 会把 stderr 合并进 stdout，且不能与 --json 同时使用）
sshx -h=prod-web --pty "top -b -n1"
```

超时也可以通过环境变量 `SSH_TIMEOUT` 设置。
可选 `--host-timeout` 覆盖已准入目标，`--global-timeout` 还覆盖排队时间；
原 `--timeout` 含义和默认值保持不变。fan-out 的 `--fail-fast`
（`--failure-mode=fail_fast` 别名）与 `--max-failures=N` **只停止新准入**，
活跃目标继续完成，可能继续增加失败。取消/期限可以停止活跃本地传输，
但不保证远端进程终止或回滚。

### MCP server（stdio）

支持 MCP 的 Agent 可以把同一套执行契约当作原生工具消费：

```bash
sshx mcp
```

```json
{
  "mcpServers": {
    "sshx": { "command": "sshx", "args": ["mcp"] }
  }
}
```

server 仅通过 stdio 通信，由 MCP 客户端拉起并随之退出；每个 tool call 都以一次性子进程重新进入 sshx——安全门禁、keyring 凭据角色与审计留痕完全一致（审计事件带 `entry: "mcp"` 标记）。暴露的工具：`sshx_run`、`sshx_sql`、`sshx_apply`、`sshx_inspect`、`sshx_sftp`、`sshx_transfer`、`sshx_host_list`。密码管理刻意不经 MCP 暴露。详见 [docs/mcp.md](docs/mcp.md)。

## 主机探测与本地插件

面对陌生服务器时，用一次结构化探测替代多轮零散命令：

```bash
sshx inspect -h=prod-web system.baseline --json
```

稳定的系统与网络能力直接内置。Docker、Nginx 和自有应用采集器属于本地
sshx 插件，保存在 `~/.sshx/plugins/`；脚本不放进 Agent skill，也不会长期
安装到远端服务器。

```bash
sshx plugin create docker.environment \
  --template=docker \
  --privilege=optional \
  --json
sshx plugin validate docker.environment --json
sshx plugin test docker.environment --fixture=complete --json
sshx plugin trust docker.environment --json
sshx inspect -h=prod-web docker.environment --json
```

已存在的插件目录请通过 CLI 安装，不要手工放置文件：`sshx plugin install <dir>`
会用 sshx 自己的权限写入暂存副本、用执行器同一套 loader 校验、只有校验通过才发布；
`--trust` 在同一步记录摘要，`--replace` 保留旧插件作为备份。`sshx plugin list`
会区分内置能力与本地插件并始终打印本地插件根目录（因此"未安装"是可见状态），
插件缺失时的报错也会指出实际搜索的目录。

新建或修改后的插件默认不可信。`plugin trust` 显式记录 manifest、collector
和 schema 的当前摘要；`inspect` 在联网前检查摘要信任，然后只在本次 SSH
会话中通过 stdin 临时执行采集器，校验唯一 JSON 输出并脱敏。插件信任不是
沙箱，信任自定义采集器前仍应审查内容。

远端观察缓存必须显式启用：

```bash
sshx inspect -h=prod-web docker.environment \
  --cache=remote-prefer \
  --max-age=10m \
  --json
```

远端用户的 `~/.sshx/observations/v1/` 只保存规范化、已脱敏 JSON。缓存复用
同时绑定插件摘要、host-key 指纹、平台、boot ID、权限、参数和 TTL。
`--refresh` 强制重新采集；`--allow-stale` 显式允许匹配但过期的观察结果。

本地运行根目录默认为 `~/.sshx`；使用 `SSHX_HOME` 可以为某个 Agent 或 CI
隔离 settings、audit、plugins 和信任状态。完整 manifest、生命周期、缓存和
安全契约见[主机探测能力与本地插件](docs/zh/inspection-plugins.md)。

## 主机密钥校验 🔐

`sshx` 现在默认与 OpenSSH 一样严格验证主机密钥。程序会读取 `~/.ssh/known_hosts`（或你指定的路径），当主机不存在或密钥发生变化时会立即中断连接并给出修复方案，从源头降低中间人攻击风险。

管理主机密钥的方式：

- **手动添加（推荐）**：`ssh-keyscan -H <host> >> ~/.ssh/known_hosts`
- **首次自动信任**：`sshx --accept-unknown-host -h=<host> ...`（或设置 `SSH_ACCEPT_UNKNOWN_HOST=1`）。第一次连接会写入 known_hosts，之后依旧保持严格校验。
- **自定义信任库**：`sshx --known-hosts=/path/to/known_hosts` 或设置 `SSH_KNOWN_HOSTS=/path/to/known_hosts`。
- **兼容旧行为（不推荐）**：`sshx --insecure-hostkey ...` 或 `SSH_INSECURE_HOST_KEY=1`。这会重新启用 `InsecureIgnoreHostKey`，只应在完全受控的环境下短暂使用。

当远端主机密钥变化时，`sshx` 会提示先删除旧条目再重新连接，确保整个流程可追溯且安全。

## 密码管理

`sshx` 默认把秘密放进操作系统原生凭据管理器。无桌面、没有 Secret Service / Keychain 的服务器可显式设置 `SSHX_SECRET_BACKEND=local-vault`，改用加密本地保险库。保险库只写不读：Agent 用 `--password-check` 确认存在，sshx 在执行时经 stdin 注入，绝不把明文交给 Agent。

### 支持的平台

- **macOS**: 使用 Keychain Access（钥匙串访问）
- **Linux**: 使用 Secret Service（GNOME Keyring / KDE Wallet）
- **Windows**: 使用 Credential Manager（凭据管理器）
- **无桌面 Linux / CI**: 加密本地保险库（`SSHX_SECRET_BACKEND=local-vault`）

### 密码命令

#### 保存密码

```bash
# 保存默认 sudo 密码（交互式输入，推荐）
sshx --password-set=master

# 保存特定用户的密码
sshx --password-set=root

# 为特定主机+用户组合保存密码
sshx --password-set=192.168.1.100-root

# 直接设置密码（不推荐，不安全）
sshx --password-set=master:yourpassword
```

系统会提示您安全地输入密码（输入时隐藏）。

#### 检查已保存的密码

```bash
# 检查密码是否存在
sshx --password-check=master
sshx --password-check=root

# 输出示例：
# ✓ Password exists for key: master
```

#### 列出已保存的密码

```bash
# 列出常见的密码键
sshx --password-list

# 输出示例：
# Checking password keys in system keyring...
# Service: sshx
#
# Common keys:
#   ✓ master (exists)
#   ✓ root (exists)
#     sudo (not set)
```

#### 获取密码

```bash
# 读取已存储的密码。在终端中 sshx 只确认该 key 是否存在；
# 如需取出明文，请将 stdout 通过管道传出——此时原样输出，无任何修饰。
PW=$(sshx --password-get=master)        # 捕获到变量
sshx --password-get=master | pbcopy     # 复制到剪贴板（macOS）

# 终端下的输出示例（不会把密码打印到终端）：
# ✓ Password exists for key 'master' (service: sshx)
#   Not printing the secret to a terminal. To use it, pipe stdout:
#     sshx --password-get=master | pbcopy
#     sshx --password-get=master | cat
```

`SSHX_SECRET_BACKEND=local-vault` 时 `--password-get` 会被拒绝。请用 `--password-check`，由 sshx 注入秘密。

#### 本地保险库（无桌面）

```bash
export SSHX_SECRET_BACKEND=local-vault
export SSHX_VAULT_PASSPHRASE='足够长的口令'
# 或：export SSHX_VAULT_KEY_FILE=/etc/sshx/vault.key   # 必须 0600

sshx --password-set=prod-web          # 提示或 stdin；不会打印明文
sshx --password-check=prod-web
sshx -h=prod-web -pk=prod-web "sudo systemctl status nginx"
```

没有静默降级：钥匙链不可用时，除非显式选择 `local-vault`，否则失败。dry-run 与审计会记录 `secret_backend` / `secret_unlock`，不含秘密值。

#### 删除密码

```bash
# 删除密码
sshx --password-delete=master
sshx --password-delete=root

# 确认消息：
# ✓ Password deleted from system keyring
#   Service: sshx
#   Key: master
```

### 使用已存储的密码

只有开头的 `sudo` 发出认证提示时 sshx 才读取已保存的密码。显式的
`sudo -n` / `sudo --non-interactive` 原样执行，不套自动填密包装、不查凭据：

```bash
# 1. 首先保存 sudo 密码
sshx --password-set=master

# 2. 执行 sudo 命令(自动使用存储的密码)
sshx -h=192.168.1.100 -u=root "sudo systemctl status nginx"
sshx -h=192.168.1.100 -u=root "sudo reboot"

# 3. 多服务器场景:为不同服务器保存不同的密码
sshx --password-set=server-A
sshx --password-set=server-B
sshx --password-set=server-C

# 4. 使用 -pk 参数临时指定 sudo 密码 key
sshx -h=192.168.1.100 -pk=server-A "sudo systemctl restart nginx"
sshx -h=192.168.1.101 -pk=server-B "sudo systemctl restart nginx"
sshx -h=192.168.1.102 -pk=server-C "sudo systemctl restart nginx"
```

**自动填密只作用于命令的首个 token。** 只有命令以 `sudo` 开头时，sshx 才会识别密码提示并注入已保存的密码；出现在 `&&` 之后、脚本内部或管道中的 `sudo` 不会被填密：

```bash
# 不会填密 —— sudo 不是首个 token，远端会以 "sudo: a password is required" 失败
sshx -h=prod-web "cd /data/app && sudo docker compose up -d"

# 会填密 —— 把整条特权命令包起来
sshx -h=prod-web "sudo sh -c 'cd /data/app && docker compose up -d'"
```

sshx 遇到前一种写法会在 stderr 给出提示：连接前给一次，远端确实报出 sudo 索要密码时再给一次。填密范围本身没有变化。

### 密码键名说明

- **master**: 默认的 sudo 密码键名,用于 sudo 命令
- **root**: root 用户的密码
- **自定义键名**: 您可以使用任何键名,例如 `server-A`、`server-B`、`prod-db` 等

### 多服务器密码管理最佳实践

如果您管理多个服务器,即使用户名相同但密码不同,可以使用以下策略:

```bash
# 场景:管理 3 台服务器,都是 root 用户,但密码各不相同

# 1. 为每台服务器保存密码(使用有意义的 key 名称)
sshx --password-set=prod-web      # 生产环境 Web 服务器
sshx --password-set=prod-db       # 生产环境数据库服务器
sshx --password-set=dev-server    # 开发环境服务器

# 2. 执行命令时使用 -pk 参数指定对应的密码 key
sshx -h=192.168.1.10 -u=root -pk=prod-web "sudo systemctl status nginx"
sshx -h=192.168.1.20 -u=root -pk=prod-db "sudo systemctl status mysql"
sshx -h=192.168.1.30 -u=root -pk=dev-server "sudo docker ps"

# 3. 也可以使用别名简化命令(添加到 ~/.zshrc 或 ~/.bashrc)
alias ssh-prod-web='sshx -h=192.168.1.10 -u=root -pk=prod-web'
alias ssh-prod-db='sshx -h=192.168.1.20 -u=root -pk=prod-db'
alias ssh-dev='sshx -h=192.168.1.30 -u=root -pk=dev-server'

# 然后就可以简单使用:
ssh-prod-web "sudo systemctl restart nginx"
ssh-prod-db "sudo systemctl restart mysql"
ssh-dev "sudo docker-compose up -d"
```

### 环境变量配置

可以通过环境变量自定义 sudo 密码键名(但不如使用 `-pk` 参数灵活):

```bash
# 使用环境变量(每次只能指定一个,需要不停修改)
export SSH_SUDO_KEY=my-sudo-password
sshx --password-set=my-sudo-password
sshx -h=192.168.1.100 "sudo ls -la /root"

# 推荐:使用 -pk 参数,更灵活,不需要修改环境变量
sshx -h=192.168.1.100 -pk=server-A "sudo ls -la /root"
sshx -h=192.168.1.101 -pk=server-B "sudo ls -la /root"
```

### 安全说明

- ✅ 密码使用操作系统原生加密，或显式的加密本地保险库
- ✅ 密码永远不会以明文形式存储
- ✅ 密码 key 可按主机、用户或环境分别命名
- ✅ 输入时密码被隐藏
- ✅ 本地保险库不会向 Agent 展示秘密值
- ⚠️ OS 钥匙链需要平台凭据管理器
- ⚠️ Linux 桌面通常自动运行 Secret Service；无桌面主机应使用 `local-vault`

### 连接环境变量

您可以使用环境变量来避免重复输入凭据：

```bash
# 在 .env 文件中设置或在 shell 中导出
export SSH_KEY_PATH=~/.ssh/prod.pem
export SSH_SUDO_KEY=prod-web
export SSH_TIMEOUT=30s
# 可选：为 Agent/CI 隔离全部 sshx 运行状态
export SSHX_HOME="$PWD/.sshx-runtime"
export SSHX_SECRET_BACKEND=local-vault   # 可选；没有钥匙链的无桌面主机
export SSHX_VAULT_PASSPHRASE='…'         # 使用 local-vault 时需要，或改用 SSHX_VAULT_KEY_FILE

# 然后减少重复输入的选项
sshx -h=prod-web "sudo uptime"
```

### 审计环境变量

```bash
# 将审计事件写到项目目录
export SSHX_AUDIT_OUTPUT=./.sshx-audit

# 禁用审计写入
export SSHX_NO_AUDIT=true
```

### SSH 认证偏好设置

- `sshx` 优先尝试 SSH 密钥。密码回退可以使用 `SSH_PASSWORD`，也可用 `--ssh-password-key` / `ssh_password_key` 指定登录凭据。sudo 单独使用 `sudo_password_key`（兼容旧字段 `password_key`）。
- 使用 `--no-key`（或 `--password-only`）即可在单次命令中禁用密钥认证；如果随后提供 `--key=<路径>`，会重新启用公钥登录。
- 如果长期不需要公钥，可以设置环境变量 `SSH_DISABLE_KEY=true`，即便 `~/.sshx/settings.json` 中存在默认密钥路径也会被忽略。
- 当密钥认证启用且未手动指定路径时，`sshx` 仍会自动加载 `~/.ssh/id_rsa`（或设置文件中的默认值），然后再按需回退到密码。

#### 日志级别配置

通过 `SSHX_LOG_LEVEL` 环境变量可以控制日志输出级别：

```bash
# 设置日志级别为 DEBUG（显示详细的调试信息）
export SSHX_LOG_LEVEL=debug

# 设置日志级别为 INFO（默认）
export SSHX_LOG_LEVEL=info

# 设置日志级别为 WARNING
export SSHX_LOG_LEVEL=warning

# 设置日志级别为 ERROR
export SSHX_LOG_LEVEL=error
```

DEBUG 级别下会记录：

- SSH/SFTP 操作的详细过程
- 认证方式的选择与回退细节

### 示例工作流

```bash
# 1. 保存 sudo 密码（交互式输入）
sshx --password-set=master
# Enter password for key 'master': ******

# 2. 验证已保存
sshx --password-check=master
# ✓ Password exists for key: master

# 3. 用于 SSH 命令（sudo 自动使用存储的密码）
sshx -h=192.168.1.100 -u=root "sudo systemctl status docker"
sshx -h=192.168.1.100 -u=root "sudo df -h"

# 4. 用于 SFTP 操作
sshx -h=192.168.1.100 -u=root --upload=local.txt --to=/tmp/remote.txt
sshx -h=192.168.1.100 -u=root --download=/etc/hosts --to=./hosts.txt

# 5. 列出所有已保存的密码键
sshx --password-list
# Common keys:
#   ✓ master (exists)
#     root (not set)

# 6. 完成后，可选择删除密码
sshx --password-delete=master
# ✓ Password deleted from system keyring
```

## 故障排除

### "sshx: command not found"（命令未找到）

**解决方案：**

- 确保 `/usr/local/bin`（或您的安装目录）在您的 PATH 中
- 安装后重启终端
- 或使用完整路径运行：`/usr/local/bin/sshx`

### macOS 安全警告

macOS 可能在首次运行时阻止二进制文件：

```bash
sudo xattr -rd com.apple.quarantine /usr/local/bin/sshx
```

或前往系统偏好设置 → 安全性与隐私 → 点击"仍要打开"

### Windows SmartScreen 警告

如果 Windows Defender SmartScreen 显示警告，请点击"更多信息"，然后点击"仍要运行"。

### 权限被拒绝

```bash
# 确保二进制文件具有执行权限
sudo chmod +x /usr/local/bin/sshx
```

## MikroTik RouterOS (ROS) 支持

`sshx ros` 为 MikroTik RouterOS 设备提供原生执行与运维支持，**严格限定在 SSH 协议通道**（无需开启 8728/8729 API 或 80/443 REST 端口）。它参考 `roswire` 的 Agent 友好契约，提供自描述、参数校验、安全护栏以及基于 SFTP 的文件与配置工作流：

```bash
# Agent 自描述与环境诊断（本地执行，无需连接网络）
sshx ros commands --json
sshx ros help ip address add --json
sshx ros schema ip address add --json
sshx ros doctor --json

# 只读查询
sshx ros -h=router interface print --json
sshx ros -h=router ip address print --json
sshx ros -h=router system resource print --json

# 安全配置变更与原生命令
sshx ros -h=router ip address add address=192.168.88.2/24 interface=ether1
sshx ros -h=router raw "/system/resource/print"
sshx ros -h=router raw "/ip/dns/set servers=1.1.1.1,8.8.8.8" --allow-write

# dry-run 计划预览
sshx ros -h=router ip address add address=10.0.0.1/24 interface=ether2 --dry-run --json

# 基于 SFTP 的文件传输、配置导入导出与备份
sshx ros -h=router file upload ./setup.rsc flash/setup.rsc
sshx ros -h=router file download flash/setup.rsc ./setup.rsc
sshx ros -h=router import ./setup.rsc --cleanup
sshx ros -h=router export download ./config.rsc --compact --cleanup
sshx ros -h=router backup download ./backup.backup --name=pre-change --cleanup
sshx ros -h=router script put bootstrap --source=@./setup.rsc
```

高危破坏性命令（如 `reset-configuration`、`reboot`、`shutdown`、`disk format` 等）被安全门禁严格拦截，必须显式传入 `--force` 才能执行。

RouterOS 的显示输出会脱敏可识别的凭据，包括折行 token 参数和容器环境变量值。
`--raw` 只跳过结构化解析，不关闭脱敏。下载到本地的文件保留原始字节。
设置 `--host-type=routeros` 可以使用 RouterOS 专用探测。

### 核验命名脚本的属性

在支持 JSON 序列化的 RouterOS 7 设备上，变更前先读取一个已有脚本的指定属性。若变更回执丢失，可另起一次只读调用，比较这些属性的旧值和预期值。

```bash
sshx ros -h=router verify --object=system-script --name=nightly-export \
  --properties=comment,policy,dont-require-permissions --json

sshx ros -h=router verify --object=system-script --name=nightly-export \
  --before='{"comment":"nightly"}' --after='{"comment":"nightly at 02:00"}' --json
```

`object_id` 记录匹配对象在设备上的标识。`object_state=new` 表示所选属性均与预期值相符。核验只读脚本元数据，不获取或执行脚本源码。原变更的完成状态保留在自己的记录中。[RouterOS 核验字段与退出码](docs/zh/contract.md#routeros-脚本属性核验)
诊断 JSON 分别报告探测结果和 `audit_status`。在受限工作区，
可用 `SSHX_AUDIT_OUTPUT` 指定可写的审计目录。

设备不支持原子替换时，可给上传加 `--allow-non-atomic`。
sshx 会校验暂存内容，将旧文件移到返回的 `backup_path`，
再发布新文件，期间目标路径可能短暂缺失。慢速上传的进度写入 stderr。
主机间中转也在 stderr 报告进度，`--quiet` 可静默。创建目的目录和设置传输预算参见
[SFTP 工作流](docs/zh/sftp.md)。

## 开发

项目的目标状态、非目标铁律和业务能力覆盖矩阵维护在[项目画像与方向](docs/roadmap.md)。新增一级业务能力必须同步增加 Happy Path E2E 并更新矩阵；高风险、权限和状态修改能力还必须满足相应失败、权限差异与恢复覆盖底线。

```bash
# 运行快速单元/组件测试
make test-short

# 运行编译后二进制 SSH/SFTP E2E
make test-e2e

# 格式化代码
gofmt -w .

# 为所有平台构建
make build-all

# 运行代码检查
make lint
```

> lint 目标需要 `golangci-lint` v2.6.1 或更高版本。使用 `go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.6.1` 安装。

常规 E2E 使用仅供测试的隔离 keyring 后端；CI 还会让生产构建连接临时 macOS Keychain，验证真实系统 keyring 生命周期。

## 贡献

欢迎贡献。请阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 了解开发流程、测试要求（包括新功能的验收矩阵规则）与 PR 规范，并阅读 [AGENT.md](AGENT.md) 了解项目使命与边界。

## 许可证

本项目采用 MIT 许可证 - 有关详细信息，请参阅 [LICENSE](LICENSE) 文件。

---

<div align="center">

**[文档](https://github.com/talkincode/sshx/wiki)** •
**[问题](https://github.com/talkincode/sshx/issues)** •
**[讨论](https://github.com/talkincode/sshx/discussions)** •
**[发布版本](https://github.com/talkincode/sshx/releases)**

用 ❤️ 制作，作者 [talkincode](https://github.com/talkincode)

</div>
