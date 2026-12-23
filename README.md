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


Agent-Native Execution Toolkit for Hosts and Devices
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

English | [简体中文](./README_CN.md)

</div>

---

# SSHX

> **SSH is the channel. X is execution.**

`sshx` is an **Agent-Native Execution Toolkit for Hosts and Devices**.
Use SSH/SFTP for hosts, a local serial port or Serial over SSH for hardware,
and local ADB for Android. Local serial and ADB operations work without an SSH host.

## Choose a target

| Target | First command | What to inspect |
| --- | --- | --- |
| Configured host | `sshx run --target=web --json -- "uname -s"` | Exit status and stdout |
| Local serial port | `sshx console list --json` | Available ports and USB identity |
| Serial port on a configured host | `sshx console list --on=lab --json` | SSH host and attached ports |
| Android device | `sshx android list --json` | ADB server, device identity and authorization |

Use `--dry-run` to preview an operation. After execution, check `completion`,
`executed` and `verification` alongside the channel-specific result. For
example, a successful tap confirms that Android accepted the action. Use
`android wait` to check the resulting screen. See the
[execution contract](docs/execution-contract.md#device-results).

## Project Structure

- `internal/execution` defines shared execution metadata and the host run contract.
- `internal/console` and `internal/android` implement serial and ADB operations.
- `cmd/sshx`: Main binary entry point, responsible for command-line argument parsing and password management features.
- `internal/sshclient`: Core SSH/SFTP/script execution logic and command security validation.
- `internal/app`: CLI command routing, host configuration management, and password management.

## Key Features

1. Agent-friendly JSON/JSONL, stable exit codes, separated stdout/stderr, and classified failures.
2. Canonical `sshx run` contract: strict selectors, byte-preserving scripts, and bounded multi-host fan-out.
3. Dry-run execution plans and default-on local structured auditing with safe redaction.
4. Named host management with groups/tags and selective OpenSSH config import.
5. Strict host-key verification, destructive-command guardrails, and explicit bypass semantics.
6. OS-keyring or explicit local-vault password management with distinct SSH-login and sudo credential roles.
7. Cross-platform SSH/SFTP command and file actions.
8. Direct server-to-server transfer, streamed through the local machine without touching local disk.
9. One-shot host inspection with built-in system/network capabilities, local
   sshx-owned plugins, explicit digest trust, and freshness-bounded observations.
10. Guarded single-file apply: hash precondition, backup, and atomic replace.
11. The stdio MCP server exposes selected host operations. Serial and Android actions use the CLI.
12. Human-only `sshx login` onto a named host, with optional `--sudo` privileged
    shell. Not part of the Agent/MCP contract.
13. Source address binding (`--bind=<ip|iface>`) matching OpenSSH `-b` /
    `BindAddress` / `BindInterface`.
14. Session-bound jump hosts (`via` / `--via=`): nested SSH to private targets
    with per-hop trust and audit, without local tunnels.
15. `sshx text`: bounded remote log/text dissection (exception blocks, presets,
    line windows) over SFTP or sshx-owned journalctl, with pipelined reads and
    stderr scan progress so a wide window is never mistaken for a hang.
16. Agent skill (`skills/sshx/SKILL.md`): `npx skills add talkincode/sshx` or `sshx skill install`.

## Execution safety upgrade (v0.20)

Sudo authentication and script/SQL input now use separate prompt/readiness
phases. `login --sudo` authenticates at the human TTY, without credential
prefill. RouterOS raw commands preserve their text, device errors fail clearly,
and file actions share guarded SFTP. Host tests honor deadlines; transfers use
bounded pipelining. `apply --sudo --stage-dir=/data/sshx-stage` supports a private
staging filesystem separate from backups. Re-preview plans after upgrading
(execution semantics v2). See [safety and compatibility notes](docs/execution-safety.md).

## Installation

### Agent skill

The skill file is [`skills/sshx/SKILL.md`](skills/sshx/SKILL.md).

```bash
# skills.sh / skills CLI: discovers skills/*/SKILL.md in this repository
npx skills add talkincode/sshx

# Installed sshx binary: writes the embedded skill to ~/.agents/skills/sshx/SKILL.md
sshx skill install
```

### Quick Install with Go (Recommended for Go Users)

If you have Go 1.21+ installed, you can use Go's built-in tools:

#### Run directly without installation (like npx)

```bash
# Run the latest version
go run github.com/talkincode/sshx/cmd/sshx@latest --help

# Run specific version
go run github.com/talkincode/sshx/cmd/sshx@v0.0.6 -h=192.168.1.100 "uptime"
```

#### Install globally

```bash
# Install latest version to $GOPATH/bin
go install github.com/talkincode/sshx/cmd/sshx@latest

# Then use it anywhere
sshx --help
sshx -h=192.168.1.100 "uptime"

# Install the matching Agent skill from the binary
sshx skill install
```

**Note:** Make sure `$GOPATH/bin` (typically `~/go/bin`) is in your PATH.

### Homebrew (macOS / Linux)

```bash
brew install talkincode/tap/sshx
sshx skill install
```

This pulls prebuilt binaries from the [talkincode/homebrew-tap](https://github.com/talkincode/homebrew-tap) repository, updated automatically on every tagged release.
The binary embeds the matching Agent skill; the second command installs it to
`~/.agents/skills/sshx/SKILL.md` without another download.

### One-Line Installation Script

#### Linux / macOS

```bash
curl -fsSL https://raw.githubusercontent.com/talkincode/sshx/main/install.sh | bash
```

The installer verifies the release checksum, installs the binary, and invokes
`sshx skill install --force` to install the matching embedded Agent skill at
`~/.agents/skills/sshx/SKILL.md`.

Or download and run:

```bash
wget https://raw.githubusercontent.com/talkincode/sshx/main/install.sh
chmod +x install.sh
./install.sh
```

Install specific version:

```bash
./install.sh v0.0.2
```

#### Windows

Open PowerShell as Administrator and run:

```powershell
irm https://raw.githubusercontent.com/talkincode/sshx/main/install.ps1 | iex
```

Or download and run:

```powershell
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/talkincode/sshx/main/install.ps1" -OutFile "install.ps1"
.\install.ps1
```

Install specific version:

```powershell
.\install.ps1 -Version v0.0.2
```

### Manual Installation

Download pre-built binaries from [Releases](https://github.com/talkincode/sshx/releases):

**Linux / macOS:**

```bash
# Download and extract (replace <platform>-<arch> with your system)
tar -xzf sshx-<platform>-<arch>.tar.gz

# Move to system path
sudo mv sshx /usr/local/bin/

# Make executable
sudo chmod +x /usr/local/bin/sshx

# Verify installation
sshx --help
```

**Windows:**

1. Download `sshx-windows-amd64.zip`
2. Extract the archive
3. Move `sshx.exe` to a directory in your PATH (e.g., `C:\Program Files\sshx`)
4. Or add the extracted directory to your system PATH

### Build from Source

```bash
# Clone repository
git clone https://github.com/talkincode/sshx.git
cd sshx

# Build command-line tool
go build -o bin/sshx ./cmd/sshx

# Print the version (also exposed via the binary's --version flag)
make version

# Install to system (optional)
# Installs the binary to ~/.local/bin and the agent skill to ~/.agents/skills/sshx
make install

# Check the installed version
sshx --version
```

## Quick Start

```bash
# Execute remote command
sshx -h=192.168.1.100 -u=root "uptime"

# Save password for easier access (interactive input)
sshx --password-set=root

# Or set password for specific host
sshx --password-set=192.168.1.100-root

# Use the saved password for sudo auto-fill
sshx -h=192.168.1.100 -u=root "sudo df -h"

# Transfer a file directly from one server to another (streamed, no local copy)
sshx --transfer=192.168.1.100:/var/log/app.log --to=192.168.1.101:/backup/app.log
```

## Serial console

Use a path returned by `sshx console list` on macOS, Linux or Windows.
Discovery reads OS metadata without opening the ports. On macOS it uses
`/usr/sbin/ioreg`. Local aliases live in `settings.json` under `consoles`,
separate from SSH hosts. USB bindings follow the adapter by VID, PID, serial
number and interface when available. Ambiguous or changed identities fail.
Without a serial number the path must also match. This identifies an adapter,
not necessarily the board wired to it.

```bash
sshx console list --json
sshx console add board --serial=/dev/ttyUSB0 --baud=115200 --framing=8N1
sshx console capture board --duration=5s --json
sshx console expect board --match=READY --timeout=20s --json
sshx console capture board --duration=3s --format=raw > capture.bin
sshx console open board
sshx console remove board
```

For one call replace the alias with `--serial=PATH` (e.g. `COM3` on Windows).
Defaults are 115200, 8N1 and no flow control. `open` requires a human TTY
on macOS/Linux. Press Ctrl+] to exit. `capture` and `expect` send no payload.
Drivers may toggle control lines on open and reset hardware. Close other
monitors first. Serial access is exclusive where supported.

Only use requests defined by the device protocol. The examples below assume
an AT modem and a binary test fixture. No terminator is appended by default.

```bash
sshx console request modem --send=AT --eol=cr --until=OK --timeout=2s --json
sshx console request fixture --send-hex=0102 --read-bytes=6 --format=hex --json
sshx console request fixture --send-hex=0102 --length-prefix=u32le --format=hex --dry-run --json
```

`sshx.console.v1` reports the resolved profile, byte counts and captured data.
`write_state=sent` means the driver accepted the bytes. Verify the device
reply independently. A text match can occur in an echo or a partial frame.
A 16/32-bit length prefix excludes its own width and is included in output.
The default receive limit is 1 MiB (16 MiB maximum). The default I/O window
is 10 seconds after opening. A quiet capture can succeed with zero bytes.
An unmet condition, disconnect or exhausted byte budget fails with partial
data preserved. Check `error_kind` and `bytes_sent` before any further action.
There is no reconnect or retry. Use hex for binary JSON. Invalid UTF-8
falls back to hex. Raw output requires redirection without JSON.
Audit excludes payloads. Keep secrets out of argv. See `sshx console --help`.

### Serial over SSH

Choose a configured sshx host with `--on=HOST` (also `-h=HOST` or `--host=HOST`).
The host needs Linux or macOS, Python 3 in the SSH command path and permission
to access the tty. One non-PTY SSH session runs the embedded helper in memory.
It uses the configured authentication, host key verification and jump chain.
There is no listener, remote installation or sudo.

```bash
sshx console list -h=lab --json
sshx console add lab-board --on=lab --serial=/dev/ttyUSB0 --baud=115200
sshx console capture lab-board --duration=5s --format=hex --json
sshx console expect --on=lab --serial=/dev/ttyUSB0 --match=READY --timeout=10s --json
sshx console open lab-board
```

Each list covers one host, local by default. Names are unique across hosts.
An alias stores the host name and adapter identity locally. Reuse it for
`capture`, `expect`, `request` and `open`. A conflicting host fails. Removing
the alias works offline. Preview with `--dry-run --json` to check `ssh_host`
and `via` without connecting. Remote failures never fall back to a local port.

If the SSH link fails before the write count is confirmed, `write_state=unknown`
means the device may have received bytes even when `bytes_sent` is zero.
Check the device before sending another request. SSH EOF releases the port.
A 30-second lease bounds idle sessions after silent link loss.

## Android devices via local ADB

Install Android SDK Platform-Tools, enable USB debugging and authorize the
computer on the phone. sshx looks for `adb` on PATH, then under `ANDROID_HOME`
and `ANDROID_SDK_ROOT`. Use a serial from `list` in place of `SERIAL`.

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

Use an alias or `--serial=SERIAL` for every device operation. The local ADB
server defaults to port 5037. If another tool owns the USB connection,
`doctor` can report additional local listeners where `lsof` is available.
Pass the same `--adb-port=PORT` to `list` and `add`. Aliases record this port,
serial, model and product in `settings.json` under `android_devices`.
An offline, unauthorized, ambiguous or changed target stops the operation.
`remove` only deletes the local alias. sshx never selects a different server
or phone automatically. The Android tools may start their own local ADB server.

`install` requests a fresh install with `-R`. Pass `--replace` to update an app.
`launch` resolves its launcher activity. For `shell`, put sshx flags before
`--`. A single argument is a device shell script. Multiple arguments are
quoted as separate words. Use trusted commands and keep secrets out of argv.
A timeout can leave a device change unconfirmed. Check before retrying.

`logcat` returns the last 100 lines by default. Choose `--lines=N` or a timed
stream with `--duration=5s`. A package filter resolves the current main PID
once. `crash` reads the device-wide crash buffer. Shell, memory and log output
default to 1 MiB, configurable with `--max-bytes` up to 16 MiB. Local screenshot
and single-file pull destinations must be new files. Push can overwrite a
device file. Treat screenshots and logs as private.

`--dry-run` checks arguments and aliases offline. `--json` returns
`sshx.android.v1` with device state and action-specific output. Audit omits
serial numbers, commands, logs and screenshot data. See `sshx android --help`.

### Android UI automation

On Android 8+ each command runs a temporary helper through local ADB. It
requires shell UI automation support. No APK, root or keyboard changes are
needed. Use an unlocked device and run one action at a time.

```bash
sshx android ui phone --package=com.example.app --json
sshx android tap phone --package=com.example.app --id=message
printf '%s' 'Hello 世界' | sshx android input phone --package=com.example.app --id=message --stdin
sshx android tap phone --package=com.example.app --text=Send
sshx android wait phone --package=com.example.app --id=status --text=Sent --timeout=10s
sshx android swipe phone --package=com.example.app --direction=up --duration=350ms
```

- `ui` prints an indented accessibility tree. With `--json`, read `ui.nodes`
  in preorder. Each node has an index, parent (root is -1), depth, bounds
  in screen pixels, labels and flags. Trees can contain private information.
  Custom rendering may expose no controls. Password nodes omit their labels.
- Combine exact `--id` (short or full), `--text`, `--desc` and `--class`.
  A selector tap uses the unique visible match or its clickable parent.
  Coordinate alternatives include `tap phone 300 600` and
  `swipe phone 400 1500 400 500`. Directions describe finger movement.
  `--package` checks the active window before acting. Avoid coordinate
  gestures during transitions or when an overlay covers the app.
- `input` replaces the entire value of a unique editable control, defaulting
  to the focused field. Use `--text=VALUE`, `--clear` or `--stdin` (UTF-8,
  16 KiB maximum, preserves newlines). Password fields are refused.
- Confirm changes with `wait` (10s timeout, `--interval=250ms`). Use
  `--state=present`, `gone`, `enabled`, `disabled`, `focused`, `checked`,
  `unchecked` or `selected`. A package alone waits for foreground presence.
  A package mismatch or missing window never counts as a control disappearing.
  A timed-out action may already have run. Read back before retrying.

## Agent / Scripting Mode

`sshx` is designed to be driven by scripts and AI agents, not just humans. The
command-execution path gives you a stable, machine-readable contract.

By default:

- **stdout and stderr stay separate** and stream live (no PTY, no terminal
  control characters mixed in).
- **The remote command's exit status is propagated** as `sshx`'s own exit code.

### Command input and script arguments

```bash
sshx run --target=web --stdin-file=./query.txt --json -- 'cat'
sshx run --target=web --script-file=./check.sh --script-arg='/srv/my app' --json
sshx run --target=web --sudo --json -- 'id -u'
```

A pipe or file redirection supplies command stdin. `--stdin-file=-` selects
local stdin explicitly. Input is read through EOF before connecting and is
bounded by `--max-payload-bytes`. For scripts, pass one `--script-arg` per
positional argument. `--sudo` elevates the selected interpreter or wraps the
whole command in a privileged shell. If the command already starts with `sudo`,
its explicit options and outer shell operators are preserved. sshx reads the
keyring only on an authentication prompt. Results may report
`action.sudo_autofill_skipped` for nested sudo without `--sudo`.

Use `sshx sql --json --rows` for PostgreSQL SELECT results with
`row_set.columns` and `row_set.rows`. Cells retain PostgreSQL text and SQL NULL
appears as JSON `null`. Duplicate column names and column order are preserved.
For changes, `estimated_rows` is omitted when EXPLAIN cannot supply a usable
estimate. Use `--backup-dir` for a location with enough space on the target;
a failed or unconfirmed backup is not a restore point.

### Exit codes

| Code     | Meaning                                                             |
| -------- | ------------------------------------------------------------------- |
| `0`      | Command succeeded                                                   |
| `1..254` | Remote command's exit status, propagated verbatim                  |
| `255`    | `sshx`-level failure (connect / auth / host-key / timeout / blocked) |

A policy block reaches stderr as well as stdout, so a caller that only prints
the streams sees the reason instead of a silent refusal:

```text
$ sshx -h=prod-db --json "docker exec pg psql -U app -d app -c 'select 1'"
sshx: blocked by safety policy (phase=admission, error_kind=blocked, executed=false, exit_code=-1); no remote command ran
sshx: block reason: ⚠️  Dangerous command blocked | Command: docker exec pg psql … | Reason: Direct PostgreSQL client execution ("psql") bypasses the guarded SQL pipeline. Use: sshx sql -h=<host> --db=<name> [--docker=<container>] "<SQL>" (adds classification, backups, and audit) | If you are sure, use --force or -f flag
```

The block predicate is machine-readable, and all four fields appear together:
`exit_code=-1`, `error_kind=blocked`, `phase=admission`, `executed=false`. A
blocked command never reaches the network. Use the guarding path instead:
`sshx sql -h=<host> --db=<name> [--docker=<container>] "<SQL>"`. stdout still
carries exactly one JSON document; the mirror lines are additional, not a
replacement.

### `--json` structured output

Add `--json` to get a single JSON object on stdout for single-target execution.
Fan-out `run` emits JSONL. Parse stdout separately from human diagnostics on
stderr; `--quiet` suppresses notices such as progress, sudo hints and audit write
warnings. Check `audit_status` independently of the execution outcome:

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

On an `sshx`-level failure the object has `exit_code: -1` and a non-empty
`error_kind` (one of `timeout`, `auth`, `host_key`, `connect`, `blocked`,
`exit_missing`, `config`, `error`), so it is always distinguishable from a
remote command that happens to exit `255`.

### Check a file after an interrupted apply or upload

Before replacing an existing file, save its remote `observed_sha256` and the
SHA-256 of the intended local payload. After a lost reply, compare both with a
fresh SFTP read of the destination.

```bash
sshx file verify -h=prod-web --path=/srv/app/settings.json --json
sshx file verify -h=prod-web --path=/srv/app/settings.json \
  --before-sha256="$BEFORE" --after-sha256="$AFTER" --json
```

Without digests the first call captures the baseline. In the second call,
`new` confirms the expected bytes, `old` finds the prior bytes, `diverged`
finds different content, and `unreadable` records a read failure. The verifier
uses the SSH user's ordinary file access and leaves the destination untouched.
[Worked example and digest calculation](docs/sftp.md#verify-a-file-after-publication)

### Stream Docker images, deploy and verify a Compose service

```bash
sshx docker push -h=prod-web myapp:git-a1b2c3d --json
sshx docker deploy -h=prod-web myapp:git-a1b2c3d \
  --compose=/srv/myapp/compose.yaml --service=api --json
```

For push or deploy, build or pull the single-platform image into your local Docker store first.
The target must match the image platform (Linux amd64 or arm64) and allow
the SSH user to use Docker. Add `--sudo` to use the existing privileged execution path.
Images are sent as a stream, with optional `--compression=gzip`. A target
that already has the image skips the transfer. Use a version-specific tag
because a tag pointing to a different image causes the operation to stop.
Image indexes, including those wrapping Buildx attestations, are not transferred.
If the attestations are not needed for this transfer, rebuild one platform with
`docker buildx build --platform=linux/amd64 --load --provenance=false --sbom=false -t myapp:git-a1b2c3d .`
(use `linux/arm64` for an ARM64 target). Do not disable required attestations.

Deploy uses the existing remote Compose project. The selected service must
resolve to the supplied image. If the service uses a variable such as
`${APP_IMAGE}`, use `--image-var=APP_IMAGE` to set it for the invocation.
Keep the project's version configuration in sync for future Compose runs.
The command updates only that service using the loaded image. It confirms the
image ID of each container. `healthy` means all selected containers passed
their healthchecks. `running` means all are running and at least one has no healthcheck.

Use `--dry-run --json` to preview the operation without invoking Docker.
For a reviewed plan, set `--image-id` to the intended config digest and pass
the reviewed hash as `--expect-plan`. Push/deploy can also pin the exact local
single-image manifest digest when sshx can prove its config mapping. The
canonical `docker.outcome.image_id` is always the config digest. The plan binds
the supplied pin, remote Compose path and service, not the remote file contents.
Serialize publishers for the same destination tag and deployments to the same Compose project.

After a lost reply or before retrying, start a fresh read-only verification.
Set `EXPECTED_IMAGE_ID` to the intended image config ID (`sha256:` plus 64 lowercase hex digits)
from the build or deployment record. Only the remote host needs Docker and
Compose for this command. Containerd-backed images need Docker Engine API 1.48
or later for descriptor inspection; the target also needs `tar` when proving
a manifest's config digest.

```bash
sshx docker verify -h=prod-web myapp:git-a1b2c3d --image-id="$EXPECTED_IMAGE_ID" \
  --compose=/srv/myapp/compose.yaml --service=api --json
```

If deploy used `--image-var`, pass the same option to verify so it can locate
the service with the same Compose settings. Under `docker.outcome`,
`runtime_image_status` compares the selected containers
with that ID. `deploy_verified` requires a match and a `healthy` or `running`
service. `application_readiness=not_probed` leaves any application-specific
readiness test to the caller. `compose_image_status` separately compares the project's current default
image reference with the requested tag, with the temporary `--image-var`
override removed. This can reveal drift even when today's containers match.
The new call produces its own audit record. The original deployment keeps its
reported completion. Use the CLI for all three Docker actions.

### Canonical `sshx run` contract

Prefer `sshx run` for strict aliases, complex scripts, and bounded multi-host
execution:

```bash
sshx run --target=prod-web --json -- "systemctl is-active nginx"
sshx run --group=prod-web --tag=env=prod --concurrency=4 --jsonl -- "uptime"
sshx run --target=prod-web --script-file=./check.sh --json
```

For script payloads, `--sudo` runs the selected interpreter with privilege. If
sshx detects a nested `sudo` command without `--sudo`, it writes a notice to
stderr before connecting: the script occupies stdin, so sshx cannot inject a
stored sudo password into that nested process. `--quiet` suppresses the notice.

Multi-target exit codes: `0` all succeeded, `1` partial failure/skip/uncertain,
`255` request-level failure (invalid selectors, zero matches, bad input).

### `--dry-run` execution plan preview

Add `--dry-run` to see how `sshx` would interpret an invocation before it opens
an SSH connection, executes a command, performs an SFTP operation, reads keyring
secrets, updates `known_hosts`, or writes settings. Combine it with `--json` for
agent-readable output:

```bash
sshx -h=prod-web --dry-run --json "sudo systemctl restart nginx"
```

Dry-run is a local plan preview. It reports host resolution, mode/action,
sudo-key selection, safety-check result, and whether a real run would connect,
execute, read a secret, or mutate state. It does **not** prove the remote command
would succeed.

### Bind review to execution and inspect effects

Remote, Console and Android previews add a nested `sshx.plan.v1` plan, `plan_hash`, and scalar
`risk` (`read|mutation|privileged|destructive`). After reviewing a bindable
preview, repeat the same invocation with `--expect-plan="$reviewed_hash"`.
The hash must be `sha256:` plus 64 lowercase hex characters. This works for
command/run, apply, SQL, SFTP, transfer and inspect; mismatch fails before
secrets or network work, even with `--force`.

For device commands, check `plan.bindable` and `plan.unresolved` before
executing. Serial reads and requests need an alias with a USB serial number.
Android binds the local ADB port, device identity and action inputs. Preview
reads APKs, push sources and piped UI input. Supply the same bytes again.
See [device plan binding](docs/execution-contract.md#device-plan-binding).

SSH binding needs explicit IP targets, usable public-key sidecars when key auth
is enabled, and strict available host trust. DNS-only targets, missing pins,
relaxed trust and remotely discovered SQL identities cannot be bound.
The entire sorted trust-record snapshot is hashed, so unrelated `known_hosts`
edits conservatively invalidate a plan. A plan does not freeze remote state.

Results add `execution_id`, `parent_execution_id`, `execution_fingerprint`,
`effects`, `change_state`, nullable `executed`, `verified`, `verification`,
and condition arrays. Unknown commands/scripts default to mutation with
unknown effects; caller `intent=read` is not proof. Success is not verification,
and unknown change state is not “unchanged.” Inspect partial/unknown outcomes
before retrying. Raw output and secret values are not fingerprinted.
See [Plans, Outcomes, and Safe Retries](docs/execution-contract.md).

### Local audit trail

Every non-dry-run invocation writes one JSONL audit event by default:

```text
~/.sshx/audit/sshx-YYYY-MM-DD.jsonl
```

Use `--audit-output=<dir>` to place audit events next to a project, runbook, or
incident record:

```bash
sshx -h=prod-web --audit-output=./.sshx-audit "systemctl reload nginx"
```

Audit events record metadata and outcomes such as mode/action, host resolution,
sudo/keyring decisions, safety status, auth method, exit code, and error kind.
They do **not** record plaintext passwords, private key contents, or
stdout/stderr. Command text is included for provenance but redacted for common
password/token-style arguments. Use `--no-audit` or `SSHX_NO_AUDIT=true` to
disable audit writing for a single invocation or environment.

Use `sshx audit query --execution-id=<id> --json` to correlate an execution.
Corrupt-line diagnostics distinguish damaged records from an empty query.
Audit persistence is best-effort and separate from execution success: a logging
failure is not a reason to repeat a successful mutation.

### `--timeout` and `--pty`

```bash
# Limit the command wait to 30 seconds (also accepts 2m, etc.)
sshx -h=prod-web --timeout=30s "apt-get update"

# Opt back into a PTY for commands that insist on a terminal
# (note: a PTY merges stderr into stdout; it cannot be combined with --json)
sshx -h=prod-web --pty "top -b -n1"
```

The timeout can also be set via the `SSH_TIMEOUT` environment variable.
Optional `--host-timeout` covers an admitted target; `--global-timeout` also
covers queue time. Existing `--timeout` semantics and defaults are unchanged.
For fan-out, `--fail-fast` (alias of `--failure-mode=fail_fast`) and
`--max-failures=N` stop **new admission only**; active targets finish and may add
failures. Cancellation/deadlines can stop active local transports, but do not
guarantee remote process termination or rollback.

### MCP server (stdio)

MCP-capable agents can consume the same execution contract as native tools:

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

The server speaks MCP over stdio only, is spawned and owned by the client, and
re-enters sshx as a one-shot child process per tool call — identical safety
gates, keyring roles, and audit trail (events carry `entry: "mcp"`). Exposed
tools: `sshx_run`, `sshx_sql`, `sshx_apply`, `sshx_inspect`, `sshx_sftp`,
`sshx_transfer`, `sshx_host_list`. Password management is deliberately not
exposed over MCP. See [docs/mcp.md](docs/mcp.md).

## Guarded SQL Execution

Use `sshx sql` instead of sending raw `psql` or `sqlite3` commands through
`sshx run`. It accepts exactly one statement, classifies it locally, blocks
unbounded or unsupported forms, backs up affected data, and records a
structured audit event. Direct `psql`/`pgcli`/`sqlite3` invocations in
run/command mode are blocked. The statement may be a positional argument,
everything after `--`, a local file (`--statement-file=PATH`), or piped stdin;
a statement that opens with a SQL comment is statement text, not an option.
Reading stdin waits for EOF, so close stdin (or use `--statement-file`) when
another process holds the pipe open.

For PostgreSQL, sshx runs `EXPLAIN (FORMAT JSON)` before DML. Psql backslash
commands, data-modifying CTE bodies, `EXPLAIN ANALYZE`, `SELECT INTO`, `CALL`,
and dblink delegated execution are blocked. Accepted reads run in a
PostgreSQL read-only transaction to prevent writes through the current
connection.

```bash
# Read-only query
sshx sql -h=prod-db --db=app --json "SELECT count(*) FROM users"

# Preview classification, gates, and backup plan without connecting
sshx sql -h=prod-db --db=app --dry-run --json \
  "UPDATE users SET active=false WHERE id=42"

# Execute with a keyring-backed database password
sshx sql -h=prod-db --db=app --db-user=app \
  --db-password-key=app-db --json \
  "UPDATE users SET active=false WHERE id=42"

# Hand over a .sql file, or pipe the statement in
sshx sql -h=prod-db --db=app --json --statement-file=./query.sql
printf '%s' 'SELECT count(*) FROM users' | sshx sql -h=prod-db --db=app --json
```

`UPDATE`/`DELETE` without a top-level `WHERE` requires
`--allow-full-table`. Destructive DDL requires `--force --no-backup`; sshx does
not claim an automatic restorable backup for schema destruction. Skipping a DML
backup also requires both `--no-backup` and `--force`. Small changes receive a
row CSV snapshot. If a row-filtered mutation cannot be backed up narrowly, or
the EXPLAIN estimate exceeds `--row-threshold`, the full-table before-image is
blocked by default (`unreproducible_select` or
`full_table_backup_requires_opt_in`). Pass `--allow-full-table-backup` to
explicitly permit that wider backup; it does not replace `--allow-full-table`
for a mutation without `WHERE`. SQLite likewise uses row CSV for stable
predicates and blocks an unreproducible full-table fallback by default.
Backups land under `~/.sshx/sql-backups/`. Backup and mutation run in one PostgreSQL
transaction while holding a target-table write lock, closing the concurrency
window between them. Catalog preflight blocks automatic execution when
triggers, rewrite rules, partitions, or cascading referential actions can
affect related tables; proceed only after an independent backup with
`--force --no-backup`.
UPSERTs are treated as overwrites and receive a table backup.
Backups are created with owner-only permissions. Audit records and JSON results
replace literal values with a redacted statement while retaining the exact
statement's SHA-256 digest.

For PostgreSQL running in a production container, execute the database clients
inside the container and resolve credentials from its environment:

```bash
# --docker alone reads the container environment for the role and database,
# so images whose POSTGRES_USER is not "postgres" work without --db-user.
sshx sql -h=prod --docker=pg-prod --json "SELECT count(*) FROM orders"

sshx sql -h=prod --docker=pg-prod \
  --db-cred-from=docker:pg-prod --json \
  "UPDATE users SET active=false WHERE id=42"

sshx sql -h=prod --docker=pg-prod \
  --db-cred-from=env-file:/opt/app/.env \
  --cred-cache=1h --json "SELECT count(*) FROM orders"
```

Remotely resolved credentials are cached for 15 minutes by default. Secret
values live only in the secret backend; local metadata records identity and expiry.

SQLite files live on the application host. Pass an absolute path; there is no
database role or password:

```bash
sshx sql -h=app --engine=sqlite --db-file=/var/lib/app/app.db --json \
  "SELECT count(*) FROM users"

sshx sql -h=app --engine=sqlite --db-file=/var/lib/app/app.db --json \
  "UPDATE users SET active=0 WHERE id=42"
```

SQLite reads open `file:<path>?mode=ro`. Bounded DML snapshots the table to
CSV; overwrites and unbounded changes take a whole-file `sqlite3 .backup`
under `BEGIN IMMEDIATE`. `ATTACH`, sqlite3 dot-commands, `load_extension`,
and writable `PRAGMA` are blocked.
Use `--cred-cache=off` to disable caching or `--cred-refresh` to discard and
resolve the current value again.

## MikroTik RouterOS (ROS) Support

`sshx ros` provides native support for MikroTik RouterOS devices **strictly over the SSH protocol** (no proprietary API or REST ports needed). It implements the agent-friendly contracts, introspection schemas, safety guardrails, and file workflows referenced from `roswire`.

```bash
# Introspection & Self-description (runs locally without network connection)
sshx ros commands --json
sshx ros help ip address add --json
sshx ros schema ip address add --json
sshx ros doctor --json

# Read-only inspection
sshx ros -h=router interface print --json
sshx ros -h=router ip address print --json
sshx ros -h=router system resource print --json

# Safe mutations & raw commands
sshx ros -h=router ip address add address=192.168.88.2/24 interface=ether1
sshx ros -h=router raw "/system/resource/print"
sshx ros -h=router raw "/ip/dns/set servers=1.1.1.1,8.8.8.8" --allow-write

# Preview with dry-run
sshx ros -h=router ip address add address=10.0.0.1/24 interface=ether2 --dry-run --json

# File, script, and backup workflows over SFTP
sshx ros -h=router file upload ./setup.rsc flash/setup.rsc
sshx ros -h=router file download flash/setup.rsc ./setup.rsc
sshx ros -h=router import ./setup.rsc --cleanup
sshx ros -h=router export download ./config.rsc --compact --cleanup
sshx ros -h=router backup download ./backup.backup --name=pre-change --cleanup
sshx ros -h=router script put bootstrap --source=@./setup.rsc
```

Destructive commands (`reset-configuration`, `reboot`, `shutdown`, `disk format`) are guarded and require `--force`.

### Verify a named RouterOS script

On a RouterOS 7 device with JSON serialization, capture the selected properties
of one existing script before a change. After an uncertain reply, use a fresh
read to compare its current properties with the old and expected values.

```bash
sshx ros -h=router verify --object=system-script --name=nightly-export \
  --properties=comment,policy,dont-require-permissions --json

sshx ros -h=router verify --object=system-script --name=nightly-export \
  --before='{"comment":"nightly"}' --after='{"comment":"nightly at 02:00"}' --json
```

`object_id` identifies the matched record on that device. `object_state=new`
confirms the selected attributes match the expected values. A different value
or an unreadable object leaves the earlier operation's outcome unchanged. The
check reads script metadata without fetching or running its source.
[RouterOS verification fields and exit codes](docs/contract.md#routeros-script-verification)

## Host Inspection and Local Plugins

Use one structured inspection instead of repeatedly probing an unfamiliar host:

```bash
sshx inspect -h=prod-web system.baseline --json
```

Stable system/network capabilities are built in. Docker, Nginx, and private
application collectors are plugins stored under `~/.sshx/plugins/`—never in an
Agent skill and never installed persistently on the target.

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

An existing plugin directory is provisioned through the CLI instead of by hand:
`sshx plugin install <dir>` stages the source with sshx's own modes, validates it
through the same loader the executor uses, publishes it only when it is valid,
and `--trust` records the digest in the same step (`--replace` keeps the previous
plugin as a backup). `sshx plugin list` groups built-in capabilities and local
plugins and always names the local plugin root, so "none installed" is visible,
and a missing plugin names the directory that was searched.

New and edited plugins are untrusted until their current manifest/collector/schema
digest is explicitly trusted. `inspect` checks that trust before opening SSH,
streams the collector through stdin for that session only, validates one JSON
result, and applies field redaction. Plugin trust is not a sandbox; review custom
collectors before trusting them.

Remote observation reuse is opt-in:

```bash
sshx inspect -h=prod-web docker.environment \
  --cache=remote-prefer \
  --max-age=10m \
  --json
```

Only normalized, redacted JSON is saved below the remote user's
`~/.sshx/observations/v1/`. Cache reuse is bound to plugin digest, host-key
fingerprint, platform, boot ID, privilege, parameters, and TTL. Use `--refresh`
to collect again or `--allow-stale` to explicitly accept a matching expired
observation.

The local runtime root defaults to `~/.sshx`; set `SSHX_HOME` to isolate settings,
audit, plugins, and trust state for an Agent or CI run. See
[Inspection Capabilities and Local Plugins](docs/inspection-plugins.md) for the
manifest, lifecycle, cache, and security contracts.

## Host Configuration Management

**NEW!** Manage your frequently used hosts in `~/.sshx/settings.json` for quick access.

### Quick Setup

```bash
# Add hosts interactively
sshx --host-add

# Add host with command line options
sshx --host-add --host-name=prod-web -h=192.168.1.100 -u=root --host-desc="Production Web Server"

# Add a host that uses its own SSH private key
sshx --host-add --host-name=prod-db -h=192.168.1.200 -u=admin -i=~/.ssh/prod-db.pem

# List all configured hosts
sshx --host-list

# Test connection to a configured host
sshx --host-test=prod-web

# Use configured host (auto-resolves from settings)
sshx -h=prod-web "systemctl status nginx"

# Test every configured host and show auth methods
sshx --host-test-all
```

### Configuration File Format

Location: `~/.sshx/settings.json`

```json
{
  "key": "/Users/username/.ssh/id_rsa",
  "hosts": [
    {
      "name": "prod-web",
      "description": "Production Web Server",
      "host": "192.168.1.100",
      "port": "22",
      "user": "root",
      "password_key": "prod-web-password",
      "type": "linux"
    },
    {
      "name": "prod-db",
      "description": "Production Database",
      "host": "192.168.1.200",
      "port": "22",
      "user": "admin",
      "key": "/Users/username/.ssh/prod-db.pem",
      "type": "linux"
    }
  ]
}
```

> The top-level `key` is the default SSH private key for all hosts. A per-host `key` overrides the default for that host only.

### Host Management Commands

- `--host-add` - Add new host (interactive or with options)
- `--host-import` - Selectively import hosts from `~/.ssh/config` (interactive picker; `--host-import=<name1,name2>` for non-interactive, `--ssh-config=<path>` to choose the source file). Wildcard patterns, existing names, duplicate addresses, and unsupported options are always skipped and reported — nothing is imported blindly.
- `--host-list` - List all configured hosts
- `--host-test=<name>` - Test connection to a host
- `--host-test-all` - Test connections to all hosts (per-host 10s dial timeout) and show auth method used
- `--host-remove=<name>` - Remove a host from configuration

**Benefits:**

- 📝 Store connection details once, use everywhere
- 🚀 Connect with just a name: `sshx -h=prod-web "command"`
- 🔐 Integrate with password manager for each host
- ✅ Test connections before use

## Password Management

`sshx` stores secrets in the operating system's native credential manager by
default. On headless servers without Secret Service / Keychain, set
`SSHX_SECRET_BACKEND=local-vault` to use an encrypted local vault instead.
The vault is write-only: Agents confirm keys with `--password-check` and
never read values; sshx injects them over stdin during execution.

### Supported Platforms

- **macOS**: Uses Keychain Access
- **Linux**: Uses Secret Service (GNOME Keyring / KDE Wallet)
- **Windows**: Uses Credential Manager
- **Headless Linux / CI**: Encrypted local vault (`SSHX_SECRET_BACKEND=local-vault`)

### Password Commands

#### Save Password

```bash
# Save default sudo password (interactive input, recommended)
sshx --password-set=master

# Save password for specific user
sshx --password-set=root

# Save password for specific host+user combination
sshx --password-set=192.168.1.100-root

# Set password inline (not recommended, insecure)
sshx --password-set=master:yourpassword
```

You will be prompted to enter the password securely (input is hidden).

#### Check Saved Password

```bash
# Check if password exists
sshx --password-check=master
sshx --password-check=root

# Output example:
# ✓ Password exists for key: master
```

#### List Saved Passwords

```bash
# List common password keys
sshx --password-list

# Output example:
# Checking password keys in system keyring...
# Service: sshx
#
# Common keys:
#   ✓ master (exists)
#   ✓ root (exists)
#     sudo (not set)
```

#### Get Password

```bash
# Read a stored password. On a terminal sshx only confirms the key exists; to
# obtain the value, pipe stdout — it is emitted raw, with no decoration.
PW=$(sshx --password-get=master)        # capture into a variable
sshx --password-get=master | pbcopy     # copy to clipboard (macOS)

# Interactive output example (the secret is NOT printed to the terminal):
# ✓ Password exists for key 'master' (service: sshx)
#   Not printing the secret to a terminal. To use it, pipe stdout:
#     sshx --password-get=master | pbcopy
#     sshx --password-get=master | cat
```

`--password-get` is refused when `SSHX_SECRET_BACKEND=local-vault`. Use
`--password-check` and let sshx inject the secret.

#### Local vault (headless)

```bash
export SSHX_SECRET_BACKEND=local-vault
export SSHX_VAULT_PASSPHRASE='a long passphrase'
# or: export SSHX_VAULT_KEY_FILE=/etc/sshx/vault.key   # must be 0600

sshx --password-set=prod-web          # prompt or stdin; value is never printed
sshx --password-check=prod-web
sshx -h=prod-web -pk=prod-web "sudo systemctl status nginx"
```

There is no silent fallback: if the keyring is missing, sshx fails unless
you explicitly select `local-vault`. Dry-run and audit report
`secret_backend` and `secret_unlock` without secret values.

#### Delete Password

```bash
# Delete password
sshx --password-delete=master
sshx --password-delete=root

# Confirmation message:
# ✓ Password deleted from system keyring
#   Service: sshx
#   Key: master
```

### Using Stored Passwords

When a command starts with `sudo`, sshx reads the saved password only if sudo
prompts. Explicit `sudo -n` / `sudo --non-interactive` skips the auto-fill wrapper
and credential lookup:

```bash
# 1. First save sudo password
sshx --password-set=master

# 2. Execute sudo commands (automatically uses stored password)
sshx -h=192.168.1.100 -u=root "sudo systemctl status nginx"
sshx -h=192.168.1.100 -u=root "sudo reboot"

# 3. Multi-server scenario: save different passwords for different servers
sshx --password-set=server-A
sshx --password-set=server-B
sshx --password-set=server-C

# 4. Use -pk parameter to specify sudo password key temporarily
sshx -h=192.168.1.100 -pk=server-A "sudo systemctl restart nginx"
sshx -h=192.168.1.101 -pk=server-B "sudo systemctl restart nginx"
sshx -h=192.168.1.102 -pk=server-C "sudo systemctl restart nginx"
```

**Auto-fill only rewrites the first token.** sshx detects a password prompt and
feeds the stored password only when `sudo` is the command's leading token. A
`sudo` that appears later runs without a password:

```bash
# NOT filled — sudo is not the leading token; the remote fails with
# "sudo: a password is required"
sshx -h=prod-web "cd /data/app && sudo docker compose up -d"

# Filled — wrap the whole privileged command
sshx -h=prod-web "sudo sh -c 'cd /data/app && docker compose up -d'"
```

sshx warns on stderr when it sees the first form, both before connecting and
again if the remote reports that sudo wanted a password. Auto-fill never
changes the command text in ways the caller did not ask for.

## Host Key Verification 🔐

`sshx` now enforces strict host key verification just like the OpenSSH client. Instead of silently trusting unknown hosts, the tool reads the trust store from `~/.ssh/known_hosts` (or the path you provide) and aborts the connection if the host is missing or the key changes.

Ways to manage host keys:

- **Add hosts manually** (recommended): `ssh-keyscan -H <host> >> ~/.ssh/known_hosts`
- **One-time automatic trust**: `sshx --accept-unknown-host -h=<host> ...` (or set `SSH_ACCEPT_UNKNOWN_HOST=1`). The first connection records the key; subsequent runs stay strict.
- **Custom trust store**: `sshx --known-hosts=/path/to/known_hosts` or `SSH_KNOWN_HOSTS=/path/to/known_hosts`.
- **Legacy insecure mode (last resort)**: `sshx --insecure-hostkey ...` or `SSH_INSECURE_HOST_KEY=1`. This re-enables the previous `InsecureIgnoreHostKey` behavior and should only be used in controlled environments.

If the host key ever changes, `sshx` clearly explains how to remove the old entry before re-connecting, protecting you from potential man-in-the-middle attacks.

### Password Key Names

- **master**: Default sudo password key name, used for sudo commands
- **root**: Password for root user
- **Custom keys**: You can use any key name, e.g., `server-A`, `server-B`, `prod-db`, etc.

### Best Practices for Multi-Server Password Management

If you manage multiple servers with the same username but different passwords, use this strategy:

```bash
# Scenario: Manage 3 servers, all with root user but different passwords

# 1. Save password for each server (use meaningful key names)
sshx --password-set=prod-web      # Production web server
sshx --password-set=prod-db       # Production database server
sshx --password-set=dev-server    # Development server

# 2. Execute commands using -pk parameter to specify password key
sshx -h=192.168.1.10 -u=root -pk=prod-web "sudo systemctl status nginx"
sshx -h=192.168.1.20 -u=root -pk=prod-db "sudo systemctl status mysql"
sshx -h=192.168.1.30 -u=root -pk=dev-server "sudo docker ps"

# 3. You can also use aliases to simplify commands (add to ~/.zshrc or ~/.bashrc)
alias ssh-prod-web='sshx -h=192.168.1.10 -u=root -pk=prod-web'
alias ssh-prod-db='sshx -h=192.168.1.20 -u=root -pk=prod-db'
alias ssh-dev='sshx -h=192.168.1.30 -u=root -pk=dev-server'

# Then use simply:
ssh-prod-web "sudo systemctl restart nginx"
ssh-prod-db "sudo systemctl restart mysql"
ssh-dev "sudo docker-compose up -d"
```

### Sudo Key Environment Variables

You can customize the sudo password key name via environment variable (but using `-pk` parameter is more flexible):

```bash
# Use environment variable (can only specify one at a time, needs constant modification)
export SSH_SUDO_KEY=my-sudo-password
sshx --password-set=my-sudo-password
sshx -h=192.168.1.100 "sudo ls -la /root"

# Recommended: Use -pk parameter, more flexible, no need to modify environment variables
sshx -h=192.168.1.100 -pk=server-A "sudo ls -la /root"
sshx -h=192.168.1.101 -pk=server-B "sudo ls -la /root"
```

### Security Notes

- ✅ Passwords are stored using OS-native encryption, or an explicit encrypted local vault
- ✅ Passwords are never stored in plaintext
- ✅ Password keys can be named per host, user, or environment
- ✅ Password input is hidden during entry
- ✅ Local vault never displays secret values to Agents
- ⚠️ OS keyring requires the platform credential manager
- ⚠️ On Linux desktops, Secret Service usually runs automatically; headless hosts should use `local-vault`

### Connection Environment Variables

You can use environment variables to avoid typing credentials repeatedly:

```bash
# Set in .env file or export in shell
export SSH_KEY_PATH=~/.ssh/prod.pem
export SSH_SUDO_KEY=prod-web
export SSH_TIMEOUT=30s
# Optional: isolate all sshx runtime state for an Agent/CI run
export SSHX_HOME="$PWD/.sshx-runtime"
export SSHX_SECRET_BACKEND=local-vault   # optional; headless hosts without a keyring
export SSHX_VAULT_PASSPHRASE='…'         # required with local-vault unless SSHX_VAULT_KEY_FILE is set

# Then run with fewer repeated options
sshx -h=prod-web "sudo uptime"
```

### Audit Environment Variables

```bash
# Write audit events to a project-specific directory
export SSHX_AUDIT_OUTPUT=./.sshx-audit

# Disable audit writing
export SSHX_NO_AUDIT=true
```

### SSH Authentication Preferences

- `sshx` tries the SSH key first. For password fallback, supply `SSH_PASSWORD` or select a login secret with `--ssh-password-key` / `ssh_password_key`. Sudo uses the separate `sudo_password_key` (legacy `password_key`).
- Use `--no-key` (alias `--password-only`) to disable key authentication for a single command. You can re-enable it by supplying `--key=<path>` again.
- Set `SSH_DISABLE_KEY=true` in your environment to permanently disable key authentication (useful on hosts that never accept keys). This override is respected even if a default key path exists in `~/.sshx/settings.json`.
- When key auth is enabled and no explicit path is provided, `sshx` still auto-loads `~/.ssh/id_rsa` (or the path specified in settings) before falling back to passwords.

#### Log Level Configuration

You can control the logging verbosity using the `SSHX_LOG_LEVEL` environment variable:

```bash
# Set log level to DEBUG (shows detailed debugging information)
export SSHX_LOG_LEVEL=debug

# Set log level to INFO (default)
export SSHX_LOG_LEVEL=info

# Set log level to WARNING
export SSHX_LOG_LEVEL=warning

# Set log level to ERROR
export SSHX_LOG_LEVEL=error
```

Debug level logs include:

- Detailed SSH/SFTP operation processes
- Authentication method selection and fallback details

### Example Workflow

```bash
# 1. Save sudo password (interactive input)
sshx --password-set=master
# Enter password for key 'master': ******

# 2. Verify it's saved
sshx --password-check=master
# ✓ Password exists for key: master

# 3. Use for SSH commands (sudo automatically uses stored password)
sshx -h=192.168.1.100 -u=root "sudo systemctl status docker"
sshx -h=192.168.1.100 -u=root "sudo df -h"

# 4. Use for SFTP operations
sshx -h=192.168.1.100 -u=root --upload=local.txt --to=/tmp/remote.txt
sshx -h=192.168.1.100 -u=root --download=/etc/hosts --to=./hosts.txt

# 5. List all saved password keys
sshx --password-list
# Common keys:
#   ✓ master (exists)
#     root (not set)

# 6. When done, optionally delete the password
sshx --password-delete=master
# ✓ Password deleted from system keyring
```

## Troubleshooting

### "sshx: command not found"

**Solution:**

- Ensure `/usr/local/bin` (or your installation directory) is in your PATH
- Restart your terminal after installation
- Or run with full path: `/usr/local/bin/sshx`

### macOS Security Warning

macOS may block the binary on first run:

```bash
sudo xattr -rd com.apple.quarantine /usr/local/bin/sshx
```

Or go to System Preferences → Security & Privacy → Click "Allow Anyway"

### Windows SmartScreen Warning

Click "More info" and then "Run anyway" if Windows Defender SmartScreen shows a warning.

### Permission Denied

```bash
# Make sure the binary has execute permissions
sudo chmod +x /usr/local/bin/sshx
```

RouterOS command display redacts recognizable secrets, including folded token
arguments and container environment values. `--raw` skips parsing, not
redaction. Downloaded files retain their original bytes. Set
`--host-type=routeros` for device-aware
host diagnostics. JSON host diagnostics report the probe outcome and
`audit_status` separately. Set `SSHX_AUDIT_OUTPUT` to a writable directory in
a restricted workspace.

When a server lacks atomic replacement, an upload can opt in with
`--allow-non-atomic`. sshx verifies the staged content, keeps the previous
file under the returned `backup_path`, then publishes the new file. The
destination can be briefly absent. Slow uploads and server-to-server relays
report progress on stderr; `--quiet` suppresses these notices. See
[SFTP Workflows](docs/sftp.md) for directory creation and copy deadlines.

## Development

The project's target state, hard non-goals, and capability coverage matrix live in the [Project Profile and Direction](docs/roadmap.md). The frozen v1 CLI/JSON/`error_kind` commitment is in [Contract Freeze Policy](docs/contract.md). Every new top-level capability must add a Happy Path E2E and update the matrix; high-risk, permission-sensitive, and state-changing capabilities must also meet the corresponding failure, permission-state, and recovery coverage floors.

```bash
# Run fast unit/component tests
make test-short

# Run compiled-binary SSH/SFTP E2E tests
make test-e2e

# Format code
gofmt -w .

# Build for all platforms
make build-all

# Run linter
make lint
```

> The lint target requires `golangci-lint` v2.6.1 or newer. Install it with `go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.6.1`.

The normal E2E run uses an isolated, test-only keyring provider. CI additionally
checks the production binary against an ephemeral macOS Keychain.

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) for the
development workflow, testing requirements (including the acceptance-matrix
rule for new features), and PR expectations, and [AGENT.md](AGENT.md) for the
project's mission and scope boundaries.

The project currently has a single primary maintainer. Issues labeled
`good first issue` are the intended on-ramp; if the maintainer is unavailable,
those labeled issues plus CONTRIBUTING.md and AGENT.md are the succession
record for continuing the contract without expanding scope.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

<div align="center">

**[Documentation](https://github.com/talkincode/sshx/wiki)** •
**[Issues](https://github.com/talkincode/sshx/issues)** •
**[Discussions](https://github.com/talkincode/sshx/discussions)** •
**[Releases](https://github.com/talkincode/sshx/releases)**

Made with ❤️ by [talkincode](https://github.com/talkincode)

</div>
