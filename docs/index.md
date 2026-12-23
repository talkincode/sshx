# SSHX Documentation

> **SSH is the channel. X is execution.**

`sshx` is an **Agent-Native Execution Toolkit for Hosts and Devices**.
Use SSH/SFTP for hosts, a local serial port or Serial over SSH for hardware,
and local ADB for Android. Local serial and ADB operations work without an SSH host.

The documentation starts in English by default. Use the language switch in the top navigation bar to open the matching Chinese page.

## What SSHX Is Good At

- Discover hardware with `sshx console list --json` and Android devices with `sshx android list --json`. Read the [device result contract](execution-contract.md#device-results).
- Run a remote command with predictable stdout, stderr, and exit-code behavior.
- Save sudo passwords in the operating system keyring instead of plaintext files.
- Use short host names from `~/.sshx/settings.json` instead of repeating IP, port, user, and key paths.
- Perform small SFTP tasks without opening an interactive client.
- Replace one remote regular file with a hash, backup, and atomic write.
- Produce JSON output that scripts and AI agents can branch on.
- Preview local execution plans with `--dry-run` before connecting, reading secrets, mutating `known_hosts`, or writing host config.
- Keep a local JSONL audit trail without recording plaintext passwords, private keys, stdout, or stderr.
- Inspect system/network state in one call and create reusable application plugins under the sshx runtime root.
- Open a human-only interactive login on a named host (`sshx login`, optional `--sudo`) without maintaining a second `~/.ssh/config`.

## Mental Model

Start with the target. Choose the channel that can reach it. Check the operation result and any explicit verification before retrying a write.

```text
agent, automation, or human operator
        |
        v
agent contract: CLI / JSON / exit code / dry-run
        |
        v
X execution: target / safety / action / audit
        |
        v
SSH/SFTP       Serial (local or over SSH)     Local ADB
    |                     |                       |
   Host                Hardware                Android
```

## Common First Commands

```bash
# See available flags and examples
sshx --help

# Run a simple command
sshx -h=192.168.1.100 -u=root "uptime"

# Run against a named host
sshx -h=prod-web "systemctl is-active nginx"

# Preview what would happen before connecting
sshx -h=prod-web --dry-run --json "sudo systemctl restart nginx"

# Get machine-readable output for automation
sshx -h=prod-web --json "systemctl is-active nginx"

# Inspect a complete system/network baseline in one call
sshx inspect -h=prod-web system.baseline --json
```

## Safety First

Remote access tools can cause real damage. The safe default path in `sshx` is strict:

- Host keys are checked through `known_hosts`.
- Passwords belong in the OS keyring, not in shell history or config files.
- Sudo passwords are sent through stdin, never interpolated into the command string.
- Obvious destructive commands are blocked unless the user explicitly bypasses checks.
- Safety checks are guardrails against mistakes; they are not a sandbox for untrusted commands.

Read [Security Guidelines](security-guidelines.md) before using `sshx` in production or agent-driven workflows.

## Where To Go Next

- [Project Profile and Direction](roadmap.md) defines the product position, hard non-goals, and acceptance matrix (currently maintained in Chinese).
- [Getting Started](getting-started.md) gets one host working.
- [Host Management](host-management.md) explains named hosts and key selection.
- [Usage Scenarios](usage-scenarios.md) gives practical examples for daily operations.
- [Agent and Script Mode](agent-scripting.md) explains JSON output, exit codes, timeouts, and audit logs.
- [Plans, Outcomes, and Safe Retries](execution-contract.md) covers reviewed plan
  binding, risk/effect evidence, cancellation, and backend/platform limits.
- [Inspection Capabilities and Local Plugins](inspection-plugins.md) explains built-ins, `plugin create`, trust, and observations.
- [SFTP Workflows](sftp.md) covers upload, download, list, mkdir, and remove.
- [Guarded File Apply](apply.md) replaces one remote file with backup and hash checks.
