---
name: sshx
description: Use sshx android for local ADB debugging and UI automation. Use sshx console for local or SSH serial ports. Operate remote hosts with sshx for host discovery, log triage, remote commands, SFTP, verified file updates, SSH credentials, and guarded SQL. Use sshx docker push to send a local image, sshx docker deploy to update a Compose service, and sshx docker verify to read its current state. Prefer `--json`; use `sshx text` for remote log searches.
---

# sshx

`sshx` is an **Agent-Native Execution Toolkit for Hosts and Devices**.
Use SSH/SFTP for hosts, a local serial port or Serial over SSH for hardware,
and local ADB for Android. Local serial and ADB operations work without an SSH host.

Check `completion`, `executed` and `verification` in JSON alongside the domain
fields. On an uncertain write, observe state before deciding whether to retry.
A serial response marker alone cannot prove a device changed state.
Use `android wait` for an explicit UI condition. Device verbs are CLI-only.
For Console and Android, review `--dry-run --json` and check `plan.bindable`
and `plan.unresolved`. Repeat the reviewed request with
`--expect-plan="$reviewed_hash"` before any shell `--`. A mismatch stops before
device access. Review changes before using another hash. Bound serial reads
and requests need a saved USB serial identity. Interactive open cannot bind.
Android previews read APK and push files and consume piped `input --stdin`.
Supply identical bytes again. Protect previews and digests.

SSH jump hosts are session-bound. `sshx login` is human-only.

Credentials use the OS keyring or explicit local vault. SSH connections close
when the invocation exits. No port forwarding or SOCKS proxy is provided.

> SSH is the channel. X is execution.

## When to use

- Run a one-shot command on a remote host (optionally with `sudo`).
- Execute complex scripts byte-for-byte with `sshx run --script-file` / `--script-stdin`.
  The script's `#!` line picks the interpreter (`#!/usr/bin/env bash` runs under
  bash, so `set -o pipefail` works); `--shell=sh|bash|zsh|dash|ksh|ash` overrides it.
- Fan out one action to a bounded host set with `--group` / `--tag` / `--targets`.
- Upload/download a file or list/make/remove remote paths over SFTP.
- [Push a Docker image, deploy or verify a Compose service](#docker-image-push-and-compose-deployment).
- Replace one remote regular file with `sshx apply`. Use `sshx file verify`
  for a fresh read after a lost apply or upload acknowledgement.
- Manage frequently used hosts by short name (`~/.sshx/settings.json`).
- Store SSH or sudo passwords in the OS keyring, or in an explicit write-only local vault on headless hosts.
- Run one guarded SQL statement against a remote PostgreSQL (plain or Dockerized),
  MySQL/MariaDB, or a remote SQLite file, with classification, backups, and a full audit trail.
- Inspect system/network state in one call and create custom application plugins in the sshx runtime directory.
- Dissect remote logs with `sshx text` (exception blocks, presets, line windows). Prefer this over `sshx run -- "grep|journalctl"`.

## Local Android debugging

Run `sshx android doctor --json` and `sshx android list --json`. If the
expected device appears on another local ADB server, pass `--adb-port=PORT`
to both list and add. Verify the target before binding its serial. Do not
restart a shared ADB server to change the selected device.

```bash
sshx android add phone --serial=SERIAL
sshx android info phone --json
sshx android install phone ./app-debug.apk --dry-run --json
sshx android launch phone com.example.app --json
sshx android logcat phone --package=com.example.app --duration=5s --json
sshx android screenshot phone --output=screen.png --json
sshx android shell phone --json -- "getprop ro.build.version.release"
```

Use `--replace` only for intended app updates. Check device state before
retrying a timed-out write. Use an explicit package filter where possible.
Treat logs, screenshots and shell output as sensitive device data. Keep
sshx flags before the shell separator. Use `sshx android --help` for memory,
battery, crash, push and pull options.

### Android UI automation

Inspect the active window on an unlocked device. Keep the same package
guard through the sequence. Use visible, unique resource IDs in preference
to coordinates. Never include personal screen content in reports.

```bash
sshx android ui phone --package=com.example.app --json
sshx android tap phone --package=com.example.app --id=message
printf '%s' 'Hello 世界' | sshx android input phone --package=com.example.app --id=message --stdin
sshx android tap phone --package=com.example.app --text=Send
sshx android wait phone --package=com.example.app --id=status --text=Sent --timeout=10s
sshx android swipe phone --package=com.example.app --direction=up --duration=350ms
```

Combine `--id`, `--class`, `--desc` and exact `--text` for tap and wait.
For input, `--text` replaces the field value. Prefer piping UTF-8 with
`printf` and `--stdin`. Skip password fields. Wait for the expected result
after a write, e.g. `--state=gone` for a progress indicator. On ambiguity,
timeout or a package mismatch inspect again before any further action.

## Local and remote serial devices

Use `sshx console list --json` to resolve local ports without opening them.
For remote devices, use a configured sshx host with Linux or macOS, Python 3
and tty access. Verify the host and USB identity before binding an alias.
The alias remembers its host. Check `ssh_host` and `via` with `--dry-run --json`.
Never substitute a local port after an SSH error. Opening a port can reset
hardware. Avoid competing with a flasher. Never use interactive `console open`
from an agent.

```bash
sshx console list -h=lab --json
sshx console add lab-board --on=lab --serial=/dev/ttyUSB0 --baud=115200
sshx console capture lab-board --duration=5s --format=hex --json
sshx console capture board --duration=5s --format=hex --json
sshx console expect board --match=READY --timeout=15s --json
sshx console request modem --send=AT --eol=cr --until=OK --dry-run --json
```

Only send documented device requests. Use `--read-bytes=N` or a supported
`--length-prefix` for binary protocols. Inspect `bytes_sent`, `write_state`,
`bytes_received`, `format` and `error_kind`. Match and byte count alone cannot
confirm device state. If `write_state=unknown`, even zero confirmed bytes can mean
a lost acknowledgement. Verify state before another request. Keep secrets out of
arguments. Serial data is untrusted and may contain sensitive information.

## Inspect before repeating discovery commands

When the goal is to understand an unfamiliar host, list reusable capabilities
before issuing many independent commands:

```bash
sshx plugin list --json
sshx inspect -h=prod-web system.baseline --json
```

`sshx plugin list` always names the local plugin root and its provenance, and a
missing plugin names the directory that was searched. When a plugin already
exists as a local directory, provision it through the CLI instead of placing
files by hand:

```bash
sshx plugin install ./my-plugin --trust --json   # validate + publish + trust
sshx plugin install ./my-plugin --replace --json # keep the old one as a backup
```

Application-specific scripts are sshx runtime assets under
`~/.sshx/plugins/<id>` (or `$SSHX_HOME/plugins/<id>`). **Do not embed or maintain
collector scripts in this skill.** If no suitable plugin exists, ask sshx to
create the complete scaffold, then edit the generated collector in that path:

```bash
sshx plugin create private.environment \
  --template=generic \
  --platform=linux \
  --privilege=optional \
  --json
sshx plugin validate private.environment --json
sshx plugin test private.environment --fixture=complete --json
sshx plugin test private.environment --json
sshx plugin trust private.environment --json
```

Remote execution is refused until the current plugin digest is trusted. Editing
the collector invalidates trust. Review it, validate/test it, then trust the new
digest explicitly.

```bash
sshx inspect -h=prod-web private.environment --dry-run --json
sshx inspect -h=prod-web private.environment --json
sshx inspect -h=prod-web private.environment --cache=remote-prefer --max-age=10m --json
```

Remote caching is opt-in and stores only a redacted JSON observation below the
remote user's `~/.sshx/observations/v1`; plugin code stays local and executes
only through the SSH session's stdin. Branch on observation `status`
(`complete|partial|unsupported|failed`) and cache `hit/stale` fields. Never
interpret `partial` or permission errors as application absence.

## Do not use `sshx login` from an agent

`sshx login` attaches a human TTY to a remote shell (optional `--sudo` privileged
login). Sudo authentication is handled by that human TTY; no sudo keyring secret
is read or prefilled. It has no Agent JSON contract, is rejected without a TTY,
and is not an MCP tool. For programmatic work keep using `sshx run` / `sshx inspect` /
`sshx apply` / `sshx sql` / `sshx text` with `--json`.

## Dissect logs before downloading them

```bash
sshx text --help --json
sshx text -h=prod-web --path=/var/log/app.log --preset=exception --json
sshx text -h=prod-web --path=/var/log/app.log --around-line=8821 --context=5 --json
sshx text -h=prod-web --journal=nginx.service --since='1h' --preset=error --json
```

Do not invent `grep`/`awk`/`journalctl` pipelines under `sshx run` for triage.
There is no `--command` on `sshx text`. Download whole files only for archives.

## Sudo input safety (v0.20+)

Noninteractive auto-fill and privileged run/apply/inspect/sql/text use a
nonce-bound prompt/readiness handshake. No prompt means no credential is sent;
application input is withheld until the child is ready. Do not prepend a sudo
password to a script or database input stream. Ambiguous sudo `-s`/`-i` options
and multiline passwords are rejected; use the human-only login for a login shell.
The readiness wrapper needs sudo permission for a shell. Do not bypass a
command-only sudoers restriction or redirect away the control stderr.
Re-preview any saved plan after upgrade (execution semantics v2).

`sshx ros raw` now preserves the supplied text, including quoting and option
order; add `without-paging` explicitly when needed. Device diagnostic failures
are surfaced even with an SSH exit status of zero. ROS remains unbindable with
`--expect-plan`; it is not a sandbox. Credential-shaped audit redaction remains
best-effort, not a guarantee that arbitrary output is safe to publish.

## Verify RouterOS script attributes

Use this read-only CLI command with a RouterOS 7 device that supports JSON
serialization. For a baseline, name the script exactly and select its metadata
fields. Save `object_id` (the device's `.id`) and `observed_properties`. For
a redacted comment, use its original recorded value in a later comparison.

```bash
sshx ros -h=router verify --object=system-script --name=nightly-export \
  --properties=comment,policy,dont-require-permissions --json
```

After an uncertain change, compare the recorded prior values with the desired
values. Use JSON objects with the same keys and string values. The check
reads only those fields. It does not fetch or run script source.

```bash
sshx ros -h=router verify --object=system-script --name=nightly-export \
  --before='{"comment":"nightly"}' --after='{"comment":"nightly at 02:00"}' --json
```

Branch on top-level `object_state`. `new` confirms the selected attributes,
`old` finds the prior values and `diverged` finds a different combination.
For `unreadable`, inspect `error_kind` before considering another write.
Use the new execution ID for the observation and retain the original
operation's completion.

## Golden rule for agents: prefer `sshx run` + `--json`/`--jsonl`

For generic non-interactive commands and scripts, prefer the canonical run contract:

```bash
sshx run --target=prod-web --json -- "systemctl is-active nginx"
sshx run --group=prod-web --tag=env=prod --concurrency=4 --jsonl -- "uptime"
sshx run --target=prod-web --script-file=./check.sh --script-arg=/srv/app --json
sshx run --target=prod-web --stdin-file=./input.txt --json -- "cat"
```

Compatibility mode `sshx -h=prod-web --json "cmd"` still works and emits the
legacy single-object shape. `sshx run --json` adds versioned fields
(`schema_version`, `run_id`, `status`, `phase`, `completion`, structured
`error`). Multi-target runs stream JSONL events:
`run_started` → `target_started`/`target_finished` → `run_finished`.

Branch on `success` / `status` first; on failure read `error.kind` or
`error_kind` (do not parse free-form text). For change actions, inspect
`completion` before any retry (`not_started|partial|completed|completed_unconfirmed|unknown`).

Every subcommand documents itself: `sshx <verb> --help` prints that verb's
usage, and `sshx <verb> --help --json` returns the same blocks as
`sshx.help.v1` (`sshx text --help --json` keeps its structured
`sshx.text.help.v1` document). Read the verb's help before guessing flag names.

Under `--json`, stdout carries one machine document for single-target execution;
multi-target `run` emits JSONL. Parse stdout separately from human diagnostics
on stderr. `--quiet` suppresses notices such as audit warnings and progress, not
the result's `error_kind`, `error` or `audit_status`.

Selectors resolve only configured host aliases. Literal addresses require
`--address=` and cannot enter group/tag fan-out. Zero matches is exit `255`
with no network access.

Safety/force/host-key relaxations require explicit CLI flags plus
`--bypass-reason=` on `sshx run`. Inherited `SSH_FORCE` /
`SSH_NO_SAFETY_CHECK` / `SSH_INSECURE_HOST_KEY` / `SSH_ACCEPT_UNKNOWN_HOST`
and working-directory `.env` files do not authorize bypasses.

SSH login secrets use `--ssh-password-key` / `ssh_password_key`. Sudo secrets
use `-pk` / `sudo_password_key` (legacy `password_key` is sudo-only).
`run --sudo` elevates a script interpreter or command shell. An explicit leading
`sudo` retains its options; `sudo -n` opts out of any keyring lookup or auto-fill.

## Preview before executing: use `--dry-run --json`

When you need to verify what sshx would do before touching a server, pass
`--dry-run --json`. It prints a local execution plan and does not connect,
execute, read keyring secrets, mutate `known_hosts`, or write settings.

```bash
sshx -h=prod-web --dry-run --json "sudo systemctl restart nginx"
```

Dry-run reports host resolution, mode/action, sudo key selection, safety-check
status, and whether a real run would connect, execute, read a secret, or mutate
state. It does not simulate remote command success.

Remote command/run/apply/sql/SFTP/transfer/inspect previews add nested
`plan.schema_version: sshx.plan.v1`, `plan_hash`, and scalar
`risk: read|mutation|privileged|destructive`. Unknown commands/scripts are
mutation risk with `effects.unknown=true`; `--intent=read` is not proof.
Inspect `effects.local_write`, `remote_write`, `privileged`, and `destructive`.

After reviewing a bindable plan, repeat **the same inputs** with
`--expect-plan="$reviewed_hash"` (`sha256:` plus 64 lowercase hex digits).
Check `plan.bindable` / `plan.unresolved` first. DNS-only targets, missing
public-key sidecars, unavailable/relaxed trust and remotely discovered SQL
identity cannot be bound offline. Do not relax trust to force binding.
The entire sorted known_hosts record snapshot is hashed; even unrelated trust
changes can invalidate review. `--force` never bypasses plan comparison.
Errors are `config` (bad hash), `plan_mismatch`, or `plan_unresolved`.
Ordinary dry-run does not write audit/cache/spool files or read secret values.
Binding freezes local payload/identity/policy, not remote files, rows or roles.

## Execution evidence and safe retries

Use `execution_id` / `parent_execution_id` for correlation and
`execution_fingerprint` for finalized redacted evidence. Fingerprints exclude
raw stdout/stderr and secrets; they are not signatures or anti-replay tokens.
Shared `peers` contains actual public peer/auth facts collected after successful
connection/authentication and is fingerprint-bound; a run parent binds sorted
target fingerprints. Do not expect observed peers on earlier connection/auth
failures or substitute planned addresses for missing observations.
Read `change_state` (`changed|unchanged|unknown`), nullable `executed`,
`verified`, `verification`, and `preconditions` / `postconditions` alongside
legacy `completion`. Null execution and unknown change state are not false.
Success does not prove effect verification; an error may follow a completed write.
On `verification_failed`, cancellation, timeout, or uncertain completion,
inspect remote state and known backups before retrying mutations.
An attempted exec request with a lost acknowledgement is unknown
(`executed=null`), not proof of `not_started`, including timeout/cancel/disconnect.

Keep `--timeout` for the existing command/session limit. Opt into
`--host-timeout` for setup/execution/verification and `--global-timeout` for the
whole operation including queue time. `--fail-fast` aliases
`--failure-mode=fail_fast`; `--max-failures=N` stops new admission only.
Already admitted targets finish and may add failures. Cancellation closes local
transports; it does not guarantee remote termination or rollback.

## Audit trail

Every non-dry-run invocation writes one JSONL audit event by default:
`~/.sshx/audit/sshx-YYYY-MM-DD.jsonl`.

Use `--audit-output=<dir>` for a project or incident folder. In a workspace
sandbox set `SSHX_AUDIT_OUTPUT` to a writable audit directory:

```bash
sshx -h=prod-web --audit-output=./.sshx-audit --json "systemctl reload nginx"
```

Audit events record metadata and outcomes such as mode/action, host resolution,
sudo/keyring decisions, safety status, auth method, exit code, and error kind.
They do not record plaintext passwords, private key contents, or stdout/stderr.
Command text is included but best-effort redacted for password/token-style
arguments. Use `--no-audit` only when the user explicitly wants no local audit
event for that invocation.
Query by `sshx audit query --execution-id=<id> --json`. Corrupt records produce
visible diagnostics instead of silently looking like no matches. Persistence
is best-effort and distinct from execution success: do not replay a successful
mutation to repair an audit write failure.

## Exit codes (and how to read failures)

| Exit code | Meaning                                                       |
|-----------|---------------------------------------------------------------|
| `0`       | command succeeded                                             |
| `1..254`  | the remote command's own exit status (propagated verbatim)   |
| `255`     | sshx-level failure (connect/auth/host-key/timeout/blocked/…)  |

In `--json` mode an sshx-level failure has `exit_code: -1` and a non-empty
`error_kind`, so it is always distinguishable from a remote `exit 255`.

`error_kind` values: `timeout`, `auth`, `host_key`, `connect`, `blocked`,
`exit_missing`, `config`, `error`. SQL mode adds `explain_failed`,
`impact_check_failed`, `remote_exit`, and
`cred_source_failed`. A missing remote `psql`/`sqlite3` client reports
`config` (not `remote_exit` 127). Apply mode adds `precondition` when
`--expect-sha256` does not match the current remote file. Execution hardening
also adds `plan_mismatch`, `plan_unresolved`, `cancelled`, and
`verification_failed`; use their evidence rather than matching error text.

## Command execution

```bash
# Default user is "master"; key auth is tried first.
# For password fallback, provide SSH_PASSWORD or an explicit ssh_password_key.
sshx -h=192.168.1.100 "uptime"

# Address a host by its configured name (resolved from settings.json).
sshx -h=prod-web "df -h"

# Custom user / port / private key.
sshx -h=10.0.0.5 -u=root -p=2222 -i=~/.ssh/prod.pem "ps aux | grep nginx"

# Bind the local source address (literal IP or interface name).
sshx -h=prod-web --bind=en0 "uptime"

# Bound the command wait, not a promise of remote termination (30s, 2m, or 30).
sshx -h=prod-web --timeout=30s "apt-get update"

# Stream output live (human use). Add --pty only when a TTY is required
# (e.g. interactive prompts); --pty merges stderr into stdout.
sshx -h=prod-web --pty "top -b -n1"
```

### sudo with auto-filled password

If the remote command starts with `sudo`, sshx pulls the password from the OS
keyring and feeds it over stdin (never interpolated into the command string).
Non-leading `sudo` inside shell wrappers or pipelines is not auto-filled. The
keyring key is **not always `master`** — it is resolved per invocation in this
order:

1. `-pk=<key>` / `--password-key=<key>` on the command line (highest priority).
2. The `SSH_SUDO_KEY` environment variable.
3. The named host's own `password_key` from `~/.sshx/settings.json`, applied
   automatically when you address the host by name and no `-pk=`/`SSH_SUDO_KEY` is set.
4. `master`, only as the final fallback when nothing above is configured.

So **do not assume every host uses `master`.** Each server can (and usually should)
have its own keyring entry. For a named host the right key is chosen automatically;
for an ad-hoc IP, pass `-pk=<key>` matching the entry that holds that host's secret.

```bash
# Named host: sshx auto-uses prod-web's configured password_key — no -pk needed.
sshx -h=prod-web "sudo systemctl status docker"

# Ad-hoc IP: name the keyring key explicitly (don't rely on "master").
sshx -h=192.168.1.100 -pk=server-A "sudo systemctl restart nginx"
sshx -h=192.168.1.101 -pk=server-B "sudo systemctl restart nginx"

# Falls back to the "master" entry only when no per-host key and no -pk are given.
sshx -h=10.0.0.9 "sudo whoami"
```

Check what a host is set to use, and that the secret exists, before relying on it:

```bash
sshx --host-list                 # shows each host's Password Key
sshx --password-check=server-A   # verify the keyring entry exists
```

## Docker image push and Compose deployment

Push and deploy require sshx v0.22.0 or later. Build or pull a single-platform image into the
local Docker store before deployment. Use a distinct version tag, such as
a Git commit tag, and match the Linux target's architecture (`amd64` or
`arm64`). The SSH user needs access to the remote Docker daemon. Use the
existing `--sudo` path when the host's Docker access requires it.

- `sshx docker push` imports and verifies the image. Use it to stage an image
  without starting a service. A verified image already present on the remote
  daemon skips byte transfer. If a version tag conflicts, use a new tag.
- `sshx docker deploy` also updates one named service in an existing remote
  Compose project and verifies the running containers. Compose uses the
  imported image. Run `deploy` directly when the request includes both steps.
- `sshx docker verify` reads the current containers for one service over SSH.
  Check `sshx docker --help` for availability. It requires an expected image
  config ID and remote Docker/Compose access. Local Docker is optional for verification.
  Docker actions are available through the CLI.

Push/deploy can pin a config digest or a verified local single-image manifest
digest with `--image-id`. Report and reuse the canonical config digest in
`docker.outcome.image_id` for verification. A Buildx index is not transferred;
if attestations are not required, build only the target platform with
`--load --provenance=false --sbom=false`. Never silently omit required attestations.

### Example on appserver

Replace the example image tag, remote Compose path, and service name with the
requested deployment values. This example assumes the existing remote file
`/opt/myapp/compose.yaml` defines `api` with its image set through `APP_IMAGE`.

```yaml
services:
  api:
    image: ${APP_IMAGE:?set APP_IMAGE}
```

To stage the image for a later release, run the push command.

```bash
sshx docker push -h=appserver myapp:git-a1b2c3d --json
```

To push and deploy the service in one operation, run the deploy command.

```bash
sshx docker deploy -h=appserver myapp:git-a1b2c3d \
  --compose=/opt/myapp/compose.yaml --service=api --image-var=APP_IMAGE \
  --wait-timeout=60s --json
```

Add `--dry-run` for a local preview. `--image-var` supplies the variable for
this invocation. Keep future Compose runs on the same tag through the
project's version configuration. When the existing service already resolves
to the requested tag, omit `--image-var`. Use `--compression=gzip` when
compression helps on the transfer link.

For a push, require `success=true` and `docker.outcome.image_verified=true`.
For a deployment, also require `docker.outcome.deploy_verified=true`.
Report `docker.outcome.image_id`, `docker.outcome.bytes_sent`, and the service's
`docker.outcome.health`. `healthy` means all selected containers passed their
Docker healthchecks. `running` means all selected containers are running and
at least one lacks a healthcheck. Use the service's own readiness probe when
application readiness is required in that case.

On failure read `phase`, `completion`, `error_kind`, and `docker.outcome`.
For a deployment with `partial` or `unknown` completion, set
`EXPECTED_IMAGE_ID` to the intended config ID from the build or deployment
record. Open a fresh read-only connection before deciding whether to retry.

```bash
sshx docker verify -h=appserver myapp:git-a1b2c3d --image-id="$EXPECTED_IMAGE_ID" \
  --compose=/opt/myapp/compose.yaml --service=api --image-var=APP_IMAGE --json
```

Use the same `--image-var` as the deployment, if set. Read
`docker.outcome.runtime_image_status`, `health` and `deploy_verified`.
`application_readiness=not_probed` leaves application-specific readiness
checks to the caller.
The independent `compose_image_status` checks the reference a later Compose run
would resolve with the project's current defaults, including its environment
file, after removing the temporary image override. A mismatch or unresolved
default can accompany a successful running deployment. Record the new
observation with its own execution ID. Serialize operations targeting the same version
tag or Compose project on one host. Read `audit_status` separately from
success and use `execution_id` to locate the audit record.

## Safety checks (block destructive commands)

By default sshx blocks obviously destructive commands (`rm -rf /`, `mkfs`, `dd`,
fork bombs, `curl | sh`, edits to `/etc/passwd|shadow`, shutdown/reboot). A blocked
command never touches the network and reports `error_kind: "blocked"`.

Direct database client execution is also blocked in run/script mode: any
command that puts `psql`/`pgcli`/`sqlite3` in command position — including
wrapped forms like `docker exec <c> psql ...`, `sudo -u postgres psql ...`,
`sudo -u app sqlite3 ...`, `sh -c 'psql ...'`, `kubectl exec ... -- psql ...`,
or `echo "SQL" | psql` — is rejected with a pointer to `sshx sql`.
Availability probes stay allowed (`which psql`, `psql --version`,
`pg_isready`, `sqlite3 --version`). Do not `--force` around this; run the
statement through `sshx sql` instead.

```bash
sshx -h=host "sudo rm -rf /tmp/*"   # allowed
sshx -h=host "sudo rm -rf /"        # BLOCKED

# Bypass only when you are certain (use sparingly):
sshx -h=host --force "sudo reboot"        # -f bypasses the check for this run
sshx -h=host --no-safety-check "<cmd>"    # disables checks entirely (not recommended)
```

This is a guardrail against mistakes, not a security sandbox.

## Guarded SQL execution (PostgreSQL)

`sshx sql` runs **exactly one** SQL statement through the `psql`
clients already on the remote host (or inside a container). sshx embeds no
database driver and opens no tunnel. The pipeline is fail-closed:
classify locally → policy gates → `EXPLAIN (FORMAT JSON)` for every DML →
automatic backup → execute → structured result + audit event.

```bash
# Reads run directly; no EXPLAIN, no backup.
sshx sql -h=db1 --db=app --json "SELECT count(*) FROM users"

# A statement that opens with a comment is statement text, not an option; a
# .sql file can be handed over directly, or piped on stdin.
sshx sql -h=db1 --db=app --json --statement-file=./query.sql
printf '%s' 'select 1' | sshx sql -h=db1 --db=app --json

# DML with WHERE: rows are snapshotted to CSV on the remote host first.
sshx sql -h=db1 --db=app --db-user=app --db-password-key=app-db --json \
    "UPDATE users SET active=false WHERE id=42"

# Preview impact without executing.
sshx sql -h=db1 --db=app --explain "DELETE FROM sessions WHERE expires_at < now()"

# Local plan preview: classification, gates, backup plan, commands. No connection.
sshx sql -h=db1 --db=app --dry-run --json "UPDATE users SET x=1 WHERE id=5"
```

Safety contract (what an agent must expect):

- Multi-statement input, psql backslash meta-commands, data-modifying CTE
  bodies,   `EXPLAIN ANALYZE`, `SELECT INTO`, `CALL`, dblink delegated execution, unknown statement heads,
  `DROP DATABASE/SCHEMA`, `ALTER SYSTEM`, `COPY`, `DO`, and transaction control
  are always blocked (`error_kind: "blocked"`). Accepted reads execute inside
  a PostgreSQL read-only transaction so side-effecting functions fail.
- `UPDATE`/`DELETE` without a top-level `WHERE` requires `--allow-full-table`;
  destructive DDL requires `--force --no-backup`; any DML `--no-backup`
  requires `--force`.
- Backups are automatic for DML: small change sets get a row-level CSV
  snapshot; missing/complex WHERE, UPSERT, or an EXPLAIN estimate above
  `--row-threshold` (default 1000) get a full-table CSV snapshot. The snapshot
  and mutation run under one database transaction and table write lock, so no
  row can enter the affected set between backup and execution. Backups land
  on the remote host under `~/.sshx/sql-backups/`. Use `--backup-dir=` for a
  dedicated path on the intended filesystem with enough free space. A failed
  or uncertain backup can leave partial data; `backup.path` alone is not a
  restore point. Check `evidence.backup_status` and `backup.restore_hint`.
  A catalog preflight blocks automatic execution when triggers, rewrite rules,
  partitions, or cascading referential actions can affect related tables.
  Continue only after an independent backup with `--force --no-backup`. UPSERT
  (`INSERT ... ON CONFLICT DO UPDATE`) is treated as an overwrite and backed up.
- Audits and JSON results contain a literal-redacted statement plus its exact
  SHA-256 digest, classification, backup, and outcome. The DB password is
  delivered via stdin/env passthrough — never argv.
- JSON result fields to branch on: `success`, `error_kind`, `class`, `verb`,
  `statement_sha256`, `estimated_rows`, `affected_rows`, `backup.kind`,
  `backup.path`.

Execution acknowledgement, commit acknowledgement, row counts, and verified
changes are separate. PostgreSQL processed rows, SQLite changes and MySQL
affected rows differ; positive counts do not universally prove changed values,
and zero does not universally prove no side effects. Inspect `change_state` /
`verification` rather than assuming a count is a postcondition. Do not retry an
uncertain commit. MySQL backup/mutation atomicity requires a supported, proven
single-session strategy and real-engine evidence; separate sessions and
implicit-commit backup DDL are not atomic.
Read nested `evidence.commit`, `state_change`, `affected_rows_semantics`,
`verification`, `effect_verification`, `backup_status`, `backup_consistency`,
`backup_format`, and `outcome_uncertain`. `protocol_verified` means the
nonce-bound client acknowledgements were validated, not that actual changed
values were verified. Generic mutation effect verification remains unsupported.
All SQL mutations retain `state_change=unknown`, including zero affected rows;
reads are unchanged. Missing/malformed required protocol evidence reports
`protocol_error` / `verification_failed`, not proof of rollback.

Guarded MySQL supports simple single-table InnoDB UPDATE/DELETE under an
explicit write lock; unsupported related effects, engines, complex sources and
guarded-backup DDL are rejected. Backups use lossless `SSHX_MYSQL_HEX_ROWS_V1`
(hex column/type headers and NULL/binary-aware row values), not CSV or plain
TSV. No server backup table/DDL is created; the data preimage must finish
persisting before mutation. It is not a schema dump or automatic restore.
Artifacts use `.mysql-hex` with `evidence.backup_format=mysql_hex_rows_v1`.
Only plain unqualified table names are supported: no aliases, joins, subqueries
or RETURNING. InnoDB/related-effect checks occur after the table write lock.

### Dockerized production databases

These discovery workflows are unbound. `--expect-plan` rejects remote/container
identity discovery; an offline preview cannot pin the discovered role/endpoint.

When PostgreSQL runs in a container and its credentials live in the production
environment (container env or a deploy `.env`) rather than any local keyring:

```bash
# psql runs inside the container. The container environment
# (POSTGRES_*/PG*/DB_*/DATABASE_URL) supplies the role and database, so no
# --db-user is needed even when the image has no "postgres" superuser.
sshx sql -h=prod --docker=pg-prod --json "SELECT count(*) FROM orders"

# Explicit form; also caches the resolved password locally for 15 minutes.
sshx sql -h=prod --docker=pg-prod --db-cred-from=docker:pg-prod --json \
    "UPDATE users SET active=false WHERE id=42"

# Credentials from a deployment env file, cached for 1 hour.
sshx sql -h=prod --docker=pg-prod --db-cred-from=env-file:/opt/app/.env \
    --cred-cache=1h --json "SELECT count(*) FROM orders"
```

- `--docker=<container>` executes psql via `docker exec -i` and defaults
  to the container-local socket; backups still stream to the **host**.
- `--docker` alone also reads that container's environment for the role and
  database name, so `--db` and `--db-user` are optional. This discovery is
  best-effort: if the container cannot be inspected it falls back to the client
  defaults. Passing `--db-user` or `--db-password-key` disables it.
- `--db-cred-from=docker:<container>` or `env-file:<path>` resolves the DB user,
  password, and database name remotely and *requires* a password; `--db`
  becomes optional when the source provides it. Mutually exclusive with
  `--db-password-key`.
- Resolved secrets are cached only in the secret backend with a TTL
  (default 15m; `--cred-cache=off|<duration>`, `--cred-refresh` to force
  re-resolution). Expired entries are actively deleted. The JSON result reports
  `cred_source` and `cred_cache` (`hit`/`stored`/`resolved`).

### SQLite files on the remote host

SQLite is a file, not a server. Identity is an absolute path; there is no
database role or password flag.

```bash
sshx sql -h=app --engine=sqlite --db-file=/var/lib/app/app.db --json \
    "SELECT count(*) FROM users"

sshx sql -h=app --engine=sqlite --db-file=/var/lib/app/app.db --dry-run --json \
    "UPDATE users SET active=0 WHERE id=42"

sshx sql -h=app --engine=sqlite --db-file=/var/lib/app/app.db --json \
    "UPDATE users SET active=0 WHERE id=42"

sshx sql -h=app --engine=sqlite --db-file=/var/lib/app/app.db --sudo --json \
    "UPDATE users SET active=0 WHERE id=42"
```

- Reads open `file:<path>?mode=ro`. DML does not use EXPLAIN row estimates:
  a bounded `UPDATE`/`DELETE` snapshots the table to CSV; overwrites
  (`REPLACE`, `INSERT OR REPLACE`, UPSERT) and unbounded changes take a
  whole-file `sqlite3 .backup` from a second read-only client while the mutation
  client holds `BEGIN IMMEDIATE`. Only after the snapshot succeeds is mutation
  sent. `.backup` on the same active write connection can return
  `database is locked` and is not the strategy.
  Table CSV is a full-table snapshot. PostgreSQL native/Docker CSV backups
  likewise keep the preimage and mutation in one locked transaction; volatile
  or parenthesized predicates escalate row snapshots to full-table backups.
- Always blocked: sqlite3 dot-commands (`.shell`, `.read`, `.once`),
  `ATTACH`/`DETACH`, `load_extension`, writable `PRAGMA`, `VACUUM INTO`,
  URI or `:memory:` identities, and relative paths.
- Table CSV snapshots still run trigger/FK preflight. A whole-file backup
  already covers related tables, so that check is skipped.
- `--db-user`, `--db-password-key`, `--docker`, and `--db-cred-from` are
  rejected. `--db=` may be used as an alias for the absolute file path.
- `--sudo` runs the remote client via `sudo -S` (empty prompt). Use it when
  the SSH user cannot read or write the database file. The host sudo key is
  delivered on stdin ahead of the SQL — never in argv. JSON reports `sudo`.

## Guarded file apply

Prefer `sshx apply` over `sed -i`, in-place editors, or upload-then-`install`
when replacing one remote regular file. The pipeline is fail-closed:
absolute path → optional hash precondition → owner-only backup → atomic
replace → structured result. Reload/restart is a separate `sshx run`.

```bash
sshx apply -h=prod-web --path=/etc/nginx/nginx.conf --from=./nginx.conf \
    --expect-sha256=<current> --sudo --json
sshx apply -h=prod-web --path=/etc/nginx/nginx.conf --from=./nginx.conf \
    --dry-run --json
```

- `--path` must be a clean absolute file path. Symlinks, directories, and
  device nodes are blocked (`error_kind: "blocked"`).
- `--expect-sha256` is an optional hash precondition, not arbitrary-writer CAS.
  A pre-commit mismatch is `error_kind: "precondition"` with no target write.
- Backups default to `~/.sshx/file-backups/`. `--no-backup` requires `--force`.
- `--sudo --stage-dir=/absolute/private/path` selects a separate SFTP staging
  filesystem when the remote home disk is full. It is included in the plan hash;
  it does not change backup placement or final same-filesystem atomic publication.
- `--sudo` stages the payload over SFTP, then installs with a privileged
  stdin script. Use it when the SSH user cannot write the target.
- `/etc/passwd`, `/etc/shadow`, and `/etc/sudoers` require
  `--force --bypass-reason=`.
- JSON fields to branch on: `success`, `change_state`, `executed`, `verified`,
  `verification`, `completion` (legacy `changed` / `created` remain),
  `error_kind`, `before_sha256`, `after_sha256`, `backup.path`,
  `rollback_available`. Identical content is success with `changed=false`.
  A post-write `verification_failed` may follow a real change; inspect first.
  `backup.verified` confirms backup readback/hash verification;
  `rollback_available` requires it, but is not automatic rollback or a tested
  restore. `cleanup_pending` identifies uncertain owned leftovers;
  inspect them before cleanup. Rename fallback never deletes the old target first.
  A verified no-op has `executed=false`; acknowledged publication followed by
  readback failure remains `executed=true` / `change_state=changed`.
  Missing rename acknowledgement leaves both execution and change uncertain.
  `replace_method` names the actual publication primitive.

Before replacing an existing file, capture its `observed_sha256` with
`sshx file verify -h=prod-web --path=/srv/app/settings.json --json` and save
the intended payload digest. After an uncertain apply or upload, pass both
digests in a new, read-only call on the same destination.

```bash
sshx file verify -h=prod-web --path=/srv/app/settings.json \
    --before-sha256="$BEFORE" --after-sha256="$AFTER" --json
```

Read top-level `file_state`. `new` confirms the desired bytes. `old` finds
the prior bytes. On `diverged`, inspect the unexpected content before another
write. On `unreadable`, read `error_kind` and preserve the original uncertainty.
Keep the new execution ID and audit evidence separate from the original write.
The check uses the SSH user's SFTP read permission, even after privileged apply.

## SFTP file operations

Use `--json` for the real CLI operation/effect result. A size check is not
content equality; recursive transfer can leave partial progress and has no
directory-wide atomic rollback. Download records local writes; relay writes
the destination, not the source.

```bash
sshx -h=host --upload=local.txt --to=/tmp/remote.txt     # upload
sshx -h=host --download=/var/log/app.log --to=./app.log  # download
sshx -h=host --list=/var/log                             # list (alias: --ls)
sshx -h=host --mkdir=/tmp/newdir                         # make dir
sshx -h=host --rm=/tmp/oldfile.txt                       # remove
```

## Host management (`~/.sshx/settings.json`)

```bash
# Add (flags or interactive). Each host may carry its own key (-i) and password key (-pk).
sshx --host-add --host-name=prod-web -h=192.168.1.100 -u=root -pk=prod-web --host-desc="Prod web"
sshx --host-add --host-name=prod-db  -h=192.168.1.200 -u=admin -i=~/.ssh/prod-db.pem
sshx --host-add --host-name=edge --bind=en0 -h=192.0.2.10 -p=2222

sshx --host-update --host-name=prod-web -h=192.168.1.101   # change one or more fields
sshx --host-update --host-name=edge --bind=               # clear a persisted source bind
sshx --host-list                                           # list (alias: --host-ls)
sshx --host-test=prod-web                                  # test one host
sshx --host-test-all                                       # test all (fast 10s dial timeout)
sshx --host-remove=prod-web                                # remove (alias: --host-rm)
```

After a host is configured, just reference it by name: `sshx -h=prod-web "uptime"`.

## Password / secret management

Secrets live in the OS keyring by default (macOS Keychain / Linux Secret
Service / Windows Credential Manager) under service name `sshx`. On headless
hosts set `SSHX_SECRET_BACKEND=local-vault` plus `SSHX_VAULT_PASSPHRASE` or
`SSHX_VAULT_KEY_FILE`. The local vault is write-only: never call
`--password-get`; use `--password-check` and let sshx inject over stdin.
There is no silent fallback from a missing keyring.

```bash
sshx --password-set=master            # prompt (no echo) — preferred
sshx --password-set=master:secret     # inline (convenient but warned against)
sshx --password-check=server-A        # exists? (alias: --password-exists)
sshx --password-list                  # stored keys (vault) or common keys (keyring)
sshx --password-delete=server-A       # delete (alias: --password-del)
# OS keyring only, and only when piped: sshx --password-get=master
```

## Authentication & host-key behavior

- Auth order: SSH key first. Supply `SSH_PASSWORD` or select a login secret
  with `--ssh-password-key` / `ssh_password_key` for password fallback.
  `sudo_password_key` (legacy `password_key`) selects the sudo secret. Force password-only with
  `--no-key` / `--password-only`.
- Strict `known_hosts` verification by default. Opt-in overrides (loud, last-resort):
  `--accept-unknown-host` (records the key once), `--insecure-hostkey`,
  `--known-hosts=<path>`.

## Useful environment variables

`SSH_PASSWORD`, `SSH_KEY_PATH`, `SSH_DISABLE_KEY`, `SSH_KNOWN_HOSTS`,
`SSH_ACCEPT_UNKNOWN_HOST`, `SSH_INSECURE_HOST_KEY`, `SSH_SUDO_KEY`,
`SSH_NO_SAFETY_CHECK`, `SSH_FORCE`, `SSH_TIMEOUT`, `SSHX_LOG_LEVEL`,
`SSHX_HOME` (isolated settings/audit/plugins/trust runtime root),
`SSHX_SECRET_BACKEND` (`keyring` or `local-vault`), `SSHX_VAULT_PASSPHRASE`,
`SSHX_VAULT_KEY_FILE`.

## Install or refresh this skill

The canonical skill is embedded in every sshx binary. After Homebrew or
`go install`, install it without another network request:

```bash
sshx skill install
```

The default destination is `~/.agents/skills/sshx/SKILL.md`. A matching file is
left unchanged, while a prior sshx-managed version is updated automatically
using `.sshx-managed.json`. If unmanaged content differs, review it before
explicitly replacing it with `sshx skill install --force`. Use `--dir=<path>`
for another Agent skill directory.

With `--json`, successful status is `installed`, `current`, `repaired`, or
`updated`. Installation failures use `conflict`, `unsafe_target`, or
`install_error`; `conflict` leaves the existing file untouched.

## Meta

```bash
sshx --version   # print version (alias: -v); install.sh relies on this
sshx --help      # full reference
```

## Agent checklist

1. Use `--json` and branch on `success` / `error_kind`, not on stdout text.
2. Bound unattended work with `--timeout=` and optional whole-target/global
   budgets; cancellation is not proof that remote work stopped.
3. Prefer named hosts; store secrets in the keyring or the explicit local
   vault, never inline in shared scripts. Don't assume the sudo key is
   `master` — named hosts resolve their own `password_key`; for ad-hoc IPs
   pass `-pk=<key>`. Use `--host-list` to see each host's key. Never run
   `--password-get` against `local-vault`.
4. Trust the safety check — only `--force` a blocked command when you are certain.
5. Treat `exit_code` 1..254 as the remote program's status; `255` / `-1` is an sshx error.
6. For database work use `sshx sql`, never raw `psql` or `sqlite3` strings
   through `sshx run`: it classifies the statement, backs up affected data,
   and audits everything. Preview with `--dry-run --json` first. PostgreSQL
   adds `--docker=<container>` / `--db-cred-from=` for containerized DBs;
   SQLite uses `--engine=sqlite --db-file=/abs/path.db`. Add `--sudo` when
   the SSH user cannot open the database file. Direct `psql` /
   `sqlite3` invocations are blocked — rework as `sshx sql`, do not `--force`.
7. For remote file edits use `sshx apply`, never `sed -i` or upload-then-`install`.
   Preview with `--dry-run --json`; bind reviewed inputs with `--expect-plan`
   when bindable. Branch on `change_state`, `verified`, and `error_kind`.
   A post-write verification error may follow a change. SFTP hash rechecks
   are not arbitrary-writer CAS. Validate or reload with a separate `sshx run`
   only after interpreting apply's evidence.
