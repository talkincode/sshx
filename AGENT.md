# AGENT.md

Operating guide for humans and AI coding agents working on **sshx**. It defines
what this project is, what it deliberately is *not*, how it is built, and how to
make changes that fit. Read this before making non-trivial changes.

Module: `github.com/talkincode/sshx` · Language: Go 1.26.12 · License: MIT

---

## 1. Mission

`sshx` is an **Agent-Native Execution Toolkit for Hosts and Devices**.
Use SSH/SFTP for hosts, a local serial port or Serial over SSH for hardware,
and local ADB for Android. Local serial and ADB operations work without an SSH host.

Share execution evidence across transports. Keep target resolution, trust
checks and verification specific to each channel.

> SSH is the channel. X is execution.

The core value proposition:

- Give agents one stable process contract for target resolution, preview,
  execution, structured results, failure classification, and audit evidence.
- Run a command or file action on an existing SSH host in one invocation, with
  no resident remote agent and no long-running control plane.
- Reduce decision and retry cost through named hosts, JSON, exit codes,
  `error_kind`, timeout, dry-run plans, and reusable host inspection.
- Protect credentials and trust boundaries through the OS keyring, strict
  host-key verification, sudo over stdin, explicit bypasses, and audit redaction.

Human operators use the same CLI, preview, safety, and audit semantics to
supervise agents and troubleshoot operations.

## 2. Goals

1. **Stable agent execution contract** — predictable stdout/stderr, exit codes,
   JSON results, failure kinds, previews, and audit semantics.
2. **Single-binary delivery** — the SSH/SFTP transport is built in. Document
   optional capabilities' local and remote prerequisites. Docker image push
   uses the local Docker CLI and a Linux Docker target. Compose operations
   also need the remote Compose CLI. Docker verification needs only the remote tools.
3. **Cross-platform core contract** — Linux, macOS, and Windows share the CLI
   and machine contract. Document platform-specific capabilities and failures.
4. **Secure by default** — strict `known_hosts` verification, keyring-backed
   secrets, sudo password delivered over stdin (never interpolated), and command
   safety checks that block obviously destructive operations.
5. **Low agent decision cost** — sensible defaults, named hosts, key-first auth with
   password fallback only with an explicit login credential or credential reference, and
   classified failures rather than prose-only errors.
6. **Multi-server ergonomics** — per-host SSH keys and per-host/per-server
   password keys so one tool covers a whole fleet.
7. **Execution preview** — `--dry-run` explains the local execution plan without
   connecting, executing, reading keyring secrets, or mutating state.
8. **Auditability** — non-dry-run invocations write structured JSONL audit
   events under `~/.sshx/audit` by default, with secrets and stdout/stderr
   excluded.
9. **Reusable host knowledge** — stable system/network probes are built in;
   editable application probes live as versioned local plugins under the sshx
   runtime root and may reuse freshness-bounded, redacted observations.

## 3. Scope & Boundaries (Non-Goals)

`sshx` is intentionally a **focused CLI**. Keeping the surface small is a feature.
Do **not** add the following without an explicit, deliberate decision to expand
the project's mission:

**Out of scope (will not be accepted by default):**

- ❌ **HTTP/SSE MCP server, daemons, or resident protocol services** — the
  stdio MCP server (`sshx mcp`) is in scope: it is spawned and owned by an MCP
  client, lives for exactly one client session, and re-enters sshx as one-shot
  child processes per tool call. Do not add an HTTP/SSE transport, a listening
  socket, or any server that outlives its client.
- ❌ **Background services and cross-invocation connection pools** — remote
  execution owns its connections for one invocation. Fan-out can reuse a
  bastion session within that call and closes it before exit.
- ❌ **Resident remote agent / control plane** — do not require a service to be
  installed on managed hosts and do not turn sshx into a fleet control plane.
- ❌ **Desired-state configuration / workflow orchestration** — playbooks,
  schedulers, reconciliation loops and persistent job queues are out of scope.
  A bounded operation may run several stages for one declared goal, as Docker
  deploy does for one Compose service. Define its targets, deadline behavior,
  side effects and verification evidence. `sshx apply` remains a single-file
  replacement. Service reload is a separate action.
- ❌ **GUI / TUI** — interaction is through flags and stdout/stderr only.
- ❌ **Full OpenSSH replacement** — no interactive login shell multiplexing,
  local port forwarding / tunneling, SOCKS proxy, X11 forwarding, or agent
  forwarding. Session-bound `via` jump hops (nested SSH for one invocation)
  are in scope; they must not open a local listener or outlive the process.
  A single human `sshx login` session is in scope; it is not a multiplexer
  or Agent-driven interactive shell.
- ❌ **Plaintext secret storage** — secrets live in the OS keyring by default,
  or in an explicit encrypted local vault (`SSHX_SECRET_BACKEND=local-vault`).
  The vault never displays values; sshx injects them over stdin. Inline
  `--password-set=key:value` and `SSH_PASSWORD` are supported but warned against.
  Do not add a plaintext file store or silently fall back from the keyring.
- ❌ **Bespoke operator config formats** — host configuration remains
  `~/.sshx/settings.json`, environment variables, and CLI flags. Versioned
  plugin manifests, result schemas, trust locks, and observation envelopes are
  capability data contracts rather than alternate host configuration.

**In scope (welcome):** agent execution contracts, command execution, SFTP file
actions, bounded multi-host execution, password/secret references, named host
management, authentication UX, safety checks, auditing, and cross-platform
correctness. Read-only host inspection, local plugin lifecycle, explicit plugin
trust, and bounded observation reuse are also in scope. Guarded SQL execution
(`sshx sql`) and guarded file apply (`sshx apply`) are deliberate scope
expansions: they absorb mutation risk (classify → precondition → backup →
atomic change → structured result) without becoming a workflow engine.
`sshx text` is a deliberate scope expansion: bounded remote text/log
dissection (exception blocks, presets, line windows) without wrapping Unix
grep/journalctl as a new verb. `sshx login` is a human-only TTY escape hatch
onto a named host (optional `--sudo` privileged login shell); it is not part
of the Agent/MCP contract. `sshx docker` can publish an image, deploy a
selected Compose service, and independently verify its current state.
`sshx ros verify` reads allowlisted metadata from one named RouterOS system
script over SSH. Keep script source outside its query, result and audit.
The stdio MCP server (`sshx mcp`) exposes a selected set of CLI operations.
Every exposed tool calls the CLI once, returns its versioned JSON, and records
`entry=mcp`. Docker operations and `file verify` are CLI-only. Human login and credential
management are also excluded from MCP. The frozen v1 schemas, exit codes, `error_kind`
values, and compatibility policy are documented in
[docs/contract.md](docs/contract.md).

`sshx console` supports local serial devices and Serial over SSH. Bind remote
aliases to a configured host. Never fall back to a local port or replay a
write after SSH failure. Discovery and preview never open serial devices. Capture and
expect never send data. A request owns one bounded exchange with no retries.
Interactive open is human-only. Keep payloads out of audit events.

`sshx android` uses a local platform-tools client. Pin the server port and
device serial, check saved identity, and never fall back to another phone.
Keep shell payloads after `--`. Dry runs must not invoke adb. Keep device
serials, commands, logs and screen content out of the audit trail.
UI actions send one JSON request over adb stdin to a temporary shell helper.
Keep its selectors and input out of shell arguments. After editing
`internal/android/ui/SshxUi.java`, run `go generate ./internal/android` with a
JDK and Android SDK Platform 36, Build Tools 36.0.0. Include the rebuilt
`classes.dex.b64` alongside the source. Normal Go builds use the embedded copy.

**Convergence test:** name the repeated remote decision, failure or verification
step the new feature handles, and how a caller can observe the result. Prefer
existing verbs when their plan, risk and output contracts fit. A new action
can be justified by a distinct effect or evidence requirement.

## 4. Architecture

Entry point is thin; all logic lives in packages.

```
cmd/sshx/main.go          → app.Run(os.Args); maps errors to exit codes
internal/app/             → CLI surface (argument parsing, routing, sub-commands)
  config.go               → ParseArgs: flags + env → sshclient.Config
  app.go                  → Run(): dispatch by Config.Mode + host resolution
  host_manager.go         → --host-* handlers (add/import/update/list/test/test-all/remove)
  sshconfig.go            → ~/.ssh/config parsing + selective import planning
  settings.go             → ~/.sshx/settings.json load/save (atomic, 0600)
  password.go             → secret-backend password set/check/list + write-only get
  usage.go                → PrintUsage() help text (keep in sync with flags)
  dryrun.go               → --dry-run local execution plan preview
  audit.go                → local structured JSONL audit events + redaction
  run.go                  → sshx run: selectors, scripts, fan-out, versioned results
  skill.go                → install the canonical Agent skill embedded in sshx
  plugin.go               → local plugin create/list/show/validate/test/trust/remove
  inspect.go              → one-shot capability execution + observation caching
  sql.go                  → sshx sql: guarded SQL pipeline (classify → gate → explain → backup → execute)
  apply.go                → sshx apply: guarded single-file mutation (hash → backup → atomic write)
  file_verify.go          → sshx file verify: independent digest observation and comparison
  text.go                 → sshx text: bounded remote text/log dissection
  ros.go                  → RouterOS commands/workflows; shared transport and file evidence
  ros_lifecycle.go        → ROS operation metadata and shared execution/file adapters
  docker.go               → Docker CLI actions, plans, results and audit evidence
  login.go                → sshx login: human TTY session, optional sudo privileged shell
  mcp.go                  → sshx mcp: stdio MCP server; tools self-exec sshx as one-shot children
internal/execution/       → versioned request/result model, selectors, executor
internal/keyringstore/    → OS keyring facade + explicit encrypted local vault
internal/plugin/          → manifests, schemas, scaffolds, trust, built-ins
internal/runtimepath/     → ~/.sshx / SSHX_HOME runtime-root resolution
internal/skillinstall/    → conflict-safe, atomic Agent skill installation
internal/sqlsafe/         → fail-closed SQL classification, policy gates, transactional backup decisions, psql/sqlite3 assembly
internal/textsafe/        → lexical presets, exception blocks, redaction, bounded text scan
internal/ros/             → RouterOS parsing/encoding and diagnostics (raw bytes remain raw)
internal/dockerops/       → image transfer, single-service deployment and read-only verification
internal/sshclient/       → SSH/SFTP core
  client.go               → SSHClient: dial, auth, exec, SFTP, sudo-over-stdin
  remote_state.go         → restrictive atomic remote observation I/O
  validate.go             → command safety checks + CommandUsesSudo
pkg/errutil/              → error helpers (e.g. ignore benign close/EOF errors)
pkg/logger/              → leveled logger (SSHX_LOG_LEVEL)
skills/                  → canonical Agent skill plus its embedded asset package
```

### Execution modes

`ParseArgs` sets `Config.Mode`, and `Run()` dispatches on it:

| Mode       | Trigger                                   | Responsibility                          |
|------------|-------------------------------------------|-----------------------------------------|
| `ssh`      | default; a command argument is present    | run a remote command (sudo auto-fill)   |
| `run`      | `sshx run ...`                            | canonical multi-host/script execution   |
| `sftp`     | `--upload/--download/--list/--mkdir/--rm` | file transfer & remote FS ops           |
| `transfer` | `--transfer=<host>:<path> --to=<host>:<path>` | server-to-server file transfer      |
| `password` | `--password-*`                            | manage keyring secrets                  |
| `host`     | `--host-*`                                | manage `settings.json` host entries     |
| `skill`    | `sshx skill install`                      | install/update the embedded Agent skill |
| `plugin`   | `sshx plugin <action>`                    | manage local inspection plugins         |
| `inspect`  | `sshx inspect ... <capability-id>`        | collect/reuse one host observation      |
| `sql`      | `sshx sql ... "<statement>"`              | guarded SQL via remote psql or sqlite3  |
| `apply`    | `sshx apply --path= --from=`              | guarded single-file remote replace      |
| `file`     | `sshx file verify --path=`                | read one regular file and compare its digest after publication |
| `ros`      | `sshx ros ...`                            | RouterOS commands and workflows, including named script metadata verification |
| `text`     | `sshx text --path= / --journal=`          | bounded remote text/log dissection      |
| `docker`   | `sshx docker push/deploy/verify`          | publish an image, update or verify one service |
| `login`    | `sshx login <name> [--sudo]`              | human interactive TTY session           |
| `mcp`      | `sshx mcp`                                | stdio MCP server; one child per tool call |
| `audit`    | `sshx audit query/export`                 | read-only audit trail query/export      |

### State & storage

- **Host config:** `~/.sshx/settings.json`, written atomically (temp file →
  `chmod 0600` → `rename`) so a crash can never truncate it. A top-level `key`
  is the default SSH key; a per-host `key` overrides it.
- **Secrets:** OS keyring under service name `sshx` by default
  (macOS Keychain / Linux Secret Service / Windows Credential Manager).
  An explicit encrypted local vault (`SSHX_SECRET_BACKEND=local-vault`,
  `$SSHX_HOME/vault`) is the headless alternative. Unlock with
  `SSHX_VAULT_PASSPHRASE` or `SSHX_VAULT_KEY_FILE`. No silent fallback.
- **Trust store:** `~/.ssh/known_hosts` (or `--known-hosts` / `SSH_KNOWN_HOSTS`).
- **Audit trail:** `~/.sshx/audit/sshx-YYYY-MM-DD.jsonl` by default; override
  with `--audit-output=<dir>` / `SSHX_AUDIT_OUTPUT`, or disable with
  `--no-audit` / `SSHX_NO_AUDIT=true`.
- **Runtime root:** all sshx-owned local state follows `~/.sshx` by default or
  the explicit `SSHX_HOME` override for isolated Agent/CI runs.
- **Local plugins and trust:** editable assets live under
  `$SSHX_HOME/plugins/<id>`; trusted digests live in
  `$SSHX_HOME/plugin-lock.json`. Plugin code never belongs in an Agent skill.
- **Agent skill:** the canonical `skills/sshx/SKILL.md` is embedded in the
  binary. `sshx skill install` writes it atomically to
  `~/.agents/skills/sshx/SKILL.md` (or the explicit `--dir`); differing content
  needs explicit `--force` unless its `.sshx-managed.json` digest proves it was
  installed by sshx, and symlink targets are rejected.
- **Remote observations:** opt-in cache mode stores only normalized, redacted
  JSON under the authenticated user's `~/.sshx/observations/v1/`. Collector
  code remains local and is streamed only for the SSH session.

## 5. Tech Stack

- **Language:** Go (module directive pinned to **`go 1.26.12`** — see constraint below).
- **SSH/crypto:** `golang.org/x/crypto/ssh`
- **SFTP:** `github.com/pkg/sftp`
- **Keyring:** `github.com/zalando/go-keyring`
- **Terminal input:** `golang.org/x/term` (no-echo password prompts)
- **Tests:** `github.com/stretchr/testify`

> Security baseline reviewed for v0.14.0: x/crypto v0.56.0 fixes reachable
> SSH channel deadlocks GO-2026-6354 and GO-2026-6355 and requires Go 1.26.
> The v0.20 security review advances the patched baseline to Go 1.26.10:
> govulncheck found reachable standard-library issues in 1.26.8, including
> GO-2026-6809 (fixed in 1.26.10) and GO-2026-66xx (fixed in 1.26.9).
> The v0.21 review advances to Go 1.26.11 for GO-2026-6859. CI and release
> artifacts use the same reviewed patch baseline.
> The v0.26 review advances to Go 1.26.12 for GO-2026-7049, GO-2026-7051
> and GO-2026-7052 in the `net/http` standard library.
>
> ⚠️ **Toolchain constraint:** CI's test/lint/security jobs run on **Go 1.26.12**.
> The `go` directive in `go.mod` must stay at `1.26.12` unless a deliberate
> security or compatibility review changes the baseline. New dependencies must
> support that toolchain; do not let `go get` silently bump the directive.

## 6. Development Workflow (Methods)

Use the `Makefile`; it encodes the canonical commands.

```bash
make setup-hooks   # one-time: install Git hooks (.githooks → commit-msg/pre-commit/pre-push)
make check         # fmt + vet + test  ← run before every commit
make test          # go test ./...
make test-coverage # coverage report
make lint          # golangci-lint (v2)
make build         # build ./cmd/sshx
make build-all     # cross-compile all platforms
make ci            # deps + check + coverage (mirrors CI)
```

Minimum bar before any commit: **`gofmt`, `go vet`, `go test ./...`, and
`golangci-lint run` must all pass.**

### Quality gates / linters

`.golangci.yml` (golangci-lint **v2**) enables: `errcheck`
(`check-blank: true`, `check-type-assertions: true`), `govet` (with `shadow`),
`staticcheck`, `unused`, `ineffassign`, `misspell` (US locale), `unconvert`,
`gosec`.

Notes:

- Because `errcheck` has `check-blank: true`, even `_ = f()` is flagged. Follow
  the repo convention and annotate deliberate ignores with
  `//nolint:errcheck // <reason>`.
- `govet` shadow checking is on — avoid shadowing `err` and friends.

### CI (`.github/workflows/`)

- `ci.yml`: **Test** (ubuntu + macOS, Go 1.26.12, `-race -cover`),
  **Test (windows-latest)** (`-short`, build + vet), **Lint** (golangci-lint),
  **Security Scan** (`gosec` plus `govulncheck`), **Analyze** (CodeQL, Go),
  **E2E** (Ubuntu 24.04 with classic sudo and macOS), and **SQL (native PostgreSQL and MySQL)** with
  disposable PostgreSQL 16 / MySQL 8.4 services and installed native clients.
  The SQL lane runs compiled-CLI read/update/no-op/permission/backup tests plus
  engine rollback/concurrent-writer tests. Opt-in prerequisites must fail the
  enabled lane when absent, not silently substitute mock evidence.
- Windows is a first-class target, so its job covers all portable
  `cmd`, `internal`, and `pkg` packages plus a compiled-CLI contract/reliability
  E2E subset, including plugin/skill lifecycle. When adding a test that
  touches the home directory, use the package's `setTestHome` helper rather
  than `t.Setenv("HOME", …)`: Go reads `USERPROFILE` on Windows. Guard POSIX
  permission assertions with `runtime.GOOS != "windows"`. POSIX shell/mode
  fixtures skip their unsupported capability, not entire portable packages.
  Windows Credential Manager needs an isolated OS profile and is not proved
  by the test-only secret backend. Native CI results are required; a Windows
  cross-build on macOS/Linux is not execution evidence.
- `release.yml`: builds release artifacts with Go 1.26.12 and bundles the matching
  Agent skill in every archive.

All `ci.yml` checks must be green before merge.

### Commit & PR conventions

- **Conventional Commits**, enforced by `.githooks/commit-msg`. Allowed types:
  `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `chore`, `build`,
  `ci`, `revert`. Subject ≤ 72 chars: `type(scope): subject`.
- Keep PRs focused and small. Update `CHANGELOG.md` (`[Unreleased]`) for any
  user-facing change.
- When changing flags or behavior, update **both** `internal/app/usage.go` and
  `README.md` / `README_CN.md`.

## 7. Security Principles

These are load-bearing. Changes that weaken them need explicit justification and
tests.

1. **Strict host-key verification.** Unknown or changed host keys abort the
   connection (OpenSSH-like). Bypasses are opt-in and loud: `--accept-unknown-host`
   (records the key once), `--insecure-hostkey` (last resort), or the matching
   `SSH_*` env vars.
2. **Secrets never in plaintext.** Passwords live in the OS keyring by default,
   or in an explicit encrypted local vault. Inline `--password-set=key:value`
   and `SSH_PASSWORD` are supported but warned about. Never silently degrade
   the backend, and never emit vault secrets on `--password-get`.
3. **Sudo conversation is separate from application stdin.** Never interpolate
   credentials into argv/env or unconditionally prefix them to a script/SQL
   stream. `sudoExchange` sends a credential only on a nonce-bound prompt and
   payload only after the wrapper consumes and acknowledges the non-secret
   handoff. Unconsumed authentication input must not reach the application.
   NOPASSWD/cache/root must not consume a credential; explicitly noninteractive
   `sudo -n` runs without auto-fill. Filter a sent credential from both output
   streams before display/capture. Test with actual shells and disposable native sudo.
   Human `login --sudo` leaves authentication to the TTY; it never prefills a secret.
4. **Sudo auto-fill only supports leading `sudo`.** `CommandUsesSudo` returns
   true only when the remote command starts with `sudo`. The readiness wrapper
   preserves argv and outer shell operators; ambiguous sudo login/shell modes
   fail closed. A restricted command-only sudoers grant may reject the wrapper. Non-leading sudo inside shell
   wrappers or pipelines is left untouched and is never silently ignored: sshx
   warns on stderr before connecting and again when the remote reports
   `sudo: a password is required`, suggesting `sudo sh -c "<command>"`.
   Explicit `run --sudo` elevates the command shell when no leading sudo was
   supplied. Its wrapper is bound into the reviewed plan.
5. **Command safety checks.** Destructive operations (`rm -rf /`, `mkfs`, `dd`,
   fork bombs, `curl | sh`, critical file edits, shutdown/reboot) are blocked
   unless `--force`/`-f` or `--no-safety-check` is given. Matching happens on
   the token in **command position** after shell segmentation, never on the raw
   command string: `last reboot -F`, `journalctl | grep -iE 'fail|halt'`, and
   `iptables-save | grep -F ...` are reads and must stay allowed. A guardrail
   that fires on reads trains the caller to pass `--force` reflexively, which
   defeats its purpose — treat a new false positive as a bug. Direct database
   client execution (`psql`/`pgcli`/`sqlite3` in command position, including
   `docker exec`, `sudo -u`, `sh -c`, `kubectl exec`, and pipe wrappers) is
   also blocked and redirected to `sshx sql`; availability probes such as
   `which psql` and `psql --version` stay allowed. The validator is a
   guardrail against mistakes, **not** a security sandbox.
6. **Auth order.** Try the configured SSH key before reading a fallback
   password. SSH login can use `SSH_PASSWORD` or the explicit
   `--ssh-password-key` / `ssh_password_key` reference.
   `--no-key`/`SSH_DISABLE_KEY` forces password-only.
7. **Config file is `0600`** and written atomically.
8. **Local plugin trust is digest-bound.** New or changed plugins fail closed
   before network access until explicitly trusted. Trust is admission metadata,
   not a sandbox; only trust code that may run with the selected remote identity.
9. **Observation cache is untrusted input.** Reads enforce schema/size, owner,
   permissions, path and symlink checks. Reuse is bound to plugin identity,
   host key, target identity, privilege, parameters, boot ID, and freshness.

## 8. Boundary Contracts

Most expensive bugs in this project come from crossing boundaries that look
similar in code but mean different things to users. Before changing any logic in
these areas, name the boundary and add a regression test or explicit manual
verification for it:

- **Local CLI flags vs remote command tokens.** Once the remote command starts,
  tokens such as `-v`, `--help`, `--force`, and `--` belong to the remote
  command unless a documented separator says otherwise.
- **Local filesystem paths vs remote/SFTP paths.** Use local OS path semantics
  only for local files. Remote SFTP paths use slash-separated remote path
  semantics even when sshx is built or run on Windows.
- **SSH login password vs sudo password.** `ssh_password_key` selects the SSH
  login secret. `sudo_password_key`, its legacy alias `password_key`, and
  `SSH_SUDO_KEY` select the sudo secret. Keep these roles separate.
- **Documented behavior vs implemented behavior.** If README, `usage.go`,
  `skills/sshx/SKILL.md`, or `docs/roadmap.md` says a behavior exists, verify
  the code path actually implements it.
- **Installer platform detection vs release artifacts.** Any platform an
  installer can select must have a matching release artifact, checksum entry,
  and build path.
- **Agent skill guidance vs executable plugin assets.** A skill teaches an Agent
  when and how to call sshx. Custom collectors, schemas, fixtures, and trust
  state belong under `SSHX_HOME`, never inside the skill.
- **Local plugin code vs remote observation data.** Collectors may be streamed
  for one session but are never installed remotely. Remote cache entries contain
  only normalized and redacted observation JSON.
- **Reviewed plan vs mutable inputs.** `sshx.plan.v1` is nested inside existing
  previews; `--expect-plan` compares canonical public semantic inputs before
  secrets/network. Ordinary dry-run stays offline, secret-free and write-free.
  Bound execution consumes admitted payload/trust snapshots. The entire sorted
  trust-record store is currently hashed, so unrelated trust changes can
  conservatively invalidate plans. DNS-only, missing public identity, relaxed
  trust and remotely discovered SQL identities are not silently bound.
- **Intent vs observed effects.** `risk` is read/mutation/privileged/destructive;
  unknown command/script effects default to mutation. Preserve legacy intent
  and force meanings. New consumers use nullable `executed`, tri-state
  `change_state`, `verified`, `verification`, and condition evidence, not a
  zero-value boolean as proof that a failed write did nothing.
- **Execution outcome vs evidence delivery.** Finalize invocation/target identity
  and redacted `execution_fingerprint` without raw stdout/stderr/secrets.
  Audit persistence and output-delivery failures must not overwrite the remote
  outcome or invite blind retries. Query/export expose corrupt-record diagnostics.
- **Cancellation vs remote termination.** `--host-timeout` and
  `--global-timeout` are opt-in; `--timeout` keeps its meaning. Fail-fast and
  max-failures stop queued admission only, while external cancellation/deadlines
  can close active transports. Neither proves remote termination or rollback.
- **Backend primitive vs universal atomicity.** SFTP hash rechecks are not a
  general compare-and-swap against arbitrary writers. SQL row counts are
  engine-specific; MySQL atomicity requires supported strategy and real-engine
  evidence, not a mocked client or separate-session backup.
- **File observation vs write history.** `file verify` streams the full file
  over SFTP under the SSH user's read permissions and accepts `--timeout`.
  It rechecks metadata but cannot distinguish concurrent writes with the same
  size and modification time. Preserve the original writer's audit outcome.

The full public contract and safe-retry decision table are in
[docs/execution-contract.md](docs/execution-contract.md).

## 9. Testing Strategy

- **Table-driven unit tests** per package, colocated (`*_test.go`).
- **No network in unit tests** — SSH/SFTP behavior is exercised with local
  servers/mocks (`mock_test.go`) and the keyring is mocked.
- **Boundary-sensitive logic must be tested** — e.g. command parsing keeps
  remote flags intact, `--` separators work, SFTP remote paths stay POSIX-like,
  docs examples match implemented flags, and installer platform detection
  matches release artifacts.
- **Security-relevant logic must be tested** — e.g. `CommandUsesSudo`,
  `sudoStdinCommand`, command validation, atomic settings save (perms + no temp
  leftovers), plugin path/digest trust, observation invalidation, remote cache
  owner/permission/symlink checks, and platform detection.
- Coverage is tracked (Codecov). Coverage is currently modest; **raising it is an
  ongoing goal** — prefer adding tests alongside any change you make.

### Capability coverage matrix (mandatory)

The source of truth is the acceptance matrix in
[`docs/roadmap.md`](docs/roadmap.md). These requirements are **MUST-level**:

1. Every top-level product capability MUST have at least one Happy Path E2E.
2. Every high-risk capability MUST cover at least one failure path.
3. Every permission-sensitive capability MUST verify at least two roles or
   permission states.
4. Every state-changing operation MUST verify recovery or rollback after a
   failure.
5. Adding a top-level capability MUST include its E2E and an updated matrix row;
   otherwise the change is incomplete.

Existing unit, component, or local-server tests do not count as CLI E2E unless
they exercise the compiled `sshx` process across the documented external
boundary. Record real evidence paths in the matrix and mark missing coverage as
a gap rather than inferring it.

Canonical commands:

```bash
make test-short  # unit/component suite without compiled-binary E2E
make test-e2e    # compiled sshx process across real SSH/SFTP protocol boundaries
```

The E2E source of evidence is `tests/e2e`. Native OS-keyring lifecycle tests are
opt-in locally and run against an ephemeral macOS Keychain in CI; never enable
them against a keyring that cannot be safely isolated and cleaned up.
The native-keyring helper requires both the default keychain and the sole
search-list entry to match the explicitly isolated fixture. Native SQL tests
likewise require disposable databases: see `tests/e2e/reliability_sql_native_e2e_test.go`
and `internal/sqlsafe/real_engine_integration_test.go`, not `fake_mysql.py`,
for real-engine evidence. Windows cross-builds and missing-client skips do not
satisfy those native execution gates.

## 10. Roadmap

A living, maintainer-adjustable plan. The authoritative product profile,
directions, and acceptance matrix are in [`docs/roadmap.md`](docs/roadmap.md).
Items must respect the boundaries in §3.

**Now / recently shipped**

- ✅ CLI-only refactor (resident MCP server + connection pool removed), later
  followed by the deliberate reintroduction of a **stdio-only** MCP adapter
  (`sshx mcp`) over the same one-shot execution contract.
- ✅ Per-host SSH keys and per-host password keys.
- ✅ Strict host-key verification with opt-in overrides.
- ✅ Hardened sudo password handling (stdin), atomic config writes, secure
  password input.
- ✅ Built-in host inspection, sshx-owned local plugin lifecycle, digest trust,
  and freshness-bounded remote observations.
- ✅ Explicit encrypted local vault secret backend for headless hosts
  (`SSHX_SECRET_BACKEND=local-vault`), write-only to Agents.

**Near-term**

- ⬜ Measure unrelated trust-record invalidations before narrowing plan
  binding. The roadmap tracks evidence for this decision and for independent
  verification of Docker services, file publication and named RouterOS scripts.
- ⬜ Host config UX: richer `--host-list` output and edit ergonomics
  (tags/groups already ship with multi-host selectors).
- ⬜ Better `--password-list` discovery and consistent keyring key naming.
- ⬜ Shell completion (bash/zsh/fish) and `--version`/build-info polish.

**Mid-term**

- ⬜ SFTP enhancements: recursive upload/download and glob support.
- ✅ Parallel fan-out: one command across many selected hosts with per-target
  results and aggregated counts (`sshx run --concurrency=`, `--max-failures=`,
  `--fail-fast`; the same limits are exposed as MCP tool inputs). No daemon
  required.
- ✅ Bastion/jump-host (`ProxyJump`-style) support for reaching private hosts.
  Session-bound nested SSH only; no local tunnels, SOCKS, or leftover listeners.

**Long-term / under consideration**

- ⬜ Additional secret backends (for example an operator-owned remote vault)
  behind the same keyringstore facade, still without becoming an enterprise
  secret platform.

Anything implying a daemon, a resident protocol server (including HTTP/SSE
MCP), tunneling, or a GUI is explicitly **rejected** unless the mission in
§1–§3 is formally revised.

## 11. Release Process

- Semantic Versioning; changes recorded in `CHANGELOG.md` (Keep a Changelog).
- Tagging is scripted (`scripts/tag.sh`, `make tag TAG=vX.Y.Z`); release notes via
  `scripts/release-note.sh` (`make renote`).
- `release.yml` cross-compiles and publishes artifacts on tag push.
- Install paths: `go install`, `install.sh` (Linux/macOS), `install.ps1`
  (Windows), a Homebrew tap (`talkincode/homebrew-tap`, opt-in via the
  `HOMEBREW_TAP_TOKEN` secret), or manual binary download.

## 12. Guidelines for AI Coding Agents

When working in this repo:

Treat this repository and its release artifacts as public. Use fictional
project names, `example.com` and documentation addresses such as `192.0.2.10`
or `2001:db8::10` in new examples and fixtures. Keep internal project details,
private URLs, host inventories, local paths and raw logs out of code, docs,
tests, CLI help, bundled skills, commits, issues and PRs. Keep local review
material outside `docs/` because mdBook can copy files into the published site.

1. **Stay within the mission.** Re-read §3 before adding features. Default to a
   smaller change. Never introduce a daemon, a cross-invocation connection pool, an HTTP/SSE
   protocol server, tunneling, or a GUI.
2. **Hold the toolchain line.** Keep `go.mod` at `go 1.26.12`. If a dependency
   forces a newer directive, pin an older compatible version instead of bumping
   the directive (CI runs Go 1.26.12).
3. **Verify before declaring done.** Run `make check` (and `golangci-lint run`)
   locally; reproduce the original symptom and confirm it is gone. For PR work,
   watch CI to green (`gh pr checks <n> --watch`).
4. **Respect the security invariants in §7.** Any change touching auth, sudo,
   host-key handling, or secret storage must keep secrets out of process args /
   plaintext and must come with tests.
5. **Keep docs in lock-step.** New/changed flags → update `usage.go`, `README.md`,
   `README_CN.md`, and `CHANGELOG.md [Unreleased]`.
6. **Follow house style.** Conventional Commits (enforced by the commit-msg hook),
   `gofmt`, no shadowed `err`, annotate deliberate ignored errors with
   `//nolint:errcheck // reason`. Comment only what needs clarifying.
7. **Prefer surgical edits.** Don't refactor unrelated code or "drive-by" fix
   pre-existing issues outside the task's scope.
8. **Do the completion self-check.** Before declaring work complete, list the
   original failure or risk, the regression test or manual reproduction, and
   the commands run.

### Completion self-check

Before declaring a change done:

1. Reproduce the original failure or risk case, or explain why it cannot be
   reproduced locally.
2. Add or update a regression test for the bug class, not only the exact input.
3. Check adjacent adversarial examples when relevant:
   - Remote command flags: `-v`, `--help`, `--force`, `--`.
   - Remote paths under Windows builds.
   - README / usage examples against actual parsed flags.
   - Installer-supported platforms against release artifacts.
4. Run the relevant verification commands. For code changes this normally means
   `go test ./...`, `go test -race ./...`, and `go vet ./...`. For installer or
   release changes, also run shell syntax checks and at least one cross-build
   smoke test.
5. Confirm no generated binaries, coverage reports, or unrelated files are left
   in the working tree.

### Bugfix reflection

For every non-trivial bug fix, include this short reflection in the PR body or
final agent summary:

```text
Bug class:
Missing invariant:
Why existing tests missed it:
Regression test added:
Docs or AGENT.md update needed:
Verification run:
```

When committing on behalf of an agent, include the trailer:

```
Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>
```
