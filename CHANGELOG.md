# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.32.0] - 2026-12-23

### Added

- Console and Android previews expose `sshx.plan.v1` and support
  `--expect-plan` before device access. Results and audit events include
  `plan_hash`. Bound serial I/O requires a saved USB serial identity.
  Android previews read piped UI input and local APK or push files.
  Bound uploads use private snapshots.

## [0.31.0] - 2026-12-23

### Changed

- Describe SSHX as an agent-native execution toolkit for hosts and devices.
- Add shared execution and audit evidence to serial and Android v1 results.
  Distinguish explicit observations from delivery acknowledgements and
  unconfirmed changes.

## [0.30.0] - 2026-12-23

### Added

- Local Android UI automation with `sshx android ui`, `tap`, `input`, `swipe`
  and `wait`. Inspect controls, target an active package, set Unicode text
  and wait for visible state changes.

## [0.29.0] - 2026-12-23

### Added

- `sshx android` for local ADB diagnostics, explicit device aliases and server
  ports, Android shell commands, APK installation and launch, bounded logs,
  memory and battery inspection, screenshots and single-file transfers.

## [0.28.0] - 2026-12-22

### Added

- Serial over SSH for `sshx console`. List ports on a configured Linux or
  macOS host, bind aliases with `--on=HOST`, and use the same bounded reads,
  requests and interactive terminal over SSH. The remote helper runs once
  using Python 3. A lost write acknowledgement reports `write_state=unknown`.

## [0.27.0] - 2026-12-22

### Added

- Local `sshx console` serial discovery, USB-aware aliases, bounded capture,
  literal matching and single requests with text, fixed-size or length-prefixed
  replies. Includes offline preview, JSON results, audit metadata and human
  interactive sessions on macOS and Linux.

### Changed

- Use documentation addresses in the source bind, jump host and staging
  examples in CLI help, the bundled skill and the guides.

## [0.26.0] - 2026-12-18

### Security

- Build with Go 1.26.12 for the standard-library fixes GO-2026-7049,
  GO-2026-7051, and GO-2026-7052.
- Require a confirmed input handoff before sending sudo command or script
  data. Reject unexpected input before starting the application, and mask
  echoed copies of the sent sudo credential in both result streams.
- Redact folded RouterOS token/password arguments and container environment
  values in text, structured results and applicable diagnostics. Raw display
  still redacts; file downloads preserve the original bytes.

### Fixed

- `run --sudo` elevates command execution as well as scripts. Explicit
  `sudo -n` no longer invokes auto-fill or reads the sudo keyring. Re-preview
  plans for commands that request the new privileged wrapper.
- Preserve single-target JSON on local argument failures and under audit
  write failure. `--quiet` suppresses audit notices; `run --json` reports
  `audit_status` independently of remote outcomes.
- Docker push/deploy compares proven config digests across classic and
  containerd stores. A single-image manifest can pin the local source; image
  indexes still fail with a build recommendation.
- Show SFTP relay progress on stderr and close a finished SFTP subsystem
  without waiting for its application-level EOF or closing the SSH connection.
- Report PostgreSQL mutation row estimates from EXPLAIN input plans rather
  than a misleading `ModifyTable` output count. SQL backup failures identify
  the destination and are not presented as usable restore points.
- Return the requested `text --tail` or `--limit` slice without implicit
  exception filters; interpret journal `--since=20m` as a relative timestamp.

## [0.25.0] - 2026-12-06

### Added

- `sshx ros verify` reads selected metadata for one named RouterOS 7 system
  script. Capture its current attributes or compare them with the previous
  and expected values after an uncertain change. The observation records the
  device object ID and has its own audit event.

## [0.24.0] - 2026-12-06

### Added

- `sshx file verify` reads a remote regular file through SFTP. Capture a
  baseline digest before publication, then compare the current bytes with the
  old and expected SHA-256 after an interrupted apply or upload. The check
  has its own audit record.

## [0.23.0] - 2026-12-05

### Added

- `sshx docker verify` reads a remote Compose service after deployment, compares
  its running containers with an expected immutable image ID, and reports the
  image reference that the project currently resolves for future Compose runs.
  Verification uses a fresh SSH connection and needs Docker only on the target.

### Fixed

- Docker inspection collectors clean up temporary files using the system
  `rm`. A different `rm` earlier in the remote PATH could append human output
  to the collector's JSON.

## [0.22.1] - 2026-12-04

### Changed

- Document `sshx docker push` and `sshx docker deploy` in the bundled Agent
  skill, including an appserver Compose example and verification guidance.

## [0.22.0] - 2026-12-04

### Added

- `sshx docker push` streams a local Docker image directly over SSH, checks the
  destination image ID, and skips images already present. `sshx docker deploy`
  also updates a selected Compose service and verifies its image and readiness.

## [0.21.0] - 2026-11-25

### Security

- Update CI and release builds to Go 1.26.11 for GO-2026-6859 in `net/http`.

### Added

- `run` forwards bounded command stdin and accepts repeatable `--script-arg`
  arguments. A reviewed plan binds both forms of input.
- PostgreSQL `sql --json --rows` emits ordered columns and row arrays with
  distinct empty strings and SQL NULLs.
- Uploads report progress. On SFTP servers without atomic replacement,
  `--allow-non-atomic` verifies the staged content and preserves the old file
  under a separate backup path.

### Fixed

- RouterOS diagnostics use a device-specific probe and report audit persistence
  separately. ROS commands honor the alias user, diagnose invalid transfer
  flags, redact recognizable credentials, and preserve grouped counters.
- SSH attempts an available configured key before reading a fallback password.
  macOS credential checks distinguish missing entries, denied access and
  keychain interaction requirements.
- `run --sudo` applies to scripts. Sudo reads a credential only when prompted,
  and framing is removed from both output streams.
- Guarded SQL recognizes integer-literal IN lists for row-scoped backups.

## [0.20.1] - 2026-10-27

### Fixed

- Keep release output under an ignored `dist/` directory so packaging an
  earlier platform cannot mark later binaries as dirty builds.
- Fail the release before signing or publishing unless every binary records
  `vcs.modified=false` and the exact release commit. Runtime behavior retains
  the v0.20.0 execution-safety fixes and Go 1.26.10 baseline.

## [0.20.0] - 2026-10-27

### Security

- Update the reviewed Go build baseline to 1.26.10 across the module, CI and
  releases, addressing newly reported reachable standard-library issues in
  1.26.8 (including GO-2026-6809).
- Separate noninteractive sudo authentication from script, SQL and other
  application stdin using a nonce-bound prompt/readiness handshake. No
  credential is sent when sudo does not request one. Authentication framing
  is bounded and withheld from application output.
- Human `login --sudo` now uses native TTY authentication without reading or
  prefilling the sudo keyring credential.
- Redact named token suffixes, authorization headers and escaped continuations
  in audit records; label the policy explicitly as best-effort.
- RouterOS file workflows reuse guarded SFTP publication and downloads instead
  of direct truncate/copy, preserving symlink protection and close errors.

### Fixed

- RouterOS raw commands preserve original quoting and option order. Recognized
  device diagnostics fail even with SSH exit status zero; execution/audit
  evidence, SSH credential references, jump hosts and deadlines stay aligned.
- RouterOS backup/export default filenames are unique per invocation. Script
  updates do not retry a mutation after an uncertain transport result.
- Host diagnostics retain trust configuration and cancellation/deadline limits.
- Prefer already-known host-key algorithms and distinguish an unregistered
  algorithm from a changed key of the same type, without relaxing verification.
- Restore bounded SFTP read/write pipelining while keeping hashes, publication
  acknowledgement, cleanup and partial-effect evidence.

### Added

- `apply --sudo --stage-dir=PATH` (MCP `stage_dir`) selects a private SFTP
  staging filesystem separately from backups and final atomic publication.
- Compiled-CLI regressions and disposable Linux native-sudo CI policies for
  password, NOPASSWD, cached, root and rejected-authentication paths.

### Changed

- Plan schema remains v1; execution semantics advance to `sshx.execution.v2`.
  Re-preview existing plans after upgrading.
- Sudo auto-fill uses a shell readiness wrapper. Restricted command-only
  sudoers policies may reject it; ambiguous sudo login/shell options fail
  closed. Use the human login path instead of bypassing policy.
- Raw RouterOS commands no longer add `without-paging` implicitly; include it
  explicitly when needed. See `docs/execution-safety.md` for compatibility and
  verification limits.

## [0.19.1] - 2026-09-28

### Fixed

- `sshx run --json` mirrors the structured reason for safety-policy blocks to
  stderr and reports the block as `phase=admission`, matching command mode.
- `sshx run --script-file` and `--script-stdin` warn when nested `sudo` is
  present without `--sudo`, explaining that the script occupies stdin and how
  to run the interpreter privileged.
- `sshx sql` database-name validation errors state the allowed characters and
  identify bracketed uppercase values that look like redacted placeholders.

## [0.19.0] - 2026-09-24

### Added

- `sshx sql --target=<name>` as an alias for `-h` / `--host`, matching the
  target selector used by `run` and `apply`.
- `sshx sql --allow-full-table-backup` as an explicit opt-in for row-filtered
  mutations whose before-image must include the full table.

### Changed

- Row-filtered SQL mutations now use a narrow before-image when the selected
  rows can be safely reproduced. If backup planning must widen to a full-table
  snapshot, execution is blocked by default with a stable reason code; dry-run
  and JSON results expose the planned backup scope.
- `sshx apply` checks parent-directory write and execute permission before
  creating backup or temporary files, returning
  `parent_directory_not_writable` and suggesting `--sudo` when a sudo
  credential is configured.
- `sshx run --help` distinguishes `--sudo` for the selected script interpreter
  from nested `sudo` commands in the script, whose stdin prevents password
  injection.

## [0.18.0] - 2026-09-23

### Added

- `sshx text` narrates scan progress on stderr after a short grace period
  (bytes, percentage, lines, elapsed, matches) and warns when a scan stops at
  its `--max-scan-bytes` budget, naming `--offset`/`--tail`/`--pattern`/
  `--max-scan-bytes` as the ways to narrow it. A slow scan closes with the same
  advice. stdout stays exactly one JSON document; progress never enters it.
- `sshx.text.v1` `stats.expected_scan_bytes` (additive): the byte budget of the
  scanned window, so a caller can size a scan and spot a partial one before
  trusting `total_hits_exact`. Omitted when the source size is unknown (journal).
- A policy block now mirrors its reason to stderr in `--json` mode
  (`sshx: blocked by safety policy (phase=admission, error_kind=blocked,
  executed=false, exit_code=-1)`) plus the flattened reason with the guarded
  alternative, so a caller that only prints stdout/stderr no longer sees a
  silent refusal. The block predicate and the `sshx sql --docker=` alternative
  are documented in README/README_CN/usage, with unit and E2E assertions.
- `sshx` warns when a command contains a non-leading `sudo` (for example
  `cd /data/app && sudo docker compose up -d`): password auto-fill only rewrites
  a leading `sudo`, so it announces the boundary before connecting and explains
  the refusal afterwards, suggesting `sudo sh -c "<command>"`. The auto-fill
  scope is unchanged.
- Per-verb help: every subcommand now answers `sshx <verb> --help` with its own
  usage document instead of rejecting `--help` as an unknown option. `--help
  --json` emits the same blocks as an `sshx.help.v1` document (`sshx text
  --help --json` keeps its structured `sshx.text.help.v1` document), and the
  help text is defined once and shared with the global `sshx --help` surface.
- `--quiet` (alias `--no-notices`): suppresses human notices on stderr
  (deprecation warnings, policy-block mirrors, sudo-boundary hints, scan
  progress, narration) so a caller that merges the streams
  (`2>&1`) under `--json` still reads exactly one parseable document. stdout,
  the exit code, and the JSON result are unchanged. Like `--help`, it is
  recognized in option position in any order, so it works before or after other
  sshx options and never reaches the remote command.
- `sshx sql --statement-file=PATH` and statement input on stdin: a query no
  longer has to be assembled as a shell string. `sshx sql` also accepts a
  statement that opens with a SQL comment (`-- header`) as statement text
  instead of rejecting it as an unknown option. Reading stdin waits for EOF
  (like `psql`), so a caller whose stdin pipe stays open should pass
  `--statement-file` instead.
- `sshx plugin install <dir> [--replace] [--trust]`: provision an existing local
  plugin directory through the audited CLI instead of hand-placing files under
  the runtime plugin root. The source is staged with sshx's own modes, validated
  through the executor's loader before publishing, and `--trust` records the
  published digest in the same step. `--replace` preserves the previous plugin
  as a backup, symlinks and non-regular entries are refused, and the copy is
  bounded (8MiB, 128 files).

### Changed

- `sshx text` reads remote files through a pipelined SFTP path: read-ahead
  aperture plus `UseConcurrentReads`, so the SFTP layer keeps multiple requests
  in flight for one file instead of one round trip per read. On the reporting
  host the same 8 MiB window went from a median 83.0 s to 26.5 s (88.0/77.9 s →
  23.8/29.1 s, alternating runs, identical bytes and lines scanned). `--max-scan-bytes`
  still bounds both the scan and the read-ahead, and the truncation probe reads
  exactly one byte past the budget.

- `sshx plugin list` groups built-in capabilities and local plugins and always
  names the local plugin root, so "no local plugins installed" is visible
  instead of inferred; local entries report provenance, trust, validity, and
  digest, and `plugin show`/`trust`/`install` report the same state line. A
  staging directory left by an interrupted install is skipped instead of being
  reported as an invalid plugin, and a publication that cannot be renamed swaps
  the previous plugin back in (or reports where the recovery copy was kept).
- Compatibility mode (`sshx -h=<host> ...`) now accepts the documented
  `--ssh-password-key=KEY` option instead of forwarding it as part of the remote
  command, and rejects an unrecognized option instead of forwarding it, naming
  the offending token and suggesting the intended option when one is close. The guessed
  `--local`/`--remote` transfer options name the real surface
  (`--upload=<local> --to=<remote>`), and a missing upload/download destination
  names `--to` explicitly. Remote command arguments after the first command
  token, and after `--`, are unchanged.
- A missing plugin, `--list=`, `--mkdir=`, `--rm=`, `--upload=` or
  `--download=` now names the searched directory or the option that supplies the
  missing value (`remote path is required` / `local path is required` diagnosed
  the wrong cause).

### Fixed

- `sshx text` no longer looks like a hang: a 60+ second SFTP window used to emit
  nothing at all, and a budget-limited scan returned partial results without
  saying so.

- `sshx run --target=<name>` resolves the sudo keyring reference per host, the
  same way single-target verbs do: an explicit `-pk` still wins, but the
  built-in default (`master`) no longer shadows a host's configured
  `sudo_password_key`. The plan, the SSH client, the keyring lookup, and the
  audit trail all resolve the same reference, so the plan reports the key that
  will be used and each target's audit event names the credential it used (the
  run summary records only a caller-level choice).
- `sshx apply` removes its staging temp, publication temp, and unverified backup
  with an absolute remover or POSIX `unlink` before falling back to `PATH rm`, so
  a host whose `rm` is a trash-move wrapper no longer collects leaked copies of
  the applied payload. Cleanup success now means the path is gone, and an
  artifact that cannot be removed still reports `cleanup_pending` with exit 4.
- `TestApplySudoScriptEvidenceAndCleanup` no longer pipes the generated
  privileged script through the child's stdin or captures its output through
  `os/exec` copier goroutines; the fixture runs the script from a file with
  file-backed streams and reports a truncated report readably instead of
  panicking on a nil pointer.
- The CI `Lint` gate is pinned to golangci-lint `v2.13.2` and `.golangci.yml`
  uses the v2 `linters.exclusions.rules` schema, so an upstream release or the
  v1-era key can no longer fail the job before any Go file is analysed.

## [0.17.0] - 2026-09-16

### Added

- `sshx ros`: native MikroTik RouterOS (ROS) support strictly over standard SSH
  (port 22) and SFTP protocols. No ROS API service port (8728/8729) or REST port
  is required. Features include:
  - Command catalog mapping RouterOS paths (`ip address`, `ip firewall`, `ip route`,
    `interface`, `system resource`, etc.) with output parsing into structured JSON.
  - `raw` command execution for arbitrary RouterOS API paths (e.g. `sshx ros -h=host raw /system/resource/print`)
    with optional `--raw` flag to bypass output parsing.
  - Safety guardrails: destructive actions (`/system/reset-configuration`, `/system/reboot`,
    `/certificate/reset`, `/disk/format`) are blocked without `--force`, and state-altering
    raw mutations are blocked without `--allow-write`.
  - Client-side dry-run: preview execution plans and mutation flags without connecting.
  - SFTP configuration and file workflows: `file upload`, `file download`, `file list`,
    `script put` (with `--source=@path`), `backup download` (with `--cleanup`), and
    `export download` (with `--compact` and `--cleanup`).
  - Introspection tools: `commands`, `help`, `schema`, `doctor`, and `explain-error`.
  - MCP tool `sshx_ros` for AI agent integration with `expect_plan`, `dry_run`, and
    `allow_write` guardrails.

## [0.16.1] - 2026-09-14

### Fixed

- Admission now reports why a plan was rejected instead of the generic
  `invalid execution plan` placeholder. A missing host fails with
  `host is required` (`error_kind: config`) in both the human message and the
  `--json` envelope. Unknown `--host-test` targets also keep that config
  reason on `config_check` instead of leaving it `passed`.
- SFTP actions with an empty path are rejected during admission as `config`
  errors (`remote path is required` / `local path is required`), matching the
  MCP adapter's pre-flight checks. Previously an empty `--mkdir=`, `--rm=`,
  `--download=` or `--list=` was admitted and surfaced later as a misleading
  connection failure, and an empty `--upload=` as a local-io error.

## [0.16.0] - 2026-09-11

### Added

- `sshx text`: bounded remote text/log dissection over SFTP or sshx-owned
  `journalctl`. Lexical presets extract exception blocks, `--help`/`--help --json`
  document the Agent workflow, and MCP exposes `sshx_text`. Hits are redacted;
  there is no `--command` pipeline.

## [0.15.0] - 2026-09-07

This is the first tag after v0.13.0. It also ships the previously untagged
0.14.0 execution-contract work (plan binding, evidence, timeouts, and audit
diagnostics).

### Added

- Session-bound jump-host (`ProxyJump`-style) access via named `via` hops.
  Connections use nested SSH channels for the invocation lifetime, with
  independent host-key and auth decisions per hop, hop-aware dry-run/plan
  inputs, and audit records. Local port forwarding, SOCKS, and leftover
  listeners are not added. OpenSSH import maps a single-token `ProxyJump`
  only when that alias is already a named sshx host.

## [0.14.0] - 2026-09-05

### Security

- Upgrade x/crypto to v0.56.0 to fix reachable SSH channel deadlocks
  GO-2026-6354 and GO-2026-6355. Raise the Go build baseline to 1.26.8
  because the fixed dependency requires Go 1.26.

### Fixed

- Process relayed directory entries in name order so partial execution is
  reproducible across SFTP servers and host filesystems.

### Added

- Additive `sshx.plan.v1` previews, `plan_hash` and risk/effects metadata;
  optional `--expect-plan=sha256:...` for command/run, apply, SQL, SFTP,
  transfer and inspect. Local admission rejects changed or unresolved public
  inputs before secrets/network, without changing ordinary offline dry-run.
- Shared execution/parent IDs, redacted execution fingerprints, tri-state
  change evidence, nullable execution observation and verification conditions
  alongside existing domain-specific JSON fields.
- Optional whole-target `--host-timeout` and operation `--global-timeout`;
  `--fail-fast` alias and `--max-failures` admission thresholds.
- Audit execution-ID filtering and visible corrupt-record diagnostics, with
  audit persistence reported separately from the remote execution outcome.
- English/Chinese execution-contract and evidence-matrix documentation, plus
  updated help and bundled agent skill guidance for safe retries.
- Additive-safe compiled-CLI contract fixtures, native Windows portable
  plugin/skill and CLI reliability coverage, and opt-in real PostgreSQL/MySQL
  CI lanes. Cross-builds and unavailable native-engine runs are not presented
  as passed native acceptance.

### Changed

- Unknown command/script effects conservatively receive mutation risk;
  existing intent and force meanings remain unchanged. Force cannot bypass
  plan binding. Entire trust-record snapshots are hashed, so unrelated trust
  changes can conservatively invalidate reviewed plans.
- Failure thresholds stop new admission only; already admitted work finishes.
  Cancellation/deadlines do not promise remote termination or rollback.
- File and SQL guidance distinguishes execution acknowledgement, observed
  changes and verification. SFTP is not arbitrary-writer CAS, and MySQL
  transaction claims require supported strategies and real-engine evidence.
- Acceptance documentation no longer treats simulated database clients or
  cross-builds as proof of real-engine or native-platform guarantees.

## [0.13.0] - 2026-09-01

### Added

- `--password-check/--password-list/--password-set --json` emit `sshx.secrets.v1`.
  A missing `--password-check` key exits non-zero (`exists: false`) instead of
  looking like success.
- `--host-add/--host-update/--host-remove/--host-test/--host-test-all/--host-import --json`
  emit `sshx.hosts.v1` documents so agents need not scrape logger text.
  `--host-import --json` requires `--host-import=<name1,name2>`.
- `sshx audit query` and `sshx audit export`: read-only filters over local
  audit JSONL (`--since/--until/--target/--action/--run-id/--error-kind/--bypass-only`).
- `sshx_run` over MCP forwards JSONL `target_finished` events as progress
  notifications when the client supplies a `progressToken`. `--pty` is
  documented as out of MCP scope.
- Guarded MySQL/MariaDB engine (`sshx sql --engine=mysql`) behind a `Dialect`
  interface shared with PostgreSQL and SQLite. Run-mode blocks `mysql` /
  `mariadb` / `mycli` and redirects to `sshx sql`.
- Release artifacts can be signed with cosign (keyless OIDC), accompanied by
  SPDX SBOMs and GitHub build provenance attestations.
- Contract freeze policy (`docs/contract.md`) for v1 schemas.

### Changed

- `--host-add` without `-pk` no longer persists `sudo_password_key=master`.
  The runtime sudo fallback remains `master`; inventory only records keys the
  operator set.
- `internal/sshclient/client.go` is split along connect/hostkey/exec/SFTP seams
  with no behavior change.

### Fixed

- Piped `--password-set` no longer writes the password prompt onto stdout.

## [0.12.1] - 2026-08-30

### Fixed

- `sshx login` requested a PTY with only `ECHO`/`ECHOCTL` set, so remote zsh
  (and plugins such as zsh-autosuggestions) could mis-measure UTF-8 prompt
  width and reprint each typed character. Login now sends OpenSSH-like cooked
  UTF-8 tty modes and forwards `LANG`/`LC_*`/`COLORTERM` when the server
  allows it.

## [0.12.0] - 2026-08-28

### Changed

- Windows CI now runs the CLI surface (`internal/app`), the SSH core
  (`internal/sshclient`), and `internal/runtimepath` in addition to the
  previously covered packages, taking the Windows matrix from 91 to roughly 320
  tests. Tests resolve the home directory through a portable helper so
  `USERPROFILE` is honored, and POSIX permission assertions are guarded by
  `runtime.GOOS`. `internal/plugin`, `internal/skillinstall`, and `tests/e2e`
  remain excluded pending Windows symlink/permission equivalents (issue #50).

### Added

- `sshx_run` over MCP accepts `shell` for parity with the CLI `--shell`, and
  script payloads sent over MCP follow their shebang like CLI payloads do.
- `sshx sql --docker=<container>` now reads that container's environment for the
  database role and name, so a TimescaleDB/Postgres image whose `POSTGRES_USER`
  is not `postgres` no longer fails with `role "postgres" does not exist`.
  `--db` and `--db-user` become optional in this form. Discovery is best-effort:
  a container that cannot be inspected or exposes no credentials falls back to
  the client defaults, and passing `--db-user` or `--db-password-key` disables
  it. `--db-cred-from` keeps its stricter contract and still requires a password.
- `sshx run` script payloads now honor the script's shebang. A
  `#!/usr/bin/env bash` payload runs under `bash -s --` instead of being piped
  to `sh`, so bash-only constructs (`set -o pipefail`, arrays, `[[ ]]`) work
  instead of failing remotely with `Illegal option -o pipefail`. `--shell=NAME`
  overrides the shebang; supported interpreters are `sh`, `bash`, `zsh`,
  `dash`, `ksh`, and `ash`. A payload declaring any other interpreter (for
  example `python3`) is now rejected locally as `error_kind: config` with no
  connection, instead of being silently executed by `sh`. The selected
  interpreter appears as `action.script_runner` in dry-run plans and results.
- Safety-check recall now covers recursive removal of critical system
  directories (`/etc`, `/usr`, `/var`, …), `rm --no-preserve-root`,
  `wipefs -a`, `chown -R ... /`, LVM `pvremove`/`vgremove`/`lvremove`,
  `zpool|zfs destroy`, `dd of=/dev/<disk>`, `systemctl kexec`, and destructive
  commands nested inside `docker exec` / `docker compose exec`.

### Fixed

- A missing remote database client is now reported as `error_kind: config`
  naming the binary, instead of the opaque
  `database operation failed during execute with status 127` that required
  decoding a shell convention to understand.
- Command safety checks no longer match dangerous keywords anywhere in the raw
  command string. The command line is split into shell segments and only the
  token in **command position** is judged, following `sudo`/`env`/`timeout`
  wrappers, `sh -c` payloads, and `docker exec` into the command that actually
  runs. Read-only diagnostics such as `last reboot -F`,
  `journalctl | grep -iE 'fail|halt'`, `iptables-save | grep -F ...`,
  `curl ... | sha256sum`, `fdisk -l /dev/sda`, `parted /dev/sdb print`, and
  bare `wipefs /dev/sdb` are no longer blocked. Replaying 49 commands that a
  real workload had blocked shows 48 were false positives; only `rm -rf /`
  remains blocked, alongside the unchanged guarded-SQL client redirects.
  `iptables` flag matching is now case-sensitive so `-F`/`-X` (flush / delete
  chain) are distinguished from `-f`/`-x` (fragment / exact).

## [0.11.0] - 2026-08-25

### Added

- Source address binding matching OpenSSH `-b` / `BindAddress` / `BindInterface`.
  `--bind=<ip|iface>` overrides the current invocation; named hosts persist
  `bind` in `settings.json`. Interface names pick a global unicast address
  matching the destination family (link-local and loopback only when the
  destination is that kind). Invalid bind is `error_kind: config` and does
  not dial. Dry-run, audit, compatibility JSON, `sshx run`, transfer,
  host-test, MCP tools, and `ssh_config` import (`BindAddress` /
  `BindInterface`, first value wins) all expose the field. `--bind=` clears
  a host bind for this invocation.

## [0.10.0] - 2026-08-25

### Added

- Headless hosts can store secrets in an encrypted **local vault** instead of
  the OS keyring. Set `SSHX_SECRET_BACKEND=local-vault` plus
  `SSHX_VAULT_PASSPHRASE` or `SSHX_VAULT_KEY_FILE` (0600). The vault file is
  `$SSHX_HOME/vault` (owner-only, scrypt + secretbox). There is no silent
  fallback to a file when the keyring is missing. The vault is write-only:
  `--password-get` is refused, MCP still exposes no password tools, and sshx
  injects secrets over stdin. Dry-run and audit record `secret_backend` and
  `secret_unlock` without secret values.

## [0.9.0] - 2026-08-24

### Added

- `sshx login` opens a human-only interactive session on a named host or
  literal address, reusing sshx host resolution, key/password auth, and
  `known_hosts`. Preferred form is `sshx login <name>` or `-h=<name>`;
  `--target=` remains a long alias. Optional `--sudo` lands in a privileged
  login shell after feeding the host sudo keyring secret on stdin. `--json`
  is only valid with `--dry-run`; multi-host selectors and MCP are rejected.
  POSIX TTY only; Windows returns an explicit unsupported error. Audit
  records metadata, not the session transcript.

## [0.8.0] - 2026-08-21

### Added

- `sshx sql --sudo` runs the remote `sqlite3`/`psql` client via `sudo -S` so
  service-owned database files (typical SQLite under `/var/...`) are reachable
  when the SSH user cannot open them. The sudo password is delivered on stdin
  ahead of SQL and never appears in argv. Dry-run, JSON (`sudo`), audit
  `uses_sudo`, and MCP `sshx_sql` expose the flag.

### Fixed

- SQLite reads no longer pass `sqlite3 -readonly`, a flag missing from older
  distro clients (sqlite 3.22 on Ubuntu 18.04 and similar). Reads still open
  `file:<path>?mode=ro`, which those clients honor and which still rejects writes.
- `sshx sql --json` failures now include remote `stdout`/`stderr` and append the
  client error line to `error`, so agents can see why sqlite3/psql exited.

## [0.7.0] - 2026-08-16

### Added

- Add `sshx mcp`, a stdio Model Context Protocol server built on the official
  `modelcontextprotocol/go-sdk`. Tools (`sshx_run`, `sshx_sql`, `sshx_apply`,
  `sshx_inspect`, `sshx_sftp`, `sshx_transfer`, `sshx_host_list`) map 1:1 to
  the CLI execution contract; every tool call re-enters sshx as a one-shot
  child process and returns the CLI's versioned JSON verbatim. The server is
  spawned and owned by an MCP client, holds no connections, and exits with its
  client — HTTP/SSE transports and resident services remain out of scope.
- `--host-list --json` now emits a machine-readable `sshx.hosts.v1` document
  (names, addresses, groups, tags, and credential key references only).
- Audit events record an `entry` field (currently `mcp`) so MCP-originated
  executions are distinguishable from direct CLI use. The marker is metadata
  only and never affects trust, safety, or credential decisions.
- Add Windows CI coverage: build, vet, and unit tests for the cross-platform
  core packages (`cmd`, `execution`, `keyringstore`, `sqlsafe`, `pkg`);
  full-suite Windows enablement is tracked in issue #50.
- Add `make test-keychain-macos` and `scripts/macos-dev-keychain.sh`: run the
  real-keyring E2E suite locally inside an ephemeral macOS Keychain with no
  GUI authorization prompts, restoring the original keychain afterwards.
- Add `CONTRIBUTING.md` and unit coverage for `internal/keyringstore` (system
  and `sshx_e2e` backends).

### Security

- Password management is deliberately not exposed over MCP; secret set/get
  remains CLI-only. `force` / `no_safety_check` require an explicit
  `bypass_reason` tool parameter, mirroring the CLI contract.

## [0.6.0] - 2026-08-16

### Added

- Add guarded single-file apply through `sshx apply --path=<abs> --from=<local>`.
  The pipeline checks an optional `--expect-sha256` precondition, writes an
  owner-only backup, atomically replaces a regular file while preserving mode
  and owner, and returns `changed`, hashes, and `rollback_available`. `--sudo`
  stages the payload over SFTP and installs with a privileged stdin script.
  Reload/restart stays outside the command.

### Security

- Refuse apply to symlinks, directories, and critical identity files
  (`/etc/passwd`, `/etc/shadow`, `/etc/sudoers`) unless `--force --bypass-reason=`
  is explicit. `--no-backup` requires `--force`.

## [0.5.0] - 2026-08-15

### Added

- Add guarded SQLite execution through `sshx sql --engine=sqlite --db-file=<abs-path>`.
  Statements run via the remote `sqlite3` client with fail-closed dialect
  classification, table or whole-file backups under `BEGIN IMMEDIATE`,
  trigger/FK preflight for table CSV snapshots, read-only `file:` URIs, and
  the same JSON/audit contract as PostgreSQL.

### Security

- Reject SQLite `ATTACH`/`DETACH`, sqlite3 dot-commands, `load_extension`,
  writable `PRAGMA`, `VACUUM INTO`, and in-memory/URI database identities.
  `REPLACE` / `INSERT OR REPLACE` / `ON CONFLICT DO UPDATE` are treated as
  overwrites and snapshotted before mutation.
- Extend the run-mode database-client block to `sqlite3` so embedded-file
  mutations also go through `sshx sql`.

## [0.4.1] - 2026-08-15

### Security

- Block direct database client execution in run/script mode: commands that put
  `psql`/`pgcli` in command position — including `docker exec <c> psql ...`,
  `sudo -u postgres psql ...`, `sh -c 'psql ...'`, `kubectl exec ... -- psql`,
  pipes into psql, and command substitution — are rejected before any network
  work with guidance to use the guarded `sshx sql` pipeline instead.
  Availability probes (`which psql`, `psql --version`, `pg_isready`) remain
  allowed, and `--force` still provides an audited explicit bypass.

## [0.4.0] - 2026-08-15

### Added

- Add guarded PostgreSQL execution through `sshx sql`: strict single-statement
  classification, fail-closed policy gates, mandatory DML `EXPLAIN`, row-impact
  estimation, automatic row/table backups, dry-run plans, structured JSON
  results, and SQL-specific audit metadata.
- Add production Docker database support with container-local `psql`,
  remote credential discovery from container environments or deployment env
  files, and short-lived OS-keyring caching with explicit refresh and expiry.
- Extend the embedded Agent skill with the SQL safety contract, backup strategy,
  Docker credential workflow, stable result fields, and operational examples.

### Security

- Keep database passwords out of command arguments and audit records by
  delivering them through SSH stdin and environment passthrough only.
- Permanently block multi-statement input and SQL forms that cannot be safely
  bounded, including psql meta-commands, data-modifying CTE bodies,
  `EXPLAIN ANALYZE`, `SELECT INTO`, `CALL`, dblink delegated execution, `DROP DATABASE/SCHEMA`,
  `ALTER SYSTEM`, `COPY`, `DO`, and transaction-control statements; execute
  accepted reads in a PostgreSQL read-only transaction.
- Redact SQL literal values from audit/JSON output while recording an exact
  SHA-256 digest, create backup artifacts with owner-only permissions, and
  run DML backup and mutation under one transaction plus a target-table write
  lock. Catalog preflight blocks automatic execution when triggers, rewrite
  rules, partitions, or cascading referential actions prevent a bounded backup;
  UPSERT targets are backed up before overwrite.
- Raise the build and CI toolchain to Go 1.25.13, which contains the standard
  library fixes for GO-2026-6218 and GO-2026-5972.

## [0.3.0] - 2026-08-13

### Added

- Add the canonical `sshx run` execution contract with versioned request/result
  models, strict target selectors (`--target`/`--targets`/`--group`/`--tag`/
  `--all-hosts`/`--address`), byte-preserving `--script-file`/`--script-stdin`
  payloads (SHA-256 digest + size limits), bounded multi-host fan-out
  (`--concurrency` default 4 / hard max 32), `--failure-mode=continue|fail_fast`,
  and JSONL run events (`run_started` / `target_*` / `run_finished`).
- Extend host inventory with `groups`, `tags`, `ssh_password_key`, and
  `sudo_password_key` while keeping legacy `password_key` as a sudo-only alias.
- Correlate audit events with `run_id`, selector/payload digests, action intent,
  bypass reason, and per-target completion certainty.

### Changed

- Stop implicitly loading a working-directory `.env` file.
- High-risk trust relaxations (`force`, safety-check disablement, unknown-host
  acceptance, insecure host-key mode) now require explicit CLI/request fields;
  inherited environment values are ignored with a diagnostic.
- Host diagnostics and execution paths no longer treat sudo password keys as SSH
  login credentials.

### Security

- Separate SSH-login and sudo credential roles end-to-end so a host with only
  `sudo_password_key` never attempts password authentication.
- Safety bypass on `sshx run` requires a non-empty `--bypass-reason` recorded in
  dry-run, result, and audit metadata.

## [0.2.0] - 2026-08-12

### Added

- Add `sshx skill install` with a canonical Skill embedded in the binary, an
  idempotent JSON result, configurable destination, atomic writes, conflict
  protection, managed-version digest tracking, and symlink rejection. This
  makes Skill installation and later upgrades available after Homebrew and
  `go install` without another download.

## [0.1.0] - 2026-08-12

### Added

- Add `sshx inspect` with built-in system/resource/network capabilities and a
  schema-valid observation envelope that distinguishes complete, partial,
  unsupported, and failed outcomes.
- Add the Agent-native `sshx plugin create/list/show/validate/test/trust/remove`
  lifecycle. Editable Docker, Nginx, and custom collectors live under the sshx
  runtime root instead of Agent skills.
- Add opt-in, freshness-bounded remote observation snapshots with atomic writes,
  cache-hit metadata, identity invalidation, redaction, and restrictive access.
- Add `SSHX_HOME` so Agent and CI runs can isolate settings, audit, plugins, and
  plugin trust state under one runtime root.
- Add compiled-binary SSH/SFTP E2E coverage for command execution, structured
  results, host trust, permissions, partial completion, dry-run, host import,
  SFTP, server-to-server transfer, keyring-backed sudo, and audit recovery.
- Run the E2E suite on Linux and macOS CI, including production-binary checks
  against an ephemeral macOS Keychain.
- Bundle the matching Agent skill in release archives and install it alongside
  the binary through the Linux/macOS installer.

### Changed

- Separate SSH login and sudo password fields while preserving the documented
  keyring boundary: stored password keys are used for sudo, not SSH login.
- Upgrade the CI cache and Codecov actions to their supported major versions.
- Raise the minimum Go toolchain to 1.25.10 so sshx consumes patched standard
  library code and the patched SSH
  implementation in `golang.org/x/crypto v0.52.0`.
- Fail the release workflow when a tag has no exact versioned changelog entry.
- Allow the tag script to accept an explicit semantic version and reject tags
  without a matching changelog section.

### Security

- Reject new or modified local plugins before network access until their current
  manifest, collector, and schema digest is explicitly trusted.
- Treat remote observation snapshots as untrusted input by enforcing schema and
  size limits, owner-only permissions, authenticated UID binding, clean paths,
  parent-directory checks, symlink rejection, and host-key/boot-ID identity.
- Reject a symlinked remote observation root before creating any managed cache
  directories, preventing writes outside the intended cache tree.

### Fixed

- Make public-key rejection correctly trigger an explicitly configured SSH
  password fallback; the previous check matched a server-side error type that
  the SSH client does not return.
- Keep local audit write failures visible at error log level without changing
  a successfully completed remote command into a false execution failure.

### Documentation

- Document the built-in/application capability split, local plugin contract,
  observation cache, and the rule that Agent skills do not own collector scripts.
- Reposition sshx as an agent-native remote host execution tool: SSH is the
  trusted channel and X is execution. Add the efficiency and security model,
  hard product boundaries, future directions, and an evidence-based capability
  coverage matrix with mandatory E2E floors.

## [0.0.14] - 2026-07-17

### Added

- Selective host import from the OpenSSH client config:
  `sshx --host-import` lists importable `~/.ssh/config` entries (with
  everything skipped and why) and lets you pick by number, name, or `all`;
  `--host-import=<name1,name2>` imports exactly the named entries
  non-interactively (all-or-nothing); `--ssh-config=<path>` selects a
  different source file. Imports map `HostName`/`Port`/`User`/`IdentityFile`
  onto a settings host and always skip wildcard/negated patterns, existing
  names, duplicate addresses, `Host *` defaults, unsupported options
  (reported as ignored), and `%`-token identity files — nothing is imported
  blindly. Covered by `--dry-run` plan preview and the local audit trail.

## [0.0.13] - 2026-07-02

### Added

- Direct server-to-server file transfer:
  `sshx --transfer=<src-host>:<src-path> --to=<dst-host>:<dst-path>` streams
  files from one server to another over SFTP, relaying data through the local
  machine without writing to local disk. Supports single files and recursive
  directory transfers, preserves file permission bits, and places the source
  inside the destination when it is an existing directory. Both endpoints can
  be configured host names (resolved from `~/.sshx/settings.json` with their
  own SSH key/user/port) or IP addresses. Transfer invocations are covered by
  `--dry-run` plan preview (`transfer_source`/`transfer_destination` fields)
  and the local audit trail.

## [0.0.12] - 2026-07-01

### Added

- Local structured audit events are written by default to
  `~/.sshx/audit/sshx-YYYY-MM-DD.jsonl`. Use `--audit-output=<dir>` to choose a
  directory or `--no-audit` / `SSHX_NO_AUDIT=true` to disable audit writing.
  Audit events omit stdout/stderr and never store plaintext passwords or private
  key contents.
- `--dry-run` prints a local execution plan without connecting, executing,
  reading keyring secrets, mutating `known_hosts`, or writing local/remote
  state. Combine with `--json` for agent-readable plan output.
- An mdBook documentation site with English and Chinese guides for getting
  started, host management, SFTP, scripting, security, scenarios, and
  troubleshooting.
- Release automation now publishes/updates a Homebrew tap formula
  (`talkincode/homebrew-tap`) on every tagged release, so macOS/Linux users can
  `brew install talkincode/tap/sshx`. The step is opt-in via the
  `HOMEBREW_TAP_TOKEN` repository secret and no-ops otherwise.

### Changed

- Sudo auto-fill detection now uses one consistent rule across keyring lookup
  and command execution: only commands that start with `sudo` trigger password
  auto-fill. Non-leading `sudo` inside shell wrappers or pipelines is left
  untouched.
- SSH login password fallback now only occurs when an SSH login password is
  explicitly provided; keyring passwords remain scoped to sudo auto-fill.
- Install scripts verify downloaded release checksums before extracting.

### Fixed

- `--json` blocked-command results now redact password, token, secret, and API
  key style arguments in both the `command` field and `error` text, matching the
  audit trail redaction behavior.
- Remote command tokens after the command start or `--` separator are preserved,
  so flags such as `-v`, `--help`, and `--force` are passed to the remote
  command instead of being consumed as local `sshx` flags.
- Recursive SFTP removal now joins remote paths with POSIX-style separators on
  all platforms.

## [0.0.11] - 2026-06-13

### Security

- `--password-get` no longer prints the stored secret to an interactive terminal (where it would linger in scrollback). On a TTY it now only confirms the key exists; the raw value is emitted **only** when stdout is piped or redirected (e.g. `PW=$(sshx --password-get=key)` or `sshx --password-get=key | pbcopy`), with no decoration for clean capture

### Changed

- `--help` and the no-argument usage screen now print the build version (`Version: <version>`)
- Version flag detection (`--version`/`-v`/`-V`) now stops at the start of the remote command, so a `-v` token inside an unquoted command is no longer mistaken for a version request

### Documentation

- Agent skill (`skills/sshx/SKILL.md`): clarified that the sudo keyring key is resolved per host (named hosts use their own `password_key`; `-pk=`/`SSH_SUDO_KEY` override) and `master` is only the last-resort fallback — so agents no longer assume every host uses `master`

## [0.0.10] - 2026-06-09

### Added

- **Host Configuration Management** - Store and manage frequently used host configurations
  - Configuration file: `~/.sshx/settings.json`
  - Add hosts interactively with `--host-add`
  - List configured hosts with `--host-list`
  - Test host connections with `--host-test=<name>`
  - Test all hosts with `--host-test-all`, get per-host authentication reports, and benefit from a fast 10s dial timeout so unreachable hosts no longer block the run
  - Remove hosts with `--host-remove=<name>`
  - Auto-resolve host details when using `-h=<hostname>`
  - Support for default SSH key path in settings
  - Per-host password key configuration
  - **Per-host SSH key configuration** - each host can use its own SSH private key via `-i=`/`--key=` (with `--host-add`/`--host-update`) or the `key` field in `settings.json`; falls back to the global key when unset
- **Flexible authentication controls**
  - `--no-key`/`--password-only` flag and `SSH_DISABLE_KEY` environment variable to force password-only sessions
  - Automatic password fallback when public key authentication fails on hosts that reject keys
- **`--version` flag** (alias `-v`) prints the build version, which is injected at build time via `-ldflags "-X main.Version=<version>"`
- **Agent skill** (`skills/sshx/SKILL.md`) documenting how to drive `sshx` from an AI agent (JSON mode, exit codes, safety checks, host/secret management)

### Removed

- **MCP (Model Context Protocol) server** - `sshx` is now a focused CLI-only tool. The `mcp-stdio` / `--mcp-stdio` mode and all MCP tools have been removed.
- **SSH connection pool** - removed the connection pool that only served the MCP server; CLI commands use direct connections.

### Changed

- Improved `ExecuteCommandWithOutput()` to capture and report comprehensive error details
  - Now includes full stderr output in error messages
  - Now includes stdout output when command fails
  - Now displays process exit codes for better debugging
  - Provides command and host context in error messages
- Updated usage documentation with host management commands
- `make install` now installs the binary to `~/.local/bin` and the agent skill to `~/.agents/skills/sshx` (previously installed to `$GOPATH/bin` and `~/bin`); `make uninstall` removes both

### Fixed

- Improved error message formatting to include all available diagnostic information
- Fixed EOF error handling in PTY execution mode

## [0.0.7] - 2025-11-13

### Added

- New `-pk` / `--password-key` parameter for flexible sudo password key specification
- Multi-server password management best practices documentation
- Support for managing multiple servers with same username but different passwords

### Changed

- Updated password management documentation with correct command formats
- Improved usage examples with multi-server scenarios
- Enhanced documentation clarity for password key naming conventions

### Fixed

- Corrected password management command examples (use `--password-set` instead of `--set-password`)
- Fixed documentation inconsistencies in password management sections

## [0.0.6] - 2025-11-13

### Changed

- Updated module path to match repository name for better package management

### Fixed

- Fixed module path inconsistencies

## [0.0.5] - 2025-11-13

### Added

- Professional Close error handling with CloseIgnore helper function
- SARIF file post-processing for GitHub Code Scanning compatibility
- Enhanced CI workflow with improved error handling

### Changed

- Updated Go version to 1.24 across all CI workflows
- Upgraded CodeQL action from v2 to v3
- Upgraded golangci-lint to v1.62.2
- Simplified golangci-lint configuration for v2 compatibility
- Removed Windows from test matrix to improve CI performance

### Fixed

- Resolved all 31 golangci-lint errors for code quality
- Fixed SARIF file format to comply with GitHub Code Scanning requirements
- Added permission handling for SARIF file post-processing
- Fixed Windows PowerShell parsing issue by forcing bash shell in tests
- Fixed module path and dependency issues

## [0.0.4] - 2025-11-13

### Fixed

- Fixed installation script architecture detection and binary file extraction issues
- Improved platform and architecture detection with Apple Silicon support
- Enhanced error handling in installation scripts

## [0.0.3] - 2025-11-13

### Added

- One-click installation guide and test installation script
- Automatic installation script with quick start guide

### Fixed

- Added missing line breaks in installation instructions for better readability

## [0.0.2] - 2025-11-13

### Changed

- Refactored password management to use "master" as the default key instead of "ma8"

### Fixed

- Fixed SSH key path handling to support user home directory abbreviation (~)

## [0.0.1] - 2025-11-12

### Added

- Initial release with SSH connection pool and script execution functionality
- CI/CD workflow and automated release process
- Tag creation script

[Unreleased]: https://github.com/talkincode/sshx/compare/v0.32.0...HEAD
[0.32.0]: https://github.com/talkincode/sshx/compare/v0.31.0...v0.32.0
[0.31.0]: https://github.com/talkincode/sshx/compare/v0.30.0...v0.31.0
[0.30.0]: https://github.com/talkincode/sshx/compare/v0.29.0...v0.30.0
[0.29.0]: https://github.com/talkincode/sshx/compare/v0.28.0...v0.29.0
[0.28.0]: https://github.com/talkincode/sshx/compare/v0.27.0...v0.28.0
[0.27.0]: https://github.com/talkincode/sshx/compare/v0.26.0...v0.27.0
[0.26.0]: https://github.com/talkincode/sshx/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/talkincode/sshx/compare/v0.24.0...v0.25.0
[0.24.0]: https://github.com/talkincode/sshx/compare/v0.23.0...v0.24.0
[0.23.0]: https://github.com/talkincode/sshx/compare/v0.22.1...v0.23.0
[0.22.1]: https://github.com/talkincode/sshx/compare/v0.22.0...v0.22.1
[0.22.0]: https://github.com/talkincode/sshx/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/talkincode/sshx/compare/v0.20.1...v0.21.0
[0.20.1]: https://github.com/talkincode/sshx/compare/v0.20.0...v0.20.1
[0.20.0]: https://github.com/talkincode/sshx/compare/v0.19.1...v0.20.0
[0.19.1]: https://github.com/talkincode/sshx/compare/v0.19.0...v0.19.1
[0.19.0]: https://github.com/talkincode/sshx/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/talkincode/sshx/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/talkincode/sshx/compare/v0.16.1...v0.17.0
[0.16.1]: https://github.com/talkincode/sshx/compare/v0.16.0...v0.16.1
[0.16.0]: https://github.com/talkincode/sshx/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/talkincode/sshx/compare/v0.13.0...v0.15.0
[0.13.0]: https://github.com/talkincode/sshx/compare/v0.12.1...v0.13.0
[0.12.1]: https://github.com/talkincode/sshx/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/talkincode/sshx/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/talkincode/sshx/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/talkincode/sshx/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/talkincode/sshx/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/talkincode/sshx/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/talkincode/sshx/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/talkincode/sshx/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/talkincode/sshx/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/talkincode/sshx/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/talkincode/sshx/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/talkincode/sshx/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/talkincode/sshx/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/talkincode/sshx/compare/v0.0.14...v0.1.0
[0.0.14]: https://github.com/talkincode/sshx/compare/v0.0.13...v0.0.14
[0.0.13]: https://github.com/talkincode/sshx/compare/v0.0.12...v0.0.13
[0.0.12]: https://github.com/talkincode/sshx/compare/v0.0.11...v0.0.12
[0.0.7]: https://github.com/talkincode/sshx/compare/v0.0.6...v0.0.7
[0.0.6]: https://github.com/talkincode/sshx/compare/v0.0.5...v0.0.6
[0.0.5]: https://github.com/talkincode/sshx/compare/v0.0.4...v0.0.5
[0.0.4]: https://github.com/talkincode/sshx/compare/v0.0.3...v0.0.4
[0.0.3]: https://github.com/talkincode/sshx/compare/v0.0.2...v0.0.3
[0.0.2]: https://github.com/talkincode/sshx/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/talkincode/sshx/releases/tag/v0.0.1
