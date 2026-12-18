# Execution safety in v0.20

This release repairs execution boundaries without adding a resident service or
weakening file integrity, host-key trust, or safe-retry semantics.

## Sudo authentication is not application input

Noninteractive command auto-fill, `run --sudo`, `apply --sudo`,
`inspect --sudo`, `sql --sudo`, and privileged `text` reads use a session-owned
prompt/readiness handshake:

1. A random prompt marker identifies a sudo authentication request.
2. Only that request authorizes sending one credential line. NOPASSWD, cached
   authentication and root do not read a stored credential.
3. Before starting the application, the wrapper reads a non-secret handoff
   line and checks it. Residual authentication bytes fail the check rather
   than reaching the application. This uses separate phases of SSH stdin,
   not a separate SSH file descriptor or a temporary secret file.
4. Only the wrapper's subsequent acknowledgement authorizes sending the payload.
5. Repeated prompts, missing readiness, cancellation and handshake I/O errors fail closed.

Markers are removed from both result streams, including packet-split markers.
An exact copy of a sent sudo credential is masked before display or capture.
SSHX requests the sudo credential only when the prompt reaches control stderr.
A redirected prompt fails with an actionable diagnostic. Secrets
never enter argv, environment variables or temporary secret files. The
handshake has a 30-second readiness limit; configured command/host/global
limits can end it earlier. Passwords containing NUL/CR/LF are rejected rather
than creating ambiguous input framing.

Auto-fill applies only to a **leading sudo**. Explicit `sudo -n` or
`sudo --non-interactive` runs as written, with no wrapper or keyring lookup.
The auto-fill wrapper uses `sh -c` with positional argv; quoted arguments and
outer output pipelines remain at the original shell boundary. Keep control
stderr and SSH stdin available. Put remote input redirection inside the
privileged command (e.g. `sudo sh -c 'cat < input'`) or use an authorized
noninteractive sudo command. A command-only sudoers grant may reject the
wrapper shell; do not use force or expand privileges automatically. Ambiguous
sudo shell/login options (`-s`, `-i`) are rejected by auto-fill.

`sshx run --sudo -- '<command>'` wraps the full command in a privileged shell
unless it already starts with `sudo`. Re-preview reviewed command plans when
adding this wrapper; old hashes do not authorize an elevation that did not run.

**Human login:** `sshx login HOST --sudo` runs `sudo -i` with authentication
handled by the human TTY. It no longer reads or prefills the stored sudo
credential. SSH-login credential references are unaffected.

### Verification

`TestSudoInputBoundary` exercises the compiled CLI and actual shells with
script files, script stdin, commands and an echoed synthetic credential under
password-consuming and non-consuming policies. Packet-split and cancellation
regressions cover the control protocol. `TestNativeSudoInputBoundary` is enabled
on disposable Linux CI users and checks native PASSWORD, NOPASSWD, cached,
root and wrong-password cases. It must not be enabled against production
accounts. Other OS sudo policies require their own native verification; an
SSH fixture is not evidence for every PAM or sudo configuration.

## RouterOS

- `ros raw` preserves the supplied command text. It no longer sorts parameters,
  removes quoting, or implicitly adds `without-paging`. Include paging options
  in the raw command when required. Structured commands retain their encoder.
- Recognized device diagnostic lines fail even when SSH reports exit status 0.
  Transport exit, domain acceptance and effect verification remain distinct;
  successful arbitrary mutations do not imply verified postconditions.
- ROS connections use the configured alias user, jump hosts, SSH credential
  references and host/global budgets. SSH key authentication precedes password
  fallback. Hosts typed as `routeros` use an identity probe in host diagnostics.
- Displayed command output redacts recognizable credential fields, including
  folded token/password options and `/container/envs` values. `--raw` skips
  response parsing, not redaction. Downloaded file contents are preserved.
- Simple batches of literal print commands can run without write admission.
  Nested evaluation, file output and container process execution require it.
- File upload/download reuse the guarded SFTP implementation: no direct
  truncate-and-copy path, no silent delete-before-replace, and no symlink
  destination overwrite. Backup/export use unique default remote filenames.
- `script put` retries as `set` only after a positively observed duplicate-name
  diagnostic, never after an uncertain transport outcome.
- ROS offline plan binding is still unsupported: `--expect-plan` is rejected,
  not silently ignored. Raw commands are not a security sandbox.

## SFTP and privileged apply

Transfers use a bounded 1 MiB aperture and at most 32 outstanding requests per
file. This preserves content verification, error ownership and partial-effect
records while avoiding a serial round trip per 32 KiB packet. An upload still
reads the destination back for verification. JSON remains one final document.
Slow uploads and relays report staging, publication and verification progress
on stderr. `--quiet` suppresses progress. Size a `--host-timeout` or
`--global-timeout` for both the copy and the destination readback.

For uploads on a server lacking atomic replacement, the default preserves the
existing destination. With `--allow-non-atomic`, sshx verifies staging, moves
the previous file to `backup_path`, then publishes. If publication is rejected,
the acknowledged backup remains available. Check the recorded paths after an
uncertain transport outcome before retrying.

For a host whose home filesystem lacks space:

```bash
sshx apply -h=prod --sudo --path=/data/app/config.yml --from=./config.yml \
  --stage-dir=/data/sshx-stage --backup-dir=/data/sshx-backups --dry-run --json
```

`--stage-dir` requires `--sudo`, is an absolute remote path and is included in
the reviewed plan. Existing private-directory, symlink and permission checks
remain active. It controls the unprivileged SFTP payload staging area, **not**
the final same-filesystem publication primitive or the backup directory.
Changing it changes the plan hash. MCP apply exposes the same `stage_dir` field.

## Trust, deadlines and audit

- Known host-key algorithms are preferred before fallback negotiation; the
  final host-key/certificate/revocation callback remains authoritative.
  Missing algorithm enrollment is distinct from a changed key of a known type.
- `--host-test` retains its caller's trust path, cancellation context and
  deadlines. Its command probe has a bounded default when no timeout is set.
- Audit redaction covers named secret suffixes (such as `--reverse-token`),
  authorization headers and escaped continuations. Redaction metadata names
  its policy and explicitly reports `completeness=best_effort`.
  Arbitrary program output and unknown secret encodings are not guaranteed
  secret-free; do not print credential-bearing configurations to a shared log.
- Plan schema stays `sshx.plan.v1`; execution semantics advance to
  `sshx.execution.v2`. **Re-preview plans after upgrading.** A pre-upgrade hash
  is not authorization for the changed execution semantics.

Audit persistence remains independent from remote success. A cancellation or
verification failure after publication can still mean the destination changed;
inspect state and known backups before retrying a mutation.
