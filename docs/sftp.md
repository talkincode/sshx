# SFTP Workflows

`sshx` supports one-shot SFTP actions for common file tasks. It is not an interactive file manager; each invocation performs one clear upload, download, list, mkdir, or remove operation.

## Plans and effect evidence

SFTP and server-to-server transfer accept `--dry-run --json`, `--expect-plan`,
`--host-timeout` and `--global-timeout`. Dry-run is offline and write-free.
Binding checks the public endpoints/operation and local upload payload, not
unread remote content or recursive directory membership.

Use `--json` to consume the CLI operation result, shared execution identity,
`effects`, `change_state`, nullable `executed`, and verification status.
Size/metadata evidence is not a content-digest guarantee. Downloads record local
writes even when the remote operation is `risk=read`; relay reads the source
and writes the destination.

The operation result includes `entries`, `bytes_transferred`, `partial`, and
`directory_atomic` (false). Each entry records its path/type/size/mode, copied
bytes, started/published state and verification; content-checked file copies
also expose `source_sha256` / `sha256`. Known staging/cleanup evidence is
retained as `staging_path` / `cleanup_error` on errors. Use the actual entry verification rather than assuming
every operation (such as listing) has content hashes.

Slow uploads and relays report staging, publication and digest readback on
stderr. `--quiet` suppresses those notices without changing JSON or transfer
results. Budget `--host-timeout` or `--global-timeout` for both copy and readback;
`--timeout` does not set the SFTP copy deadline.

Upload/relay stage each file before publication. Overwriting an existing remote
destination requires supported atomic replacement; when unavailable, fail
without deleting that destination. Ordinary SFTP rename can publish a new
destination. Downloads stage beside the local destination and use the local
OS's rename semantics; POSIX guarantees are not assumed on Windows.
After connection loss, remote staging cleanup may be impossible and is reported.
The publication methods are `posix_rename`, new-file `sftp_rename_no_replace`,
and download `local_rename`. Successful file verification includes post-copy
readback SHA-256 and metadata; mkdir verifies type/existence, removal verifies
absence, and listing supplies metadata only. Earlier published entries remain
in a partial result if a later directory entry fails.

Single-file staging, where supported, does not provide directory-wide atomicity,
arbitrary-writer CAS, or automatic rollback. A failed/interrupted recursive
transfer can have partial destination effects; inspect before retrying.
See [Plans, Outcomes, and Safe Retries](execution-contract.md).

## Upload A File

```bash
sshx -h=prod-web --upload=./deploy/nginx.conf --to=/tmp/nginx.conf
```

Create a missing upload directory first with `--mkdir=<remote-dir>`. A relay
creates required destination parents itself. Atomic replacement needs no
extra overwrite flag; `--allow-non-atomic` is an explicit upload-only fallback
that preserves the previous file at `backup_path`.

To overwrite an existing remote file with a backup and hash precondition, use [Guarded File Apply](apply.md) instead of assembling upload + `install` yourself:

```bash
sshx apply -h=prod-web --path=/etc/nginx/nginx.conf --from=./deploy/nginx.conf --sudo --json
sshx run --target=prod-web --json -- "sudo nginx -t"
```

## Verify a file after publication

Before replacing an existing file, record its current `observed_sha256` and
the SHA-256 of the exact bytes you intend to publish. This example uses
`jq` and `shasum`.

```bash
before=$(sshx file verify -h=prod-web --path=/tmp/nginx.conf --json |
  jq -er 'select(.file_state == "observed").observed_sha256')
after=$(shasum -a 256 ./deploy/nginx.conf | cut -d' ' -f1)
```

If an upload or apply loses its reply, read the same destination in a new call.
For apply, use its absolute target path. For an SFTP upload, use the destination
file's path as seen by the same SSH user.

```bash
sshx file verify -h=prod-web --path=/tmp/nginx.conf \
  --before-sha256="$before" --after-sha256="$after" --json
```

`file_state=new` means the expected bytes are present. `old` matches the
previous bytes, `diverged` matches neither digest, and `unreadable` means
the file could not be observed. Inspect divergent content before another write.
For `unreadable`, inspect `error_kind` and the target path or permissions.
Verification streams the entire regular file through SFTP using the SSH user's
read access. The command does not accept `--sudo`. Use `--timeout=60s`,
for example, to set a deadline suitable for
the file size and link speed. The command writes neither a local copy nor a
remote file. The new observation has its own execution ID and audit record.
See the [file result contract](contract.md#file-content-verification).

## Download A File

```bash
sshx -h=prod-web --download=/var/log/nginx/error.log --to=./error.log
```

Incident collection example:

```bash
mkdir -p incident-2026-07-01/prod-web
sshx -h=prod-web --download=/var/log/nginx/error.log --to=incident-2026-07-01/prod-web/error.log
sshx -h=prod-web --download=/etc/os-release --to=incident-2026-07-01/prod-web/os-release
```

## List And Create Directories

```bash
sshx -h=prod-web --list=/var/log
sshx -h=prod-web --mkdir=/tmp/sshx-upload
```

## Remove A Remote File

```bash
sshx -h=prod-web --rm=/tmp/old-upload.txt
```

Treat remote deletion as production change. Prefer listing the parent directory first:

```bash
sshx -h=prod-web --list=/tmp
sshx -h=prod-web --rm=/tmp/old-upload.txt
```

## Path Boundary

Local paths use your local operating system rules. Remote paths are SFTP paths and should be written as slash-separated remote paths, even when `sshx` is run from Windows.

```bash
# Local Windows path, remote POSIX path
sshx -h=prod-web --upload=C:\Users\alice\release.zip --to=/tmp/release.zip
```

## When To Use Plain SSH Instead

Use an SSH command when the operation needs remote validation or privilege changes:

```bash
sshx -h=prod-web "sudo ls -l /etc/nginx"
sshx -h=prod-web "sudo install -m 0644 /tmp/nginx.conf /etc/nginx/nginx.conf"
```

Use SFTP for direct file movement. Use remote commands for checks, ownership changes, service reloads, and cleanup that requires sudo.
