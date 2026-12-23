# sshx Contract Freeze Policy

Agent ecosystems punish interface drift. This document is the public commitment
for what is frozen in the v1 schemas and when a change requires `v2`.

## Frozen v1 surface

Within a major schema version, changes are **additive-only**. Removing,
renaming, or changing the meaning of a field, flag, exit code, or
`error_kind` is a breaking change.

| Surface | Frozen names | Notes |
| --- | --- | --- |
| Request schema | `sshx.request.v1` | `sshx run` request envelope |
| Run result schema | `sshx.result.v1` | Single-target run; compatibility command JSON retains its legacy fields |
| Serial console | `sshx.console.v1` | [Device results](execution-contract.md#device-results) plus transport, byte counts and write state |
| Android | `sshx.android.v1` | [Device results](execution-contract.md#device-results) plus ADB device and action-specific output |
| Plan schema | `sshx.plan.v1` | Nested in existing previews; does not replace `sshx.request.v1` |
| Event schema | `sshx.event.v1` | JSONL `run_started` / `target_started` / `target_finished` / `run_finished` |
| Host inventory | `sshx.hosts.v1` | `--host-list` and host mutation/test JSON |
| Secrets | `sshx.secrets.v1` | `--password-check` / `--password-list` / `--password-set` JSON |
| Audit events | `sshx.audit.v1` | One JSONL object per non-dry-run invocation |
| Audit query | `sshx.audit.query.v1` | `sshx audit query/export --json` |
| Text dissection | `sshx.text.v1` | `sshx text --json`; help document is `sshx.text.help.v1` |
| Exit codes | `0`, `1..254`, `255` | Remote status vs sshx-level failure |
| JSON sshx failure | `exit_code: -1` | Distinguishes a remote `exit 255` |
| `error_kind` | `timeout`, `auth`, `host_key`, `connect`, `blocked`, `exit_missing`, `config`, `error`, plus SQL/apply additions including `unreproducible_select`, `full_table_backup_requires_opt_in`, and `parent_directory_not_writable` | Branch on this field, not prose |
| JSONL event types | `run_started`, `target_started`, `target_finished`, `run_finished` | |

CLI flags listed in `sshx --help` for a released minor version remain valid
for the rest of that major line. New flags may be added. Required flags must
not be introduced for an existing invocation shape.

## Compatibility policy

- Additive fields may appear on v1 documents at any time. Agents must ignore
  unknown fields.
- A breaking change requires a new schema (`sshx.result.v2`, …) and an N-1
  support window: the previous schema remains emitted or accepted until the
  next major sshx release after the new schema ships.
- `--json` stdout stays a machine document. Human logs belong on stderr, and
  sshx never writes human text to stdout, including on failure.
- stderr carries human notices (deprecation warnings, narration, progress) and,
  outside `--json`, the diagnostic for a failed invocation. `--quiet`
  (`--no-notices`) suppresses the notices; with it, a caller that merges the
  streams (`2>&1`) under `--json` still reads exactly one document, in both the
  success and the failure path. Merging stderr without `--quiet` is not
  supported for parsing.
- Per-verb discovery is part of the contract: every subcommand answers
  `sshx <verb> --help`, and `sshx <verb> --help --json` emits the same blocks as
  an `sshx.help.v1` document (`sshx text --help --json` keeps its structured
  `sshx.text.help.v1` document).
- `--help` and `--quiet` are recognized in option position, in any order:
  `sshx -h=<host> -p=22 --help` prints the global usage without resolving a host,
  connecting, or touching the trust store. Once the remote command, SQL
  statement, or `--` separator starts, a later `--help`/`--quiet` belongs to the
  payload.
- MCP exposes selected CLI operations and returns their JSON verbatim.
  The [MCP tool list](mcp.md#tools) records each mapping. Docker actions and
  `file verify` use the CLI.

### File content verification

`sshx file verify` reads one regular file through SFTP and returns a
top-level `file_state`. Omit both comparison flags to capture a baseline.
For comparison pass both `--before-sha256` and `--after-sha256` as 64 hex
digits. They appear as `before_sha256` and `expected_sha256` in the result.
A successful read supplies `observed_sha256`.

| `file_state` | Observation | Process exit |
| --- | --- | --- |
| `observed` | Captured a digest without a comparison request | 0 |
| `new` | Digest matches the expected payload, including when both supplied digests are equal | 0 |
| `old` | Digest matches only the prior content | 255, `verification_failed` |
| `diverged` | Digest matches neither supplied value | 255, `verification_failed` |
| `unreadable` | Could not obtain a reliable digest | 255, see `error_kind` |

`verified=true` requires a match against the expected digest. A baseline
observation can succeed with `verified=false`. For `unreadable`, distinguish
`not_found`, `permission_denied`, `not_regular` (e.g. a final symlink) and
`file_changed` from `remote_io`, `timeout` or `cancelled`.

`change_state=unchanged` describes the verification call. The SFTP read can
miss concurrent writes that preserve size and modification time. The digest
describes the bytes read and cannot establish who wrote them or whether the
original publication happened. It leaves the original completion in place.
See the [SFTP verification example](sftp.md#verify-a-file-after-publication).

### RouterOS script verification

`sshx ros ... verify` reads metadata for one exact, case-sensitive script name under
`/system/script` on a RouterOS 7 device with JSON serialization. Set
`--object=system-script` and `--name`. For a baseline, select
`--properties=comment,policy,dont-require-permissions` or a subset. For a
comparison, supply `--before` and `--after` as JSON objects with identical keys
and string values. Those keys select the properties. Policy names compare as
a set and are returned in sorted order. The canonical boolean values are the
strings `"yes"` and `"no"`.

The result schema is `roswire.verify.v1`. `object_type`, `object_name` and
`properties` identify the request. On a unique match `object_id` records
the device's `.id` and `observed_properties` holds the selected values.
`before_properties` and `expected_properties` represent the comparison inputs.
The comparison uses canonical values before redacting credential-shaped text
for display. If a comment is redacted, obtain the prior value from its original
record before using it in a comparison.

| `object_state` | Evidence | Process exit |
| --- | --- | --- |
| `observed` | Read the selected fields for a baseline | 0 |
| `new` | All selected values match the expected values, including when old and expected values are identical | 0 |
| `old` | All selected values match the old values only | 255, `verification_failed` |
| `diverged` | The observed combination matches neither set | 255, `verification_failed` |
| `unreadable` | Could not establish a unique reliable observation | 255, see `error_kind` |

Missing names, ambiguous matches and denied access report `not_found`,
`ambiguous_target` and `permission_denied`, respectively. The CLI also
distinguishes protocol and transport errors. `--dry-run --json` previews the
request offline as `roswire.verify.plan.v1`. The check never reads script
source. `change_state=unchanged` describes this call. Its audit event has a
separate execution ID and records attribute evidence as digests, leaving the
earlier operation's completion intact. Matching values establish the current
metadata, independently of who last wrote it.

### Docker service verification

`sshx docker verify` creates a new observation and audit event for the
selected service. It compares current container image config IDs with the
caller-supplied immutable `--image-id`. The original deployment record keeps
its own `execution_id` and `completion`.

| Field in `docker.outcome` | Meaning |
| --- | --- |
| `runtime_image_status` | `match` or `mismatch` when all containers use a single image, `mixed` for several distinct IDs, `missing` for an observed empty service, `unknown` when the IDs could not be read. |
| `health`, `deploy_verified` | Verification succeeds when all IDs match and the service reports `healthy` or `running`. `running` includes at least one container without a healthcheck. |
| `application_readiness` | `not_probed`. The caller can perform its own application-level check. |
| `compose_image_status` | `match` or `mismatch` compares the default Compose reference with the requested tag. `unresolved` indicates that the reference could not be resolved and `unknown` means no reliable result was obtained. The field is independent of runtime verification. |

Pass the same `--image-var` used during deploy, if any, to look up the service.
The independent default-reference check runs without that temporary override.

## Additive execution hardening

[Plans, Outcomes, and Safe Retries](execution-contract.md) defines
`--expect-plan`, scalar risk and effects, execution identity/fingerprint,
nullable execution observation, verification, deadlines and safe retry decisions.
These fields do not redefine legacy `intent`, `changed`, `force`, completion,
or exit status. New `plan_mismatch`, `plan_unresolved`, `cancelled`, and
`verification_failed` categories are additive; parse categories, not error prose.

Do not assume every historical JSON response had a schema tag or the same
envelope. Run, apply, SQL, inspection, compatibility command and file operations
retain their domain-specific payloads. Common metadata is additive, not a
replacement JSON object. JSONL event names remain unchanged.

## 1.0 evidence gates

1.0 is not a date or a blanket checked box. Each gate needs evidence:

| Gate | Evidence and remaining boundary |
| --- | --- |
| CLI/MCP contract parity | `internal/app/mcp_test.go`, `tests/e2e/mcp_e2e_test.go`; malformed streams and shutdown require their own tests |
| Windows correctness | Native CI jobs, not a cross-build; POSIX permissions, login and signals are not Windows guarantees |
| Secret backend lifecycle | `internal/keyringstore` plus isolated native-keyring runs; the e2e backend does not prove native integration |
| Frozen JSON/JSONL and exits | Contract fixtures and compiled-binary tests; legacy envelopes must remain consumable |
| Mutation/recovery evidence | Real file/SQL state and backup checks; mocked SQL counts do not prove engine transactions |

See the [acceptance matrix](roadmap.md#issue-71-execution-hardening-evidence)
for concrete test paths and named prerequisites. A test existing in the tree
does not mean it ran on every platform.

Until 1.0, minor versions may still add first-level capabilities. They must
not break the frozen names in this document.
