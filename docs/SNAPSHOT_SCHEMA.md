# Process snapshot schema — `agent-assurance/process-snapshot/v1`

**This document is normative** for the snapshot envelope, the report, the evidence rules and the CLI contract. Other documents summarise it and link here.

**Synthetic input only.** The snapshot envelope is unchanged since 0.2. The report schema is `agent-assurance/process-assessment/v2` as of 0.3.0 (see [CHANGELOG](../CHANGELOG.md)).

A snapshot is a JSON object carrying the *raw text* a collector would have read from selected Linux process metadata, plus an explicit record of what could not be read. Carrying raw text (not pre-digested booleans) means the same parsers can later process live data (V1b) and every conclusion can be traced to hashed evidence.

## Envelope

```json
{
  "schema": "agent-assurance/process-snapshot/v1",
  "snapshot_id": "synthetic-baseline-001",
  "synthetic": true,
  "subject": {"pid": 4242},
  "probes": {
    "stat_before": {"state": "collected", "text": "<proc stat text>"},
    "status":      {"state": "collected", "text": "<proc status text>"},
    "ns_user":     {"state": "collected", "text": "user:[4026532500]"},
    "ns_mnt":      {"state": "unavailable", "reason": "permission_denied"},
    "ns_pid": "...", "ns_net": "...", "mountinfo": "...", "stat_after": "..."
  },
  "inspector_probes": {"ns_user": "...", "ns_mnt": "...", "ns_pid": "...", "ns_net": "..."}
}
```

Examples: [`examples/snapshots/`](../examples/snapshots/) (generated from `tests/snapshot_fixtures.py`; a test fails if they drift).

### Envelope rules (violations reject the whole snapshot, exit code 4)

| Rule | Reason |
|---|---|
| Exact key sets at every level: unexpected or missing fields are rejected | Fields cannot be smuggled in, and absence is never compliance. Allowed text fields can still carry arbitrary data within their bounds |
| `schema` must equal the constant | Versioned; no silent upgrades |
| `synthetic` must be the JSON literal `true` | V1a refuses to treat anything as live data |
| `snapshot_id` matches `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` | Syntax-validated only. It is echoed in reports and may still carry sensitive text |
| `subject.pid` is a true integer, 1..4194304 (not bool/float/string) | |
| Every probe present; `state` is `collected` (with `text`) or `unavailable` (with `reason`), never both | Incomplete evidence must be explicit |
| `reason` ∈ `permission_denied, not_found, process_exited, unsupported, not_collected` | Fixed vocabulary |
| `text` is a string within a per-probe limit, counted in **characters** (stat 4,096; status 16,384; mountinfo 65,536; ns link 64) | Bounded work |
| Input file ≤ 256 KiB (bytes), strict UTF-8, regular file, no symlink as the final path component. Duplicate keys, `NaN`/`Infinity` and any floating-point number are rejected | See `safeio.py` |

### Probe contents (violations make the probe malformed; the effect on properties follows the precedence rules)

Contents are untrusted kernel-format text. The supported **format profile** is a documented, bounded subset of the output of the Linux formatters in `fs/proc/array.c`, `fs/proc_namespace.c` and `fs/nsfs.c`, plus filesystems' own `show_devname` callbacks for the mount source. Text outside the profile is rejected rather than guessed at: the probe is malformed; the report outcome (status, reason and evidence finding) follows the [precedence](#property-status-and-precedence) and [findings](#findings) rules. That is the safe direction, because a rejected probe never yields an observation.

Fields that the monitored process can influence are **opaque within the field grammars below**. They are bounded and structurally checked, and characters the kernel prints raw in them do not invalidate kernel-generated fields. A field that breaks its grammar (for example a raw tab or NUL), or a probe over a parser count limit (for example more than 512 mount records), still makes the record malformed. A probe over its character limit is not a parser matter: the whole envelope is rejected (exit 4). See [Parser limits](#parser-limits):
- the `status` `Name`;
- the `stat` `comm`;
- mount points, roots and sources;
- filesystem-specific superblock options.

- **status**
  - Lines are split on `\n` only. Every line needs a key matching `[A-Za-z_][A-Za-z0-9_]{0,63}` and a colon. A duplicate key makes the record malformed.
  - Required: `Pid`, `Tgid`, `PPid`, `Uid`, `Gid` (four ids each).
  - Optional:
    - `State`: an exact letter/description pair printed by the kernel, such as `S (sleeping)` or `Z (zombie)`; any other pair is malformed;
    - `CapInh`/`CapPrm`/`CapEff`/`CapBnd`/`CapAmb` (exactly 16 lowercase hex digits);
    - `NoNewPrivs` (0/1);
    - `Seccomp` (0/1/2).
  - Only these consumed fields are value-validated. Every other value (for example `Name`, which Linux may print with raw control characters) is opaque. An absent optional field means *unavailable*, never a default.
  - If `State` is absent, the identity can still be corroborated; liveness then rests on the stat samples. `CapInh` is consumed only by the ambient-capability check and has no property of its own.
- **stat**
  - Linux ≥ 3.5 layout: exactly 52 fields.
  - `comm` is everything between the first `(` and the **last** `)`, at most 63 UTF-8 bytes. Rendered kernel-thread and workqueue names exceed the 15-byte task name.
  - PID ≥ 1. The state is a known letter. The remaining fields are decimal integers.
- **ns_\***: `kind:[inode]`. The kind must match the probe, and the inode is an unsigned 32-bit integer greater than 0 (the kernel prints `%u`).
- **mountinfo**: one line per mount, `id parent major:minor root mount-point mount-options [tags…] - fstype source superblock-options`.
  - Root and mount point use the path escapes `\040 \011 \012 \134`; `#` and other control characters appear raw.
  - The fstype uses the mangle escapes, which add `\043`, so a raw `#` is invalid there.
  - The source is printed by mangle or by the filesystem's own formatter (btrfs, for example, leaves `#` raw). It is an opaque field and only structurally validated: any token, **including an empty one** (Linux prints an empty device name as nothing), without raw space, tab, newline or NUL, whose backslashes start octal escapes. It is never retained.
  - The root must be absolute, except for nsfs. Its root must be the pseudo path `<namespace>:[<32-bit inode>]`, or exactly `/`, which kernels printed before the nsfs `show_path` formatter (the Linux 4.1 era). The mount point must be absolute.
  - Per-mount options are kernel flags; exactly one of `ro`/`rw`.
  - Known propagation tags (`shared:N`, `master:N`, `propagate_from:N`, `unbindable`) must have exactly that form, with group ids from 1 to `INT_MAX` (2147483647), and appear at most once. `propagate_from` requires a `master` with a different group, and `unbindable` excludes `shared` and `master`. Well-formed unknown tags are ignored.
  - Superblock options must start with `ro` or `rw`, and contain exactly one of them.
  - Duplicate mount ids and parent cycles make the record malformed. A self-parent and a parent outside the visible table are allowed.
  - An fstype that parses (mangle grammar, at most 64 characters after unescaping) but falls outside the reportable set `[A-Za-z0-9][A-Za-z0-9._+-]{0,31}` is accepted and reported as `(unreportable)`. A raw `#`, or a type longer than 64 characters after unescaping, makes the record malformed.

### Parser limits

Two kinds of limit apply, with different consequences:
- **Envelope limits:** the whole file is rejected with exit 4 and a JSON error, and no property report is produced.
- **Parser limits:** the probe is malformed; the report outcome (status, reason and evidence finding) follows the [precedence](#property-status-and-precedence) and [findings](#findings) rules. An earlier rule can decide first. For example, an unavailable companion probe gives UNAVAILABLE, and a malformed stat sample breaks the identity, which is reported as `PROC-EVIDENCE-001`. Either way, the gap can suppress a finding complete evidence would have produced.

| Probe | Envelope limit (exit 4) | Parser limits (probe malformed; outcome per precedence) |
|---|---|---|
| Input file | 256 KiB (bytes) | — |
| `stat` | 4,096 characters | exactly 52 fields; name ≤ 63 UTF-8 bytes |
| `status` | 16,384 characters | at most 256 lines |
| `mountinfo` | 65,536 characters | at most **512 records**; each fstype ≤ 64 characters after unescaping |
| namespace link | 64 characters | inode 1..2³²−1 |

## Report: `agent-assurance/process-assessment/v2`

The report is JSON with sorted keys. A successful report is byte-for-byte deterministic for the same valid input and a fixed output configuration (see [CLI contract](#cli-contract)).

| Field | Meaning |
|---|---|
| `schema` | `agent-assurance/process-assessment/v2` |
| `subject` | `pid`: the subject PID from the envelope |
| `decision` | `REVIEW` or `BLOCK`. **Never PASS.** A `BLOCK` finding always rests on an OBSERVED property |
| `verified_runtime` | Always `false` |
| `evidence_complete` | `true` if every property except write confinement (never assessable) is OBSERVED. Complete evidence is still never a pass |
| `evidence_summary` | Counts of `observed` / `unavailable` / `inconclusive` properties |
| `properties[]` | `id`, `status`, `provenance[]`, `value` (OBSERVED only) and `reason` (non-OBSERVED only) |
| `findings[]` | `rule`, `severity` (`BLOCK`/`REVIEW`), `property`, `message`. Messages are fixed text plus, where noted below, capability names or a reason code from the fixed vocabulary |
| `snapshot` | `schema`, `id` (the input's `snapshot_id`, echoed; restricted charset), `sha256` of the canonical input JSON (`json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`, encoded as ASCII), and `synthetic: true` |
| `tool` | Name and version |
| `limitations[]` | Fixed caveats shipped with every report |

### Property status and precedence

| Status | Meaning |
|---|---|
| `OBSERVED` | A value read from evidence attributed to the subject and consistent with kernel invariants. **Not an endorsement** |
| `UNAVAILABLE` | Evidence not obtained. `reason` is the collector's code, or `field_absent` |
| `INCONCLUSIVE` | Evidence exists but cannot support a conclusion. Reasons: `subject_identity_not_established`, `identity_not_corroborated`, `identity_contradiction`, `pid_reuse_suspected`, `subject_not_alive`, `subject_not_thread_group_leader`, `malformed_evidence`, `contradictory_evidence`, `ambiguous_evidence`, `root_mount_not_visible`, `not_assessable_in_v1a` |

**Precedence.** For each property that depends on probes (every property except the two `subject.*` identity properties and write confinement), the first matching rule decides:

1. one of its **own** probes is unavailable: UNAVAILABLE, with the collector's reason. The own probes are `status` for credentials, capabilities and hardening; the subject and then the inspector link for a namespace; and `mountinfo` for the filesystem properties;
2. the corroborated identity (`subject.identity_stable`) is not OBSERVED: INCONCLUSIVE `subject_identity_not_established`. The attribution probes (the two stat samples and `status`) act only through this rule;
3. any of its probes is malformed: INCONCLUSIVE `malformed_evidence`;
4. its evidence violates a kernel invariant: INCONCLUSIVE `contradictory_evidence`. For the root mount, more than one root record gives `ambiguous_evidence` and none gives `root_mount_not_visible`;
5. the specific kernel field is absent: UNAVAILABLE `field_absent`;
6. otherwise: OBSERVED.

A malformed `status` probe also prevents corroboration, so properties that depend on it show rule 2, not rule 3. The identity properties follow their own definitions below. Write confinement is always INCONCLUSIVE `not_assessable_in_v1a`.

### Property ids

- **`subject.stat_bracket`:** the two stat samples agree on PID and start time and show a live task. A changed start time signals suspected PID reuse between the samples. Matching start times cannot rule out every reuse, and the bracket does not prove that the probes read in between came from the same task.
- **`subject.identity_stable`:** the bracket holds, **and** `status` corroborates it: same PID, `Tgid == Pid`, a parent seen by one stat sample, not dead. Every status-, namespace- and mount-derived property needs this to be OBSERVED before it can be OBSERVED. A probe that is unavailable is still reported as UNAVAILABLE without it (precedence), and the bracket is independent.
- `identity.credentials`
- `capabilities.{effective,permitted,bounding,ambient}`
- `hardening.{no_new_privs,seccomp}`
- `namespaces.{user,mnt,pid,net}`
- `filesystem.{root_mount,rw_mounts,write_confinement}`

`rw_mounts` counts mount **records** with writable flags. A record does not show that a path is reachable or writable.

### Provenance

Each property lists the probes it used. Each entry has:
- `probe`;
- `role`: one of:
  - `subject`: evidence about the process;
  - `inspector`: reference evidence about the collector;
  - `attribution`: the stat samples and `status` that tie the evidence to the subject;
  - `conflicting_subject` / `conflicting_inspector`: the other probe in a cross-kind namespace inode collision;
- a fixed `source` label (`proc.status`, …), deliberately not a filesystem path;
- `sha256` of the JSON-string encoding (`json.dumps(text, ensure_ascii=True)`) of the evidence text. It is `null` if the probe is unavailable, in which case `unavailable_reason` is set;
- `fields` (optional): for subject entries, the kernel field that the property describes (for example `CapEff`). Consistency checks may consult other fields as well (for example `CapPrm`), without listing them.

Hashes record *which* evidence was used. They are **not** redaction: low-entropy values such as capability masks are guessable.

### Findings

| Rule | Severity | Trigger |
|---|---|---|
| `PROC-IDENTITY-001` | BLOCK | Any of the real, effective, saved or filesystem uid is 0, as seen by the reader |
| `PROC-IDENTITY-002` | REVIEW | Any gid slot is 0 |
| `PROC-CAP-001` | BLOCK | A high-risk capability in the effective or permitted set (names listed in the message) |
| `PROC-CAP-002` | REVIEW | Any other non-empty effective set, including unknown bits |
| `PROC-CAP-003` | REVIEW | A non-empty ambient set |
| `PROC-CAP-004` | REVIEW | The bounding set permits a high-risk capability |
| `PROC-HARDENING-001` / `-002` | REVIEW | `no_new_privs` unset / seccomp disabled |
| `PROC-NS-001` | REVIEW | The subject shares a namespace with the inspector |
| `PROC-FS-001` | BLOCK | The root mount record is neither mount-level nor superblock read-only |
| `PROC-FS-002` | REVIEW | Mount records with writable flags, other than the root, are listed |
| `PROC-EVIDENCE-001` | REVIEW | `subject.identity_stable` is not OBSERVED, for any reason (including a malformed or unavailable stat sample). It stands for every property that is INCONCLUSIVE only because of that (`subject_identity_not_established`). `subject.stat_bracket` may still be OBSERVED, with its own value |
| `PROC-EVIDENCE-002` | REVIEW | Any other property that is not OBSERVED, i.e. every property that is not OBSERVED, except the two identity properties (`subject.*`, covered by `PROC-EVIDENCE-001`), write confinement (never assessable), and properties that are INCONCLUSIVE only because the identity is missing. This includes properties whose probe was unavailable, because unavailability takes precedence over missing identity. The message names the status and the reason code |

## CLI contract

```sh
python3 -m agent_assurance assess-snapshot examples/snapshots/baseline.json
```

### Output modes

- **Standalone:** `python -m agent_assurance`, or the `agent-assurance` command, calls `run()`. The CLI writes UTF-8 bytes with LF line endings straight to descriptors 1 and 2, independent of `PYTHONIOENCODING` and of Python's stream buffering.
- **Embedded:** another Python program calls `main(argv)`. The CLI writes through the current `sys.stdout` and `sys.stderr` objects, honouring their encoding and newline handling. "Written completely" includes a successful `flush()` of the host stream. `main()` **returns** its code for every CLI outcome, including help and usage errors. A `SystemExit` raised by a host program's stream propagates unchanged; it is never mistaken for a CLI outcome. A host stream whose `write()` or `flush()` raises `OSError` or `ValueError` is an output failure under the return-code rules below (4 for a report or help text; a usage error still returns 64). Other exceptions raised by a host stream are outside this contract: depending on where they occur, they may propagate or be converted by argparse (for example, an `argparse.ArgumentError` raised during help becomes 64).

### Return codes chosen by the CLI

| Code | Meaning |
|---|---|
| 2 | Decision REVIEW; the report was written completely |
| 3 | Decision BLOCK; the report was written completely |
| 4 | The input could not be assessed: the file, its JSON or the whole envelope was rejected (for example a probe over its character limit), or an internal error occurred. When stdout is writable, it carries an error object `{"schema":…,"decision":"BLOCK","verified_runtime":false,"error":"<exception class name>"}`. For `assess-snapshot` errors raised by the tool's own checks, it adds a fixed-text `detail`. Those checks are: not a regular file or too large, duplicate keys, non-finite or floating-point numbers, and envelope rules. Other errors carry no `detail`: OS errors such as a missing file, malformed JSON syntax, `assess` policy errors and internal errors. The input is never echoed. Code 4 is also returned when stdout did not take the whole report or help text (closed pipe, would block, short write); that output may then be missing or truncated |
| 64 | Usage error. The CLI writes a fixed message to stderr on a best-effort basis and returns 64 whether or not that write succeeded. Stdout is empty |
| 0 | Help was written completely |

There is deliberately no PASS code. For an assessment, treat anything other than 2 or 3 as a failure. For `--help`, 0 is success.

### Process exit status versus the CLI's code

In standalone mode the process exits with the CLI's code, with one exception. Text that *other* startup code had already written to Python's `sys.stdout` or `sys.stderr` before `run()` stays in Python's buffers. On a broken pipe, CPython may fail to flush that text at shutdown and exit with 120 instead. That text may also appear after the report. In embedded mode the host owns its streams and its own exit status.

### Determinism

A successful report is byte-for-byte deterministic for the same valid input and the same output configuration. In standalone mode the bytes are fixed. In embedded mode they depend on the host stream's encoding and newline handling.
