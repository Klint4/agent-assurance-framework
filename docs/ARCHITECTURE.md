# Architecture

This describes version 0.3.0. The design was revised after an independent model review ([REVIEW_HISTORY.md](REVIEW_HISTORY.md)); it has not had a human security review.

## Principles

1. **Evidence, not assertions** (snapshot assessment). Conclusions are derived from retained, hashed evidence text, never from caller-supplied booleans. The V0 `assess` command evaluates declarations by design and says so in its report.
2. **Parsers are the trust boundary.** Everything inside a probe is attacker-influenced: a process controls its own name, and mount paths can be crafted. Parsers are pure and bounded, and raise only `ParseError`. They are strict about kernel-generated fields and treat process-influenced fields as **opaque within their field grammars**, so characters the kernel prints raw cannot make the process's own adverse evidence unparseable. A field that breaks its grammar, or a probe over a parser limit, is still rejected. The property then fails closed with the outcome selected by precedence, which can name an earlier cause instead of the rejection ([SNAPSHOT_SCHEMA.md](SNAPSHOT_SCHEMA.md)).
3. **Fail closed, three ways.** Structurally invalid input is rejected (exit 4). Bad evidence never yields an observation, and missing evidence never yields a value. The status, reason and finding each property reports follow the precedence rules in [SNAPSHOT_SCHEMA.md](SNAPSHOT_SCHEMA.md#property-status-and-precedence). None of these can raise confidence.
4. **No PASS.** Output is REVIEW or BLOCK. `OBSERVED` describes a reading, not a verdict.
5. **Capability-minimal code.** Only `safeio.py` and `cli.py` touch the filesystem; every other module is pure computation. AST regression tests check this. They are not a sandbox.
6. **Collection is separate from analysis.** A future collector (see [ROADMAP.md](ROADMAP.md), not implemented) would produce the same envelope. The analysis layer never learns where the text came from.

## Data flow

```
 file (operator-chosen, ≤256 KiB)
   │  safeio.read_regular_file   O_NOFOLLOW|O_NONBLOCK, fstat on the fd, bounded read
   ▼
 bytes ──utf-8 strict──▶ str ──safeio.loads_strict──▶ JSON value     (dup keys, NaN, floats, depth → reject)
   │
   ▼  snapshot.parse_snapshot          envelope trust boundary: exact keys, types, size limits
 Snapshot(subject pid, 8 probes, 4 inspector probes, sha256)          (violation → SnapshotError → exit 4)
   │
   ▼  process_assessment._Assessor      per-probe trust boundary
   │     procparse.parse_{status,stat,ns_link,mountinfo}              (violation → that probe malformed)
   │     stat bracket (two stat samples) → corroborated identity (status)
   │     kernel-invariant checks (capability subsets, ns inode kinds, mount parents)
   │     gate every property, then evidence findings (precedence and rules: SNAPSHOT_SCHEMA.md)
   ▼
 report v2 (sorted keys, no clock/env/host data) ──▶ stdout, exit 2 (REVIEW) / 3 (BLOCK)
                                                     usage → 64, unassessable or stdout failure → 4
```

## Modules

| Module | Role | I/O |
|---|---|---|
| `safeio.py` | bounded regular-file read, strict JSON | filesystem (read) |
| `procparse.py` | `/proc` text grammars | none |
| `capabilities.py` | capability names, high-risk subset | none |
| `snapshot.py` | envelope schema, digest | none |
| `process_assessment.py` | identity, properties, findings, report | none |
| `cli.py` | `assess` (V0), `assess-snapshot`, exit-code contract | stdout, stderr |
| `policy.py` | V0 static declarations (unchanged) | none |

## Subject identity and PID reuse

A PID names a process only for its lifetime. Attribution has two layers, both reported as properties:

1. **`subject.stat_bracket`:** `stat` is read before and after the other probes. Both samples must parse, carry the subject PID, show a live state, and have the same start time (field 22). A changed start time signals suspected PID reuse *between the two samples*. Matching start times cannot rule out every reuse.
2. **`subject.identity_stable`:** the bracket holds **and** `status` corroborates it:
   - `Pid` equals the subject;
   - `Tgid == Pid` (a thread-group leader);
   - `PPid` matches one of the stat samples (reparenting between reads is legal);
   - the `State` line, if present, is not dead.

If the corroborated identity is not OBSERVED, **no probe-derived value is attributed to the subject**. The only value that can still appear is the stat bracket's own (PID and start time), when the bracket itself holds. An adverse reading may belong to a different process that inherited the PID, and attributing it would be as wrong as ignoring it. The finding `PROC-EVIDENCE-001` says so explicitly.

The bracket cannot show that the reads in between came from the same task. Start time is boot-relative, and boot identity is not recorded. Both are documented limitations.

## Contradiction checks

- Duplicate JSON keys reject the whole file. Duplicate status keys, duplicate mount ids, ro+rw flags and kind/inode mismatches make the probe malformed.
- One namespace inode number appearing under two namespace kinds. Inodes come from one kernel allocator, so namespaces that exist at the same time never share one. Numbers are reused after a namespace is freed, so a collision in non-atomic evidence is grounds for INCONCLUSIVE, not proof of tampering.
- Capability sets that violate effective ⊆ permitted, ambient ⊆ permitted or ambient ⊆ inheritable (capabilities(7)). Each comparison runs whenever both of its sets are present, and implicates only the sets it compares; inheritable is not a reported property. The implicated sets become `INCONCLUSIVE (contradictory_evidence)`, while unrelated observations from the same `status` stay OBSERVED.
- Namespace collisions cite the colliding probe in provenance (`conflicting_subject` / `conflicting_inspector`).
- A cycle in mount parent ids (malformed).
- More than one mount record at `/`: `ambiguous_evidence` rather than a guess.

## Determinism

Pure functions; `sort_keys` output; sorted properties and findings; no timestamps, randomness, locale, environment, cwd or hash-seed dependence. Tests assert byte-identical reports across `PYTHONHASHSEED` values and a changed environment/cwd. Byte-level output also depends on the output configuration ([CLI contract](SNAPSHOT_SCHEMA.md#cli-contract)).

## Extension points (proposals, not implemented)

- **Collector:** a separate component producing the same envelope from live `/proc` with a strict field allowlist, under a new schema version so that live data can never be mistaken for fixtures. See [ROADMAP.md](ROADMAP.md).
- **Probes:** add a probe name to `snapshot.PROBES`, a parser to `procparse`, and a property to the assessor. The schema version bumps on any change.
- **Subject selection / adapters:** see [AGENT_NEUTRALITY.md](AGENT_NEUTRALITY.md).
