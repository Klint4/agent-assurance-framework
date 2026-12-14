# Threat model

The first part covers the `assess` command (V0, static declarations). The second covers `assess-snapshot` (synthetic process snapshots). The snapshot model was revised in 0.3.0 after an independent model review; see [REVIEW_HISTORY.md](REVIEW_HISTORY.md). It has not had an independent human security review.

## Assets and trust boundary
Agent identities, system and operator credentials, tool permissions, writable files, network access and approval decisions. The CLI reads the file the operator names on the command line before validating it as JSON. A file larger than the maximum accepted input size (64 KiB for `assess`) is rejected with exit 4; the CLI reads at most one byte beyond that size to detect this. Content that is not valid JSON is also rejected with exit 4. It does not execute an agent, run tools or inspect operating-system settings.

## Threats
Untrusted policy input, overprivileged agent OS identities, writable directory rename/unlink, uncontrolled network egress, shared operator authentication and missing human approval for high-risk operations.

## Controls
Strict versioned JSON schema, size bound, rejection of duplicate keys and of non-integer numbers, boolean type enforcement, deterministic findings with recommendations, and a REVIEW outcome even when every declared setting is safe.

## Known limitations
All information is self-declared and unverified. No prompt-injection detection, sandbox enforcement, network filtering, secret detection, identity verification, cryptographic report signing, concurrency isolation or runtime inspection is implemented.

## Future review gates
Before any enforcement integration: independent threat-model and code review, synthetic negative tests, verified runtime probes and a separate deployment approval. Never treat a clean declaration as a runtime PASS.

---

# Snapshot assessment: synthetic Linux process snapshots

## Scope and non-scope
Input: a JSON file containing *synthetic* text shaped like selected `/proc/<pid>` data, marked with `"synthetic": true`, which is self-declared and unverifiable. The tool parses the text and reports observed, unavailable and inconclusive properties. The package has no built-in collector: no code that reads `/proc`, inspects real processes, runs agents, looks up credentials, uses the network or enforces anything. The CLI reads whatever path the operator passes: any readable regular file up to 256 KiB, read before JSON validation. See [ARCHITECTURE.md](ARCHITECTURE.md) and [SNAPSHOT_SCHEMA.md](SNAPSHOT_SCHEMA.md).

## Assets
1. **Integrity of the verdict** — an assessment must never overstate assurance. This is the primary asset.
2. **The analysis host** — parsing hostile input must not hang, crash uncontrolledly, read other files or execute code.
3. **Confidentiality of snapshot contents** — kernel metadata can still hint at an environment (paths, ids); reports and errors should not echo it.

## Actors and trust levels
| Actor | Trust |
|---|---|
| Operator running the CLI | Trusted to choose the input path (only the final path component is protected against symlinks) |
| Snapshot file | **Untrusted** — including its envelope, every probe text and every `comm`/path inside |
| The monitored agent | **Adversarial**. It controls its own name (`comm` / `Name`), can fork and exit to cause PID reuse, and can choose mount paths and filesystem options if it can mount |
| Snapshot collector | **Unauthenticated** in V1a; a forged snapshot is indistinguishable from a real one |

## Threats and controls

The tests named below are **regression checks** for the listed behaviour. They are not proofs, and they do not sandbox the code.

| # | Threat | Control (tests) |
|---|---|---|
| T1 | Absent evidence read as compliance | Every probe is mandatory and explicit, and UNAVAILABLE never yields a value. Evidence gaps are findings under the exact rules in [SNAPSHOT_SCHEMA.md](SNAPSHOT_SCHEMA.md#findings) (`IncompleteEvidenceTests`, `test_incomplete_evidence_is_reported_as_findings`, fuzz invariant) |
| T2 | Malformed kernel text yields a confident wrong value | A bounded grammar for a documented format profile. Malformed text makes the probe malformed, and it never yields an observation. The report outcome follows the schema's precedence and findings rules. That can suppress a finding, and an earlier rule (for example an unavailable companion probe) can report a different cause instead of the malformed probe (`test_procparse`, `MalformedProbeTests`) |
| T2b | **The process makes its own adverse evidence unparseable** (for example a control character in its name, or an odd mount path) to downgrade a BLOCK | Process-influenced fields are opaque within their field grammars, and only consumed fields are value-validated. Parser count limits (for example 512 mount records) still apply: exceeding one makes the probe malformed, and the outcome follows the schema's precedence and findings rules. Exceeding a probe's character limit rejects the whole file (exit 4, no property report) (`AaR1RenamedProcessCannotHideRoot`, `test_other_control_characters_are_printed_raw_by_the_kernel`) |
| T3 | Hostile `comm` shifts `stat` fields to fake a start time | Split at the first `(` and the **last** `)`, an exact 52-field layout, a numeric tail (`test_hostile_comm_*`, `test_exact_field_count_*`) |
| T4 | PID reuse attributes another process's attributes to the subject | Start-time bracketing, plus status corroboration (PID, thread-group leader, parent, and a live `State` when that line is present). If either fails, nothing is attributed (`PidReuseTests`, `AaR3AttributionAndEvidenceGaps`) |
| T5 | Contradictory evidence picks a convenient side | No side is picked. Duplicate JSON keys reject the whole file (exit 4). Every other case below never yields an observation; the affected property reports the outcome selected by the schema's [precedence rules](SNAPSHOT_SCHEMA.md#property-status-and-precedence). The reason shown applies when those rules reach the evidence; otherwise an earlier cause, such as an unavailable probe or an unestablished subject identity, is reported instead:<br>• duplicate status keys, duplicate mount ids, parent cycles and ro+rw make the probe malformed;<br>• one inode under two namespace kinds, and capability sets violating kernel invariants, give `contradictory_evidence`;<br>• more than one `/` mount gives `ambiguous_evidence`.<br>(`ContradictionTests`, `AaR2ImpossibleCapabilitySets`, `test_parent_cycles`) |
| T6 | Parser differential via Unicode (`splitlines`, Unicode digits, `$` before newline, `1_0`) | Explicit `split("\n")`, ASCII-only digit regexes, `fullmatch` (`test_unicode_*`, mutation check) |
| T7 | Resource exhaustion (huge file, deep JSON, huge numbers, regex backtracking, FIFO or device) | 256 KiB file cap and per-probe character caps (exceeding either rejects the whole file, exit 4); line, field and record caps in the parsers (exceeding one makes that probe malformed; the outcome follows the schema's precedence and findings rules); `O_NONBLOCK` + `fstat` (avoids blocking on a FIFO open, but is not a general no-hang proof for special files); recursion caught; floats rejected. Regexes are designed to be linear and are timed on selected worst cases (`HostileInputTests`, `WorstCaseTimingTests`). Not formally analysed |
| T8 | Input echoed in errors or reports (secrets, paths) | Static error messages. Reports contain fixed vocabulary, a validated `snapshot_id`, numeric values, capability names from a fixed table, hashes, and `fstype` strings from a restricted charset (otherwise `(unreportable)`). Names, mount paths and sources are never retained. Usage errors print a fixed message (canary tests) |
| T9 | Live data mistaken for fixtures, or the reverse | `synthetic` must be the literal `true`. No `/proc` path exists in package code (AST test). The CLI will still read any file path the operator gives it. Two tests inspect their own `/proc/self/fd` |
| T10 | File, network or process side effects during analysis | AST allowlist of imports and calls, and a runtime patch test that fails on selected `open`, `os`, `socket` and `subprocess` calls during assessment. In standalone mode the CLI writes only to descriptors 1 and 2; embedded `main()` writes only through the host's `sys.stdout` and `sys.stderr` objects, which need not have descriptors |
| T11 | Non-determinism hides tampering or breaks diffing | Sorted output; no clock, environment, locale or hash-seed dependence. A successful report is byte-identical for the same input and output configuration ([CLI contract](SNAPSHOT_SCHEMA.md#cli-contract)) |
| T12 | Report misread as approval | No PASS status or exit code. Usage and output failures have their own exit codes. `OBSERVED` is documented as non-endorsement. Fixed limitations ship in every report |

## Residual risks (not mitigated in V1a)
- **R1 Forgery.** The snapshot has no signature or authenticated collector. Anyone can submit a flattering snapshot. Provenance hashes bind a report to its input, not to reality.
- **R2 Attribution window.** Real collection is not atomic. A changed start time between the two stat samples signals suspected PID reuse (matching start times cannot rule out every reuse), but nothing proves that the status, namespace and mount reads came from the same task in between.
- **R3 Boot identity.** Start time is boot-relative; snapshots from different boots could collide. Boot id is not recorded.
- **R4 User namespaces.** Ids and capabilities are judged without `uid_map`/`gid_map`; a reader-visible uid slot of 0, or a high-risk capability such as CAP_SYS_ADMIN in the effective or permitted set, inside an unprivileged user namespace is reported as BLOCK (conservative). A high-risk capability only in the bounding set is REVIEW (`PROC-CAP-004`). Understatement is also possible: through reader-relative id mappings, because only the thread-group leader is described (other threads may differ), through gaps in the heuristic capability list, or because a record was rejected (the property then fails closed, with the outcome and finding given by the schema's precedence and findings rules).
- **R5 Mount semantics.** Propagation, chroot/pivot_root views, overmounts hidden from the process's root, bind mounts of the same superblock elsewhere and ACLs are not modelled. Write confinement is therefore *always* INCONCLUSIVE.
- **R6 Policy judgement.** The high-risk capability list and BLOCK/REVIEW severities are author choices, unreviewed.
- **R7 Kernel variation.** Grammars follow the documented profile (Linux ≥ 3.5 `stat` layout; mainline `status`, `mountinfo` and `nsfs` formatters). The maintainer smoke-tested them on one Linux 6.8 host (see REVIEW_HISTORY). Other kernels and container runtimes may produce false INCONCLUSIVE results, which are visible as findings.
- **R8 Path handling.** `O_NOFOLLOW` covers only the final component. Symlinked ancestor directories, modification of the file during the read, and side effects of opening a device are outside the guarantee. The operator chooses the path.
- **R9 Hash is not redaction.** Low-entropy evidence (e.g. capability masks) can be recovered from its hash by guessing.
- **R10 Test evidence.** The fuzzers and the mutant list were written by the implementers. An independent model review found defects they had missed (see REVIEW_HISTORY). Coverage of unknown unknowns is not demonstrated.

## Out of scope for V1a
Live `/proc` reads, agent execution, network egress analysis, seccomp filter contents, LSM/Landlock policy, file ACLs, secrets detection, process trees, non-Linux platforms, report signing.

## Gate before live collection

See [ROADMAP.md](ROADMAP.md). Before any code that reads live `/proc` is added, two things are required:
- an independent **human** review of this model and of `procparse.py` and `process_assessment.py`;
- a written decision on collector trust (R1).
