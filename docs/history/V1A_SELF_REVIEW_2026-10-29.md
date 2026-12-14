# V1a critical self-review

> **Historical record (2026-10-29), kept for provenance.** It describes the code as it was then, and its test counts and open items refer to that version. The current review status is in [../REVIEW_HISTORY.md](../REVIEW_HISTORY.md). Internal branch and pull-request references have been generalised.

**Status: REVIEW_PENDING.** Written by the implementation author. This is **not** an independent review, audit or human security approval, and must not be cited as one. It records what the author checked, what they changed because of it, and what remains open.

Development branch for V1a, built on the V0 hardening changes. Reproduce:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
python3 -B tools/mutation_check.py        # optional, minutes
```

## What was reviewed and how

| Method | Result |
|---|---|
| Re-read of every parser grammar against the Linux formats the author knows (`status`, `stat`, `mountinfo`, `ns/*` links) | Three logic faults and several weak tests found and fixed (below) |
| Adversarial unit tests per trust boundary (envelope, each parser, identity/contradiction logic, CLI input handling) | Test counts for that date are in the commit history |
| Seeded mutation fuzzing of every parser and of whole-snapshot assessment (1500 iterations each) with invariants: only `ParseError` escapes, never PASS, `BLOCK` only from OBSERVED properties, no value without provenance | No violations |
| AST tests: import allowlists, no dynamic code, no `/proc` literals, `os` use confined to `safeio.py` | Pass |
| Runtime side-effect test (patched `open`, `os.*`, `socket`, `subprocess`) | Pass |
| Mutation check: 31 single-line defects injected into a scratch copy | All caught after two test additions (below). *Annotation 2026-12-14:* the harness of that date counted any non-zero exit as a kill, and one of the 31 mutants did not compile, so the figure overstated the evidence (finding AA-R8) |

Limits of this evidence: the fuzzer and mutant list were chosen by the same author who wrote the code; Python 3.12.3 on one Linux host is the only configuration run (the README's "3.11+" is untested here); no real `/proc` data was used, by design.

## Issues found during self-review and their disposition

| ID | Issue | Disposition |
|---|---|---|
| SR-01 | Read-only logic used the per-mount flag only: a `rw` mount over a read-only superblock would raise a false BLOCK, while an unknown superblock state must not be treated as read-only | **Fixed**: `effectively_readonly = mount ro OR superblock ro (known)`; both flags still reported; tests for all four combinations |
| SR-02 | Zombie/dead subjects were accepted as live identities | **Fixed**: `subject_not_alive` |
| SR-03 | An unexpected internal exception would exit 1 with a traceback and no JSON | **Fixed**: last-resort handler in `assess-snapshot` emits fail-closed JSON with the exception type name only |
| SR-04 | Two of the author's own first-draft tests were weak (a substring "PASS" check that tripped on prose; a hostile-`comm` test that did not test what it claimed) and one mutant (unknown superblock treated as read-only) survived | **Fixed**: structural pass-token check; rewritten test; added test; mutation tool now reports zero survivors |
| SR-05 | argparse usage errors exit **2**, the same code as REVIEW | **Open, documented** (inherited from V0 design). Fail-safe direction, stdout is empty; consumers must read the JSON. Candidate fix for V1b: distinct usage exit code behind a version bump |
| SR-06 | Report echoes `fstype` strings from input | **Open, documented** (restricted charset/length); mount paths, sources and `comm` are never retained |
| SR-07 | Regex worst-case behaviour only tested on a handful of shapes | **Partially addressed**: linear patterns, size caps, timing test with a loose 2 s bound; no formal analysis |

## Remaining security risks and limitations

1. **Forgeable input (R1).** Nothing authenticates the snapshot or collector. A report is a statement about the file, not about a system. Highest-impact limitation; do not use for any authorisation decision.
2. **Not a live observation.** There is no `/proc` reader. Whether the grammars match what real kernels emit across versions, container runtimes and `hidepid` configurations is unverified (false INCONCLUSIVE is the expected failure direction, but this is untested).
3. **Identity binding is weak by design.** Start-time bracketing detects PID reuse between two stat reads but cannot show that the status/ns/mount reads happened between them, and start time is boot-relative with no boot id.
4. **User namespaces (R4).** uid 0 and capabilities are judged without id maps; expect conservative false BLOCKs for rootless/containerised processes. Namespace "differs from inspector" is not isolation.
5. **Write confinement is never assessed.** ACLs, capabilities, other bind mounts of the same superblock, propagation and chroot views are out of scope; the property is always INCONCLUSIVE and `evidence_complete` is always false.
6. **Policy choices are unreviewed.** The high-risk capability list, severities and rule thresholds are the author's judgement.
7. **No network, LSM/Landlock, seccomp-filter-content or secrets analysis.** These are central to real agent sandboxes and are not covered.
8. **Path handling.** `O_NOFOLLOW` protects only the final path component (V0-06).
9. **Hashes are provenance, not redaction (R9).**
10. **Vendor claims unverified.** [AGENT_NEUTRALITY.md](../AGENT_NEUTRALITY.md) makes general statements about third-party tools from the author's background knowledge only.

## Recommended V1b development gate

V1b (opt-in live read-only `inspect --pid`) should not start until all of the following hold; items 1–2 are blocking.

1. **Independent human review** of `procparse.py`, `process_assessment.py`, `safeio.py` and the V1a threat model (R1–R10), with written findings. This document does not substitute for it.
2. **Written decision on collector trust** (R1/R2): who runs the collector, why its output may be believed, and whether the first live version only *describes* a process the operator already owns. Without this, live data adds risk but no assurance.
3. **Live-read design note** reviewed before code: field allowlist, exactly which paths are opened (`/proc/<pid>/{status,stat,mountinfo}`, `readlink ns/*` only), `openat` relative to a pinned `/proc/<pid>` directory fd to bound PID-reuse races, no `environ`/`cmdline`/`maps`/`fd`, size caps, behaviour under `hidepid`, EACCES/ESRCH mapping onto the existing `reason` vocabulary.
4. **New schema version** for live snapshots (never `synthetic: true`), plus `boot_id` and, for id/capability interpretation, `uid_map`/`gid_map` probes.
5. **Compatibility corpus**: real `/proc` text samples, scrubbed and committed as fixtures, from several kernel versions and container runtimes, run through the V1a parsers *before* any collector exists.
6. **Negative tests for the collector**: no writes, no network, no exec, no ptrace/signal, target-exit and PID-reuse races, permission-denied and missing-process paths, using a harmless test process owned by the test runner only.
7. **Exit-code contract fix** (SR-05) and a decision on process-tree subjects (kept out of V1b unless reviewed separately).
8. Budget stays at 0 EUR; no deployment, no real agents, no production environments until a separate approval.

Until then the project status remains **REVIEW_PENDING**.
