# Agent Assurance

A local-first, fail-closed security assessor for autonomous AI agents. It has two commands:

1. `assess` evaluates a **declared** agent security policy (JSON) and reports rule findings with recommendations.
2. `assess-snapshot` evaluates a **synthetic Linux process snapshot**: raw text shaped like selected `/proc/<pid>` data. It reports each security property as **OBSERVED**, **UNAVAILABLE** or **INCONCLUSIVE**, with hashed evidence provenance.

**There is no PASS.** The decision is only ever `REVIEW` or `BLOCK`, and the assessment report is JSON.

Missing, malformed, contradictory or unattributable evidence is never treated as a pass. Such evidence can remove a finding that complete evidence would have produced (even a BLOCK), so evidence gaps are reported as findings of their own.

> **Status: research prototype, version 0.3.0.**
> - Not a sandbox, runtime monitor, penetration test or compliance certification.
> - Snapshot input is synthetic and unauthenticated: a report describes the file it was given, not a live system.
> - The package has no built-in collector: no code that reads `/proc`, inspects a process, looks up credentials or uses the network. The CLI reads whatever file path the operator gives it.
> - It has had an independent AI-model review ([review history](docs/REVIEW_HISTORY.md)). It has **not** had an independent human security audit.

**The precise rules are in one place: [docs/SNAPSHOT_SCHEMA.md](docs/SNAPSHOT_SCHEMA.md).** It covers exit codes, output modes, evidence precedence, evidence findings and parser limits. Where this README summarises them, the schema document is authoritative.

## Quick start

Requires CPython 3.11 or newer on a POSIX system that provides `O_NOFOLLOW` and `O_NONBLOCK`. Development and testing are on Linux. There are no third-party runtime dependencies; building a wheel needs `setuptools>=69`.

```sh
python3 -m agent_assurance assess examples/unsafe.json                          # exit 3 (BLOCK)
python3 -m agent_assurance assess-snapshot examples/snapshots/baseline.json     # exit 2 (REVIEW)
python3 -m agent_assurance assess-snapshot examples/snapshots/privileged.json   # exit 3 (BLOCK)
python3 -m agent_assurance assess-snapshot examples/snapshots/pid-reuse.json    # exit 2, nothing attributed
python3 -m unittest discover -s tests                                           # test suite
python3 -B tools/mutation_check.py                                              # mutation check (minutes)
```

`pip install .` also installs an `agent-assurance` command.

**Exit codes in brief:**

| Code | Meaning |
|---|---|
| 2 | REVIEW |
| 3 | BLOCK |
| 4 | Input not assessable, or the report or help text could not be written |
| 64 | Usage error |
| 0 | Help |

For an assessment, treat anything other than 2 or 3 as a failure; for `--help`, 0 is success. The full contract is in the [schema](docs/SNAPSHOT_SCHEMA.md#cli-contract). It covers what "written completely" means, embedded use, and how the process exit status can differ from the CLI's.

## What the snapshot assessment does

A snapshot carries raw text for 8 subject probes and 4 inspector probes, each either collected or explicitly unavailable. The tool works through four steps:

1. **Parse.** Each probe is parsed against a documented, bounded subset of the Linux formats. Fields the monitored process can influence, such as its name and mount paths, are opaque within their field grammar. A process therefore cannot make its own adverse evidence unparseable just by using characters the kernel prints raw. Records outside the grammar or its limits are rejected. The affected property then reports the outcome selected by the [precedence rules](docs/SNAPSHOT_SCHEMA.md#property-status-and-precedence); an earlier cause, such as an unavailable companion probe, can be reported instead of the rejection.
2. **Attribute.** Values are attributed to the subject in two steps, and both are reported:
   - a **stat bracket**: two `stat` samples agree on PID and start time;
   - **corroboration** from `status`.

   A changed start time signals suspected PID reuse. Matching start times cannot rule out every reuse.
3. **Check consistency.** Kernel invariants are checked: capability subset relations, and one namespace inode never under two kinds at once. Evidence that breaks one is never reported as an observation. Each affected property reports the outcome selected by the precedence rules, so one can be INCONCLUSIVE (`contradictory_evidence`) while another is UNAVAILABLE.
4. **Report.** The report has 16 properties and findings with stable rule ids, such as `PROC-IDENTITY-001` (a uid slot of 0) or `PROC-CAP-001` (a high-risk capability in the effective or permitted set). Write confinement is always INCONCLUSIVE, because mount flags cannot show whether a path is writable.

Reports never contain process names, mount paths or mount sources. They do contain hashes, numeric values and a few input-derived fields, listed in [SECURITY.md](SECURITY.md).

## Design principles

- **Evidence, not assertions** (snapshot assessment): conclusions come from retained, hashed evidence text, not from caller-supplied booleans.
- **Fail closed at each boundary.** An invalid file or envelope is rejected with exit 4. A bad probe affects only the properties that depend on it.
- **Capability-minimal code.** Only `safeio.py` and `cli.py` touch files or descriptors: to read the chosen input file and to write the CLI's output. No module imports networking, subprocess or dynamic-code facilities. Regression tests check selected forms of these rules; they are not a sandbox.
- **Never run assessed agent code.**

## Testing

| Layer | What it checks |
|---|---|
| Unit and adversarial tests (`tests/`) | Each parser's grammar and trust boundary, identity and PID-reuse logic, contradiction handling, the CLI contract, and determinism. Two tests inspect `/proc/self/fd` and are skipped where it does not exist |
| Seeded fuzzing (`tests/test_boundaries.py`) | 1,500 iterations for each parser target, 1,500 whole-snapshot iterations and 1,500 envelope iterations (via `json.loads`), each with its own invariants |
| Review regressions (`tests/test_review_regressions.py`) | Tests grouped by independent-review finding. The review history records how they behave on the code each finding was raised against |
| Mutation check (`tools/mutation_check.py`) | Seeded single-site defects, run in a scratch copy after a passing baseline. A kill requires an executed test to fail. The classification is itself tested (`tests/test_mutation_tool.py`) |

The CI workflow (`.github/workflows/ci.yml`) is configured to run the tests, the mutation check and the example exit codes on CPython 3.11, 3.12, 3.13 and 3.14.

## Limitations

- **Forgeable input.** Nothing authenticates the snapshot or its collector. Do not use a report for an authorisation decision.
- **One Linux format profile.** It has been smoke-tested against one Linux 6.8 host (see the review history). Other kernels and container runtimes are untested.
- **The reader's view.** Ids and capabilities are as seen by the reader, and only the thread-group leader is described.
- **Not assessed:** network egress, LSM/Landlock policy, seccomp filter contents, ACLs, secrets.
- **Author's judgement.** The high-risk capability list and the severities were chosen by the author.

The full list is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Documentation

- [Snapshot schema, report and CLI contract (normative)](docs/SNAPSHOT_SCHEMA.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Roadmap (proposals, not implemented)](docs/ROADMAP.md)
- [Agent-neutrality design note](docs/AGENT_NEUTRALITY.md)
- [Review history](docs/REVIEW_HISTORY.md)
- [Changelog](CHANGELOG.md)
- [Security policy](SECURITY.md)

## How this was built

This project was developed with AI assistance.

- **V0** (`assess`, 2026-10-29) was committed under the owner's account. How it was written is not recorded in the project history.
- **V1a** (`assess-snapshot`, 2026-10-29) was implemented by Claude Sonnet 5.5. According to the owner's development records, it was built from the owner's written specification (scope, security boundaries, quality requirements and acceptance criteria). The owner is Mikael Vesanto.
- **0.3.0** (2026-12-14), the remediation of the independent review findings, was implemented by Claude Opus 5.5 at the owner's direction.
- **Independent review** was done by a different model, OpenAI Codex, which did not write the code it reviewed. It is not a human audit.

The public commit carries `Co-Authored-By` trailers for both Claude models. The specifications and the full development history are kept in the owner's private records.

The commands above reproduce this revision's tests; results show the tested scenarios only.

## License

Copyright 2026 Mikael Vesanto. Licensed under the [Apache License, Version 2.0](LICENSE).
