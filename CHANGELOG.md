# Changelog

## 0.3.0 (2026-12-14)

Remediation of the independent review of 0.2.0a1 ([docs/REVIEW_HISTORY.md](docs/REVIEW_HISTORY.md)).

### Changed (breaking)
- The report schema is now `agent-assurance/process-assessment/v2`:
  - new property `subject.stat_bracket`;
  - `subject.identity_stable` now requires `status` corroboration;
  - provenance entries carry a `role` (`subject`, `inspector`, `attribution`, `conflicting_*`);
  - new finding `PROC-EVIDENCE-002` for evidence gaps (identity gaps are summarised by `PROC-EVIDENCE-001`; write confinement is never assessable);
  - `evidence_complete` now ignores the never-assessable write-confinement property.
- `stat` accepts only the 52-field layout of Linux 3.5 and later.
- `mountinfo` superblock options must start with `ro` or `rw`. The root must be absolute, or for nsfs the `<ns>:[<inode>]` pseudo root (or the legacy `/`). Propagation group ids must be between 1 and `INT_MAX`.
- Usage errors: the CLI's code is **64** (was 2). Embedded `main()` returns its code for help and usage too, instead of raising `SystemExit`; a `SystemExit` raised by a host program's stream propagates unchanged (for other host-stream exceptions, see the contract). A report or help text that cannot be written completely gives 4. The exact contract, including the process exit status, is in [docs/SNAPSHOT_SCHEMA.md](docs/SNAPSHOT_SCHEMA.md#cli-contract).
- JSON input with floating-point numbers is rejected.

### Fixed
- A control character in a process name no longer invalidates the status record (AA-R1).
- Impossible capability sets are INCONCLUSIVE, not OBSERVED. The three subset checks run independently and implicate only the sets they compare (AA-R2, N1).
- Filesystem-specific mount source formats (for example btrfs) no longer hide a writable root (N2). Status `State` pairs are checked (N3). Contradiction provenance cites both sides (N4). Mount roots and propagation-tag combinations are validated (N5).
- An empty mount source no longer hides a writable root. Propagation group ids and nsfs roots are validated (R2-1, R2-2).
- Output modes are explicit: standalone (`run()`, UTF-8 straight to descriptors 1 and 2) and embedded (`main()`, through the host's streams). On CPython 3.14, argparse colour probing is disabled. Contract: [docs/SNAPSHOT_SCHEMA.md](docs/SNAPSHOT_SCHEMA.md#cli-contract) (AA-R7, N6, R2-3, R3-3, R4-1, R4-2, R5-1, R5-2). The console script entry point is `agent_assurance.cli:run`.
- `mountinfo` escaping, pseudo roots, propagation tags and parent cycles (AA-R4). `stat` PID 0, truncation and long kernel-thread names (AA-R5). 32-bit namespace inodes.
- File descriptor leak on rejected inputs (AA-R6).
- Mutation harness methodology: structured and validated runner results, fixture errors kept separate, baseline, single-site, compile and import checks (AA-R8, N7, R2-4).

### Added
- `pyproject.toml` with an `agent-assurance` console script.
- Apache-2.0 `LICENSE`.
- CI on CPython 3.11–3.14.
- Regression tests per review finding.
- Review history.

## 0.2.0a1 (2026-10-29)

- Synthetic process snapshot assessment (`assess-snapshot`), strict `/proc` parsers, and an author self-review.

## 0.1 / V0 (2026-10-29)

- Static assessment of declared agent security policies (`assess`).
