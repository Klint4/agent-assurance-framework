# Review history

The record of how this code has been reviewed, by whom, and what changed as a result. Self-reviews are not independent reviews. A model review is not a human security audit.

| Date | Version / tree | Reviewer | Kind | Outcome |
|---|---|---|---|---|
| 2026-10-29 | V0 | Implementing session (how V0 was written is not recorded) | Author self-review | 6 findings, 4 fixed in that round ([history/V0_CODE_REVIEW_2026-10-29.md](history/V0_CODE_REVIEW_2026-10-29.md)) |
| 2026-10-29 | 0.2.0a1 (V1a) | Implementing session (Claude Sonnet 5.5) | Author self-review | 7 issues; 4 fixed, 3 left open or partially addressed ([history/V1A_SELF_REVIEW_2026-10-29.md](history/V1A_SELF_REVIEW_2026-10-29.md)) |
| 2026-12-14 | 0.2.0a1, tree `724d563d` | OpenAI Codex (independent model; did not write the code) | Independent code, claims, confidentiality and fitness review | **CHANGES_REQUIRED**: 2 × P1, 6 × P2, 1 × P3. No P0, and no path to a PASS decision |
| 2026-12-14 | 0.3.0 candidate 1 (tree `d8df61a0`) | OpenAI Codex | Delta re-review of the fixes | **CHANGES_REQUIRED**: AA-R1 and AA-R5 closed, the others partly closed; new findings N1–N9 (2 × P1, 5 × P2, 2 × P3), plus claims corrections |
| 2026-12-14 | 0.3.0 candidate 2 (tree `3d1b77cc`) | OpenAI Codex | Delta re-review of the N1–N9 fixes | **CHANGES_REQUIRED**: N1, N3, N4, N8 and N9 closed; one new P1 (empty mount source), three P2s and one P3 (resolved below as R2-1..R2-5), plus claims corrections |
| 2026-12-14 | 0.3.0 candidate 3 (tree `f40e928c`) | OpenAI Codex | Delta re-review of the R2 fixes | **CHANGES_REQUIRED**: no P0 or P1; R2-1 and R2-5 closed, and none of AA-R1..R9 or N1..N9 regressed; four P2s, one P3 and a P2 documentation finding (resolved below as R3-1..R3-5 and the claims corrections) |
| 2026-12-14 | 0.3.0 candidate 4 (tree `36909523`) | OpenAI Codex | Delta re-review of the R3 fixes | **CHANGES_REQUIRED**: no P0 or P1; R3-1, R3-2, R3-4 and R3-5 closed. Two P2s on output ownership: output guarantees that had held for candidate 3 regressed for non-UTF-8 stream encodings, and nothing else regressed; one P2 documentation finding; and one P3 (resolved below as R4-1..R4-4) |
| 2026-12-14 | 0.3.0 candidate 5 (tree `b853b5db`) | OpenAI Codex | Delta re-review of the R4 fixes | **CHANGES_REQUIRED**: no P0 or P1; R4-1 and R4-2 closed, and nothing earlier regressed; three P2s and three P3s (resolved below as R5-1..R5-6) |
| 2026-12-14 | 0.3.0 candidate 6 (tree `4d401ef0`) | OpenAI Codex | Delta re-review of the R5 fixes | **CHANGES_REQUIRED**, documentation only: no P0 or P1 and no runtime defect; R5-1, R5-4 and R5-5 closed, and nothing earlier regressed; one P2 and the remaining documentation corrections (resolved below as R6-1..R6-3) |
| 2026-12-14 | 0.3.0 candidate 7 (tree `3562d56d`) | OpenAI Codex | Delta re-review of the R6 documentation fixes, with a full claims audit | **CHANGES_REQUIRED**, documentation only: no P0 or P1, no runtime defect, no regression; R6-1 closed; four P2 and three P3 wording findings (resolved below as R7-1) |
| 2026-12-14 | 0.3.0 candidate 8 (tree `67185ca8`) | OpenAI Codex | Delta re-review of the R7 consolidation | **CHANGES_REQUIRED**, documentation: no P0 or P1, no runtime regression; four of the seven candidate-7 findings closed; three P2 and four P3 (resolved below as R8-1..R8-4) |
| 2026-12-14 | 0.3.0 candidate 9 (tree `5f398173`) | OpenAI Codex | Delta re-review of the R8 fixes | **CHANGES_REQUIRED**: no P0 or P1; R8-2 closed; one P2 side effect of the R8-1 change, one P2 and one P3 documentation finding (resolved below as R9-1..R9-3) |
| 2026-12-14 | 0.3.0 (this release) | OpenAI Codex | Delta re-review of the R9 fixes | Recorded in the v0.3.0 release notes for the exact released tree |

**Isolation limitation of the 2026-12-14 reviews:** the reviewer ran on the same host and under the same user account as the coordinating session. It reviewed in a read-only sandbox, and it reproduced findings itself against real Linux `/proc` output.

## Findings of the 2026-12-14 review and their resolution in 0.3.0

| ID | Pri | Finding | Resolution | Regression evidence |
|---|---|---|---|---|
| AA-R1 | P1 | Linux prints a task's `Name` with raw control characters. The status parser rejected the whole record, so a process could turn its own uid-0 **BLOCK into REVIEW** by renaming itself | Only the consumed fields are value-validated, and `Name` is opaque | `AaR1RenamedProcessCannotHideRoot`, `test_control_characters_in_name_are_opaque` |
| AA-R2 | P1 | Impossible capability sets (ambient ⊄ permitted ∩ inheritable, effective ⊄ permitted) were reported as OBSERVED | Kernel-invariant check. The implicated sets become `INCONCLUSIVE (contradictory_evidence)` with an evidence finding; unrelated status observations are kept | `AaR2ImpossibleCapabilitySets` |
| AA-R3 | P2 | Missing or malformed status still allowed identity and namespace/mount properties to be OBSERVED. A dead `State` in status was ignored. Provenance did not show attribution evidence or roles. `incomplete.json` gave REVIEW with zero findings. `evidence_complete` was always false | Split into `subject.stat_bracket` and the corroborated `subject.identity_stable`. Status `State` is checked. Provenance roles (`subject`/`inspector`/`attribution`). Evidence gaps are findings (`PROC-EVIDENCE-002`, with identity gaps summarised by `PROC-EVIDENCE-001`; the exact rules are in the schema). `evidence_complete` excludes the never-assessable property | `AaR3AttributionAndEvidenceGaps`, `test_incomplete_evidence_is_reported_as_findings`, fuzz invariants |
| AA-R4 | P2 | `mountinfo`: one escaping grammar for fields that use two. nsfs pseudo roots rejected. Bare `shared` tags, superblock options without a leading ro/rw, and parent cycles accepted | Separate path and mangle grammars. Pseudo roots allowed. Raw control characters that the kernel does not escape are allowed. Known tags validated exactly. Leading ro/rw required. Cycles rejected | `test_other_control_characters_are_printed_raw_by_the_kernel`, `test_hash_escaping_differs_between_paths_and_sources`, `test_parent_cycles`, `test_optional_tags`, `test_superblock_flags` |
| AA-R5 | P2 | `stat` accepted a record cut after field 22 and PID 0, and rejected valid kernel-thread names longer than 15 bytes. Namespace inodes were accepted as 64-bit | Exactly the 52-field layout (Linux ≥ 3.5). PID ≥ 1. Names up to 63 bytes. 32-bit inodes | `test_exact_field_count_for_the_supported_layout`, `test_pid_zero_rejected`, `test_comm_length_limit`, namespace tests |
| AA-R6 | P2 | `read_regular_file` leaked a file descriptor when it rejected a directory | The descriptor is owned and closed on every failure path | `AaR6DescriptorOwnership` |
| AA-R7 | P2 | Usage errors exited 2, the REVIEW code, and echoed arguments. A closed stdout produced a traceback | The CLI returns 64 for usage errors, with a fixed message, and 4 quietly for an unwritable stdout (see the CLI contract for the process exit status). Both commands have a last-resort JSON handler | `test_usage_error_has_its_own_exit_code_and_fixed_message`, `test_closed_stdout_pipe_is_an_error_without_traceback` |
| AA-R8 | P2 | The mutation harness counted any non-zero exit as a kill. One of its 31 mutants did not even compile, so "31 caught" overstated the evidence | The harness requires a passing baseline, exactly one changed match per mutant, and a compiling, importable mutant. It reports KILLED / SURVIVED / INVALID / TIMEOUT separately. The mutant list was rebuilt for the new code | `tools/mutation_check.py --check`. A full run on the release tree is maintainer evidence; CI is configured to repeat it |
| AA-R9 | P3 | `1e9999` decoded to infinity (no bypass). Imprecise capability and uid wording | Floats rejected at decode. Wording corrected | `AaR9JsonNumbers` |

The review also audited the documentation's claims. Overstated claims were corrected in 0.3.0:
- strict Linux grammar;
- "missing evidence never favourable";
- a "test-enforced boundary";
- the mutation count;
- a "works for any agent today" statement about an unimplemented command.

## Findings of the delta re-review (0.3.0 candidate 1) and their resolution

| ID | Pri | Finding | Resolution | Regression evidence |
|---|---|---|---|---|
| N1 | P1 | The ambient checks were coupled. With `CapInh` absent, an ambient bit outside an empty permitted set was OBSERVED. An ambient/inheritable mismatch invalidated a valid high-risk permitted set, which lost its BLOCK | Ambient ⊆ permitted and ambient ⊆ inheritable are checked independently, each whenever both sets are present, and each implicates only the sets it compares | `N1AmbientComparisonsAreIndependent` |
| N2 | P1 | Filesystems may print the mount source with their own formatter (btrfs leaves `#` raw). A writable btrfs root lost its BLOCK | The source accepts any well-delimited token with octal escapes, and is never retained | `N2FilesystemSourceFormatters`, `test_hash_escaping_differs_between_paths_and_sources` |
| N3 | P2 | `State` letter and description were not checked as a pair (`S (zombie)` corroborated a live task) | Exact kernel pairs only | `N3StatusStatePairs`, `test_state_line` |
| N4 | P2 | A cross-kind namespace collision did not cite the colliding probe | `conflicting_subject` / `conflicting_inspector` provenance entries | `N4ContradictionProvenance` |
| N5 | P2 | Any relative mount root was accepted. Impossible propagation-tag combinations were accepted | The root must be absolute or an nsfs `<ns>:[<inode>]` pseudo root. Known tags appear at most once, `propagate_from` requires `master`, and `unbindable` excludes `shared` and `master` | `N5MountRootsAndTags`, `test_optional_tags`, `test_relative_mount_point_rejected_but_pseudo_root_allowed` |
| N6 | P2 | An unbuffered, non-blocking stdout could truncate the report and still exit 2. A failed help write exited 120. A closed stderr changed usage exit 64 to 120 | All output goes through a complete-write path. Incomplete output exits 4, help exits 0 only when fully written, and the CLI always returns 64 for usage | `N6OutputContract` (including a real truncated-pipe test) |
| N7 | P2 | The mutation harness classified kills from exit codes and output text | Structured runner results (tests run, failures, errors, import errors). KILLED requires a completed run with tests executed and a failure. Runner crashes are a separate outcome | `tools/mutation_check.py`; a full run on the exact release tree is maintainer evidence |
| N8 | P3 | `fdopen` could close the descriptor, and the error path closed it again, losing the original exception | `closefd=False` and a single `finally` | `N8DescriptorClosedExactlyOnce` |
| N9 | P3 | The ambient wording omitted set-ID transitions | Message corrected | — |

**How the regression tests behave on the code each finding was raised against:**
- The 14 AA-R tests, run on tree `724d563d`: 11 are unsuccessful (5 fail, 6 error) and 3 pass as guards. Some of the errors come from report fields that did not exist in that version, so they are not all behavioural reproductions.
- The 12 N tests, run on tree `d8df61a0`: 10 are unsuccessful (6 fail, 4 error) and 2 pass. The N8 test passes on the old tree, because its mock never takes ownership of the descriptor; the reviewer verified the N8 ownership fix with a separate injection.

- The 3 tests in the `R2EmptyMountSource` and `R2PropagationAndNsfsRules` classes, run on tree `3d1b77cc`: all 3 fail.
- The 6 tests in the `R3MountProfileBounds` and `R3OutputOwnership` classes, run on tree `f40e928c`: all 6 are unsuccessful (4 fail, 2 error). The UTF-16 redirect error reproduces the encoding defect. The failed-pre-flush test (later replaced) errored because the `owned` parameter did not exist yet.
- The 3 R4 output tests (`test_standalone_broken_pipes_under_other_stream_encodings`, `test_standalone_output_is_utf8_regardless_of_stream_encoding`, `test_embedding_host_that_replaced_the_original_streams_keeps_its_write`), run on tree `36909523`: all 3 are unsuccessful (2 fail; 1 errors because that tree's standalone output followed `PYTHONIOENCODING=utf-16-le`, so the report could not be decoded as UTF-8).
- The 3 R5 tests, run on tree `b853b5db` (the colour test under CPython 3.14, where it is decisive): all 3 are unsuccessful (the colour test errors with the `ValueError`, the aliased-help test fails, and the runner test fails).

The maintainer's logs of these runs are kept with the private development records.

## Findings of the second delta re-review (0.3.0 candidate 2) and their resolution

| ID | Pri | Finding | Resolution | Regression evidence |
|---|---|---|---|---|
| R2-1 | P1 | Linux can print an empty mount source (tmpfs). That made the whole table malformed, which erased a writable-root BLOCK | The source field may be empty, while every other field keeps its non-empty check | `R2EmptyMountSource` (the empty source on the root record, and on another record) |
| R2-2 | P2 | Group id 0 and `propagate_from` equal to `master` were accepted. An nsfs record with an absolute root was accepted | Group ids ≥ 1. `propagate_from` must differ from `master`. nsfs roots must be `<ns>:[<inode>]` | `R2PropagationAndNsfsRules` |
| R2-3 | P2 | A text stream accepting a few characters per call got a truncated report with exit 2. With a broken pipe and `/dev/null` unavailable, help and usage exited 120 | Output to the process's own stdout/stderr is written to the descriptor with `os.write`, looping over partial writes, so nothing stays buffered for interpreter shutdown. The `/dev/null` fallback was removed. The ownership scope was refined in R3-3 | `test_text_streams_short_and_unknown_counts`, `test_cli_leaves_nothing_buffered_for_interpreter_shutdown`, `N6OutputContract` |
| R2-4 | P2 | The mutation runner counted a fixture (`setUpClass`) error as a kill, and failed on malformed or undecodable runner output | Fixture errors are separate from executed-test errors (a fixture error alone is INVALID). The result schema and counts are validated. Launch, decode and protocol failures are RUNNER_ERROR | `tests/test_mutation_tool.py` |
| R2-5 | P3 | Inheritability could be lost in the `/dev/null` redirection | Moot: the redirection was removed (R2-3) | — |

## Findings of the third delta re-review (0.3.0 candidate 3) and their resolution

| ID | Pri | Finding | Resolution | Regression evidence |
|---|---|---|---|---|
| R3-1 | P2 | Propagation group ids above `INT_MAX` were accepted | Group ids must be 1..`INT_MAX` (they come from an IDA bounded by `INT_MAX` and are printed as `%d`) | `R3MountProfileBounds.test_group_ids_above_int_max_are_malformed` |
| R3-2 | P2 | The legacy nsfs root `/` (kernels before the nsfs `show_path` formatter) was rejected, so a second nsfs record could erase a writable-root BLOCK | nsfs accepts `<ns>:[<inode>]` or exactly `/`. Other roots are still rejected | `R3MountProfileBounds.test_legacy_nsfs_root_does_not_erase_a_writable_root_block` |
| R3-3 | P2 | Any stream with `fileno()` was written at the descriptor level, which bypassed a caller's redirect and its encoding | *(Historical; superseded by R4-1/R4-2.)* Only the process's original stdout/stderr, when UTF-8, are written at the descriptor level. Every other stream goes through its own `write()` with validated counts. If a caller left text buffered on a broken stdout before calling `main()`, the interpreter may still report it at exit (documented in `safeio.write_all`) | `R3OutputOwnership` |
| R3-4 | P2 | The runner record could contain duplicate keys or deep nesting. The decode contract was imprecise | Exactly one tagged line of at most 4,096 bytes, decoded as strict UTF-8, with unique keys and validated counts. Other output is ignored for classification. The real runner script is now exercised end to end on throwaway test projects | `tests/test_mutation_tool.py` (`ParseResultTests`, `RealRunnerTests`) |
| R3-5 | P3 | A text stream returning a count larger than the text was taken as success. The docstring did not mention that the source may be empty | Counts must be 1..length. Docstring corrected | `R3OutputOwnership.test_out_of_range_write_counts_are_failures` |

The reviewer's documentation findings were also applied:
- the bounded grammar, and how a rejected record can suppress a finding;
- the evidence-gap exceptions;
- the precedence order;
- `snapshot.id`;
- optional `fields`;
- the error-object guarantee scoped to a writable stdout.

## Findings of the fourth delta re-review (0.3.0 candidate 4) and their resolution

| ID | Pri | Finding | Resolution | Regression evidence |
|---|---|---|---|---|
| R4-1 | P2 | With a non-UTF-8 `PYTHONIOENCODING`, a fresh broken pipe made help, assessment and usage exit 120 | Output ownership is declared by the entry point. Run as a program (`run()`), the CLI writes UTF-8 bytes straight to descriptors 1 and 2, independent of Python's stream encoding and buffering | `test_standalone_broken_pipes_under_other_stream_encodings`, `test_standalone_output_is_utf8_regardless_of_stream_encoding` |
| R4-2 | P2 | Identity with `sys.__stdout__` did not prove ownership. An embedding host that replaced both `stdout` and `__stdout__` had its `write()` bypassed | `main()` never infers ownership. Embedded calls always write through the current `sys.stdout`/`sys.stderr` | `test_embedding_host_that_replaced_the_original_streams_keeps_its_write`, the redirect tests |
| R4-3 | P2 | Documentation overstated opacity, attribution and output guarantees | Opacity is scoped to the field grammars, and parser limits (including 512 mount records) are documented. The bracket's independent value, the precedence of unavailability and the exact `PROC-EVIDENCE-001` folding are described. Output guarantees are scoped to the standalone mode | — |
| R4-4 | P3 | The mutation runner's record depended on the inherited stream encoding | The record is written as explicit UTF-8 bytes | `test_runner_record_survives_another_stream_encoding` |

## Findings of the fifth delta re-review (0.3.0 candidate 5) and their resolution

| ID | Pri | Finding | Resolution | Regression evidence |
|---|---|---|---|---|
| R5-1 | P2 | On CPython 3.14, argparse probed the host stream for colour support while building the parser. A closed or descriptor-less embedded stdout raised `ValueError` instead of exiting 4 or 64 | A formatter subclass and every parser disable colour on 3.14, and the help width is fixed at 80 (deterministic help text) | `test_closed_or_descriptorless_host_stream_with_colour_probing_enabled` (decisive on 3.14) |
| R5-2 | P2 | The standalone guarantee did not mention output that startup code had already buffered in Python | The guarantee is scoped to the CLI's own report or help text, when `run()` is the entry point. Exit 4 covers report and help shortfalls; the CLI returns 64 for usage, with a best-effort diagnostic; the process exit status is described in the CLI contract | — (documentation) |
| R5-3 | P2 | The parser-limit and evidence-gap rules disagreed with the code: envelope rejection vs parser rejection, a malformed stat giving `PROC-EVIDENCE-001` alone, the bracket carrying a value | Limits are split into envelope limits (exit 4) and parser limits (evidence finding). The `PROC-EVIDENCE-001/002` rules are stated exactly as implemented. The bracket's own value is stated as the one exception | — (documentation) |
| R5-4 | P3 | Help followed Python stream identity, going to stderr when `sys.stdout` was aliased to `sys.stderr` | Help always goes to the CLI's stdout | `test_help_goes_to_descriptor_1_even_when_python_streams_are_aliased` |
| R5-5 | P3 | A diagnostic without a trailing newline, or a UTF-16 newline, could share the runner record's line | The record is preceded by an explicit newline byte | `test_runner_record_survives_adjacent_diagnostics` |
| R5-6 | P3 | Small inaccuracies in this history and in the README regression index | Corrected | — |

## Findings of the sixth delta re-review (0.3.0 candidate 6) and their resolution

All findings are documentation; no code behaviour changed.

| ID | Pri | Finding | Resolution |
|---|---|---|---|
| R6-1 | P2 | The threat model said CAP_SYS_ADMIN triggers BLOCK. It does so only in the effective or permitted set; in the bounding set it is REVIEW (`PROC-CAP-004`) | Wording corrected (R4 in the threat model) |
| R6-2 | P2 (carried over from R5-2 and R5-3) | The changelog promised exit 64 "in all cases" and did not mention text buffered on stderr. The schema, threat model and this history mixed envelope rejection, parser rejection and attribution-only gaps | One exit-code contract in the README, linked from the changelog and the schema. Envelope limits (exit 4, no report) are distinguished from parser limits (evidence finding) throughout. The identity requirement is stated with its precedence and bracket exceptions |
| R6-3 | P3 | README design principle not scoped to snapshots; "exact keys" wording; determinism scope; a contradictory phrase in the candidate 4 row | Corrected |

## Findings of the seventh delta re-review (0.3.0 candidate 7) and their resolution

All findings are documentation. The resolution changed documentation only; code and tests are unchanged from candidate 7. Candidate 7's own delta had changed the `cli.py` module docstring.

| ID | Finding | Resolution |
|---|---|---|
| R7-1 | The same contracts (exit codes and process status, evidence precedence and findings, parser limits, confidentiality boundaries, determinism) were restated in five documents, and the restatements drifted apart | **Largely single-sourced.** `docs/SNAPSHOT_SCHEMA.md` is now normative, and short summaries remain elsewhere; including a new CLI-contract section that separates the CLI's return code from the process exit status. The README is a short overview that links to it. The threat model, architecture and changelog reference it instead of restating rules. Specific corrections were also made: duplicate JSON keys (file rejected) vs duplicate status keys (malformed); the exact precedence list, including root-mount outcomes; the fstype acceptance rule; the absence of a built-in collector vs the operator-chosen path; key validation vs content; namespace-inode reuse; the remote-agent scope of the proposed collector; `/proc/self/fd` tests on Linux; per-target fuzz counts |

## Findings of the eighth delta re-review (0.3.0 candidate 8) and their resolution

| ID | Pri | Finding | Resolution | Regression evidence |
|---|---|---|---|---|
| R8-1 | P2 | The schema said embedded `main()` returns its code, but help and usage raised `SystemExit` | **Code change:** `main()` now returns its code for help (0), usage (64) and failed help (4); see R9-1 for the refinement. The contract also states that embedded "written completely" includes a successful `flush()` | `test_embedded_main_returns_codes_for_help_and_usage`; mutant "embedded main() lets SystemExit escape" |
| R8-2 | P2 | The error object was documented as always having a `detail` | The error object is documented exactly: `detail` appears only for `assess-snapshot` errors raised by the tool's own checks | — (verified by replay) |
| R8-3 | P2 | The precedence did not separate a property's own probes from the attribution probes, and the parser-limit summary contradicted the precedence | Rule 1 names each property's own probes (subject before inspector for namespaces). Rule 2 covers the attribution probes. The parser-limit summary and the architecture point to the precedence and findings rules. The threat model says `State` is checked when present | — (documentation) |
| R8-4 | P3 | Exit 0 read as a failure; security summary limits and echoed fields; fstype length after unescaping; digest serialization; meaning of provenance `fields`; history scope statements | Corrected | — |

## Findings of the ninth delta re-review (0.3.0 candidate 9) and their resolution

| ID | Pri | Finding | Resolution | Regression evidence |
|---|---|---|---|---|
| R9-1 | P2 | Catching `SystemExit` in `main()` also swallowed a `SystemExit` raised by a host program's stream (for example turning invalid usage into a return of 2) | The CLI's argparse subclass raises a private `_ParserStop` for its own help and usage outcomes, and only that is caught. A host stream's `SystemExit` propagates unchanged (this wording was narrowed in R10-1) | `test_host_stream_system_exit_is_not_mistaken_for_a_cli_outcome`; mutant "main() swallows SystemExit raised by host streams" |
| R9-2 | P2 | Several summaries still said that parser rejection makes a property INCONCLUSIVE with an evidence finding, whereas an earlier precedence rule can decide first | All summaries now say "the probe is malformed; the outcome follows the precedence and findings rules" (made more precise in R10-2 and R11-1) | — (documentation) |
| R9-3 | P3 | Snapshot-id rationale; fstype length in the summary table; attribution of the full mutation run; GitHub reporting instructions | Corrected | — |

## Findings of the tenth delta re-review (0.3.0 candidate 10) and their resolution

No P0, P1 or runtime defect was found. All four findings concern documentation.

| ID | Pri | Finding | Resolution | Regression evidence |
|---|---|---|---|---|
| R10-1 | P2 | The embedded-mode guarantee said every host-stream exception propagates. A host stream's `ValueError` is handled as an output failure (4 for help, 64 for usage), and argparse converts a host `ArgumentError` during help into 64 | The guarantee now covers only a host stream's `SystemExit`. `OSError` and `ValueError` remain output failures, and other host-stream exceptions are stated to be outside the contract ([SNAPSHOT_SCHEMA.md](SNAPSHOT_SCHEMA.md#cli-contract), `cli.py` docstrings, CHANGELOG) | — (documentation; behaviour unchanged) |
| R10-2 | P2 | Summaries implied that each rejection or contradiction produces its own reported reason; precedence can mask it (an inspector gap masked a malformed subject link; a cross-kind collision left one property UNAVAILABLE) | README, ARCHITECTURE and THREAT_MODEL now say each property reports the outcome selected by precedence, and that an earlier cause can be reported instead (T5's ambiguous-root clause completed in R11-1) | — (documentation) |
| R10-3 | P2 | The V0 trust-boundary sentence said the CLI reads only JSON; it reads the operator-selected file before validating it | THREAT_MODEL states the read-then-validate order and the exit-4 rejection | — (documentation) |
| R10-4 | P3 | GitHub's tab name; descriptor writes not scoped to standalone mode | SECURITY.md names the **Security and quality** tab and links GitHub's instructions. THREAT_MODEL T10 distinguishes standalone descriptor writes from embedded host-stream writes | — (documentation) |

## Findings of the eleventh delta re-review (0.3.0 candidate 11) and their resolution

R10-1, R10-3 and R10-4 were closed; R10-2 was partially closed. No P0, P1 or runtime defect was found, and no executable statement changed.

| ID | Pri | Finding | Resolution | Regression evidence |
|---|---|---|---|---|
| R11-1 | P2 | THREAT_MODEL T5 still promised `ambiguous_evidence` for more than one `/` mount; with an unestablished identity the root property reports `subject_identity_not_established` instead | T5 now states the precedence qualifier once, before all its cases, and names the reasons as applying only when precedence reaches the evidence | — (documentation) |
| R11-2 | P3 | The V0 input cap was described as a read cap; the CLI reads one byte past it to detect oversize input | THREAT_MODEL and the `read_regular_file` docstring describe the cap as the maximum accepted size and mention the extra byte | — (documentation) |

## Real-kernel smoke test (not shipped)

During remediation, the maintainer ran the parsers outside this repository against live `/proc` data on one Linux 6.8 host. These were separate runs over a changing process list, not matched inputs.

| Run | Records | Rejected |
|---|---|---|
| 0.3.0 candidate 1 parsers | 2,879 (`stat`, `status`, `mountinfo` and namespace links of 618 processes) | **0** |
| 0.3.0 candidate 2 parsers | 2,805 (the same probe types, 603 processes; a later run) | **0**, and no capability-invariant violations |
| 0.3.0 candidate 3 parsers | 2,817 (the same probe types, 607 processes; a later run) | **0**, and no capability-invariant violations |
| 0.3.0 release parsers | 2,679 (the same probe types, 577 processes; a later run) | **0**, and no capability-invariant violations |
| 0.2.0a1 parsers | 1,844 (`stat`, `status` and `mountinfo` only) | **525**: 482 `mountinfo` tables rejected for a non-absolute root, and 43 `stat` records rejected for names longer than 15 bytes |

A separate survey of the same host's mount tables (596 tables, 25,643 records) found:
- every non-absolute root was an nsfs pseudo root (`mnt:` 1,347, `net:` 170);
- no nsfs record had an absolute root;
- no empty sources;
- only `shared` and `master` propagation tags.

The 0.3.0 root rule accepts these forms, plus the documented legacy nsfs root `/`, which this host does not show. The survey and the run logs above were made by the maintainer and are kept with the private development records.

This is one host and one kernel. A committed corpus of real samples is a roadmap item.
