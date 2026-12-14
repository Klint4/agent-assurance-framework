# V0 code review — 2026-10-29

> **Historical record (2026-10-29), kept for provenance.** It describes the code as it was then, and its test counts and open items refer to that version. The current review status is in [../REVIEW_HISTORY.md](../REVIEW_HISTORY.md). Internal branch and pull-request references have been generalised.

**Status: author-side preliminary security review. Not an independent audit.**

Scope: `agent_assurance/cli.py`, `policy.py`, the input examples, the test suite and the docs of this repository.

## Findings and dispositions

| Finding | Priority | Disposition in this draft |
|---|---|---|
| V0-01 file check/open TOCTOU and link substitution | Medium | Use `os.open(O_NOFOLLOW|O_NONBLOCK)`, verify the opened fd with `fstat`, read max 64KiB; synthetic symlink/FIFO tests |
| V0-02 malformed deeply nested JSON raises `RecursionError`, potentially breaking JSON CLI contract | Low | Catch and return machine-readable BLOCK/error, add regression |
| V0-03 Python JSON parser accepts non-finite constants | Low | Reject `NaN` and infinities explicitly |
| V0-04 whitespace-only / control-character agent labels | Low | Reject invalid labels |
| V0-05 no verification of live runtime safety | High / architectural | Intentionally out of scope for V0; no PASS; V1 read-only investigation required |
| V0-06 files through symlinked *ancestor directories*, platform-specific file descriptor semantics | Review | Final-component `O_NOFOLLOW` only; do not assume strong path confinement. Accept only operator-selected local inputs. Consider directory-fd walk and platform tests before applying to untrusted paths. |

## Boundaries

No agent/model execution; no secrets; no external API; no package install; no telemetry. Input may contain sensitive text, so CLI errors intentionally avoid echoing original input bytes, full paths or values. The report still echoes the supplied `agent` label, and callers should treat output as potentially sensitive metadata.

Passing unit tests is evidence of these unit scenarios only. A qualified independent reviewer must validate the threat model and any future enforcement mechanism. No usage in a production authorization path is approved.

## Reproducibility

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
PYTHONDONTWRITEBYTECODE=1 python3 -B -m agent_assurance assess examples/unsafe.json
PYTHONDONTWRITEBYTECODE=1 python3 -B -m agent_assurance assess examples/review.json
```

Exit code 3 is expected for unsafe input, 2 for review, 4 for malformed input. There is no 'approved' or 'PASS' exit code.

After the code changes, rerun at the exact commit and record the result with that commit.
