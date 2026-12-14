# Security policy

Agent Assurance is a research prototype. Its output is not a security certification, a runtime isolation guarantee, or an authorisation to deploy an autonomous agent. Test results show the tested scenarios only.

## Supported versions

Fixes, when made, go to the latest release on the default branch only.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's private vulnerability reporting (on this repository's security tab, labelled **Security and quality** at the time of writing, choose **Report a vulnerability**; see [GitHub's instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)). Do not open a public issue.

- Use synthetic data in reports.
- Do not include live credentials, real `/proc` dumps from production systems, or data from systems you are not authorised to test.

This is a single-maintainer project. Reports are handled on a best-effort basis; there is no guaranteed response time.

## Scope

In scope:
- parser or assessor behaviour that turns missing, malformed or contradictory evidence into a more favourable result;
- an input that crashes the tool without the fail-closed JSON error;
- disclosure of input data in errors or reports beyond the fields listed under "Safe use";
- any file, network or process side effect during assessment.

Out of scope:
- the documented limitations in `docs/THREAT_MODEL.md`, notably that snapshots are unauthenticated (R1).

## Safe use

- `assess-snapshot` accepts synthetic snapshots only (`"synthetic": true`). Its input is unauthenticated, so a report describes the file, not a real system. Never use a report for an authorisation decision.
- The package has no built-in collector or credential lookup: no code that reads `/proc`, executes assessed agent code or uses the network. The CLI reads whatever path you give it: any readable regular file up to 64 KiB for `assess` or 256 KiB for `assess-snapshot`, read before JSON validation. It writes only to its own stdout and stderr.
- Reports intentionally echo a few input-derived values:
  - for snapshots: the snapshot id (`snapshot.id`; syntax-validated only, so it can still carry sensitive text), the collector's `unavailable_reason` values (a fixed vocabulary), numeric ids and masks, namespace inodes, filesystem types from a restricted character set, and SHA-256 hashes of the snapshot and of each evidence text (hashes are not redaction: low-entropy evidence can be guessed);
  - for declarations: the declared agent label.

  Exact key validation constrains the shape of the input, not its content: allowed text fields can carry arbitrary data within their bounds. Treat reports as potentially sensitive metadata.
- Run it only on input paths you choose yourself. Symlinked parent directories, files modified while being read, and special files such as devices are outside the file-reading guarantee.
