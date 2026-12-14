# Roadmap (proposals)

**Nothing in this document is implemented, tested or approved.** The current release has two commands: `assess` (declared policies) and `assess-snapshot` (synthetic snapshots only).

## Next step: an opt-in live read-only collector for one PID

Goal: a local, consent-based `agent-assurance inspect --pid <PID>` that collects narrowly scoped, **read-only** metadata about one process the operator already owns. It would produce the existing snapshot envelope under a new schema version (never `synthetic: true`). It would still return only REVIEW or BLOCK, never runtime authorisation.

### Proposed reads

1. `/proc/<pid>/stat`, before and after the other reads (PID-reuse bracket).
2. `/proc/<pid>/status`: only the fields the assessor consumes.
3. `readlink` of `/proc/<pid>/ns/{user,mnt,pid,net}` and of the inspector's own namespaces.
4. `/proc/<pid>/mountinfo`: mount points and sources are parsed but never emitted.
5. Every path opened with `openat` relative to a pinned `/proc/<pid>` directory descriptor, to bound PID-reuse races. Size caps. Defined behaviour under `hidepid`. `EACCES`/`ESRCH` mapped onto the existing `reason` vocabulary.
6. Added probes: `boot_id`, and `uid_map`/`gid_map` for interpreting ids and capabilities inside user namespaces.

### Hard non-goals

No `sudo`, no privilege escalation, no ptrace or process attach, no signals, no network, no full process listing, no agent execution, and no writes. Never read `environ`, `cmdline`, `maps`, `fd`, memory, credential files or file contents. Manual and opt-in, never a daemon.

### Gates before implementation

1. An independent **human** review of `procparse.py`, `process_assessment.py`, `safeio.py` and the threat model.
2. A written decision on collector trust: who runs the collector, why its output may be believed, and whether the first version only *describes* a process the operator owns.
3. A design note for the live read, reviewed before any code is written.
4. A compatibility corpus: scrubbed real `/proc` samples from several kernel versions and container runtimes, committed as fixtures and run through the current parsers first.
5. Negative tests for the collector: no writes, network, exec, ptrace or signals; target exit and PID-reuse races; permission-denied and missing-process paths. All run against a harmless test process owned by the test runner only.

## Later

- Process-tree subjects: which processes make up "the agent". This needs its own review.
- Declarative vendor adapters as data, not code ([AGENT_NEUTRALITY.md](AGENT_NEUTRALITY.md)).
- Research into other platforms (macOS, Windows primitives).
