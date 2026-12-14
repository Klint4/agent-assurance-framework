# Design note: supporting different AI agents without vendor lock-in

**Status: design note.** The first section describes the existing engine, which is vendor-neutral by construction. Everything from "Candidate integration shapes" onward is a **proposal and not implemented**. None of it was verified against any vendor's software, and no agent was executed. Statements about vendor tools are general knowledge and **must be re-verified against current vendor documentation before any adapter is built**.

## Core idea: assess the process, not the product

The engine's input describes a Linux process: a PID plus `/proc`-style metadata. Credentials, capabilities, namespaces, mounts, `no_new_privs` and seccomp are kernel properties. They exist identically whether the process belongs to Claude Code, Codex, an open-source agent or a shell script. The assessment code therefore contains **no vendor names, no agent-specific parsing and no knowledge of agent configuration formats**. Regression tests check that it imports no network or process modules and embeds no `/proc` paths.

## What differs between agents (and where that belongs)

| Concern | Vendor-neutral core | Vendor-specific adapter (future, optional) |
|---|---|---|
| What is the *subject*? | A PID | Which PIDs constitute "the agent": the CLI process, the processes that execute its shell/tool calls, helper daemons, MCP servers |
| How is the agent sandboxed? | Observe the kernel result: uid, caps, namespaces, mounts, seccomp | Map the vendor's *declared* sandbox settings to expectations to compare against observed values |
| Configuration | Not read | Parse the vendor's config into the V0 declaration format (`agent-assurance/v0`) |
| Launch/lifecycle | Not performed | Out of scope: the engine never launches or controls agents |

Important: the security-relevant boundary is usually the **process that executes tool calls**, not the agent's main process. Assessing only the parent could look clean while a child runs unconfined, or vice versa. The current version assesses one process per snapshot. Process trees are a later proposal.

## Candidate integration shapes (ranked by lock-in risk, lowest first)

1. **The operator supplies PIDs** (proposed first step). A future `inspect --pid N` would run for each process the operator identifies. It needs no vendor-specific code. Whether it can describe a given agent still depends on access rights, the kernel's formats and the collector's provenance. It does not exist yet.
2. **Process-tree discovery from a root PID.** Still vendor-neutral (parent/child via `stat` PPid) but widens read scope and needs its own review; deferred.
3. **Declarative adapters**: small data files (not code) mapping a vendor's documented settings to V0 declarations, so declared-versus-observed comparison becomes possible. Adapters would be pure parsers of JSON/TOML that the operator hands over: no execution, no environment reads. Each adapter would be versioned and shipped separately from the core.
4. **Vendor hooks/telemetry** (e.g. agent calls the tool before running commands). Highest lock-in and trust problems (the monitored party reports on itself); not recommended before independent review.

## Lock-in avoidance rules

- Core schemas never contain vendor identifiers; an adapter may add an *opaque* `labels` map in a future schema version, never consulted by assessment logic.
- Reports are plain JSON with a versioned schema; no plugin API, no hosted dependency, no telemetry.
- Adapters depend on the core, never the reverse; the core test suite must pass with zero adapters installed.
- The kernel facts are the contract. If a vendor changes its sandbox implementation, the observed properties remain statements about the supplied evidence for the sampled process at the time of sampling. They are only as good as that evidence and its provenance. Only the declared-versus-observed mapping needs updating.

## Known limits of neutrality

- **Linux only.** macOS and Windows sandboxes expose different primitives; agents running there are not covered. Agents running remotely (vendor cloud) could not be observed by the proposed local collector.
- **Observed ≠ intended.** From supplied evidence, the engine can report that a process has no `CAP_SYS_ADMIN` and a read-only root mount record; it cannot say whether the vendor's sandbox is correct, complete or still active at the next tool call.
- **Network egress and file-level policy** (for example Landlock rulesets, LSM policy, proxies) are not visible in the collected metadata set. Vendors commonly rely on these; reports must keep them INCONCLUSIVE/out of scope until dedicated probes exist.
- **Containers and wrappers** (bubblewrap-style user namespaces, Docker, gVisor) change what `/proc` shows: capabilities and uid 0 can be harmless inside a user namespace, and the current snapshot does not collect id mappings. Expect false BLOCKs until `uid_map`/`gid_map` probes are added.
- **Self-reporting risk.** If the agent or its wrapper produces the snapshot, the snapshot is attacker-controlled. Independence of the collector is a precondition for meaningful assurance.

## Recommended next steps

1. A live read-only collector for an operator-supplied PID, producing the same envelope under a new schema version.
2. Add `uid_map`/`gid_map` probes to interpret ids and capabilities inside user namespaces.
3. Prototype one declarative adapter *as data* against a vendor document, behind the review gate, to test whether the declared/observed split holds without code in the core.
4. Only then consider process-tree subjects.
