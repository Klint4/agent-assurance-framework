"""Deterministic assessment of a synthetic Linux process snapshot.

Pure computation over already-supplied text: no file, process, network or clock access.
The decision is never PASS. ``OBSERVED`` means a value was read from attributable,
internally consistent evidence; it does not mean the value is safe.

Attribution has two layers, reported as two properties:

* ``subject.stat_bracket``: both ``stat`` samples parse, name the subject PID, show a live
  task and agree on the start time. This detects PID reuse between the two samples. It does
  not prove that the probes read in between came from the same task.
* ``subject.identity_stable``: the bracket holds AND ``status`` corroborates it (same PID,
  thread-group leader, a parent seen by one of the stat samples, not dead). Every other
  property is attributed to the subject only when this corroborated identity is OBSERVED.

Status precedence for a property that depends on a probe:
  1. probe unavailable                  -> UNAVAILABLE (reason from the collector)
  2. subject identity not established   -> INCONCLUSIVE (values are not attributed to the subject)
  3. probe present but malformed        -> INCONCLUSIVE
  4. evidence violates a kernel invariant -> INCONCLUSIVE (contradictory_evidence)
  5. expected kernel field absent       -> UNAVAILABLE (field_absent)
  6. otherwise                          -> OBSERVED

Every property that is not OBSERVED, apart from write confinement (never assessable in
this version), produces an explicit REVIEW finding so that missing evidence is visible in
the findings list, not only in the property list.
"""
import hashlib
import json

from . import __version__, capabilities
from .procparse import (NS_KINDS, ParseError, capability_contradictions, parse_mountinfo,
                        parse_ns_link, parse_stat, parse_status)
from .snapshot import SCHEMA as SNAPSHOT_SCHEMA, parse_snapshot

REPORT_SCHEMA = "agent-assurance/process-assessment/v2"

OBSERVED, UNAVAILABLE, INCONCLUSIVE = "OBSERVED", "UNAVAILABLE", "INCONCLUSIVE"

DEAD_STATES = frozenset("ZXx")  # zombie / dead: no longer running code, attributes are stale

NOT_ASSESSABLE = frozenset({"filesystem.write_confinement"})
IDENTITY_PROPERTIES = frozenset({"subject.stat_bracket", "subject.identity_stable"})
UNREPORTABLE_FSTYPE = "(unreportable)"

# Fixed provenance labels. Deliberately not real filesystem paths.
SOURCES = {"stat_before": "proc.stat", "stat_after": "proc.stat", "status": "proc.status",
           "ns_user": "proc.ns.user", "ns_mnt": "proc.ns.mnt", "ns_pid": "proc.ns.pid",
           "ns_net": "proc.ns.net", "mountinfo": "proc.mountinfo"}

LIMITATIONS = (
    "Synthetic input only; the snapshot is unauthenticated and its collector is not verified.",
    "No runtime security property has been verified; OBSERVED is not a pass.",
    "Evidence is a point-in-time sample; a later change is not detected.",
    "Process start time bounds PID reuse within one boot only; boot identity is not recorded.",
    "The stat bracket detects PID reuse between two samples; it does not prove that the probes "
    "read in between came from the same task.",
    "Ids and capabilities are as seen by the reader; user-namespace id mappings are not collected, "
    "so a BLOCK on uid 0 or a capability can be a conservative false alarm.",
    "Only the thread-group leader is described; other threads may hold different credentials.",
    "A separate namespace does not prove isolation; a read-only flag does not prove write confinement.",
    "Mount records describe flags only; they do not show whether a path is reachable or writable.",
    "Network egress, ACLs, LSM policy, seccomp filter contents and file permissions are not assessed.",
    "The high-risk capability list is an unreviewed author judgement.",
)


def evidence_hash(text):
    """SHA-256 of the JSON string encoding, so lone surrogates and control bytes hash safely."""
    return hashlib.sha256(json.dumps(text, ensure_ascii=True).encode("ascii")).hexdigest()


def _effectively_readonly(mount):
    """Writes through this mount fail if either the mount or its superblock is read-only.

    Other mounts of the same superblock may still be writable, which is why write
    confinement is never concluded from mount flags alone.
    """
    return mount.readonly or mount.superblock_readonly


class _Parsed:
    __slots__ = ("probe", "name", "state", "value", "reason")

    def __init__(self, name, probe, parser):
        self.name, self.probe, self.value, self.reason = name, probe, None, None
        if probe.state == "unavailable":
            self.state, self.reason = "unavailable", probe.reason
            return
        try:
            self.value = parser(probe.text)
            self.state = "ok"
        except ParseError:
            self.state, self.reason = "malformed", "malformed_evidence"


class _Assessor:
    def __init__(self, snap):
        self.snap = snap
        p, i = snap.probes, snap.inspector_probes
        self.stat_before = _Parsed("stat_before", p["stat_before"], parse_stat)
        self.stat_after = _Parsed("stat_after", p["stat_after"], parse_stat)
        self.status = _Parsed("status", p["status"], parse_status)
        self.mountinfo = _Parsed("mountinfo", p["mountinfo"], parse_mountinfo)
        self.ns = {k: _Parsed("ns_" + k, p["ns_" + k], lambda t, k=k: parse_ns_link(k, t))
                   for k in NS_KINDS}
        self.ns_ref = {k: _Parsed("ns_" + k, i["ns_" + k], lambda t, k=k: parse_ns_link(k, t))
                       for k in NS_KINDS}
        self.bracket = self._stat_bracket()
        self.identity = self._corroborated_identity()
        self.contradictory_ns = self._contradictory_namespaces()
        self.cap_contradictions = (capability_contradictions(self.status.value)
                                   if self.status.state == "ok" else frozenset())
        self.attribution = [self.stat_before, self.stat_after, self.status]
        self.properties = []
        self.findings = []

    # -- identity -----------------------------------------------------------------------
    def _stat_bracket(self):
        before, after = self.stat_before, self.stat_after
        for stat in (before, after):
            if stat.state == "unavailable":
                return UNAVAILABLE, stat.reason
        for stat in (before, after):
            if stat.state == "malformed":
                return INCONCLUSIVE, "malformed_evidence"
        if before.value.state in DEAD_STATES or after.value.state in DEAD_STATES:
            return INCONCLUSIVE, "subject_not_alive"
        pid = self.snap.subject_pid
        if before.value.pid != pid or after.value.pid != pid:
            return INCONCLUSIVE, "identity_contradiction"
        if before.value.start_time_ticks != after.value.start_time_ticks:
            return INCONCLUSIVE, "pid_reuse_suspected"
        return OBSERVED, None

    def _corroborated_identity(self):
        if self.bracket[0] != OBSERVED:
            return self.bracket
        if self.status.state != "ok":
            return INCONCLUSIVE, "identity_not_corroborated"
        s, pid = self.status.value, self.snap.subject_pid
        if s.pid != pid:
            return INCONCLUSIVE, "identity_contradiction"
        if s.tgid != s.pid:
            return INCONCLUSIVE, "subject_not_thread_group_leader"
        if s.ppid not in (self.stat_before.value.ppid, self.stat_after.value.ppid):
            return INCONCLUSIVE, "identity_contradiction"
        if s.state in DEAD_STATES:
            return INCONCLUSIVE, "subject_not_alive"
        return OBSERVED, None

    def _contradictory_namespaces(self):
        """Namespace inode numbers come from one kernel-wide allocator, so one number can never
        identify two different namespace kinds. Seeing that means the evidence is inconsistent.

        Returns {kind: [(side, parsed probe), ...]} listing, for each affected kind, the probes
        of OTHER kinds that collide with it, so they can be cited in provenance."""
        owners = {}
        for side, group in (("subject", self.ns), ("inspector", self.ns_ref)):
            for kind, parsed in group.items():
                if parsed.state == "ok":
                    owners.setdefault(parsed.value, []).append((kind, side, parsed))
        conflicts = {}
        for entries in owners.values():
            kinds = {kind for kind, _, _ in entries}
            if len(kinds) > 1:
                for kind in kinds:
                    conflicts.setdefault(kind, []).extend(
                        (side, parsed) for other, side, parsed in entries if other != kind)
        return conflicts

    # -- property plumbing --------------------------------------------------------------
    @staticmethod
    def _entry(item, role, fields=()):
        entry = {"probe": item.name, "source": SOURCES[item.name], "role": role}
        if item.probe.state == "collected":
            entry["sha256"] = evidence_hash(item.probe.text)
        else:
            entry["sha256"] = None
            entry["unavailable_reason"] = item.probe.reason
        if fields:
            entry["fields"] = list(fields)
        return entry

    def _prov(self, subject, inspector=(), fields=(), attribution=True):
        """Provenance with explicit roles: ``subject`` evidence about the assessed process,
        ``inspector`` reference evidence about the collector, and ``attribution`` evidence
        that ties the subject evidence to the subject (the stat bracket and status)."""
        out = [self._entry(item, "subject", fields) for item in subject]
        out += [self._entry(item, "inspector") for item in inspector]
        if attribution:
            out += [self._entry(item, "attribution") for item in self.attribution
                    if item not in subject]
        return out

    def _add(self, pid, status, reason, value, provenance):
        prop = {"id": pid, "status": status, "provenance": provenance}
        if reason is not None:
            prop["reason"] = reason
        if value is not None:
            prop["value"] = value
        self.properties.append(prop)
        return status == OBSERVED

    def _gate(self, pid, items, provenance):
        """Apply precedence rules 1-3. Returns True when the caller may read item values."""
        for item in items:
            if item.state == "unavailable":
                return self._add(pid, UNAVAILABLE, item.reason, None, provenance)
        if self.identity[0] != OBSERVED:
            return self._add(pid, INCONCLUSIVE, "subject_identity_not_established", None, provenance)
        for item in items:
            if item.state == "malformed":
                return self._add(pid, INCONCLUSIVE, item.reason, None, provenance)
        return True

    def _finding(self, rule, severity, prop, message):
        self.findings.append({"rule": rule, "severity": severity, "property": prop, "message": message})

    # -- properties ---------------------------------------------------------------------
    def run(self):
        self._subject_identity()
        self._credentials()
        self._capabilities()
        self._hardening()
        self._namespaces()
        self._filesystem()
        self._evidence_gaps()
        self.properties.sort(key=lambda p: p["id"])
        self.findings.sort(key=lambda f: (f["rule"], f["property"]))
        return self._report()

    def _subject_identity(self):
        stats = [self.stat_before, self.stat_after]
        status, reason = self.bracket
        value = None
        if status == OBSERVED:
            value = {"pid": self.snap.subject_pid,
                     "start_time_ticks": self.stat_before.value.start_time_ticks}
        self._add("subject.stat_bracket", status, reason, value,
                  [self._entry(item, "attribution") for item in stats])
        status, reason = self.identity
        value = None
        if status == OBSERVED:
            value = {"pid": self.snap.subject_pid, "thread_group_leader": True,
                     "start_time_ticks": self.stat_before.value.start_time_ticks}
        self._add("subject.identity_stable", status, reason, value,
                  [self._entry(item, "attribution") for item in self.attribution])
        if status != OBSERVED:
            self._finding("PROC-EVIDENCE-001", "REVIEW", "subject.identity_stable",
                          "Subject identity could not be established; no value is attributed to it")

    def _credentials(self):
        fields = ("Uid", "Gid")
        prov = self._prov([self.status], fields=fields)
        if not self._gate("identity.credentials", [self.status], prov):
            return
        s = self.status.value
        self._add("identity.credentials", OBSERVED, None,
                  {"uid": {"real": s.uid[0], "effective": s.uid[1], "saved": s.uid[2], "filesystem": s.uid[3]},
                   "gid": {"real": s.gid[0], "effective": s.gid[1], "saved": s.gid[2], "filesystem": s.gid[3]}},
                  prov)
        if 0 in s.uid:
            self._finding("PROC-IDENTITY-001", "BLOCK", "identity.credentials",
                          "A uid slot (real, effective, saved or filesystem) is 0 as seen by the reader")
        if 0 in s.gid:
            self._finding("PROC-IDENTITY-002", "REVIEW", "identity.credentials",
                          "A gid slot is 0 (root group)")

    def _capabilities(self):
        for label, attr, field_name in (("effective", "cap_effective", "CapEff"),
                                        ("permitted", "cap_permitted", "CapPrm"),
                                        ("bounding", "cap_bounding", "CapBnd"),
                                        ("ambient", "cap_ambient", "CapAmb")):
            pid = "capabilities." + label
            prov = self._prov([self.status], fields=(field_name,))
            if not self._gate(pid, [self.status], prov):
                continue
            if label in self.cap_contradictions:
                self._add(pid, INCONCLUSIVE, "contradictory_evidence", None, prov)
                continue
            mask = getattr(self.status.value, attr)
            if mask is None:
                self._add(pid, UNAVAILABLE, "field_absent", None, prov)
                continue
            names = capabilities.decode(mask)
            self._add(pid, OBSERVED, None, {"mask": "0x%016x" % mask, "names": list(names)}, prov)
            risky = sorted(n for n in names if n in capabilities.HIGH_RISK)
            if label in ("effective", "permitted") and risky:
                self._finding("PROC-CAP-001", "BLOCK", pid, "High-risk capabilities held: " + ", ".join(risky))
            elif label == "effective" and names:
                self._finding("PROC-CAP-002", "REVIEW", pid, "Non-empty effective capability set")
            elif label == "ambient" and names:
                self._finding("PROC-CAP-003", "REVIEW", pid,
                              "Ambient capabilities are kept across an unprivileged execve "
                              "(a program with no file capabilities and no set-user/group-ID change)")
            elif label == "bounding" and risky:
                self._finding("PROC-CAP-004", "REVIEW", pid,
                              "Bounding set permits high-risk capabilities: " + ", ".join(risky))

    def _hardening(self):
        for pid, attr, field_name in (("hardening.no_new_privs", "no_new_privs", "NoNewPrivs"),
                                      ("hardening.seccomp", "seccomp", "Seccomp")):
            prov = self._prov([self.status], fields=(field_name,))
            if not self._gate(pid, [self.status], prov):
                continue
            raw = getattr(self.status.value, attr)
            if raw is None:
                self._add(pid, UNAVAILABLE, "field_absent", None, prov)
                continue
            if attr == "no_new_privs":
                self._add(pid, OBSERVED, None, {"enabled": raw == 1}, prov)
                if raw == 0:
                    self._finding("PROC-HARDENING-001", "REVIEW", pid, "no_new_privs is not set")
            else:
                self._add(pid, OBSERVED, None, {"mode": ("disabled", "strict", "filter")[raw]}, prov)
                if raw == 0:
                    self._finding("PROC-HARDENING-002", "REVIEW", pid, "seccomp is disabled")

    def _namespaces(self):
        for kind in NS_KINDS:
            pid = "namespaces." + kind
            items = [self.ns[kind], self.ns_ref[kind]]
            prov = self._prov([self.ns[kind]], inspector=[self.ns_ref[kind]])
            if not self._gate(pid, items, prov):
                continue
            if kind in self.contradictory_ns:
                prov = prov + [self._entry(parsed, "conflicting_" + side)
                               for side, parsed in self.contradictory_ns[kind]]
                self._add(pid, INCONCLUSIVE, "contradictory_evidence", None, prov)
                continue
            subject, reference = self.ns[kind].value, self.ns_ref[kind].value
            shared = subject == reference
            self._add(pid, OBSERVED, None,
                      {"subject_inode": subject, "inspector_inode": reference, "shared_with_inspector": shared},
                      prov)
            if shared:
                self._finding("PROC-NS-001", "REVIEW", pid, "Subject shares this namespace with the inspector")

    def _filesystem(self):
        items = [self.mountinfo]
        prov = self._prov(items)
        if self._gate("filesystem.root_mount", items, prov):
            roots = [m for m in self.mountinfo.value if m.mount_point == "/"]
            if len(roots) != 1:
                self._add("filesystem.root_mount", INCONCLUSIVE,
                          "ambiguous_evidence" if roots else "root_mount_not_visible", None, prov)
            else:
                root = roots[0]
                self._add("filesystem.root_mount", OBSERVED, None,
                          {"fstype": root.fstype or UNREPORTABLE_FSTYPE, "readonly": root.readonly,
                           "superblock_readonly": root.superblock_readonly,
                           "effectively_readonly": _effectively_readonly(root)}, prov)
                if not _effectively_readonly(root):
                    self._finding("PROC-FS-001", "BLOCK", "filesystem.root_mount",
                                  "Root mount record is writable (neither mount nor superblock is read-only)")
        if self._gate("filesystem.rw_mounts", items, prov):
            rw = [m for m in self.mountinfo.value if not _effectively_readonly(m)]
            self._add("filesystem.rw_mounts", OBSERVED, None,
                      {"count": len(rw), "fstypes": sorted({m.fstype or UNREPORTABLE_FSTYPE for m in rw})},
                      prov)
            if any(m.mount_point != "/" for m in rw):
                self._finding("PROC-FS-002", "REVIEW", "filesystem.rw_mounts",
                              "Mount records with writable flags other than the root mount are listed")
        # Write confinement also depends on ACLs, capabilities, mount propagation and races.
        self._add("filesystem.write_confinement", INCONCLUSIVE, "not_assessable_in_v1a", None, [])

    def _evidence_gaps(self):
        """Make every decision-relevant gap visible as a finding. Properties blocked only by the
        missing identity are covered by PROC-EVIDENCE-001 and are not repeated one by one."""
        for prop in self.properties:
            if (prop["status"] == OBSERVED or prop["id"] in NOT_ASSESSABLE
                    or prop["id"] in IDENTITY_PROPERTIES
                    or prop.get("reason") == "subject_identity_not_established"):
                continue
            self._finding("PROC-EVIDENCE-002", "REVIEW", prop["id"],
                          "Evidence is %s (%s); no conclusion is drawn for this property"
                          % (prop["status"].lower(), prop["reason"]))

    # -- report -------------------------------------------------------------------------
    def _report(self):
        counts = {OBSERVED: 0, UNAVAILABLE: 0, INCONCLUSIVE: 0}
        for prop in self.properties:
            counts[prop["status"]] += 1
        assessable_complete = all(p["status"] == OBSERVED for p in self.properties
                                  if p["id"] not in NOT_ASSESSABLE)
        return {
            "schema": REPORT_SCHEMA,
            "tool": {"name": "agent-assurance", "version": __version__},
            "snapshot": {"schema": SNAPSHOT_SCHEMA, "id": self.snap.snapshot_id,
                         "sha256": self.snap.sha256, "synthetic": True},
            "subject": {"pid": self.snap.subject_pid},
            "decision": "BLOCK" if any(f["severity"] == "BLOCK" for f in self.findings) else "REVIEW",
            "verified_runtime": False,
            "evidence_complete": assessable_complete,
            "evidence_summary": {k.lower(): v for k, v in counts.items()},
            "properties": self.properties,
            "findings": self.findings,
            "limitations": list(LIMITATIONS),
        }


def assess_snapshot(value):
    """Validate a decoded snapshot and return a report. Raises ``SnapshotError`` on a bad envelope."""
    return _Assessor(parse_snapshot(value)).run()
