"""Strict, versioned envelope for synthetic Linux process snapshots (V1a).

The envelope is the outer trust boundary: any structural violation rejects the whole
snapshot (fail closed). The kernel-format text carried inside it is validated later, per
probe, by ``procparse`` so one malformed probe cannot hide or upgrade the others.
Error messages are static and never contain supplied data.
"""
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Optional

SCHEMA = "agent-assurance/process-snapshot/v1"

PROBES = ("stat_before", "status", "ns_user", "ns_mnt", "ns_pid", "ns_net", "mountinfo", "stat_after")
INSPECTOR_PROBES = ("ns_user", "ns_mnt", "ns_pid", "ns_net")
UNAVAILABLE_REASONS = ("permission_denied", "not_found", "process_exited", "unsupported", "not_collected")

# Per-probe text ceilings (characters). Namespace links and stat are tiny by construction.
TEXT_LIMITS = {"stat_before": 4096, "stat_after": 4096, "status": 16384, "mountinfo": 65536,
               "ns_user": 64, "ns_mnt": 64, "ns_pid": 64, "ns_net": 64}

MAX_PID = 4194304  # Linux PID_MAX_LIMIT on 64-bit
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


class SnapshotError(ValueError):
    """Envelope violates the schema. The message is always a fixed string."""


@dataclass(frozen=True)
class Probe:
    state: str  # "collected" | "unavailable"
    text: Optional[str]
    reason: Optional[str]


@dataclass(frozen=True)
class Snapshot:
    snapshot_id: str
    subject_pid: int
    probes: dict
    inspector_probes: dict
    sha256: str


def _keys(obj, expected, what):
    if not isinstance(obj, dict) or set(obj) != set(expected):
        raise SnapshotError("invalid %s" % what)


def _probe(obj, name, limits):
    if not isinstance(obj, dict) or obj.get("state") not in ("collected", "unavailable"):
        raise SnapshotError("invalid probe state")
    if obj["state"] == "collected":
        _keys(obj, ("state", "text"), "collected probe")
        text = obj["text"]
        if not isinstance(text, str) or len(text) > limits[name]:
            raise SnapshotError("invalid probe text")
        return Probe("collected", text, None)
    _keys(obj, ("state", "reason"), "unavailable probe")
    if obj["reason"] not in UNAVAILABLE_REASONS:
        raise SnapshotError("invalid unavailable reason")
    return Probe("unavailable", None, obj["reason"])


def _probe_map(obj, names, what):
    _keys(obj, names, what)
    return {name: _probe(obj[name], name, TEXT_LIMITS) for name in names}


def parse_snapshot(value):
    """Validate a decoded JSON value and return a ``Snapshot``.

    Every key is mandatory: a probe that was not collected must say so explicitly, so absence
    can never be mistaken for compliance. ``synthetic`` must be the boolean ``true``; V1a
    refuses to label anything else as input.
    """
    _keys(value, ("schema", "snapshot_id", "synthetic", "subject", "probes", "inspector_probes"),
          "snapshot")
    if value["schema"] != SCHEMA:
        raise SnapshotError("unsupported snapshot schema")
    if value["synthetic"] is not True:
        raise SnapshotError("V1a accepts synthetic snapshots only")
    snapshot_id = value["snapshot_id"]
    if not isinstance(snapshot_id, str) or _ID.fullmatch(snapshot_id) is None:
        raise SnapshotError("invalid snapshot id")
    _keys(value["subject"], ("pid",), "subject")
    pid = value["subject"]["pid"]
    if type(pid) is not int or not 1 <= pid <= MAX_PID:
        raise SnapshotError("invalid subject pid")
    probes = _probe_map(value["probes"], PROBES, "probe set")
    inspector = _probe_map(value["inspector_probes"], INSPECTOR_PROBES, "inspector probe set")
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return Snapshot(snapshot_id, pid, probes, inspector,
                    hashlib.sha256(canonical.encode("ascii")).hexdigest())
