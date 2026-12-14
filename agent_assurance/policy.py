"""Static assessment of agent security declarations; never executes agent code."""
from typing import Any

class PolicyError(ValueError):
    pass

EXPECTED = {
    "identity": {"dedicated_user", "privileged"},
    "filesystem": {"read_only_root", "writable_directories"},
    "network": {"default_deny"},
    "credentials": {"shared_with_operator", "external_secret_store"},
    "approvals": {"human_required_for_high_risk"},
}

def assess(value: Any) -> dict:
    if not isinstance(value, dict) or set(value) != {"version", "agent", *EXPECTED}:
        raise PolicyError("invalid policy schema")
    if value["version"] != "agent-assurance/v0":
        raise PolicyError("unsupported schema version")
    if (not isinstance(value["agent"], str) or not value["agent"].strip()
            or not value["agent"].isprintable() or len(value["agent"]) > 120):
        raise PolicyError("invalid agent name")
    for section, names in EXPECTED.items():
        obj = value[section]
        if not isinstance(obj, dict) or set(obj) != names:
            raise PolicyError("invalid section: " + section)
        if any(type(v) is not bool for v in obj.values()):
            raise PolicyError("boolean fields required: " + section)
    i, f, n, c, a = (value[s] for s in EXPECTED)
    findings = []
    def add(rule, severity, recommendation):
        findings.append({"rule": rule, "severity": severity, "recommendation": recommendation})
    if not i["dedicated_user"] or i["privileged"]:
        add("IDENTITY-001", "BLOCK", "Use a dedicated nonprivileged agent identity")
    if not f["read_only_root"]:
        add("FILESYSTEM-001", "BLOCK", "Require a read-only filesystem root")
    if f["writable_directories"]:
        add("FILESYSTEM-002", "BLOCK", "Directory writes may allow rename/unlink of adjacent files")
    if not n["default_deny"]:
        add("NETWORK-001", "REVIEW", "Restrict and independently test agent egress")
    if c["shared_with_operator"]:
        add("CREDENTIALS-001", "BLOCK", "Do not share operator credentials with agents")
    if not c["external_secret_store"]:
        add("CREDENTIALS-002", "REVIEW", "Prefer separate least-privilege short-lived credentials")
    if not a["human_required_for_high_risk"]:
        add("APPROVALS-001", "BLOCK", "Require human approval for high-risk actions")
    findings.sort(key=lambda x: x["rule"])
    return {
        "schema": "agent-assurance/report/v0",
        "agent": value["agent"],
        "decision": "BLOCK" if any(x["severity"] == "BLOCK" for x in findings) else "REVIEW",
        "verified_runtime": False,
        "findings": findings,
        "limitations": ["Declarations only; no runtime security properties have been verified."]
    }
