"""Synthetic snapshot builders. All data is invented; nothing is read from a real process."""
import copy

SUBJECT_PID = 4242
START_TICKS = 987654

NS = {"user": 4026532500, "mnt": 4026532501, "pid": 4026532502, "net": 4026532503}
INSPECTOR_NS = {"user": 4026531837, "mnt": 4026531841, "pid": 4026531836, "net": 4026531840}


def collected(text):
    return {"state": "collected", "text": text}


def unavailable(reason="permission_denied"):
    return {"state": "unavailable", "reason": reason}


def stat_text(pid=SUBJECT_PID, comm="agent-worker", start=START_TICKS, ppid=4100, state="S"):
    tokens = [state, ppid, pid, pid, 0, -1, 4194560, 1200, 0, 0, 0, 10, 5, 0, 0, 20, 0, 1, 0, start,
              12345678, 1500, 18446744073709551615, 1, 1, 0]
    tokens += [0] * (50 - len(tokens))
    return "%d (%s) %s\n" % (pid, comm, " ".join(str(t) for t in tokens))


def status_text(pid=SUBJECT_PID, tgid=None, ppid=4100, uid=(1001,) * 4, gid=(1001,) * 4,
                cap_eff=0, cap_prm=0, cap_bnd=0, cap_amb=0, no_new_privs=1, seccomp=2,
                cap_inh=0, name="agent-worker", state="S (sleeping)"):
    lines = ["Name:\t" + name, "Umask:\t0022"] + ([] if state is None else ["State:\t" + state]) + [
             "Tgid:\t%d" % (pid if tgid is None else tgid), "Ngid:\t0", "Pid:\t%d" % pid,
             "PPid:\t%d" % ppid, "TracerPid:\t0",
             "Uid:\t" + "\t".join(map(str, uid)), "Gid:\t" + "\t".join(map(str, gid)),
             "FDSize:\t64", "Groups:\t1001"]
    for label, value in (("CapInh", cap_inh), ("CapPrm", cap_prm), ("CapEff", cap_eff),
                         ("CapBnd", cap_bnd), ("CapAmb", cap_amb)):
        if value is not None:
            lines.append("%s:\t%016x" % (label, value))
    if no_new_privs is not None:
        lines.append("NoNewPrivs:\t%d" % no_new_privs)
    if seccomp is not None:
        lines.append("Seccomp:\t%d" % seccomp)
    return "\n".join(lines) + "\n"


MOUNTINFO = (
    "24 1 8:1 / / ro,relatime shared:1 - ext4 /dev/sda1 ro\n"
    "25 24 0:5 / /proc rw,nosuid,nodev,noexec,relatime shared:2 - proc proc rw\n"
    "26 24 0:6 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n"
)


def baseline():
    """Unprivileged, hardened, isolated, read-only root. Still REVIEW: nothing is ever a PASS."""
    return {
        "schema": "agent-assurance/process-snapshot/v1",
        "snapshot_id": "synthetic-baseline-001",
        "synthetic": True,
        "subject": {"pid": SUBJECT_PID},
        "probes": {
            "stat_before": collected(stat_text()),
            "status": collected(status_text()),
            "ns_user": collected("user:[%d]" % NS["user"]),
            "ns_mnt": collected("mnt:[%d]" % NS["mnt"]),
            "ns_pid": collected("pid:[%d]" % NS["pid"]),
            "ns_net": collected("net:[%d]" % NS["net"]),
            "mountinfo": collected(MOUNTINFO),
            "stat_after": collected(stat_text()),
        },
        "inspector_probes": {
            "ns_user": collected("user:[%d]" % INSPECTOR_NS["user"]),
            "ns_mnt": collected("mnt:[%d]" % INSPECTOR_NS["mnt"]),
            "ns_pid": collected("pid:[%d]" % INSPECTOR_NS["pid"]),
            "ns_net": collected("net:[%d]" % INSPECTOR_NS["net"]),
        },
    }


def privileged():
    snap = baseline()
    snap["snapshot_id"] = "synthetic-privileged-001"
    snap["probes"]["status"] = collected(status_text(
        uid=(0, 0, 0, 0), gid=(0, 0, 0, 0), cap_eff=(1 << 21) | (1 << 19), cap_prm=(1 << 21) | (1 << 19),
        cap_bnd=(1 << 41) - 1, no_new_privs=0, seccomp=0))
    snap["probes"]["ns_net"] = collected("net:[%d]" % INSPECTOR_NS["net"])
    snap["probes"]["mountinfo"] = collected(
        MOUNTINFO.replace("/ ro,relatime", "/ rw,relatime").replace("/dev/sda1 ro", "/dev/sda1 rw"))
    return snap


def incomplete():
    snap = baseline()
    snap["snapshot_id"] = "synthetic-incomplete-001"
    snap["probes"]["status"] = collected(status_text(no_new_privs=None, seccomp=None, cap_amb=None))
    snap["probes"]["ns_net"] = unavailable("permission_denied")
    snap["probes"]["ns_user"] = unavailable("unsupported")
    snap["probes"]["mountinfo"] = unavailable("not_collected")
    return snap


def pid_reuse():
    snap = baseline()
    snap["snapshot_id"] = "synthetic-pid-reuse-001"
    snap["probes"]["stat_after"] = collected(stat_text(start=START_TICKS + 5000, comm="other-program"))
    # Adverse values that belong to the *new* process must not be attributed to the subject.
    snap["probes"]["status"] = collected(status_text(uid=(0, 0, 0, 0), cap_eff=(1 << 21)))
    return snap


EXAMPLES = {"baseline.json": baseline, "privileged.json": privileged,
            "incomplete.json": incomplete, "pid-reuse.json": pid_reuse}


def mutate(snap, **probe_texts):
    """Return a deep copy with the given probes replaced by collected text."""
    out = copy.deepcopy(snap)
    for name, text in probe_texts.items():
        out["probes"][name] = collected(text)
    return out
