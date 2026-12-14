"""Strict parsers for selected Linux /proc text formats.

Pure functions over ``str``: no file, network or process access. Input is treated as
untrusted (a monitored process controls its own ``comm`` and may influence mount
paths). Every failure raises ``ParseError`` with a static message that never contains
the offending input; parsers raise nothing else.

Supported format profile (documented in docs/SNAPSHOT_SCHEMA.md): Linux >= 3.5 ``stat``
layout (exactly 52 fields), ``status`` key/value lines, ``mountinfo`` as printed by
``show_mountinfo`` and namespace links as printed by ``ns_get_name``. Text outside this
profile is rejected, which makes the dependent properties INCONCLUSIVE, never favourable.

Fields the monitored process can influence (``Name``, ``comm``, mount paths, mount sources,
filesystem-specific superblock options) are treated as opaque: they are length-bounded and
structurally checked, but unusual characters in them never invalidate the kernel-generated
fields that the assessment consumes.

Deliberately avoided: ``str.splitlines`` (it splits on U+2028, VT, FF and others the
kernel never emits), ``re.match`` with ``$`` (matches before a trailing newline),
``str.isdigit``/``int()`` on unvalidated text (accept Unicode digits and ``1_0``).
"""
import re
from dataclasses import dataclass, field
from typing import Optional

U32 = 2 ** 32 - 1
INT_MAX = 2 ** 31 - 1
U64 = 2 ** 64 - 1

STATUS_MAX_CHARS = 16384
STATUS_MAX_LINES = 256
STAT_MAX_CHARS = 4096
STAT_FIELDS = 52  # Linux >= 3.5: pid, comm and 50 further fields
COMM_MAX_BYTES = 63  # rendered kernel-thread/workqueue names use a 64-byte buffer
MOUNTINFO_MAX_CHARS = 65536
MOUNTINFO_MAX_LINES = 512

NS_KINDS = ("user", "mnt", "pid", "net")


class ParseError(ValueError):
    """Malformed or contradictory kernel-format text; the message never echoes input."""


_UINT = re.compile(r"[0-9]{1,20}")
_SINT = re.compile(r"-?[0-9]{1,20}")
_HEX64 = re.compile(r"[0-9a-f]{16}")
_STATUS_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_STATUS_STATE = re.compile(r"\t([A-Za-z]) \(([a-z ]{1,24})\)")
# Exact letter/description pairs printed by task_state_array (fs/proc/array.c), current and
# Linux 3.x spellings. A letter with another description is not kernel output.
_STATE_PAIRS = frozenset({("R", "running"), ("S", "sleeping"), ("D", "disk sleep"), ("T", "stopped"),
                          ("t", "tracing stop"), ("X", "dead"), ("x", "dead"), ("Z", "zombie"),
                          ("P", "parked"), ("I", "idle"), ("K", "wakekill"), ("W", "waking"),
                          ("W", "paging")})
_STAT_HEAD = re.compile(r"([0-9]{1,10}) \(")
_STAT_STATES = frozenset("RSDTtXxZPIKW")
_NS_LINK = re.compile(r"(user|mnt|pid|net):\[([0-9]{1,20})\]")
_MAJMIN = re.compile(r"[0-9]{1,10}:[0-9]{1,10}")
_MOUNT_TAG = re.compile(r"[a-z_]{1,32}(?::[0-9]{1,10})?")
# Propagation tags the kernel prints (show_mountinfo). A known tag must have its exact form;
# a well-formed unknown tag is ignored so a newer kernel does not invalidate the record.
# Peer-group ids are allocated from 1 (mnt_alloc_group_id), so 0 is never printed.
_KNOWN_TAGS = {"shared": re.compile(r"shared:[1-9][0-9]{0,9}"), "master": re.compile(r"master:[1-9][0-9]{0,9}"),
               "propagate_from": re.compile(r"propagate_from:[1-9][0-9]{0,9}"),
               "unbindable": re.compile(r"unbindable")}
_MOUNT_OPT = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_FSTYPE_REPORTABLE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,31}")
# Two different kernel escaping grammars (fs/proc_namespace.c, fs/seq_file.c):
#  * root and mount point: seq_dentry()/seq_path_root() escape space, tab, newline, backslash;
#    '#' and other bytes (including other control characters) are printed raw.
#  * source and filesystem type: mangle() escapes space, tab, newline, backslash and '#'.
# A backslash is therefore only valid as the start of one of the listed octal escapes.
_PATH_TOKEN = re.compile(r"(?:[^\\ \t\n\x00]|\\(?:040|011|012|134))+")
_MANGLED_TOKEN = re.compile(r"(?:[^\\ \t\n\x00#]|\\(?:040|011|012|134|043))+")
# The source field is printed by mangle() or, when the filesystem has one, by its own
# show_devname() callback with its own escaping (btrfs, for example, leaves '#' raw). The
# source is never retained, so it is only checked structurally: any token without raw space,
# tab, newline or NUL whose backslashes start octal escapes. It may be EMPTY: Linux prints an
# empty device name as nothing (seen for tmpfs), which leaves two adjacent spaces.
_SOURCE_TOKEN = re.compile(r"(?:[^\\ \t\n\x00]|\\[0-7]{3})*")
# nsfs prints its root as the namespace name and inode (ns_dname/ns_get_name in fs/nsfs.c).
_NSFS_ROOT = re.compile(r"(?:cgroup|ipc|mnt|net|pid|pid_for_children|time|time_for_children|user|uts)"
                        r":\[([0-9]{1,10})\]")
_MOUNT_ESCAPE = re.compile(r"\\(040|011|012|134|043)")
_UNESCAPE = {"040": " ", "011": "\t", "012": "\n", "134": "\\", "043": "#"}


def _uint(token, maximum):
    if _UINT.fullmatch(token) is None:
        raise ParseError("invalid unsigned integer")
    value = int(token)
    if value > maximum:
        raise ParseError("integer out of range")
    return value


def _require_text(text, max_chars):
    if not isinstance(text, str):
        raise ParseError("text required")
    if len(text) > max_chars:
        raise ParseError("text exceeds size limit")
    if "\x00" in text:
        raise ParseError("NUL byte in text")


def _single_value(fields, key, maximum):
    raw = fields[key]
    if not raw.startswith("\t"):
        raise ParseError("malformed status value")
    return _uint(raw[1:], maximum)


def _id_tuple(fields, key):
    raw = fields[key]
    if not raw.startswith("\t"):
        raise ParseError("malformed status value")
    tokens = raw[1:].split("\t")
    if len(tokens) != 4:
        raise ParseError("expected four ids")
    return tuple(_uint(token, U32) for token in tokens)


def _cap_mask(fields, key):
    if key not in fields:
        return None
    raw = fields[key]
    if not raw.startswith("\t") or _HEX64.fullmatch(raw[1:]) is None:
        raise ParseError("malformed capability mask")
    return int(raw[1:], 16)


@dataclass(frozen=True)
class ProcStatus:
    pid: int
    tgid: int
    ppid: int
    uid: tuple  # real, effective, saved, filesystem (as seen in the reader's user namespace)
    gid: tuple
    state: Optional[str]  # one-letter task state from the State line; None if the line is absent
    cap_inheritable: Optional[int]
    cap_permitted: Optional[int]
    cap_effective: Optional[int]
    cap_bounding: Optional[int]
    cap_ambient: Optional[int]
    no_new_privs: Optional[int]
    seccomp: Optional[int]


def parse_status(text):
    """Parse selected ``/proc/<pid>/status`` fields.

    Required: Pid, Tgid, PPid, Uid, Gid. Optional (older kernels lack some): State, Cap*,
    NoNewPrivs, Seccomp. An absent optional field is reported as ``None``, never as a default.
    Any duplicated key makes the whole text contradictory.

    Only the consumed fields are value-validated. Every other value (notably ``Name``, which
    the process chooses and which the kernel may print with raw control characters) is opaque:
    it cannot contain a newline, because lines are split on ``\n`` only, so it cannot inject or
    hide another field.
    """
    _require_text(text, STATUS_MAX_CHARS)
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines or len(lines) > STATUS_MAX_LINES:
        raise ParseError("unexpected status line count")
    fields = {}
    for line in lines:
        key, sep, value = line.partition(":")
        if not sep or _STATUS_KEY.fullmatch(key) is None:
            raise ParseError("malformed status line")
        if key in fields:
            raise ParseError("duplicate status key")
        fields[key] = value
    for key in ("Pid", "Tgid", "PPid", "Uid", "Gid"):
        if key not in fields:
            raise ParseError("missing required status field")
    pid = _single_value(fields, "Pid", 4194304)
    if pid < 1:
        raise ParseError("invalid pid")
    state = None
    if "State" in fields:
        match = _STATUS_STATE.fullmatch(fields["State"])
        if match is None or (match.group(1), match.group(2)) not in _STATE_PAIRS:
            raise ParseError("malformed status state")
        state = match.group(1)
    no_new_privs = seccomp = None
    if "NoNewPrivs" in fields:
        no_new_privs = _single_value(fields, "NoNewPrivs", 1)
    if "Seccomp" in fields:
        seccomp = _single_value(fields, "Seccomp", 2)
    return ProcStatus(
        pid=pid,
        tgid=_single_value(fields, "Tgid", 4194304),
        ppid=_single_value(fields, "PPid", 4194304),
        uid=_id_tuple(fields, "Uid"),
        gid=_id_tuple(fields, "Gid"),
        state=state,
        cap_inheritable=_cap_mask(fields, "CapInh"),
        cap_permitted=_cap_mask(fields, "CapPrm"),
        cap_effective=_cap_mask(fields, "CapEff"),
        cap_bounding=_cap_mask(fields, "CapBnd"),
        cap_ambient=_cap_mask(fields, "CapAmb"),
        no_new_privs=no_new_privs,
        seccomp=seccomp,
    )


def capability_contradictions(status):
    """Return the capability sets implicated in a violated kernel invariant.

    The kernel maintains effective <= permitted, ambient <= permitted and ambient <=
    inheritable (capabilities(7)). Each comparison runs on its own whenever both of its sets
    are present, and implicates only the sets it compares. The inheritable set is not a
    reported property, so a failed ambient/inheritable comparison implicates ambient only.
    """
    implicated = set()
    eff, prm, inh, amb = (status.cap_effective, status.cap_permitted, status.cap_inheritable,
                          status.cap_ambient)
    if eff is not None and prm is not None and eff & ~prm:
        implicated |= {"effective", "permitted"}
    if amb is not None and prm is not None and amb & ~prm:
        implicated |= {"ambient", "permitted"}
    if amb is not None and inh is not None and amb & ~inh:
        implicated.add("ambient")
    return frozenset(implicated)


@dataclass(frozen=True)
class ProcStat:
    pid: int
    comm: str = field(repr=False)
    state: str
    ppid: int
    start_time_ticks: int


def parse_stat(text):
    """Parse ``/proc/<pid>/stat``: pid, comm, state, ppid and start time (field 22).

    ``comm`` is attacker-controlled (a process may rename itself) and is NOT escaped by the
    kernel, so it can contain spaces, parentheses, digits and even newlines. The command name
    is everything between the first ``(`` and the LAST ``)``; every field after it is
    kernel-generated numeric data, so a hostile ``comm`` cannot shift the field positions.

    Only the Linux >= 3.5 layout is supported: exactly 52 fields. A shorter record (for
    example one cut after field 22) or a longer one is rejected rather than guessed at.
    """
    _require_text(text, STAT_MAX_CHARS)
    head = _STAT_HEAD.match(text)
    close = text.rfind(")")
    if head is None or close < head.end():
        raise ParseError("malformed stat head")
    pid = _uint(head.group(1), 4194304)
    if pid < 1:
        raise ParseError("invalid pid")
    comm = text[head.end():close]
    try:
        comm_bytes = len(comm.encode("utf-8"))
    except UnicodeEncodeError:
        raise ParseError("comm is not valid text") from None
    if comm_bytes > COMM_MAX_BYTES:
        raise ParseError("comm too long")
    tail = text[close + 1:]
    if tail.endswith("\n"):
        tail = tail[:-1]
    if not tail.startswith(" "):
        raise ParseError("malformed stat tail")
    tokens = tail[1:].split(" ")
    if len(tokens) != STAT_FIELDS - 2:
        raise ParseError("unexpected stat field count")
    if tokens[0] not in _STAT_STATES:
        raise ParseError("invalid process state")
    if any(_SINT.fullmatch(token) is None for token in tokens[1:]):
        raise ParseError("non-numeric stat field")
    return ProcStat(
        pid=pid,
        comm=comm,
        state=tokens[0],
        ppid=_uint(tokens[1], 4194304),
        start_time_ticks=_uint(tokens[19], U64),  # stat field 22 == tokens[19] after pid/comm/state
    )


def parse_ns_link(kind, link):
    """Parse a ``readlink`` result such as ``net:[4026531840]`` and require it to be ``kind``.

    The kernel prints the namespace inode as an unsigned 32-bit integer (``%u``).
    """
    if kind not in NS_KINDS:
        raise ParseError("unknown namespace kind")
    if not isinstance(link, str):
        raise ParseError("text required")
    match = _NS_LINK.fullmatch(link)
    if match is None or match.group(1) != kind:
        raise ParseError("malformed namespace link")
    inode = int(match.group(2))
    if not 1 <= inode <= U32:
        raise ParseError("namespace inode out of range")
    return inode


@dataclass(frozen=True)
class Mount:
    mount_id: int
    parent_id: int
    mount_point: str = field(repr=False)  # never emitted in reports
    fstype: Optional[str]  # None when the type is outside the reportable character set
    readonly: bool  # per-mount flag (field 6)
    superblock_readonly: bool  # leading flag of the superblock options (field 11)


def _unescape(token, grammar):
    if grammar.fullmatch(token) is None:
        raise ParseError("malformed mount field")
    return _MOUNT_ESCAPE.sub(lambda m: _UNESCAPE[m.group(1)], token)


def _mount_flags(options):
    """Per-mount options are kernel-generated flags: strict charset, exactly one of ro/rw."""
    tokens = options.split(",")
    if any(_MOUNT_OPT.fullmatch(t) is None for t in tokens):
        raise ParseError("malformed mount options")
    ro, rw = tokens.count("ro"), tokens.count("rw")
    if ro + rw != 1:
        raise ParseError("mount must be exactly one of ro or rw")
    return ro == 1


def _superblock_flag(options):
    """Superblock options start with ro or rw (show_mountinfo); the rest is filesystem-specific
    and may contain caller-influenced text, so it is only checked for structure."""
    tokens = options.split(",")
    if "\x00" in options or any(not t for t in tokens) or tokens[0] not in ("ro", "rw"):
        raise ParseError("malformed superblock options")
    if tokens.count("ro") + tokens.count("rw") != 1:
        raise ParseError("contradictory superblock options")
    return tokens[0] == "ro"


def _check_propagation_tags(tags):
    """Known tags must have their exact form and a combination the kernel can print:
    each at most once with a group id >= 1; ``propagate_from`` only with ``master`` and only
    for a different group (show_mountinfo prints it only when it differs from the master);
    ``unbindable`` never with ``shared`` or ``master`` (change_mnt_propagation clears both)."""
    seen, groups = set(), {}
    for tag in tags:
        if _MOUNT_TAG.fullmatch(tag) is None:
            raise ParseError("malformed optional mount field")
        name = tag.split(":", 1)[0]
        known = _KNOWN_TAGS.get(name)
        if known is None:
            continue
        if known.fullmatch(tag) is None or name in seen:
            raise ParseError("malformed propagation tag")
        seen.add(name)
        if ":" in tag:
            group = int(tag.split(":", 1)[1])  # ASCII digits, guaranteed by the regex
            if group > INT_MAX:  # ids come from an IDA bounded by INT_MAX, printed as %d
                raise ParseError("propagation group id out of range")
            groups[name] = group
    if "propagate_from" in seen and ("master" not in seen or groups["propagate_from"] == groups["master"]):
        raise ParseError("propagate_from without a different master")
    if "unbindable" in seen and seen & {"shared", "master"}:
        raise ParseError("unbindable mount cannot propagate")


def _check_parent_cycles(mounts):
    """Reject a parent cycle among visible records. A self-parent (the root of the mount tree)
    and a parent outside the visible set (for example after chroot) are both legitimate."""
    parent = {m.mount_id: m.parent_id for m in mounts}
    for start in parent:
        seen, node = set(), start
        while node in parent and node not in seen:
            seen.add(node)
            nxt = parent[node]
            if nxt == node:
                break
            node = nxt
        else:
            if node in seen:
                raise ParseError("cycle in mount parents")


def parse_mountinfo(text):
    """Parse ``/proc/<pid>/mountinfo`` into ``Mount`` records, rejecting contradictions.

    Rejected: duplicate mount ids, parent cycles, a mount that is both ro and rw (or neither),
    superblock options without a leading ro/rw, malformed or impossible known propagation
    tags, escapes the kernel never produces, empty fields (double spaces) other than the
    source, which may be empty, and a missing ``-`` separator.
    The root must be absolute, except for nsfs, whose root is the pseudo path
    ``<namespace>:[<inode>]`` (or exactly ``/`` on older kernels); the mount point must be
    absolute.
    """
    _require_text(text, MOUNTINFO_MAX_CHARS)
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines or len(lines) > MOUNTINFO_MAX_LINES:
        raise ParseError("unexpected mountinfo line count")
    mounts, seen = [], set()
    for line in lines:
        parts = line.split(" ")
        try:
            sep = parts.index("-", 6)
        except ValueError:
            raise ParseError("missing mountinfo separator") from None
        if len(parts) != sep + 4:
            raise ParseError("unexpected mountinfo field count")
        mount_id, parent_id = _uint(parts[0], U32), _uint(parts[1], U32)
        if _MAJMIN.fullmatch(parts[2]) is None:
            raise ParseError("malformed device number")
        root = _unescape(parts[3], _PATH_TOKEN)  # validated, never retained
        mount_point = _unescape(parts[4], _PATH_TOKEN)
        if not mount_point.startswith("/"):
            raise ParseError("mount point must be absolute")
        readonly = _mount_flags(parts[5])
        _check_propagation_tags(parts[6:sep])
        fstype = _unescape(parts[sep + 1], _MANGLED_TOKEN)
        if len(fstype) > 64:
            raise ParseError("filesystem type too long")
        if fstype == "nsfs":
            # Current kernels print <namespace>:[<inode>] (nsfs show_path); kernels before
            # that formatter (the Linux 4.1 era) printed "/". Any other root is rejected.
            pseudo = _NSFS_ROOT.fullmatch(root)
            if root != "/" and (pseudo is None or not 1 <= int(pseudo.group(1)) <= U32):
                raise ParseError("malformed nsfs root")
        elif not root.startswith("/"):
            raise ParseError("root must be absolute")
        _unescape(parts[sep + 2], _SOURCE_TOKEN)  # source: validated, never retained
        sb_readonly = _superblock_flag(parts[sep + 3])
        if mount_id in seen:
            raise ParseError("duplicate mount id")
        seen.add(mount_id)
        mounts.append(Mount(mount_id, parent_id, mount_point,
                            fstype if _FSTYPE_REPORTABLE.fullmatch(fstype) else None,
                            readonly, sb_readonly))
    _check_parent_cycles(mounts)
    return tuple(mounts)
