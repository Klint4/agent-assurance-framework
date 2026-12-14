import time
import unittest

from agent_assurance.procparse import (ParseError, parse_mountinfo, parse_ns_link, parse_stat,
                                       parse_status)
from snapshot_fixtures import MOUNTINFO, stat_text, status_text


class StatusTests(unittest.TestCase):
    def test_valid(self):
        s = parse_status(status_text(uid=(1, 2, 3, 4), cap_eff=0x280000))
        self.assertEqual((s.pid, s.tgid, s.ppid, s.uid, s.cap_effective), (4242, 4242, 4100, (1, 2, 3, 4), 0x280000))
        self.assertEqual((s.no_new_privs, s.seccomp), (1, 2))

    def test_absent_optional_fields_are_none_not_default(self):
        s = parse_status(status_text(no_new_privs=None, seccomp=None, cap_amb=None))
        self.assertIsNone(s.no_new_privs)
        self.assertIsNone(s.seccomp)
        self.assertIsNone(s.cap_ambient)

    def test_missing_required_field(self):
        for key in ("Pid", "Tgid", "PPid", "Uid", "Gid"):
            text = "".join(l + "\n" for l in status_text().split("\n") if l and not l.startswith(key + ":"))
            with self.subTest(key=key), self.assertRaises(ParseError):
                parse_status(text)

    def test_duplicate_key_is_contradiction_even_with_same_value(self):
        with self.assertRaises(ParseError):
            parse_status(status_text() + "Uid:\t0\t0\t0\t0\n")

    def test_duplicate_unselected_key_also_rejected(self):
        with self.assertRaises(ParseError):
            parse_status(status_text() + "Name:\tx\n")

    def test_capability_mask_strictness(self):
        base = status_text()
        for bad in ("0", "000000000000000", "00000000000000000", "000000000000000G", "000000000000000F",
                    "0x00000000000000", " 000000000000000", "000000000000000 ", "-00000000000000"):
            with self.subTest(bad=bad), self.assertRaises(ParseError):
                parse_status(base.replace("CapEff:\t0000000000000000", "CapEff:\t" + bad))

    def test_id_tuple_strictness(self):
        base = status_text()
        for bad in ("1001\t1001\t1001", "1001\t1001\t1001\t1001\t1001", "1001 1001 1001 1001",
                    "-1\t1\t1\t1", "4294967296\t1\t1\t1", "1_0\t1\t1\t1", "+1\t1\t1\t1", "\u0661\t1\t1\t1",
                    "\u00b2\t1\t1\t1", "1\t\t1\t1", ""):
            with self.subTest(bad=bad), self.assertRaises(ParseError):
                parse_status(base.replace("Uid:\t1001\t1001\t1001\t1001", "Uid:\t" + bad))

    def test_unicode_and_underscore_digits_rejected_in_scalars(self):
        for bad in ("\u0664\u0662", "4_2", "+42", " 42", "42 ", "0x2a", "042a"):
            with self.subTest(bad=bad), self.assertRaises(ParseError):
                parse_status(status_text().replace("PPid:\t4100", "PPid:\t" + bad))

    def test_value_without_tab_rejected(self):
        with self.assertRaises(ParseError):
            parse_status(status_text().replace("Pid:\t4242", "Pid: 4242"))

    def test_pid_zero_and_out_of_range(self):
        for bad in ("0", "4194305", "99999999999999999999999"):
            with self.subTest(bad=bad), self.assertRaises(ParseError):
                parse_status(status_text().replace("\nPid:\t4242", "\nPid:\t" + bad))

    def test_enumerated_fields(self):
        for key, bad in (("NoNewPrivs", "2"), ("NoNewPrivs", "-1"), ("Seccomp", "3"), ("Seccomp", "x")):
            text = status_text().replace("%s:\t%s" % (key, "1" if key == "NoNewPrivs" else "2"), "%s:\t%s" % (key, bad))
            with self.subTest(key=key, bad=bad), self.assertRaises(ParseError):
                parse_status(text)

    def test_nul_rejected_anywhere(self):
        with self.assertRaises(ParseError):
            parse_status(status_text().replace("agent-worker", "agent\x00worker"))

    def test_control_characters_in_name_are_opaque(self):
        # Review finding AA-R1: Linux can print Name with raw control characters; rejecting the
        # whole record let a process hide its own uid 0 by renaming itself.
        for ch in ("\r", "\x0b", "\x0c", "\x1b", "\x7f", "\x01"):
            with self.subTest(ch=repr(ch)):
                s = parse_status(status_text(name="agent" + ch + "worker", uid=(0, 0, 0, 0)))
                self.assertEqual(s.uid, (0, 0, 0, 0))

    def test_control_characters_in_consumed_values_rejected(self):
        for key_line, bad in (("Uid:\t1001\t1001\t1001\t1001", "Uid:\t1001\t1001\t1001\t1001\r"),
                              ("Pid:\t4242", "Pid:\t42\x1b42"),
                              ("CapEff:\t0000000000000000", "CapEff:\t000000000000000\x0b0")):
            with self.subTest(bad=repr(bad)), self.assertRaises(ParseError):
                parse_status(status_text().replace(key_line, bad))

    def test_state_line(self):
        self.assertEqual(parse_status(status_text(state="Z (zombie)")).state, "Z")
        self.assertIsNone(parse_status(status_text(state=None)).state)
        # Re-review finding N3: the letter and description must be a kernel pair.
        for bad in ("Q (unknown)", "S", "S (Sleeping)", "SS (sleeping)", "S  (sleeping)", "S (sleeping)\r",
                    "S (zombie)", "Z (sleeping)", "R (dead)"):
            with self.subTest(bad=repr(bad)), self.assertRaises(ParseError):
                parse_status(status_text(state=bad))

    def test_unicode_line_separators_do_not_split_lines(self):
        # splitlines() would split here and let an attacker smuggle a fake "Uid" line via Name.
        text = status_text().replace("agent-worker", "x\u2028Uid:\t0\t0\t0\t0")
        s = parse_status(text)
        self.assertEqual(s.uid, (1001,) * 4)

    def test_line_without_colon_or_bad_key(self):
        for extra in ("garbage\n", ":\tx\n", "bad key:\tx\n", "Ke y:\t\n"):
            with self.subTest(extra=extra), self.assertRaises(ParseError):
                parse_status(status_text() + extra)

    def test_blank_line_in_the_middle_rejected(self):
        with self.assertRaises(ParseError):
            parse_status(status_text().replace("Umask", "\nUmask"))

    def test_size_and_line_limits(self):
        with self.assertRaises(ParseError):
            parse_status(status_text() + "X:\t" + "a" * 20000 + "\n")
        with self.assertRaises(ParseError):
            parse_status(status_text() + "".join("K%d:\t1\n" % i for i in range(300)))

    def test_empty_and_wrong_type(self):
        for bad in ("", "\n", None, b"Pid:\t1\n", 5):
            with self.subTest(bad=bad), self.assertRaises(ParseError):
                parse_status(bad)

    def test_error_message_does_not_echo_input(self):
        try:
            parse_status(status_text().replace("agent-worker", "SECRET-CANARY\x00"))
        except ParseError as exc:
            self.assertNotIn("SECRET-CANARY", str(exc))
        else:
            self.fail("expected ParseError")


class StatTests(unittest.TestCase):
    def test_valid(self):
        s = parse_stat(stat_text())
        self.assertEqual((s.pid, s.comm, s.state, s.ppid, s.start_time_ticks), (4242, "agent-worker", "S", 4100, 987654))

    def test_without_trailing_newline(self):
        self.assertEqual(parse_stat(stat_text().rstrip("\n")).start_time_ticks, 987654)

    def test_comm_with_spaces_and_parentheses(self):
        for comm in ("a b c", "(x)", "x) S 1 2", ") (", "((((", "))))", "a)b(c", ""):
            with self.subTest(comm=comm):
                s = parse_stat(stat_text(comm=comm))
                self.assertEqual((s.comm, s.state, s.ppid, s.start_time_ticks), (comm, "S", 4100, 987654))

    def test_hostile_comm_cannot_shift_fields(self):
        # A first-')' or whitespace-split parser would read the fake tail inside comm.
        for comm in ("x) S 1 2 3 (y", "x) R 999 (", ") S 0 0 0 0 0"):
            with self.subTest(comm=comm):
                s = parse_stat(stat_text(comm=comm, ppid=4100, start=987654))
                self.assertEqual((s.comm, s.state, s.ppid, s.start_time_ticks), (comm, "S", 4100, 987654))

    def test_comm_with_newline_does_not_create_a_second_record(self):
        s = parse_stat(stat_text(comm="a\nb"))
        self.assertEqual((s.comm, s.start_time_ticks), ("a\nb", 987654))

    def test_comm_length_limit(self):
        # Review finding AA-R5: rendered kernel-thread and workqueue names exceed 15 bytes.
        parse_stat(stat_text(comm="kworker/u8:2-events_unbound"))
        parse_stat(stat_text(comm="a" * 63))
        with self.assertRaises(ParseError):
            parse_stat(stat_text(comm="a" * 64))
        with self.assertRaises(ParseError):
            parse_stat(stat_text(comm="\u00e9" * 32))  # 64 UTF-8 bytes

    def test_exact_field_count_for_the_supported_layout(self):
        # Review finding AA-R5: a record cut right after field 22 used to be accepted.
        tokens = stat_text().rstrip("\n").split(" ")
        self.assertEqual(len(tokens), 52)
        for count in (22, 44, 51, 53):
            text = " ".join((tokens + ["0"] * 10)[:count]) + "\n"
            with self.subTest(count=count), self.assertRaises(ParseError):
                parse_stat(text)

    def test_pid_zero_rejected(self):
        with self.assertRaises(ParseError):
            parse_stat(stat_text(pid=0))

    def test_lone_surrogate_in_comm(self):
        with self.assertRaises(ParseError):
            parse_stat(stat_text(comm="\ud800"))

    def test_malformed_heads(self):
        for bad in ("", "(x) S 1", "abc (x) S 1", "4242(x) S 1", "4242 x) S 1", "4242 (x S 1 2",
                    "-1 (x) S 1", "99999999999 (x) S 1", " 4242 (x) S 1"):
            with self.subTest(bad=bad), self.assertRaises(ParseError):
                parse_stat(bad)

    def test_truncated_fields(self):
        good = stat_text().rstrip("\n").split(" ")
        # keep through starttime (index of start in this fixture) minus one => too few tokens
        head_len = len(good) - 50 + 19  # tokens before starttime
        with self.assertRaises(ParseError):
            parse_stat(" ".join(good[:head_len]) + "\n")

    def test_non_numeric_or_spaced_fields(self):
        base = stat_text()
        for bad in (base.replace(" 987654 ", " 98x654 "), base.replace(" 987654 ", "  987654 "),
                    base.replace(" 987654 ", " 9_8 "), base.replace(" 987654 ", " \u0669 "),
                    base.replace(" 987654 ", " 18446744073709551616 ")):
            with self.subTest(bad=bad), self.assertRaises(ParseError):
                parse_stat(bad)

    def test_invalid_state(self):
        for st in ("Q", "SS", "", "1", "s"):
            with self.subTest(st=st), self.assertRaises(ParseError):
                parse_stat(stat_text(state=st))

    def test_nul_and_oversize(self):
        with self.assertRaises(ParseError):
            parse_stat(stat_text().replace("agent-worker", "a\x00b"))
        with self.assertRaises(ParseError):
            parse_stat(stat_text() + "1 " * 4096)

    def test_trailing_garbage_rejected(self):
        with self.assertRaises(ParseError):
            parse_stat(stat_text() + "extra\n")
        with self.assertRaises(ParseError):
            parse_stat(stat_text().rstrip("\n") + " abc\n")

    def test_repr_does_not_show_comm(self):
        self.assertNotIn("agent-worker", repr(parse_stat(stat_text())))


class NamespaceTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(parse_ns_link("net", "net:[4026531840]"), 4026531840)

    def test_kind_mismatch(self):
        with self.assertRaises(ParseError):
            parse_ns_link("net", "user:[4026531840]")

    def test_malformed(self):
        for bad in ("", "net:[]", "net:[0]", "net:[abc]", "net:[1]\n", "net:[1] ", " net:[1]", "net:1",
                    "net:[-1]", "net:[1_0]", "net:[\u0661]", "net:[18446744073709551616]", "NET:[1]",
                    "net:[4294967296]",
                    "net:[1]x", "mnt:[1]\x00", "/proc/1/ns/net", "net:[" + "9" * 21 + "]"):
            with self.subTest(bad=bad), self.assertRaises(ParseError):
                parse_ns_link("net", bad)

    def test_unknown_kind_or_wrong_type(self):
        with self.assertRaises(ParseError):
            parse_ns_link("uts", "uts:[1]")
        with self.assertRaises(ParseError):
            parse_ns_link("net", None)


class MountinfoTests(unittest.TestCase):
    def test_valid(self):
        mounts = parse_mountinfo(MOUNTINFO)
        self.assertEqual([m.mount_id for m in mounts], [24, 25, 26])
        self.assertTrue(mounts[0].readonly)
        self.assertFalse(mounts[1].readonly)
        self.assertEqual(mounts[0].fstype, "ext4")

    def test_octal_escapes_decode_once(self):
        line = "30 24 0:7 / /mnt/with\\040space\\134040 rw - tmpfs tmpfs rw\n"
        mount = parse_mountinfo(line)[0]
        self.assertEqual(mount.mount_point, "/mnt/with space\\040")

    def test_disallowed_escapes_and_stray_backslashes(self):
        for bad in ("/a\\000b", "/a\\057b", "/a\\b", "/a\\", "/a\\04", "/a\\0400", "/a\\999"):
            line = "30 24 0:7 / %s rw - tmpfs tmpfs rw\n" % bad
            if bad == "/a\\0400":
                # \040 followed by a literal '0' is valid: a space then '0'
                self.assertEqual(parse_mountinfo(line)[0].mount_point, "/a 0")
                continue
            with self.subTest(bad=bad), self.assertRaises(ParseError):
                parse_mountinfo(line)

    def test_missing_separator_and_wrong_field_counts(self):
        for bad in ("24 1 8:1 / / ro,relatime\n", "24 1 8:1 / / ro,relatime shared:1 ext4 /dev/sda1 ro\n",
                    "24 1 8:1 / / ro - ext4 /dev/sda1\n", "24 1 8:1 / / ro - ext4 /dev/sda1 ro extra\n",
                    "24 1 8:1 / / - ext4 x ro\n", "\n\n"):
            with self.subTest(bad=bad), self.assertRaises(ParseError):
                parse_mountinfo(bad)

    def test_double_space_is_not_collapsed(self):
        with self.assertRaises(ParseError):
            parse_mountinfo("24 1 8:1 / /  ro - ext4 /dev/sda1 ro\n")

    def test_ids_and_device_numbers(self):
        for bad in ("x 1 8:1 / / ro - ext4 s ro\n", "24 -1 8:1 / / ro - ext4 s ro\n",
                    "24 1 81 / / ro - ext4 s ro\n", "24 1 8:x / / ro - ext4 s ro\n",
                    "4294967296 1 8:1 / / ro - ext4 s ro\n", "24 1 8:1 / / ro - ext4 s ro\r\n"):
            with self.subTest(bad=bad), self.assertRaises(ParseError):
                parse_mountinfo(bad)

    def test_duplicate_mount_id_is_contradiction(self):
        with self.assertRaises(ParseError):
            parse_mountinfo(MOUNTINFO + "24 1 8:1 / /x ro - ext4 s ro\n")

    def test_contradictory_or_missing_ro_rw(self):
        for opts in ("ro,rw", "rw,ro", "ro,ro", "rw,rw", "noatime", ",ro", "ro,", "ro,,rw"):
            with self.subTest(opts=opts), self.assertRaises(ParseError):
                parse_mountinfo("24 1 8:1 / / %s - ext4 s ro\n" % opts)
        with self.assertRaises(ParseError):
            parse_mountinfo("24 1 8:1 / / ro - ext4 s ro,rw\n")

    def test_superblock_flags(self):
        self.assertTrue(parse_mountinfo("24 1 8:1 / / ro - ext4 s ro\n")[0].superblock_readonly)
        self.assertFalse(parse_mountinfo("24 1 8:1 / / ro - ext4 s rw,errors=remount-ro\n")[0].superblock_readonly)
        # Review finding AA-R4: the leading ro/rw is mandatory.
        for opts in ("errors=continue", "errors=continue,ro", "RO", ",ro", "ro,,x"):
            with self.subTest(opts=opts), self.assertRaises(ParseError):
                parse_mountinfo("24 1 8:1 / / ro - ext4 s %s\n" % opts)

    def test_filesystem_specific_superblock_text_is_opaque(self):
        mount = parse_mountinfo("24 1 8:1 / / ro - overlay overlay rw,lowerdir=/l\x1bx,upperdir=/u\n")[0]
        self.assertFalse(mount.superblock_readonly)

    def test_relative_mount_point_rejected_but_pseudo_root_allowed(self):
        with self.assertRaises(ParseError):
            parse_mountinfo("24 1 8:1 / rel ro - ext4 s ro\n")
        with self.assertRaises(ParseError):
            parse_mountinfo("24 1 8:1 / / ro - ext 4 s ro\n")
        # Review finding AA-R4: nsfs prints the namespace name as the root field.
        mount = parse_mountinfo("24 1 0:4 net:[4026531840] /run/netns/x ro - nsfs nsfs rw\n")[0]
        self.assertEqual(mount.mount_point, "/run/netns/x")
        # Re-review finding N5: only that pseudo root, and only for nsfs.
        for bad in ("24 1 8:1 rel / ro - ext4 s ro\n", "24 1 0:4 net:[x] /n ro - nsfs nsfs rw\n",
                    "24 1 0:4 bogus:[1] /n ro - nsfs nsfs rw\n", "24 1 0:4 net:[4294967296] /n ro - nsfs nsfs rw\n",
                    "24 1 8:1 net:[1] / ro - ext4 s ro\n"):
            with self.subTest(bad=bad), self.assertRaises(ParseError):
                parse_mountinfo(bad)

    def test_unusual_fstype_is_accepted_but_not_reported(self):
        for fstype in ("-ext4", "a" * 33, "fuse.\x1bodd"):
            with self.subTest(fstype=repr(fstype)):
                self.assertIsNone(parse_mountinfo("24 1 8:1 / / ro - %s s ro\n" % fstype)[0].fstype)
        self.assertEqual(parse_mountinfo("24 1 8:1 / / ro - fuse.sshfs s ro\n")[0].fstype, "fuse.sshfs")

    def test_characters_the_kernel_always_escapes_are_rejected_raw(self):
        for ch in ("\x00", "\t"):
            for template in ("24 1 8:1 / /a%sb ro - ext4 s ro\n", "24 1 8:1 / / ro - ext4 s%sx ro\n",
                             "24 1 8:1 / / ro - ext4 s ro%sx\n"):
                with self.subTest(ch=repr(ch), template=template), self.assertRaises(ParseError):
                    parse_mountinfo(template % ch)

    def test_other_control_characters_are_printed_raw_by_the_kernel(self):
        # Review finding AA-R4: seq_path/mangle escape only space, tab, newline, backslash
        # (and '#' for sources). A process that can create a mount point with a raw control
        # character must not be able to invalidate the whole table and hide a writable root.
        rw_root = "24 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
        for ch in ("\r", "\x1b", "\x7f", "\x01"):
            with self.subTest(ch=repr(ch)):
                mounts = parse_mountinfo(rw_root + "30 24 0:7 / /a%sb rw - tmpfs s%sx rw\n" % (ch, ch))
                self.assertEqual(mounts[1].mount_point, "/a%sb" % ch)
                self.assertFalse(mounts[0].readonly)

    def test_hash_escaping_differs_between_paths_and_sources(self):
        self.assertEqual(parse_mountinfo("30 24 0:7 / /a#b rw - tmpfs s rw\n")[0].mount_point, "/a#b")
        with self.assertRaises(ParseError):
            parse_mountinfo("30 24 0:7 / /a\\043b rw - tmpfs s rw\n")  # paths never escape '#'
        parse_mountinfo("30 24 0:7 / /a rw - tmpfs s\\043x rw\n")
        # Re-review finding N2: a filesystem's show_devname() may print '#' raw (btrfs).
        self.assertEqual(parse_mountinfo("30 24 0:7 / /a rw - btrfs /dev/sda#2 rw\n")[0].mount_point, "/a")
        with self.assertRaises(ParseError):
            parse_mountinfo("30 24 0:7 / /a rw - fs#x s rw\n")  # the type is always mangled

    def test_parent_cycles(self):
        # Review finding AA-R4: a two-node parent cycle was accepted.
        with self.assertRaises(ParseError):
            parse_mountinfo("24 25 8:1 / / ro - ext4 s ro\n25 24 0:5 / /p rw - proc proc rw\n")
        with self.assertRaises(ParseError):
            parse_mountinfo("24 26 8:1 / / ro - ext4 s ro\n25 24 0:5 / /p rw - proc p rw\n"
                            "26 25 0:6 / /q rw - tmpfs t rw\n")
        parse_mountinfo("24 24 8:1 / / ro - ext4 s ro\n25 24 0:5 / /p rw - proc proc rw\n")  # self-parent root
        parse_mountinfo("24 1 8:1 / / ro - ext4 s ro\n")  # parent outside the visible tree

    def test_optional_tags(self):
        mount = parse_mountinfo("24 1 8:1 / / ro shared:1 master:2 propagate_from:3 - ext4 s ro\n")[0]
        self.assertTrue(mount.readonly)
        parse_mountinfo("24 1 8:1 / / ro unbindable - ext4 s ro\n")
        # Re-review finding N5: combinations the kernel cannot print.
        for bad in ("unbindable shared:1", "master:2 unbindable", "propagate_from:3", "shared:1 shared:2"):
            with self.subTest(bad=bad), self.assertRaises(ParseError):
                parse_mountinfo("24 1 8:1 / / ro %s - ext4 s ro\n" % bad)
        # a well-formed tag from a newer kernel is ignored, not fatal
        parse_mountinfo("24 1 8:1 / / ro future_tag:7 - ext4 s ro\n")
        # Review finding AA-R4: known tags must have their exact form.
        for bad in ("SHARED:1", "shared:x", "shared", "master", "unbindable:3", "propagate_from"):
            with self.subTest(bad=bad), self.assertRaises(ParseError):
                parse_mountinfo("24 1 8:1 / / ro %s - ext4 s ro\n" % bad)

    def test_dash_in_mount_point_or_source_does_not_confuse_separator(self):
        mount = parse_mountinfo("24 1 8:1 / /a-b ro - ext4 - ro\n")[0]
        self.assertEqual(mount.mount_point, "/a-b")

    def test_limits(self):
        many = "".join("%d 1 8:1 / /m%d ro - ext4 s ro\n" % (i + 100, i) for i in range(513))
        with self.assertRaises(ParseError):
            parse_mountinfo(many)
        with self.assertRaises(ParseError):
            parse_mountinfo("24 1 8:1 / /" + "a" * 70000 + " ro - ext4 s ro\n")
        with self.assertRaises(ParseError):
            parse_mountinfo("")

    def test_repr_does_not_show_mount_point(self):
        self.assertNotIn("/proc", repr(parse_mountinfo(MOUNTINFO)[1]))


class WorstCaseTimingTests(unittest.TestCase):
    """Guard against catastrophic regex backtracking on maximum-size hostile input."""
    BOUND_SECONDS = 2.0

    def timed(self, parse, text):
        start = time.perf_counter()
        try:
            parse(text)
        except ParseError:
            pass
        self.assertLess(time.perf_counter() - start, self.BOUND_SECONDS)

    def test_pathological_inputs_parse_quickly(self):
        self.timed(parse_mountinfo, "24 1 8:1 / /" + "\\040" * 12000 + " ro - ext4 s ro\n")
        self.timed(parse_mountinfo, "24 1 8:1 / /" + "a" * 60000 + "\\ ro - ext4 s ro\n")
        self.timed(parse_mountinfo, ("24 1 8:1 / / ro" + " shared:1" * 6000 + " - ext4 s ro\n"))
        self.timed(parse_mountinfo, "24 1 8:1 / / " + "ro," * 20000 + " - ext4 s ro\n")
        self.timed(parse_status, "A:\t" + "9" * 16000)
        self.timed(parse_status, "".join("K%d:\t1\n" % i for i in range(255)) + "x" * 10000)
        self.timed(parse_stat, "1 (" + ")" * 4000 + " S " + "1 " * 18 + "1")
        self.timed(parse_stat, "1 (" + "(" * 4000)
        self.timed(lambda t: parse_ns_link("net", t), "net:[" + "9" * 60 + "]")


if __name__ == "__main__":
    unittest.main()
