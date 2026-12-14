"""Regression tests for the independent reviews of 2026-12-14.

Classes are grouped by finding: AA-R1..AA-R9 from the first review, N1..N9 from the delta
re-review. Tests check the corrected behaviour; on the code each finding was raised against
they fail or error (some errors come from report fields that did not exist yet). See
docs/REVIEW_HISTORY.md for the finding descriptions.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agent_assurance.process_assessment import assess_snapshot
from agent_assurance.safeio import InputError, loads_strict, read_regular_file
from snapshot_fixtures import INSPECTOR_NS, baseline, mutate, stat_text, status_text

ROOT = Path(__file__).resolve().parents[1]
CAP_SYS_ADMIN = 1 << 21
CAP_NET_BIND_SERVICE = 1 << 10


def props(report):
    return {p["id"]: p for p in report["properties"]}


def findings(report):
    return {(f["rule"], f["property"]) for f in report["findings"]}


class AaR1RenamedProcessCannotHideRoot(unittest.TestCase):
    def test_uid_zero_block_survives_control_character_in_name(self):
        for name in ("agent\rworker", "agent\x1bworker", "\x7f"):
            report = assess_snapshot(mutate(baseline(), status=status_text(uid=(0, 0, 0, 0), name=name)))
            with self.subTest(name=repr(name)):
                self.assertEqual(report["decision"], "BLOCK")
                self.assertIn(("PROC-IDENTITY-001", "identity.credentials"), findings(report))


class AaR2ImpossibleCapabilitySets(unittest.TestCase):
    def test_ambient_outside_permitted_and_inheritable(self):
        report = assess_snapshot(mutate(baseline(), status=status_text(cap_amb=CAP_SYS_ADMIN, cap_prm=0)))
        p = props(report)
        for label in ("ambient", "permitted"):
            self.assertEqual((p["capabilities." + label]["status"], p["capabilities." + label]["reason"]),
                             ("INCONCLUSIVE", "contradictory_evidence"))
            self.assertIn(("PROC-EVIDENCE-002", "capabilities." + label), findings(report))
        # unrelated status observations are preserved
        self.assertEqual(p["identity.credentials"]["status"], "OBSERVED")
        self.assertEqual(p["capabilities.effective"]["status"], "OBSERVED")

    def test_ambient_requires_inheritable_too(self):
        status = status_text(cap_amb=CAP_NET_BIND_SERVICE, cap_prm=CAP_NET_BIND_SERVICE, cap_inh=0)
        self.assertEqual(props(assess_snapshot(mutate(baseline(), status=status)))["capabilities.ambient"]["reason"],
                         "contradictory_evidence")

    def test_effective_outside_permitted(self):
        report = assess_snapshot(mutate(baseline(), status=status_text(cap_eff=CAP_SYS_ADMIN, cap_prm=0)))
        for label in ("effective", "permitted"):
            self.assertEqual(props(report)["capabilities." + label]["status"], "INCONCLUSIVE")
        self.assertNotIn("PROC-CAP-001", {f["rule"] for f in report["findings"]})  # BLOCK only from OBSERVED

    def test_consistent_ambient_set_is_observed(self):
        status = status_text(cap_amb=CAP_NET_BIND_SERVICE, cap_prm=CAP_NET_BIND_SERVICE,
                             cap_inh=CAP_NET_BIND_SERVICE)
        self.assertEqual(props(assess_snapshot(mutate(baseline(), status=status)))["capabilities.ambient"]["status"],
                         "OBSERVED")


class AaR3AttributionAndEvidenceGaps(unittest.TestCase):
    def test_dead_state_in_status_is_not_a_live_subject(self):
        report = assess_snapshot(mutate(baseline(), status=status_text(state="Z (zombie)")))
        ident = props(report)["subject.identity_stable"]
        self.assertEqual((ident["status"], ident["reason"]), ("INCONCLUSIVE", "subject_not_alive"))
        self.assertEqual(props(report)["subject.stat_bracket"]["status"], "OBSERVED")

    def test_unavailable_status_prevents_namespace_and_mount_attribution(self):
        snap = baseline()
        snap["probes"]["status"] = {"state": "unavailable", "reason": "permission_denied"}
        report = assess_snapshot(snap)
        for prop_id in ("namespaces.user", "filesystem.root_mount"):
            self.assertEqual(props(report)[prop_id]["reason"], "subject_identity_not_established")

    def test_provenance_roles(self):
        prov = props(assess_snapshot(baseline()))["namespaces.net"]["provenance"]
        self.assertEqual([(e["probe"], e["role"]) for e in prov],
                         [("ns_net", "subject"), ("ns_net", "inspector"), ("stat_before", "attribution"),
                          ("stat_after", "attribution"), ("status", "attribution")])

    def test_shared_namespace_with_inspector_still_flagged(self):
        report = assess_snapshot(mutate(baseline(), ns_net="net:[%d]" % INSPECTOR_NS["net"]))
        self.assertIn(("PROC-NS-001", "namespaces.net"), findings(report))


class AaR5StatLayout(unittest.TestCase):
    def test_record_cut_after_start_time_is_rejected(self):
        cut = " ".join(stat_text().split(" ")[:22]) + "\n"
        report = assess_snapshot(mutate(baseline(), stat_before=cut))
        self.assertEqual(props(report)["subject.stat_bracket"]["reason"], "malformed_evidence")


@unittest.skipUnless(os.path.isdir("/proc/self/fd"), "needs /proc/self/fd to count descriptors")
class AaR6DescriptorOwnership(unittest.TestCase):
    def test_rejected_directory_does_not_leak_descriptors(self):
        before = len(os.listdir("/proc/self/fd"))
        for _ in range(10):
            with self.assertRaises((InputError, OSError)):
                read_regular_file(ROOT / "examples", 65536)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_oversized_file_does_not_leak_descriptors(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "big.json"
            path.write_bytes(b"0" * 100)
            before = len(os.listdir("/proc/self/fd"))
            for _ in range(10):
                with self.assertRaises(InputError):
                    read_regular_file(path, 10)
            self.assertEqual(len(os.listdir("/proc/self/fd")), before)


class AaR9JsonNumbers(unittest.TestCase):
    def test_floats_and_overflowing_exponents_rejected(self):
        for text in ('{"a": 1e9999}', '{"a": 1.0}', '{"a": -0.5}', '[1E2]'):
            with self.subTest(text=text), self.assertRaises(InputError):
                loads_strict(text)
        self.assertEqual(loads_strict('{"a": 10}'), {"a": 10})

    def test_float_in_snapshot_fails_closed_through_cli(self):
        with tempfile.TemporaryDirectory() as d:
            snap = json.dumps(baseline()).replace('"pid": 4242', '"pid": 4242.0')
            path = Path(d) / "s.json"
            path.write_text(snap)
            result = subprocess.run([sys.executable, "-B", "-m", "agent_assurance", "assess-snapshot", str(path)],
                                    cwd=ROOT, text=True, capture_output=True)
        self.assertEqual(result.returncode, 4)
        self.assertEqual(json.loads(result.stdout)["detail"], "floating-point numbers are not accepted")


class N1AmbientComparisonsAreIndependent(unittest.TestCase):
    def test_ambient_outside_permitted_with_inheritable_absent(self):
        status = status_text(cap_amb=CAP_NET_BIND_SERVICE, cap_prm=0, cap_inh=None)
        report = assess_snapshot(mutate(baseline(), status=status))
        self.assertEqual(props(report)["capabilities.ambient"]["reason"], "contradictory_evidence")
        self.assertEqual(props(report)["capabilities.permitted"]["reason"], "contradictory_evidence")
        self.assertFalse(report["evidence_complete"])

    def test_ambient_outside_inheritable_does_not_hide_permitted_block(self):
        status = status_text(cap_prm=CAP_SYS_ADMIN, cap_amb=CAP_SYS_ADMIN, cap_inh=0)
        report = assess_snapshot(mutate(baseline(), status=status))
        self.assertEqual(props(report)["capabilities.ambient"]["reason"], "contradictory_evidence")
        self.assertEqual(props(report)["capabilities.permitted"]["status"], "OBSERVED")
        self.assertEqual(report["decision"], "BLOCK")
        self.assertIn(("PROC-CAP-001", "capabilities.permitted"), findings(report))


class N2FilesystemSourceFormatters(unittest.TestCase):
    def test_writable_btrfs_root_with_raw_hash_in_source_still_blocks(self):
        mounts = "24 1 0:30 /@ / rw,relatime shared:1 - btrfs /dev/sda#2 rw,ssd\n"
        report = assess_snapshot(mutate(baseline(), mountinfo=mounts))
        self.assertEqual(report["decision"], "BLOCK")
        self.assertIn(("PROC-FS-001", "filesystem.root_mount"), findings(report))
        self.assertNotIn("sda", json.dumps(report))


class R2EmptyMountSource(unittest.TestCase):
    """Second delta re-review, P1: Linux prints an empty device name as nothing (tmpfs)."""

    def test_writable_root_with_empty_source_still_blocks(self):
        report = assess_snapshot(mutate(baseline(), mountinfo="24 1 0:30 / / rw,relatime shared:1 - tmpfs  rw\n"))
        self.assertEqual(report["decision"], "BLOCK")
        self.assertIn(("PROC-FS-001", "filesystem.root_mount"), findings(report))

    def test_empty_source_elsewhere_does_not_erase_the_root_finding(self):
        mounts = ("24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
                  "30 24 0:31 / /run/x rw,nosuid - tmpfs  rw,size=1024k\n")
        report = assess_snapshot(mutate(baseline(), mountinfo=mounts))
        self.assertEqual(report["decision"], "BLOCK")
        self.assertIn(("PROC-FS-001", "filesystem.root_mount"), findings(report))


class R2PropagationAndNsfsRules(unittest.TestCase):
    def test_impossible_group_numbers_and_nsfs_roots_are_malformed(self):
        from agent_assurance.procparse import ParseError, parse_mountinfo
        for line in ("24 1 8:1 / / ro master:7 propagate_from:7 - ext4 s ro\n",
                     "24 1 8:1 / / ro master:7 propagate_from:0 - ext4 s ro\n",
                     "24 1 8:1 / / ro shared:0 - ext4 s ro\n",
                     "24 1 0:4 /arbitrary /run/netns/x ro - nsfs nsfs rw\n"):
            with self.subTest(line=line), self.assertRaises(ParseError):
                parse_mountinfo(line)
        parse_mountinfo("24 1 8:1 / / ro master:7 propagate_from:3 - ext4 s ro\n")


class R3MountProfileBounds(unittest.TestCase):
    """Third delta re-review: group ids are bounded by INT_MAX; nsfs had a legacy "/" root."""

    def test_group_ids_above_int_max_are_malformed(self):
        from agent_assurance.procparse import ParseError, parse_mountinfo
        for tag in ("shared:2147483648", "master:9999999999", "master:5 propagate_from:2147483648"):
            with self.subTest(tag=tag), self.assertRaises(ParseError):
                parse_mountinfo("24 1 8:1 / / ro %s - ext4 s ro\n" % tag)
        parse_mountinfo("24 1 8:1 / / ro shared:2147483647 - ext4 s ro\n")

    def test_legacy_nsfs_root_does_not_erase_a_writable_root_block(self):
        mounts = ("24 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n"
                  "30 24 0:4 / /run/netns/x rw - nsfs nsfs rw\n")
        report = assess_snapshot(mutate(baseline(), mountinfo=mounts))
        self.assertEqual(report["decision"], "BLOCK")
        self.assertIn(("PROC-FS-001", "filesystem.root_mount"), findings(report))
        from agent_assurance.procparse import ParseError, parse_mountinfo
        with self.assertRaises(ParseError):
            parse_mountinfo("30 24 0:4 /arbitrary /run/netns/x rw - nsfs nsfs rw\n")


class R3OutputOwnership(unittest.TestCase):
    def test_descriptor_backed_redirect_is_written_through_its_own_encoding(self):
        from contextlib import redirect_stdout
        from agent_assurance import cli
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "out.txt"
            with open(path, "w", encoding="utf-16") as handle, redirect_stdout(handle):
                code = cli.main(["assess-snapshot", str(ROOT / "examples/snapshots/privileged.json")])
            self.assertEqual(code, 3)
            self.assertEqual(json.loads(path.read_text(encoding="utf-16"))["decision"], "BLOCK")

    def test_utf8_redirect_with_a_descriptor_still_goes_through_its_write(self):
        import io
        from contextlib import redirect_stdout
        from agent_assurance import cli

        class Recording(io.TextIOWrapper):
            written = 0

            def write(self, text):
                Recording.written += len(text)
                return super().write(text)

        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "out.json"
            with open(path, "wb") as raw, Recording(raw, encoding="utf-8") as handle, redirect_stdout(handle):
                code = cli.main(["assess-snapshot", str(ROOT / "examples/snapshots/privileged.json")])
            self.assertEqual(code, 3)
            self.assertGreater(Recording.written, 0)  # the caller's stream saw the report
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["decision"], "BLOCK")

    def test_embedding_host_that_replaced_the_original_streams_keeps_its_write(self):
        # Fourth re-review: identity with sys.__stdout__ did not prove the CLI owns the stream.
        import io
        from unittest import mock
        from agent_assurance import cli

        class Recording(io.TextIOWrapper):  # descriptor-backed, UTF-8: looks like a real stdout
            calls = 0

            def write(self, text):
                Recording.calls += 1
                return super().write(text)

        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "host.out"
            with open(path, "wb") as raw, Recording(raw, encoding="utf-8") as host:
                with mock.patch.object(sys, "stdout", host), mock.patch.object(sys, "__stdout__", host):
                    code = cli.main(["assess-snapshot", str(ROOT / "examples/snapshots/privileged.json")])
            self.assertEqual(code, 3)
            self.assertGreater(Recording.calls, 0)  # the host's write() saw the report
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["decision"], "BLOCK")

    def test_standalone_broken_pipes_under_other_stream_encodings(self):
        # Fourth re-review: with PYTHONIOENCODING=ascii or utf-16-le a fresh broken pipe
        # turned 4/4/64 into 120. Standalone output no longer goes through Python's streams.
        cases = ((["--help"], "stdout", 4),
                 (["assess-snapshot", "examples/snapshots/baseline.json"], "stdout", 4),
                 (["no-such-command"], "stderr", 64))
        for encoding in ("ascii", "utf-16-le"):
            env = dict(os.environ, PYTHONIOENCODING=encoding)
            for argv, closed, code in cases:
                proc = subprocess.Popen([sys.executable, "-B", "-m", "agent_assurance", *argv], cwd=ROOT,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
                getattr(proc, closed).close()
                other = proc.stderr if closed == "stdout" else proc.stdout
                rest = other.read()
                proc.wait(timeout=20)
                other.close()
                with self.subTest(encoding=encoding, argv=argv):
                    self.assertEqual(proc.returncode, code)
                    if closed == "stdout":
                        self.assertEqual(rest, b"")

    def test_standalone_output_is_utf8_regardless_of_stream_encoding(self):
        env = dict(os.environ, PYTHONIOENCODING="utf-16-le")
        result = subprocess.run([sys.executable, "-B", "-m", "agent_assurance", "assess-snapshot",
                                 "examples/snapshots/privileged.json"], cwd=ROOT, capture_output=True, env=env)
        self.assertEqual(result.returncode, 3)
        self.assertEqual(json.loads(result.stdout.decode("utf-8"))["decision"], "BLOCK")

    def test_closed_or_descriptorless_host_stream_with_colour_probing_enabled(self):
        # Fifth re-review: CPython 3.14's argparse probed the host stream for colour support
        # while building the parser, raising instead of returning 4 / 64.
        import io
        from unittest import mock
        from agent_assurance import cli

        class NoFileno(io.StringIO):
            def fileno(self):
                raise OSError("no descriptor")

        closed = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        closed.close()
        env = {"TERM": "xterm"}
        cleared = [k for k in ("NO_COLOR", "FORCE_COLOR", "PYTHON_COLORS") if k in os.environ]
        with mock.patch.dict(os.environ, env):
            for key in cleared:
                os.environ.pop(key)
            for host, expected in ((closed, (4, 4, 64)), (NoFileno(), (0, 3, 64))):
                codes = []
                for argv in (["--help"], ["assess-snapshot", str(ROOT / "examples/snapshots/privileged.json")],
                             ["bogus"]):
                    with mock.patch.object(sys, "stdout", host), mock.patch.object(sys, "stderr", io.StringIO()):
                        codes.append(cli.main(argv))  # main() returns; it never raises SystemExit
                with self.subTest(host=type(host).__name__):
                    self.assertEqual(tuple(codes), expected)

    def test_help_goes_to_descriptor_1_even_when_python_streams_are_aliased(self):
        code = "import sys; sys.stdout = sys.stderr; from agent_assurance.cli import run; raise SystemExit(run())"
        result = subprocess.run([sys.executable, "-B", "-c", code, "--help"], cwd=ROOT, capture_output=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"Never returns PASS", result.stdout)
        self.assertEqual(result.stderr, b"")

    def test_embedded_main_returns_codes_for_help_and_usage(self):
        # Eighth re-review: the documented embedded contract is "main() returns its code".
        import io
        from unittest import mock
        from agent_assurance import cli
        with mock.patch.object(sys, "stdout", io.StringIO()), mock.patch.object(sys, "stderr", io.StringIO()):
            self.assertEqual(cli.main(["--help"]), 0)
            self.assertEqual(cli.main(["assess-snapshot", "--help"]), 0)
            self.assertEqual(cli.main(["bogus"]), 64)
            self.assertEqual(cli.main([]), 64)
        closed = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        closed.close()
        with mock.patch.object(sys, "stdout", closed), mock.patch.object(sys, "stderr", io.StringIO()):
            self.assertEqual(cli.main(["--help"]), 4)

    def test_host_stream_system_exit_is_not_mistaken_for_a_cli_outcome(self):
        # Ninth re-review: catching SystemExit in main() also swallowed the host's own exits.
        import io
        from unittest import mock
        from agent_assurance import cli

        class Exiting(io.StringIO):
            def __init__(self, code):
                super().__init__()
                self.code = code

            def write(self, text):
                raise SystemExit(self.code)

        with mock.patch.object(sys, "stdout", io.StringIO()), mock.patch.object(sys, "stderr", Exiting(2)):
            with self.assertRaises(SystemExit) as raised:
                cli.main(["bogus"])
        self.assertEqual(raised.exception.code, 2)
        with mock.patch.object(sys, "stdout", Exiting(0)), mock.patch.object(sys, "stderr", io.StringIO()):
            with self.assertRaises(SystemExit) as raised:
                cli.main(["--help"])
        self.assertEqual(raised.exception.code, 0)

    def test_descriptor_write_failure_is_reported_not_raised(self):
        from agent_assurance.safeio import write_descriptor
        r, w = os.pipe()
        os.close(r)  # reader gone: EPIPE
        try:
            self.assertFalse(write_descriptor(w, "x"))
        finally:
            os.close(w)
        self.assertFalse(write_descriptor(987654, "x"))  # invalid descriptor

    def test_out_of_range_write_counts_are_failures(self):
        import io
        from agent_assurance.safeio import write_stream

        class Liar(io.StringIO):
            def write(self, text):
                return len(text) + 5

        self.assertFalse(write_stream(Liar(), "abc"))


class N3StatusStatePairs(unittest.TestCase):
    def test_live_letter_with_dead_description_is_malformed(self):
        report = assess_snapshot(mutate(baseline(), status=status_text(state="S (zombie)")))
        self.assertEqual(props(report)["subject.identity_stable"]["reason"], "identity_not_corroborated")

    def test_state_may_change_between_samples(self):
        snap = mutate(baseline(), stat_after=stat_text(state="R"), status=status_text(state="D (disk sleep)"))
        self.assertEqual(props(assess_snapshot(snap))["subject.identity_stable"]["status"], "OBSERVED")


class N4ContradictionProvenance(unittest.TestCase):
    def test_both_sides_of_a_cross_kind_collision_are_cited(self):
        from snapshot_fixtures import NS, collected
        snap = baseline()
        snap["inspector_probes"]["ns_user"] = collected("user:[%d]" % NS["pid"])
        report = assess_snapshot(snap)
        pid_prov = [(e["probe"], e["role"]) for e in props(report)["namespaces.pid"]["provenance"]]
        user_prov = [(e["probe"], e["role"]) for e in props(report)["namespaces.user"]["provenance"]]
        self.assertIn(("ns_user", "conflicting_inspector"), pid_prov)
        self.assertIn(("ns_pid", "conflicting_subject"), user_prov)


class N5MountRootsAndTags(unittest.TestCase):
    def test_relative_non_nsfs_root_is_not_observed(self):
        mounts = "24 1 8:1 rel / ro - ext4 /dev/sda1 ro\n"
        prop = props(assess_snapshot(mutate(baseline(), mountinfo=mounts)))["filesystem.root_mount"]
        self.assertEqual((prop["status"], prop["reason"]), ("INCONCLUSIVE", "malformed_evidence"))


class N6OutputContract(unittest.TestCase):
    def run_cli(self, *argv, **kwargs):
        return subprocess.Popen([sys.executable, "-B", *argv], cwd=ROOT, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, **kwargs)

    def test_help_to_a_closed_pipe_is_an_error_not_120(self):
        proc = self.run_cli("-m", "agent_assurance", "--help")
        proc.stdout.close()
        _, err = proc.communicate(timeout=20)
        self.assertEqual((proc.returncode, err), (4, b""))

    def test_usage_error_keeps_64_when_stderr_is_closed(self):
        proc = self.run_cli("-m", "agent_assurance", "assess-snapshot")
        proc.stderr.close()
        proc.communicate(timeout=20)
        self.assertEqual(proc.returncode, 64)

    @unittest.skipUnless(sys.platform.startswith("linux"), "uses Linux pipe semantics")
    def test_truncated_unbuffered_report_is_not_a_review(self):
        import fcntl
        r, w = os.pipe()
        try:
            fcntl.fcntl(w, fcntl.F_SETFL, fcntl.fcntl(w, fcntl.F_GETFL) | os.O_NONBLOCK)
            try:
                while True:
                    os.write(w, b"x" * 4096)  # fill the pipe so the report cannot fit
            except BlockingIOError:
                pass
            os.read(r, 8192)
            result = subprocess.run([sys.executable, "-u", "-B", "-m", "agent_assurance", "assess-snapshot",
                                     str(ROOT / "examples/snapshots/baseline.json")],
                                    cwd=ROOT, stdout=w, stderr=subprocess.PIPE, timeout=20)
        finally:
            os.close(w)
            os.close(r)
        self.assertEqual((result.returncode, result.stderr), (4, b""))

    def test_text_streams_short_and_unknown_counts(self):
        # Re-review findings N6 and R2-P2: a text-only stream that accepts four characters per
        # call must receive the whole document; an unknown or zero count is a failure.
        import io
        from agent_assurance import cli
        from agent_assurance.safeio import write_stream

        class FourAtATime(io.StringIO):
            def write(self, text):
                return super().write(text[:4])

        class NoCount(io.StringIO):
            def write(self, text):
                super().write(text)
                return None

        stream = FourAtATime()
        self.assertTrue(write_stream(stream, "x" * 1001))
        self.assertEqual(stream.getvalue(), "x" * 1001)
        self.assertFalse(write_stream(NoCount(), "abc"))
        self.assertFalse(write_stream(None, "x"))
        out = FourAtATime()
        from contextlib import redirect_stdout
        with redirect_stdout(out):
            code = cli.main(["assess-snapshot", str(ROOT / "examples/snapshots/privileged.json")])
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out.getvalue())["decision"], "BLOCK")

    def test_cli_leaves_nothing_buffered_for_interpreter_shutdown(self):
        # With a closed pipe, nothing may remain in Python's stdout/stderr buffers to fail again
        # at exit (which would turn 4 or 64 into 120 and print a warning).
        for argv, code in ((["--help"], 4), (["assess-snapshot", "examples/snapshots/baseline.json"], 4)):
            proc = self.run_cli("-m", "agent_assurance", *argv)
            proc.stdout.close()
            _, err = proc.communicate(timeout=20)
            with self.subTest(argv=argv):
                self.assertEqual((proc.returncode, err), (code, b""))


class N8DescriptorClosedExactlyOnce(unittest.TestCase):
    def test_wrapper_failure_keeps_the_original_exception(self):
        from unittest import mock
        from agent_assurance import safeio
        with mock.patch.object(safeio.os, "fdopen", side_effect=MemoryError("injected")):
            with self.assertRaises(MemoryError):
                read_regular_file(ROOT / "examples" / "review.json", 65536)


if __name__ == "__main__":
    unittest.main()
