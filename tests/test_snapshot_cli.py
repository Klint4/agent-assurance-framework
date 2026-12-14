import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from snapshot_fixtures import EXAMPLES, baseline

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_DIR = ROOT / "examples" / "snapshots"


def run(path, timeout=10):
    return subprocess.run([sys.executable, "-B", "-m", "agent_assurance", "assess-snapshot", str(path)],
                          cwd=ROOT, text=True, capture_output=True, timeout=timeout)


class ExampleTests(unittest.TestCase):
    def test_examples_match_builders(self):
        for name, build in EXAMPLES.items():
            with self.subTest(name=name):
                self.assertEqual(json.loads((EXAMPLE_DIR / name).read_text()), build())

    def test_exit_codes(self):
        expected = {"baseline.json": 2, "incomplete.json": 2, "pid-reuse.json": 2, "privileged.json": 3}
        for name, code in expected.items():
            with self.subTest(name=name):
                result = run(EXAMPLE_DIR / name)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual(result.stderr, "")
                report = json.loads(result.stdout)
                self.assertEqual(report["decision"], "BLOCK" if code == 3 else "REVIEW")

    def test_cli_output_is_deterministic_across_hash_seeds(self):
        outputs = set()
        for seed in ("0", "1", "12345"):
            env = dict(os.environ, PYTHONHASHSEED=seed)
            result = subprocess.run([sys.executable, "-B", "-m", "agent_assurance", "assess-snapshot",
                                     str(EXAMPLE_DIR / "privileged.json")],
                                    cwd=ROOT, text=True, capture_output=True, env=env)
            outputs.add(result.stdout)
        self.assertEqual(len(outputs), 1)

    def test_v0_assess_command_unchanged(self):
        result = subprocess.run([sys.executable, "-B", "-m", "agent_assurance", "assess",
                                 str(ROOT / "examples/review.json")], cwd=ROOT, text=True, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["schema"], "agent-assurance/report/v0")


class HostileInputTests(unittest.TestCase):
    def assert_fail_closed(self, result, canary=None):
        self.assertEqual(result.returncode, 4, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual((report["decision"], report["verified_runtime"]), ("BLOCK", False))
        self.assertEqual(result.stderr, "")
        if canary:
            self.assertNotIn(canary, result.stdout)
        return report

    def write(self, directory, data, name="snap.json"):
        path = Path(directory) / name
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
        return path

    def test_missing_file_does_not_leak_path(self):
        report = self.assert_fail_closed(run("/nonexistent/CANARY-PATH.json"), "CANARY-PATH")
        self.assertEqual(report["error"], "FileNotFoundError")

    def test_symlink_refused(self):
        with tempfile.TemporaryDirectory() as d:
            link = Path(d) / "link.json"
            link.symlink_to(EXAMPLE_DIR / "baseline.json")
            self.assert_fail_closed(run(link))

    def test_fifo_refused_without_hanging(self):
        with tempfile.TemporaryDirectory() as d:
            fifo = Path(d) / "fifo.json"
            os.mkfifo(fifo)
            self.assert_fail_closed(run(fifo, timeout=5))

    def test_directory_and_device_refused(self):
        with tempfile.TemporaryDirectory() as d:
            self.assert_fail_closed(run(d))
        self.assert_fail_closed(run("/dev/null"))

    def test_oversize_refused(self):
        with tempfile.TemporaryDirectory() as d:
            report = self.assert_fail_closed(run(self.write(d, b" " * 262145)))
            self.assertEqual(report["error"], "InputError")

    def test_duplicate_keys_refused(self):
        with tempfile.TemporaryDirectory() as d:
            text = json.dumps(baseline())
            dup = text.replace('"synthetic": true', '"synthetic": true, "synthetic": false')
            self.assertNotEqual(text, dup)
            self.assert_fail_closed(run(self.write(d, dup)))

    def test_duplicate_nested_probe_key_refused(self):
        with tempfile.TemporaryDirectory() as d:
            text = json.dumps(baseline()).replace('"state": "collected", "text": "user:', '"state": "collected", "text": "x", "text": "user:', 1)
            self.assert_fail_closed(run(self.write(d, text)))

    def test_nonfinite_and_huge_numbers_refused(self):
        with tempfile.TemporaryDirectory() as d:
            for bad in ("NaN", "Infinity", "-Infinity", "1e999", "9" * 5000):
                text = json.dumps(baseline()).replace('"pid": 4242', '"pid": ' + bad)
                with self.subTest(bad=bad[:12]):
                    self.assert_fail_closed(run(self.write(d, text)))

    def test_deep_nesting_refused(self):
        with tempfile.TemporaryDirectory() as d:
            self.assert_fail_closed(run(self.write(d, "[" * 20000 + "]" * 20000)))

    def test_non_utf8_and_utf16_and_bom_refused(self):
        with tempfile.TemporaryDirectory() as d:
            good = json.dumps(baseline())
            for label, data in (("latin1", good.replace("synthetic-baseline", "synthétic").encode("latin-1")),
                                ("utf16", good.encode("utf-16")), ("utf32", good.encode("utf-32")),
                                ("bom", b"\xef\xbb\xbf" + good.encode()), ("invalid", b"\xff\xfe\xfa{}")):
                with self.subTest(label=label):
                    self.assert_fail_closed(run(self.write(d, data)))

    def test_schema_violations_do_not_echo_values(self):
        with tempfile.TemporaryDirectory() as d:
            snap = baseline()
            snap["snapshot_id"] = "CANARY SPACE"
            report = self.assert_fail_closed(run(self.write(d, json.dumps(snap))), "CANARY")
            self.assertEqual((report["error"], report["detail"]), ("SnapshotError", "invalid snapshot id"))

    def test_unknown_field_with_canary_not_echoed(self):
        with tempfile.TemporaryDirectory() as d:
            snap = baseline()
            snap["CANARY-KEY"] = "CANARY-VALUE"
            self.assert_fail_closed(run(self.write(d, json.dumps(snap))), "CANARY")

    def test_non_synthetic_label_refused(self):
        with tempfile.TemporaryDirectory() as d:
            snap = baseline()
            snap["synthetic"] = False
            report = self.assert_fail_closed(run(self.write(d, json.dumps(snap))))
            self.assertEqual(report["detail"], "V1a accepts synthetic snapshots only")

    def test_top_level_array_and_scalars(self):
        with tempfile.TemporaryDirectory() as d:
            for text in ("[]", "null", "5", '"x"', ""):
                with self.subTest(text=text):
                    self.assert_fail_closed(run(self.write(d, text)))

    def test_internal_error_still_fails_closed_as_json_without_echo(self):
        import io
        from contextlib import redirect_stdout
        from unittest import mock
        from agent_assurance import cli
        with mock.patch.object(cli, "assess_snapshot", side_effect=KeyError("CANARY-INTERNAL")):
            out = io.StringIO()
            with redirect_stdout(out):
                code = cli.main(["assess-snapshot", str(EXAMPLE_DIR / "baseline.json")])
        self.assertEqual(code, 4)
        report = json.loads(out.getvalue())
        self.assertEqual((report["decision"], report["error"]), ("BLOCK", "KeyError"))
        self.assertNotIn("CANARY", out.getvalue())

    def test_usage_error_has_its_own_exit_code_and_fixed_message(self):
        # Review finding AA-R7: argparse's default exit 2 collided with REVIEW.
        for argv in (["assess-snapshot"], ["no-such-command-CANARY"], [], ["assess", "a", "b"]):
            result = subprocess.run([sys.executable, "-B", "-m", "agent_assurance", *argv],
                                    cwd=ROOT, text=True, capture_output=True)
            with self.subTest(argv=argv):
                self.assertEqual(result.returncode, 64)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr, "agent-assurance: usage error; run 'agent-assurance --help'\n")

    def test_help_exits_zero(self):
        result = subprocess.run([sys.executable, "-B", "-m", "agent_assurance", "--help"],
                                cwd=ROOT, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("Never returns PASS", result.stdout)

    def test_closed_stdout_pipe_is_an_error_without_traceback(self):
        # Review finding AA-R7: output failures were outside the JSON/exit-code contract.
        for argv in (["assess-snapshot", str(EXAMPLE_DIR / "privileged.json")],
                     ["assess", str(ROOT / "examples/unsafe.json")]):
            proc = subprocess.Popen([sys.executable, "-B", "-m", "agent_assurance", *argv], cwd=ROOT,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            proc.stdout.close()  # reader goes away before the report is written
            _, err = proc.communicate(timeout=20)
            with self.subTest(argv=argv[0]):
                self.assertEqual(proc.returncode, 4)
                self.assertEqual(err, b"")


if __name__ == "__main__":
    unittest.main()
