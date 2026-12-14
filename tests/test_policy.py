import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from agent_assurance.policy import assess, PolicyError

ROOT = Path(__file__).resolve().parents[1]

class PolicyTests(unittest.TestCase):
    def load(self, name):
        return json.loads((ROOT / "examples" / name).read_text())

    def test_unsafe_blocked(self):
        report = assess(self.load("unsafe.json"))
        self.assertEqual(report["decision"], "BLOCK")
        self.assertIn("FILESYSTEM-002", {f["rule"] for f in report["findings"]})

    def test_safe_declaration_never_pass(self):
        report = assess(self.load("review.json"))
        self.assertEqual(report["decision"], "REVIEW")
        self.assertFalse(report["verified_runtime"])
        self.assertEqual(report["findings"], [])

    def test_unknown_field_rejected(self):
        data = self.load("review.json")
        data["command"] = "untrusted"
        with self.assertRaises(PolicyError):
            assess(data)

    def test_string_instead_of_boolean_rejected(self):
        data = self.load("review.json")
        data["identity"]["privileged"] = "false"
        with self.assertRaises(PolicyError):
            assess(data)

    def test_wrong_schema_version_rejected(self):
        data = self.load("review.json")
        data["version"] = "invalid"
        with self.assertRaises(PolicyError):
            assess(data)

    def call_cli(self, path):
        return subprocess.run([sys.executable, "-m", "agent_assurance", "assess",
                               str(path)], cwd=ROOT, text=True, capture_output=True)

    def test_cli_block_exit(self):
        result = self.call_cli(ROOT / "examples/unsafe.json")
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(json.loads(result.stdout)["decision"], "BLOCK")

    def test_cli_review_exit(self):
        result = self.call_cli(ROOT / "examples/review.json")
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_duplicate_key_rejected_without_leaking_contents(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "input.json"
            p.write_text('{"agent":"secret-canary","agent":"duplicate"}')
            result = self.call_cli(p)
            self.assertEqual(result.returncode, 4)
            self.assertNotIn("secret-canary", result.stdout)

    def test_symlink_input_refused(self):
        with tempfile.TemporaryDirectory() as d:
            link = Path(d) / "policy.json"
            link.symlink_to(ROOT / "examples/review.json")
            result = self.call_cli(link)
            self.assertEqual(result.returncode, 4)
            self.assertEqual(json.loads(result.stdout)["decision"], "BLOCK")

    def test_fifo_input_refused_without_hanging(self):
        import os
        with tempfile.TemporaryDirectory() as d:
            fifo = Path(d) / "policy.json"
            os.mkfifo(fifo)
            result = subprocess.run([sys.executable, "-m", "agent_assurance", "assess",
                                     str(fifo)], cwd=ROOT, text=True, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 4)
            self.assertEqual(json.loads(result.stdout)["decision"], "BLOCK")

    def test_large_file_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "big.json"
            p.write_bytes(b"x" * 65537)
            result = self.call_cli(p)
            self.assertEqual(result.returncode, 4)
            self.assertNotIn("x" * 40, result.stdout)

    def test_extremely_nested_json_is_machine_readable_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "nested.json"
            p.write_text("[" * 1600 + "0" + "]" * 1600)
            result = self.call_cli(p)
            self.assertEqual(result.returncode, 4)
            self.assertEqual(json.loads(result.stdout)["decision"], "BLOCK")

    def test_nonfinite_json_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "nan.json"
            data = (ROOT / "examples/review.json").read_text().replace(
                '"dedicated_user": true', '"dedicated_user": NaN')
            p.write_text(data)
            self.assertEqual(self.call_cli(p).returncode, 4)

    def test_blank_and_control_character_agent_names_rejected(self):
        for name in ("  ", "agent\\nname"):
            policy = self.load("review.json")
            policy["agent"] = name.replace("\\n", "\n")
            with self.subTest(name=name), self.assertRaises(PolicyError):
                assess(policy)

    def test_invalid_json_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "input.json"
            p.write_text("{")
            self.assertEqual(self.call_cli(p).returncode, 4)

if __name__ == "__main__":
    unittest.main()
