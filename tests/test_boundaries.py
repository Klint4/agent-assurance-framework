"""Trust-boundary tests: static capability limits, no side effects, and seeded mutation fuzzing."""
import ast
import builtins
import copy
import json
import os
import random
import re
import socket
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from agent_assurance import procparse
from agent_assurance.process_assessment import assess_snapshot
from agent_assurance.procparse import ParseError
from agent_assurance.snapshot import SnapshotError
from snapshot_fixtures import EXAMPLES, MOUNTINFO, baseline, stat_text, status_text

PACKAGE = Path(__file__).resolve().parents[1] / "agent_assurance"
PURE_MODULES = ("procparse", "snapshot", "process_assessment", "capabilities", "policy")
PURE_ALLOWED_IMPORTS = {"re", "dataclasses", "typing", "hashlib", "json"}
IO_MODULES_ALLOWED_IMPORTS = {"argparse", "json", "os", "stat", "pathlib", "sys"}
FORBIDDEN_IMPORTS = {"socket", "ssl", "http", "urllib", "subprocess", "ctypes", "multiprocessing", "threading",
                     "asyncio", "ftplib", "smtplib", "telnetlib", "requests", "importlib", "pickle", "marshal",
                     "shelve", "sqlite3", "shutil", "tempfile", "glob", "signal", "pty", "fcntl", "mmap",
                     "platform", "getpass", "pwd", "grp", "random", "time", "datetime", "uuid"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "input", "breakpoint"}


def imports_of(tree):
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            names.add((node.module or "").split(".")[0])
    return names


def non_docstring_strings(tree):
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                docstrings.add(id(first.value))
    return [n.value for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docstrings]


class StaticBoundaryTests(unittest.TestCase):
    def trees(self):
        for path in sorted(PACKAGE.glob("*.py")):
            yield path.stem, ast.parse(path.read_text(), filename=str(path))

    def test_pure_modules_import_only_pure_stdlib(self):
        for name, tree in self.trees():
            if name in PURE_MODULES:
                with self.subTest(module=name):
                    self.assertLessEqual(imports_of(tree) - {""}, PURE_ALLOWED_IMPORTS)

    def test_no_module_imports_network_process_or_dynamic_code_facilities(self):
        for name, tree in self.trees():
            with self.subTest(module=name):
                self.assertEqual(imports_of(tree) & FORBIDDEN_IMPORTS, set())

    def test_only_cli_and_safeio_touch_the_filesystem(self):
        for name, tree in self.trees():
            if name not in ("cli", "safeio", "__main__", "__init__"):
                with self.subTest(module=name):
                    self.assertTrue({"os", "pathlib", "stat"}.isdisjoint(imports_of(tree)))
        for name, tree in self.trees():
            if name in ("cli", "safeio"):
                self.assertLessEqual(imports_of(tree) - {""}, IO_MODULES_ALLOWED_IMPORTS | {"dataclasses"})

    def test_no_dynamic_code_or_open_calls(self):
        for name, tree in self.trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    with self.subTest(module=name, call=node.func.id):
                        self.assertNotIn(node.func.id, FORBIDDEN_CALLS)
                        if name not in ("safeio",):
                            self.assertNotEqual(node.func.id, "open")

    def test_no_proc_paths_embedded_in_code(self):
        # V1a must not know how to reach a live /proc; only labels such as "proc.status" exist.
        for name, tree in self.trees():
            for text in non_docstring_strings(tree):
                with self.subTest(module=name, text=text):
                    self.assertIsNone(re.search(r"(^|[^A-Za-z0-9_-])/(proc|sys)(/|$)", text))

    def test_os_attribute_use_is_limited_to_safe_open(self):
        allowed = {"open", "fdopen", "fstat", "close", "O_RDONLY", "O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC",
                   "write"}  # os.write only for complete writes to the CLI's own stdout/stderr
        for name, tree in self.trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os":
                    with self.subTest(module=name, attr=node.attr):
                        self.assertIn(node.attr, allowed)
                        self.assertEqual(name, "safeio")


class NoSideEffectTests(unittest.TestCase):
    def test_assessment_performs_no_io_process_or_network_activity(self):
        def boom(*args, **kwargs):
            raise AssertionError("forbidden side effect")

        targets = [mock.patch.object(builtins, "open", boom), mock.patch.object(os, "open", boom),
                   mock.patch.object(os, "system", boom), mock.patch.object(os, "listdir", boom),
                   mock.patch.object(os, "scandir", boom), mock.patch.object(os, "readlink", boom),
                   mock.patch.object(os, "stat", boom), mock.patch.object(os, "environ", {}),
                   mock.patch.object(subprocess, "Popen", boom), mock.patch.object(socket, "socket", boom),
                   mock.patch.object(socket, "getaddrinfo", boom), mock.patch.object(socket, "create_connection", boom)]
        for patcher in targets:
            patcher.start()
        try:
            for build in EXAMPLES.values():
                report = assess_snapshot(build())
                self.assertIn(report["decision"], ("REVIEW", "BLOCK"))
        finally:
            for patcher in reversed(targets):
                patcher.stop()

    def test_assessment_does_not_depend_on_environment_or_cwd(self):
        before = json.dumps(assess_snapshot(baseline()), sort_keys=True)
        with mock.patch.dict(os.environ, {"TZ": "Pacific/Kiritimati", "LANG": "tr_TR.UTF-8", "LC_ALL": "tr_TR.UTF-8"}):
            cwd = os.getcwd()
            os.chdir("/")
            try:
                after = json.dumps(assess_snapshot(baseline()), sort_keys=True)
            finally:
                os.chdir(cwd)
        self.assertEqual(before, after)


ALPHABET = ["\x00", "\n", "\t", "\r", " ", "(", ")", "[", "]", ":", "-", "\\", "0", "9", "a", "f", "/", ",", "=",
            "é", " ", "١", "\ud800", "\x7f", "\x1b", "_", "+", "#", "ro", "rw", " - ", "\\040", "\\134"]


def mutate_text(rng, text):
    text = list(text)
    for _ in range(rng.randint(1, 4)):
        op = rng.randrange(6)
        pos = rng.randrange(len(text) + 1) if text else 0
        if op == 0 and text:
            del text[min(pos, len(text) - 1)]
        elif op == 1:
            text.insert(pos, rng.choice(ALPHABET))
        elif op == 2 and text:
            text[min(pos, len(text) - 1)] = rng.choice(ALPHABET)
        elif op == 3:
            del text[pos:]
        elif op == 4 and text:
            chunk = text[pos:pos + rng.randint(1, 30)]
            text[pos:pos] = chunk
        else:
            text[pos:pos] = list(rng.choice(ALPHABET) * rng.randint(2, 40))
    return "".join(text)


SEED_TEXTS = {"status": status_text(), "stat": stat_text(), "mountinfo": MOUNTINFO, "ns": "net:[4026531840]"}


class FuzzTests(unittest.TestCase):
    ITERATIONS = 1500

    def test_parsers_raise_only_parse_error(self):
        rng = random.Random(20261029)
        parsers = {"status": procparse.parse_status, "stat": procparse.parse_stat,
                   "mountinfo": procparse.parse_mountinfo, "ns": lambda t: procparse.parse_ns_link("net", t)}
        for name, parse in parsers.items():
            accepted = rejected = 0
            for _ in range(self.ITERATIONS):
                text = mutate_text(rng, SEED_TEXTS[name])
                try:
                    parse(text)
                    accepted += 1
                except ParseError as exc:
                    rejected += 1
                    self.assertTrue(all(ch not in str(exc) for ch in ("\ud800", "\x00")))
            with self.subTest(parser=name):
                self.assertGreater(rejected, self.ITERATIONS // 10)  # the fuzzer actually produces bad input

    def test_assessment_total_and_never_passes_under_mutation(self):
        rng = random.Random(1029)
        probes = ["status", "stat_before", "stat_after", "mountinfo", "ns_user", "ns_mnt", "ns_pid", "ns_net"]
        assessed = rejected = 0
        for _ in range(self.ITERATIONS):
            snap = copy.deepcopy(baseline())
            for name in rng.sample(probes, rng.randint(1, 3)):
                snap["probes"][name]["text"] = mutate_text(rng, snap["probes"][name]["text"])
            try:
                report = assess_snapshot(snap)
            except SnapshotError:
                rejected += 1  # a mutation exceeded an envelope size limit: correct fail-closed rejection
                continue
            assessed += 1
            self.assertIn(report["decision"], ("REVIEW", "BLOCK"))
            self.assertFalse(report["verified_runtime"])
            self.assertEqual(report, assess_snapshot(snap))
            props = {p["id"]: p for p in report["properties"]}
            json.dumps(report)  # always serialisable
            gaps = [p for p in report["properties"]
                    if p["status"] != "OBSERVED" and p["id"] != "filesystem.write_confinement"]
            self.assertEqual(report["evidence_complete"], not gaps)
            if props["subject.identity_stable"]["status"] != "OBSERVED":
                # only the stat bracket may still be observed; nothing is attributed to the subject
                observed = {p["id"] for p in report["properties"] if p["status"] == "OBSERVED"}
                self.assertLessEqual(observed, {"subject.stat_bracket"})
                self.assertIn("PROC-EVIDENCE-001", {f["rule"] for f in report["findings"]})
            # every evidence gap on an attributable property is a visible finding
            flagged = {f["property"] for f in report["findings"] if f["rule"] == "PROC-EVIDENCE-002"}
            for prop in gaps:
                if prop["id"].startswith("subject.") or prop.get("reason") == "subject_identity_not_established":
                    continue
                self.assertIn(prop["id"], flagged)
            for prop in report["properties"]:
                if prop["status"] == "OBSERVED":
                    self.assertIn("value", prop)
                    self.assertTrue(all(e["sha256"] and len(e["sha256"]) == 64 for e in prop["provenance"]))
                else:
                    self.assertNotIn("value", prop)
                    self.assertIn("reason", prop)
            if report["decision"] == "BLOCK":
                self.assertTrue(any(f["severity"] == "BLOCK" for f in report["findings"]))
                # a BLOCK must rest on OBSERVED properties only
                for finding in (f for f in report["findings"] if f["severity"] == "BLOCK"):
                    self.assertEqual(props[finding["property"]]["status"], "OBSERVED")
        self.assertGreater(assessed, self.ITERATIONS * 0.9)

    def test_envelope_mutation_is_rejected_or_assessed_never_crashes(self):
        rng = random.Random(77)
        blobs = [json.dumps(baseline())]
        for _ in range(self.ITERATIONS):
            text = mutate_text(rng, blobs[0])
            try:
                value = json.loads(text)
            except (ValueError, RecursionError):
                continue
            try:
                report = assess_snapshot(value)
            except SnapshotError:
                continue
            self.assertIn(report["decision"], ("REVIEW", "BLOCK"))


if __name__ == "__main__":
    unittest.main()
