"""Focused tests for the mutation harness's result classification (review finding N7)."""
import importlib.util
import unittest
from pathlib import Path

_PATH = Path(__file__).resolve().parents[1] / "tools" / "mutation_check.py"
_SPEC = importlib.util.spec_from_file_location("mutation_check", _PATH)
mutation_check = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mutation_check)

TAG = mutation_check.RESULT_TAG


def result(**overrides):
    run = {"discovery_errors": 0, "tests_run": 10, "failures": 0, "test_errors": 0, "fixture_errors": 0}
    run.update(overrides)
    return run


def output(payload):
    return ("noise\n" + TAG + payload + "\n").encode("utf-8")


class ClassifyTests(unittest.TestCase):
    def test_outcomes(self):
        cases = [
            (result(), "SURVIVED"),
            (result(failures=1), "KILLED"),
            (result(test_errors=2), "KILLED"),
            (result(fixture_errors=1), "INVALID"),            # a fixture error alone is not a kill
            (result(fixture_errors=1, failures=1), "KILLED"),
            (result(discovery_errors=1, failures=3), "INVALID"),
            (result(tests_run=0), "INVALID"),
            ("TIMEOUT", "TIMEOUT"),
            ("RUNNER_ERROR", "RUNNER_ERROR"),
            (None, "RUNNER_ERROR"),
        ]
        for run, expected in cases:
            with self.subTest(run=run):
                self.assertEqual(mutation_check.classify(run), expected)


class ParseResultTests(unittest.TestCase):
    def test_valid_payload(self):
        payload = '{"discovery_errors": 0, "tests_run": 5, "failures": 1, "test_errors": 0, "fixture_errors": 0}'
        self.assertEqual(mutation_check.parse_result(0, output(payload))["failures"], 1)

    def test_protocol_failures_are_runner_errors(self):
        good = '{"discovery_errors": 0, "tests_run": 5, "failures": 0, "test_errors": 0, "fixture_errors": 0}'
        bad_stdout = [
            b"",                                  # no result line
            output("{}"),                         # missing keys
            output("null"),                       # wrong type
            output("not json"),
            output(good.replace('"tests_run": 5', '"tests_run": -1')),
            output(good.replace('"failures": 0', '"failures": true')),
            output(good) + (TAG + good + "\n").encode(),  # two result lines
            output(good.replace('"failures": 0', '"failures": 0, "failures": 5')),  # duplicate key
            output("[" * 100000 + "]" * 100000),  # over-long: the length bound also bounds nesting
            output('{"discovery_errors": 0, "tests_run": 5, "failures": 0, "test_errors": 0, '
                   '"fixture_errors": 0, "x": ' + "[" * 1900 + "]" * 1900 + "}"),  # nested within the length bound: rejected by schema
            (TAG.encode() + b'{"discovery_errors": 0, "tests_run": "\xff"}\n'),  # invalid UTF-8
        ]
        for stdout in bad_stdout:
            with self.subTest(stdout=stdout[:40]):
                self.assertEqual(mutation_check.parse_result(0, stdout), "RUNNER_ERROR")
        self.assertEqual(mutation_check.parse_result(-9, output(good)), "RUNNER_ERROR")  # killed worker
        # invalid UTF-8 in unrelated diagnostics does not matter
        noisy = b"\xff\xfe diagnostic\n" + output(good)
        self.assertEqual(mutation_check.parse_result(0, noisy)["tests_run"], 5)
        self.assertEqual(mutation_check.parse_result(1, output(good)), "RUNNER_ERROR")


class RunnerScriptTests(unittest.TestCase):
    def test_fixture_error_is_separated_from_test_results(self):
        # The runner script relies on unittest reporting fixture failures with a holder that
        # is not a TestCase; check that assumption on this interpreter.
        import io

        class Broken(unittest.TestCase):
            @classmethod
            def setUpClass(cls):
                raise RuntimeError("fixture")

            def test_never_runs(self):
                pass

        class Fine(unittest.TestCase):
            def test_ok(self):
                pass

        suite = unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromTestCase(Broken),
                                    unittest.defaultTestLoader.loadTestsFromTestCase(Fine)])
        res = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
        executed = sum(1 for test, _ in res.errors if isinstance(test, unittest.TestCase))
        self.assertEqual((executed, len(res.errors) - executed), (0, 1))


class RealRunnerTests(unittest.TestCase):
    """Run the actual runner script (_run_suite) against tiny throwaway test projects."""

    PROJECTS = {
        "passing": ("def test_ok(self):\n        pass\n", "", "SURVIVED"),
        "failing": ("def test_fails(self):\n        self.fail('detected')\n", "", "KILLED"),
        "subtest": ("def test_sub(self):\n        with self.subTest(i=1):\n            self.fail('x')\n", "", "KILLED"),
        "fixture_only": ("def test_ok(self):\n        pass\n",
                         "    @classmethod\n    def setUpClass(cls):\n        raise RuntimeError('fixture')\n", "INVALID"),
        "import_error": (None, "", "INVALID"),
    }

    def test_classification_of_real_runs(self):
        import tempfile
        for name, (body, fixture, expected) in self.PROJECTS.items():
            with tempfile.TemporaryDirectory() as root, self.subTest(project=name):
                tests = Path(root) / "tests"
                tests.mkdir()
                if body is None:
                    (tests / "test_x.py").write_text("import module_that_does_not_exist\n")
                else:
                    (tests / "test_x.py").write_text(
                        "import unittest\n\nclass T(unittest.TestCase):\n" + fixture + "    " + body)
                run, _ = mutation_check._run_suite(root)
                self.assertEqual(mutation_check.classify(run), expected)

    def test_runner_record_survives_adjacent_diagnostics(self):
        import os
        import tempfile
        from unittest import mock
        bodies = {"utf-16-le": "print('diagnostic line')",
                  None: "import sys; sys.stdout.write('no newline at end')"}
        for encoding, statement in bodies.items():
            with tempfile.TemporaryDirectory() as root, self.subTest(encoding=encoding):
                tests = Path(root) / "tests"
                tests.mkdir()
                (tests / "test_x.py").write_text("import unittest\n\nclass T(unittest.TestCase):\n"
                                                 "    def test_ok(self):\n        " + statement + "\n")
                env = {"PYTHONIOENCODING": encoding} if encoding else {}
                with mock.patch.dict(os.environ, env):
                    run, _ = mutation_check._run_suite(root)
                self.assertEqual(mutation_check.classify(run), "SURVIVED")

    def test_runner_record_survives_another_stream_encoding(self):
        import os
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as root:
            tests = Path(root) / "tests"
            tests.mkdir()
            (tests / "test_x.py").write_text("import unittest\n\nclass T(unittest.TestCase):\n"
                                             "    def test_ok(self):\n        pass\n")
            with mock.patch.dict(os.environ, {"PYTHONIOENCODING": "utf-16-le"}):
                run, _ = mutation_check._run_suite(root)
        self.assertEqual(mutation_check.classify(run), "SURVIVED")


if __name__ == "__main__":
    unittest.main()
