"""Author tool: seed single-site defects into a scratch copy and check the test suite detects them.

Not part of the package or of the unit tests. Run from the repository root:

    python3 -B tools/mutation_check.py            # full run, a few minutes
    python3 -B tools/mutation_check.py --check    # only validate the mutant list (seconds)

Method (fixes review finding AA-R8, where a mutant that did not compile was counted as killed):

1. The unmodified suite must pass in the scratch copy (baseline). Otherwise the run is invalid.
2. Each mutant's original text must occur exactly once, and the replacement must change it.
3. The mutated module must compile. A mutant that does not compile is INVALID, not killed.
4. The suite runs in a subprocess through a small runner that reports structured results
   (tests run, failures, errors, discovery/import errors) as JSON, with a timeout. Outcomes:
   KILLED        the run completed, every test module imported, tests ran, and at least one
                 executed test (or subtest) failed or errored
   SURVIVED      the run completed and every test passed: a defence has no test
   INVALID       the mutant did not compile, a test module failed to import, no test ran,
                 or only fixture setup/teardown (setUpClass and the like) failed
   TIMEOUT       the suite did not finish in time
   RUNNER_ERROR  the runner crashed, was killed, or its output was missing, undecodable or
                 did not match the result schema
   The runner writes its result as one tagged line of explicit UTF-8 bytes on stdout. Only
   that line is decoded (strictly, at most 4,096 bytes, unique JSON keys); other output is
   ignored for classification.
Exit 0 only if every mutant is KILLED. Anything else exits 1.
Limitation: a kill shows that some test failed, not which one.
Limitation: the harness runs on one interpreter; defences that only matter on another
version (for example the CPython 3.14 colour-probe guard in cli.py) are covered by that
version's test run, not by a mutant.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TIMEOUT_SECONDS = 600
RESULT_TAG = "MUTATION-RUNNER-RESULT "
RESULT_KEYS = ("discovery_errors", "tests_run", "failures", "test_errors", "fixture_errors")
RUNNER = r"""
import io, json, sys, unittest
sys.path.insert(0, "tests")
loader = unittest.TestLoader()
suite = loader.discover("tests")
result = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
def executed(pairs):
    # Fixture failures (setUpClass, setUpModule, ...) are reported with a non-TestCase holder.
    return sum(1 for test, _ in pairs if isinstance(test, unittest.TestCase))
fixture = len(result.errors) - executed(result.errors) + len(result.failures) - executed(result.failures)
record = "%s" + json.dumps({"discovery_errors": len(loader.errors), "tests_run": result.testsRun,
                              "failures": executed(result.failures), "test_errors": executed(result.errors),
                              "fixture_errors": fixture})
sys.stdout.flush()
# A leading newline keeps a diagnostic without its own newline (or a UTF-16 newline's
# trailing NUL) off the record's line; the record itself is explicit UTF-8 bytes.
sys.stdout.buffer.write(b"\n" + record.encode("utf-8") + b"\n")
sys.stdout.buffer.flush()
""" % RESULT_TAG
SUITE = [sys.executable, "-B", "-c", RUNNER]

# (module, original text, replacement, description)
MUTANTS = [
    # procparse: status
    ("procparse.py", '        if key in fields:\n            raise ParseError("duplicate status key")\n', "",
     "status: duplicate keys accepted"),
    ("procparse.py", '_UINT = re.compile(r"[0-9]{1,20}")', '_UINT = re.compile(r"\\d{1,20}")',
     "integers: Unicode digits accepted"),
    ("procparse.py", 'lines = text.split("\\n")\n    if lines and lines[-1] == "":\n        lines.pop()\n'
     '    if not lines or len(lines) > STATUS_MAX_LINES',
     "lines = text.splitlines()\n    if not lines or len(lines) > STATUS_MAX_LINES",
     "status: splitlines (U+2028 etc. split lines)"),
    ("procparse.py", "    _require_text(text, STATUS_MAX_CHARS)\n    lines",
     '    _require_text(text, STATUS_MAX_CHARS)\n    if re.search(r"[\\x01-\\x08\\x0b-\\x1f\\x7f]", text):\n'
     '        raise ParseError("control character")\n    lines',
     "status: whole record rejected for a control character in Name (AA-R1)"),
    ("procparse.py", "(match.group(1), match.group(2)) not in _STATE_PAIRS", "match.group(1) not in _STAT_STATES",
     "status: State description not checked against its letter (N3)"),
    # procparse: capability invariants
    ("procparse.py", "if eff is not None and prm is not None and eff & ~prm:", "if False:",
     "capabilities: effective outside permitted accepted (AA-R2)"),
    ("procparse.py", "if amb is not None and inh is not None and amb & ~inh:", "if False:",
     "capabilities: ambient not checked against inheritable (AA-R2)"),
    ("procparse.py", "if amb is not None and prm is not None and amb & ~prm:",
     "if amb is not None and prm is not None and inh is not None and amb & ~prm:",
     "capabilities: ambient/permitted check skipped when inheritable is absent (N1)"),
    ("procparse.py", '        implicated.add("ambient")', '        implicated |= {"ambient", "permitted"}',
     "capabilities: inheritable contradiction invalidates permitted (N1)"),
    # procparse: stat
    ("procparse.py", 'close = text.rfind(")")', 'close = text.find(")")', "stat: first ')' instead of last"),
    ("procparse.py", "if comm_bytes > COMM_MAX_BYTES:", "if False:", "stat: comm length unlimited"),
    ("procparse.py", "if len(tokens) != STAT_FIELDS - 2:", "if not 20 <= len(tokens) <= 64:",
     "stat: truncated or extended layout accepted (AA-R5)"),
    ("procparse.py", '    if pid < 1:\n        raise ParseError("invalid pid")\n    comm', "    comm",
     "stat: pid 0 accepted (AA-R5)"),
    # procparse: namespaces
    ("procparse.py", "_NS_LINK.fullmatch(link)", "_NS_LINK.match(link)", "ns: prefix match instead of full match"),
    ("procparse.py", "if not 1 <= inode <= U32:", "if not 1 <= inode <= U64:", "ns: 64-bit inode accepted (AA-R5)"),
    # procparse: mountinfo
    ("procparse.py", "(?:040|011|012|134))+\")", "[0-7]{3})+\")", "mountinfo: any octal escape in paths"),
    ("procparse.py", "if ro + rw != 1:", "if ro + rw > 2:", "mountinfo: mount both or neither ro/rw accepted"),
    ("procparse.py", 'tokens[0] not in ("ro", "rw")', "False",
     "mountinfo: superblock options without leading ro/rw accepted (AA-R4)"),
    ("procparse.py", "if known.fullmatch(tag) is None or name in seen:", "if name in seen:",
     "mountinfo: malformed known propagation tag accepted (AA-R4)"),
    ("procparse.py", '    if "unbindable" in seen and seen & {"shared", "master"}:', "    if False:",
     "mountinfo: unbindable combined with propagation accepted (N5)"),
    ("procparse.py", 'if "propagate_from" in seen and ("master" not in seen or groups["propagate_from"] == groups["master"]):',
     'if "propagate_from" in seen and "master" not in seen:',
     "mountinfo: propagate_from equal to its master accepted (R2)"),
    ("procparse.py", '        elif not root.startswith("/"):\n            raise ParseError("root must be absolute")\n', "",
     "mountinfo: any relative root accepted (N5)"),
    ("procparse.py", '        if fstype == "nsfs":\n', '        if fstype == "nsfs" and not root.startswith("/"):\n',
     "mountinfo: nsfs with an arbitrary absolute root accepted (R2)"),
    ("procparse.py", '_SOURCE_TOKEN = re.compile(r"(?:[^\\\\ \\t\\n\\x00]|\\\\[0-7]{3})*")',
     '_SOURCE_TOKEN = re.compile(r"(?:[^\\\\ \\t\\n\\x00]|\\\\[0-7]{3})+")',
     "mountinfo: empty source rejected (R2 P1)"),
    ("procparse.py", '"shared": re.compile(r"shared:[1-9][0-9]{0,9}")', '"shared": re.compile(r"shared:[0-9]{1,10}")',
     "mountinfo: peer group 0 accepted (R2)"),
    ("procparse.py", "_unescape(parts[sep + 2], _SOURCE_TOKEN)", "_unescape(parts[sep + 2], _MANGLED_TOKEN)",
     "mountinfo: filesystem-specific source format rejected (N2)"),
    ("procparse.py", '                raise ParseError("cycle in mount parents")', "                pass",
     "mountinfo: parent cycle accepted (AA-R4)"),
    ("procparse.py", '        if mount_id in seen:\n            raise ParseError("duplicate mount id")\n', "",
     "mountinfo: duplicate mount id accepted"),
    # snapshot envelope
    ("snapshot.py", 'value["synthetic"] is not True', 'not value["synthetic"]', "envelope: truthy synthetic accepted"),
    ("snapshot.py", "type(pid) is not int", "not isinstance(pid, int)", "envelope: bool pid accepted"),
    # assessment: identity
    ("process_assessment.py", "if before.value.start_time_ticks != after.value.start_time_ticks:", "if False:",
     "identity: PID reuse check removed"),
    ("process_assessment.py", "if before.value.state in DEAD_STATES or after.value.state in DEAD_STATES:",
     "if False:", "identity: dead stat state accepted"),
    ("process_assessment.py", '        if self.status.state != "ok":\n            return INCONCLUSIVE, "identity_not_corroborated"\n',
     '        if self.status.state != "ok":\n            return OBSERVED, None\n',
     "identity: uncorroborated identity accepted (AA-R3)"),
    ("process_assessment.py", "if s.tgid != s.pid:", "if False:", "identity: thread-group-leader check removed"),
    ("process_assessment.py", "if s.ppid not in (self.stat_before.value.ppid, self.stat_after.value.ppid):",
     "if False:", "identity: parent cross-check removed"),
    ("process_assessment.py", "if s.state in DEAD_STATES:", "if False:", "identity: dead status State accepted (AA-R3)"),
    ("process_assessment.py",
     '        if self.identity[0] != OBSERVED:\n            return self._add(pid, INCONCLUSIVE, '
     '"subject_identity_not_established", None, provenance)\n', "",
     "gate: values attributed without an established identity"),
    ("process_assessment.py", "            if len(kinds) > 1:", "            if False:",
     "namespaces: inode reused across kinds accepted"),
    ("process_assessment.py",
     '                prov = prov + [self._entry(parsed, "conflicting_" + side)\n'
     "                               for side, parsed in self.contradictory_ns[kind]]\n", "",
     "namespaces: conflicting probe not cited in provenance (N4)"),
    # assessment: decisions
    ("process_assessment.py",
     '"decision": "BLOCK" if any(f["severity"] == "BLOCK" for f in self.findings) else "REVIEW"',
     '"decision": "BLOCK" if any(f["severity"] == "BLOCK" for f in self.findings) else '
     '("PASS" if not self.findings else "REVIEW")', "decision: PASS on empty findings"),
    ("process_assessment.py", "if 0 in s.uid:", "if s.uid[1] == 0:", "credentials: only effective uid checked"),
    ("process_assessment.py", 'if label in ("effective", "permitted") and risky:', 'if label in ("effective",) and risky:',
     "capabilities: permitted high-risk ignored"),
    ("process_assessment.py", "            if label in self.cap_contradictions:\n", "            if False:\n",
     "capabilities: contradictory masks reported as observed (AA-R2)"),
    ("process_assessment.py",
     '            if mask is None:\n                self._add(pid, UNAVAILABLE, "field_absent", None, prov)\n'
     "                continue\n            names", "            mask = mask or 0\n            names",
     "capabilities: absent field treated as empty"),
    ("process_assessment.py", "if len(roots) != 1:", "if len(roots) < 1:", "filesystem: ambiguous root tolerated"),
    ("process_assessment.py", "return mount.readonly or mount.superblock_readonly", "return mount.readonly",
     "filesystem: read-only superblock ignored"),
    ("process_assessment.py", "        self._evidence_gaps()\n", "", "findings: evidence gaps not reported (AA-R3)"),
    ("process_assessment.py", '"evidence_complete": assessable_complete,', '"evidence_complete": True,',
     "report: evidence_complete always true"),
    # safeio and cli
    ("safeio.py", "os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK", "os.O_RDONLY | os.O_NONBLOCK", "safeio: O_NOFOLLOW dropped"),
    ("safeio.py", "    finally:\n        os.close(fd)\n    if len(raw)", "    finally:\n        pass\n    if len(raw)",
     "safeio: descriptor leaked (AA-R6, N8)"),
    ("safeio.py", "            remaining = remaining[count:]", "            break",
     "output: short text write reported as complete (N6/R2)"),
    ("safeio.py", "            view = view[count:]", "            break",
     "output: short descriptor write reported as complete (N6)"),
    ("safeio.py", "            if type(count) is not int or not 0 < count <= len(remaining):\n                return False\n",
     "            if count is None:\n                return True\n            if not 0 < count <= len(remaining):\n                return False\n",
     "output: unknown text write count treated as success (R2)"),
    ("safeio.py", "not 0 < count <= len(remaining)", "not 0 < count",
     "output: text write count larger than the text accepted (R3)"),
    ("cli.py", "        if self.standalone:", "        if True:",
     "output: embedded main() writes to descriptors, bypassing the caller's streams (R3, R4)"),
    ("cli.py", '            return write_descriptor(1 if which == "out" else 2, text)',
     '            return write_stream(sys.stdout if which == "out" else sys.stderr, text)',
     "output: standalone output goes through Python's buffered streams (R4)"),
    ("procparse.py", "            if group > INT_MAX:", "            if False:",
     "mountinfo: propagation group id above INT_MAX accepted (R3)"),
    ("procparse.py", 'if root != "/" and (pseudo is None', 'if (pseudo is None',
     "mountinfo: legacy nsfs root rejected (R3)"),
    ("safeio.py", '                raise error("duplicate JSON keys")', "                pass", "json: duplicate keys accepted"),
    ("safeio.py", "parse_float=reject_float", "parse_float=float", "json: floats accepted (AA-R9)"),
    ("cli.py", 'raw.decode("utf-8")', "raw", "cli: strict UTF-8 decode dropped"),
    ("cli.py", "raise _ParserStop(EXIT_USAGE)", "raise _ParserStop(2)", "cli: usage error shares REVIEW exit code (AA-R7)"),
    ("cli.py", "        if message and not self.output.out(message):",
     "        if message and not (self.output.err(message) if file is sys.stderr else self.output.out(message)):",
     "cli: help routed by Python stream identity instead of to stdout (R5)"),
    ("cli.py", "        return stop.code", "        raise SystemExit(stop.code)",
     "cli: embedded main() raises instead of returning its code (R8)"),
    ("cli.py", "    except _ParserStop as stop:", "    except (_ParserStop, SystemExit) as stop:",
     "cli: main() swallows SystemExit raised by host streams (R9)"),
    ("cli.py", "raise _ParserStop(EXIT_ERROR if self.output_failed else status)", "raise _ParserStop(status)",
     "cli: failed help output exits 0 (N6)"),
    ("cli.py", '    if not output.out(json.dumps(report, sort_keys=True, indent=2) + "\\n"):\n        return EXIT_ERROR\n',
     '    output.out(json.dumps(report, sort_keys=True, indent=2) + "\\n")\n', "cli: output failure ignored (AA-R7)"),
]




def _copy(dest):
    shutil.rmtree(dest, ignore_errors=True)
    shutil.copytree(ROOT, dest, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))


MAX_RESULT_LINE = 4096


def _unique_keys(pairs):
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def parse_result(returncode, stdout):
    """Turn the runner's exit code and raw stdout (bytes) into a result dict or "RUNNER_ERROR".

    Exactly one line must start with the result tag. That line is bounded in length, decoded
    as strict UTF-8 and parsed as JSON with unique keys; its schema and counts are checked.
    Other output on stdout or stderr (test diagnostics, possibly not UTF-8) is ignored for
    classification and only shown, replacement-decoded, as detail.
    """
    if returncode != 0:
        return "RUNNER_ERROR"
    tag = RESULT_TAG.encode("ascii")
    lines = [line for line in stdout.split(b"\n") if line.startswith(tag)]
    if len(lines) != 1 or len(lines[0]) > MAX_RESULT_LINE:
        return "RUNNER_ERROR"
    try:
        run = json.loads(lines[0][len(tag):].decode("utf-8"), object_pairs_hook=_unique_keys)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return "RUNNER_ERROR"
    if (not isinstance(run, dict) or set(run) != set(RESULT_KEYS)
            or any(type(run[key]) is not int or run[key] < 0 for key in RESULT_KEYS)):
        return "RUNNER_ERROR"
    return run


def classify(run):
    """Map a parse_result() value (or TIMEOUT) onto one outcome."""
    if not isinstance(run, dict):
        return run if run in ("TIMEOUT", "RUNNER_ERROR") else "RUNNER_ERROR"
    if run["discovery_errors"] or run["tests_run"] == 0:
        return "INVALID"
    if run["failures"] or run["test_errors"]:
        return "KILLED"
    if run["fixture_errors"]:
        return "INVALID"
    return "SURVIVED"


def _run_suite(cwd):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    try:
        proc = subprocess.run(SUITE, cwd=cwd, capture_output=True, timeout=TIMEOUT_SECONDS, env=env)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", ""
    except OSError:
        return "RUNNER_ERROR", "runner could not be started"
    detail = (proc.stdout + proc.stderr).decode("utf-8", errors="replace")[-2000:]
    return parse_result(proc.returncode, proc.stdout), detail


def validate_list():
    """Return a list of problems with the mutant list itself (no tests are run)."""
    problems = []
    for fname, old, new, label in MUTANTS:
        path = os.path.join(ROOT, "agent_assurance", fname)
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        count = text.count(old)
        if count != 1:
            problems.append("%s: original text occurs %d times" % (label, count))
            continue
        mutated = text.replace(old, new, 1)
        if mutated == text:
            problems.append("%s: replacement does not change the module" % label)
            continue
        try:
            compile(mutated, path, "exec")
        except SyntaxError:
            problems.append("%s: mutant does not compile" % label)
    labels = [m[3] for m in MUTANTS]
    if len(set(labels)) != len(labels):
        problems.append("duplicate mutant labels")
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="validate the mutant list only")
    args = parser.parse_args(argv)
    problems = validate_list()
    for problem in problems:
        print("LIST-ERROR", problem)
    if args.check or problems:
        print("mutants: %d, list errors: %d" % (len(MUTANTS), len(problems)))
        return 1 if problems else 0
    outcomes = {"KILLED": 0, "SURVIVED": 0, "INVALID": 0, "TIMEOUT": 0, "RUNNER_ERROR": 0}
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "mut")
        _copy(work)
        run, detail = _run_suite(work)
        if classify(run) != "SURVIVED":
            print("BASELINE FAILED (%s): the unmodified suite must import and pass; no mutant result is "
                  "meaningful" % (classify(run),))
            print(detail or run)
            return 1
        print("BASELINE passed: %d tests" % run["tests_run"])
        for fname, old, new, label in MUTANTS:
            _copy(work)
            path = os.path.join(work, "agent_assurance", fname)
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            mutated = text.replace(old, new, 1)
            try:
                compile(mutated, path, "exec")
            except SyntaxError:
                outcome = "INVALID"
            else:
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(mutated)
                outcome = classify(_run_suite(work)[0])
            outcomes[outcome] += 1
            print("%-8s %s" % (outcome, label))
    print("mutants: %d, %s" % (len(MUTANTS), ", ".join("%s %d" % (k.lower(), v) for k, v in outcomes.items())))
    return 0 if outcomes["KILLED"] == len(MUTANTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
