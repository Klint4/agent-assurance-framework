"""Local JSON-only assessment CLI. No network, telemetry or agent execution.

Output modes:
  standalone  ``python -m agent_assurance`` and the ``agent-assurance`` console script call
              ``run()``. The CLI owns descriptors 1 and 2 and writes UTF-8 bytes to them
              directly (all output is ASCII in practice), independent of PYTHONIOENCODING
              and of Python's stream buffering. The exit-code contract below is complete for
              the CLI's own report or help text when ``run()`` is the process's entry point;
              text other startup code left in Python's sys.stdout or sys.stderr buffers is outside it (it may be
              flushed after the report, or turn the process exit into 120 on a broken pipe).
  embedded    ``main(argv)`` called by another program writes through the current
              ``sys.stdout``/``sys.stderr`` objects (for example a ``redirect_stdout`` target),
              honouring their encoding and newline handling. A write shortfall is still
              exit 4, but text that the caller's streams keep buffered is the caller's.

Exit codes (both commands):
  2   report written completely, decision REVIEW
  3   report written completely, decision BLOCK
  4   input could not be assessed (a JSON error object is written when stdout is writable),
      or stdout did not take the whole report or help text (closed pipe, would block,
      short write); the output may then be missing or truncated
  64  usage error (EX_USAGE); a fixed message is written to stderr on a best-effort basis
      (64 is returned even if stderr is unwritable); nothing is written to stdout
  0   ``--help`` written completely
For an assessment, callers must treat any code other than 2 or 3 as failure; for --help, 0 is
success. main() returns its code for every CLI outcome, including help and usage errors.
A SystemExit raised by a host program's stream propagates unchanged; a host stream's OSError
or ValueError is an output failure. Other host-stream exceptions are outside the contract
(docs/SNAPSHOT_SCHEMA.md, "CLI contract").
"""
import argparse
import json
import sys
from pathlib import Path

from .policy import assess, PolicyError
from .process_assessment import assess_snapshot, REPORT_SCHEMA as PROCESS_REPORT_SCHEMA
from .safeio import InputError, loads_strict, read_regular_file, write_descriptor, write_stream
from .snapshot import SnapshotError

LIMIT = 65536
SNAPSHOT_LIMIT = 262144
EXIT_REVIEW, EXIT_BLOCK, EXIT_ERROR, EXIT_USAGE = 2, 3, 4, 64
POLICY_REPORT_SCHEMA = "agent-assurance/report/v0"
_INPUT_ERRORS = (OSError, UnicodeError, ValueError, RecursionError, OverflowError)
USAGE_MESSAGE = "agent-assurance: usage error; run 'agent-assurance --help'\n"


class _Output:
    """Where the CLI writes. Ownership is declared by the entry point, never inferred."""

    def __init__(self, standalone):
        self.standalone = standalone

    def _write(self, which, text):
        if self.standalone:
            return write_descriptor(1 if which == "out" else 2, text)
        return write_stream(sys.stdout if which == "out" else sys.stderr, text)

    def out(self, text):
        return self._write("out", text)

    def err(self, text):
        return self._write("err", text)


_NO_COLOR = {"color": False} if sys.version_info >= (3, 14) else {}


class _Formatter(argparse.HelpFormatter):
    """Fixed width and, on CPython 3.14+, no colour. The 3.14 formatter otherwise probes the
    current stdout for colour support whenever it is constructed, which raises on a closed
    or descriptor-less host stream before the CLI can handle the output failure."""

    def __init__(self, prog, indent_increment=2, max_help_position=24, width=None):
        super().__init__(prog, indent_increment, max_help_position, 80 if width is None else width,
                         **_NO_COLOR)


class _ParserStop(Exception):
    """Private control flow: the CLI's own help or usage outcome, carrying the CLI's code.
    Only ``_Parser`` raises it, so a SystemExit raised by anything else (for example a host
    program's stream) is never mistaken for a CLI outcome."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class _Parser(argparse.ArgumentParser):
    """argparse would exit 2 (the REVIEW code), echo the offending argument, and report a
    failed help write only at interpreter shutdown (exit 120). All of its output goes through
    the CLI's ``_Output`` instead, and failures map onto the documented exit codes."""

    output = _Output(standalone=False)
    output_failed = False

    def __init__(self, *args, **kwargs):
        kwargs["formatter_class"] = _Formatter
        kwargs.update(_NO_COLOR)
        super().__init__(*args, **kwargs)

    def _print_message(self, message, file=None):
        # Only help reaches this method (usage errors and exit messages are overridden), and
        # help always belongs on the CLI's stdout, whatever Python stream ``file`` names.
        if message and not self.output.out(message):
            self.output_failed = True

    def exit(self, status=0, message=None):
        raise _ParserStop(EXIT_ERROR if self.output_failed else status)

    def error(self, message):
        self.output.err(USAGE_MESSAGE)  # best effort: the exit code is 64 either way
        raise _ParserStop(EXIT_USAGE)


def _error_report(output, schema, exc, static_detail=False):
    # Never echo supplied input, filenames or secret-like data in error output. Only our own
    # exception classes carry messages, and those are fixed strings.
    report = {"schema": schema, "decision": "BLOCK", "verified_runtime": False,
              "error": type(exc).__name__}
    if static_detail:
        report["detail"] = str(exc)
    output.out(json.dumps(report, sort_keys=True) + "\n")
    return EXIT_ERROR


def _finish(output, report):
    if not output.out(json.dumps(report, sort_keys=True, indent=2) + "\n"):
        return EXIT_ERROR
    return EXIT_BLOCK if report["decision"] == "BLOCK" else EXIT_REVIEW


def _assess_policy(output, path):
    try:
        raw = read_regular_file(Path(path), LIMIT, PolicyError)
        report = assess(loads_strict(raw, PolicyError))
    except _INPUT_ERRORS as exc:
        return _error_report(output, POLICY_REPORT_SCHEMA, exc)
    except Exception as exc:  # noqa: BLE001 - last resort: an internal bug must still fail closed as JSON
        return _error_report(output, POLICY_REPORT_SCHEMA, exc)
    return _finish(output, report)


def _assess_snapshot(output, path):
    try:
        raw = read_regular_file(Path(path), SNAPSHOT_LIMIT)
        # Strict UTF-8 first: json.loads on bytes would also accept UTF-16/32.
        report = assess_snapshot(loads_strict(raw.decode("utf-8")))
    except _INPUT_ERRORS as exc:
        return _error_report(output, PROCESS_REPORT_SCHEMA, exc, isinstance(exc, (InputError, SnapshotError)))
    except Exception as exc:  # noqa: BLE001 - last resort: an internal bug must still fail closed as JSON
        return _error_report(output, PROCESS_REPORT_SCHEMA, exc)
    return _finish(output, report)


def main(argv=None, standalone=False):
    """Run the CLI and return its code (2, 3, 4, 64 or 0).

    ``standalone=True`` is for the entry points only. The CLI's own help and usage outcomes
    are returned, not raised. A SystemExit raised by a host program's stream propagates
    unchanged; a host stream's OSError or ValueError is an output failure. Other host-stream
    exceptions are outside the contract (docs/SNAPSHOT_SCHEMA.md, "CLI contract").
    """
    output = _Output(standalone)
    parser = _Parser(prog="agent-assurance",
                     description="Fail-closed assessment of agent security declarations and "
                                 "synthetic Linux process snapshots. Never returns PASS.")
    parser.output = output
    commands = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)
    assess_parser = commands.add_parser("assess", help="assess a declared agent policy (JSON)")
    assess_parser.add_argument("policy")
    snapshot_parser = commands.add_parser("assess-snapshot", help="assess a synthetic process snapshot (JSON)")
    snapshot_parser.add_argument("snapshot")
    assess_parser.output = snapshot_parser.output = output
    try:
        args = parser.parse_args(argv)
    except _ParserStop as stop:  # only _Parser.exit / _Parser.error raise this
        return stop.code
    if args.command == "assess":
        return _assess_policy(output, args.policy)
    return _assess_snapshot(output, args.snapshot)


def run():
    """Entry point for ``python -m agent_assurance`` and the ``agent-assurance`` script."""
    return main(standalone=True)
