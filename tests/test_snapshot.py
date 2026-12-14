import copy
import unittest

from agent_assurance.snapshot import SnapshotError, parse_snapshot, TEXT_LIMITS
from snapshot_fixtures import baseline, unavailable


class EnvelopeTests(unittest.TestCase):
    def rejects(self, mutate):
        snap = baseline()
        mutate(snap)
        with self.assertRaises(SnapshotError):
            parse_snapshot(snap)

    def test_baseline_valid_and_digest_stable(self):
        a, b = parse_snapshot(baseline()), parse_snapshot(baseline())
        self.assertEqual(a.sha256, b.sha256)
        self.assertEqual(len(a.sha256), 64)
        changed = baseline()
        changed["probes"]["ns_net"]["text"] = "net:[4026532999]"
        self.assertNotEqual(parse_snapshot(changed).sha256, a.sha256)

    def test_top_level_must_be_exact_object(self):
        for bad in (None, [], "x", 5, True):
            with self.subTest(bad=bad), self.assertRaises(SnapshotError):
                parse_snapshot(bad)

    def test_unknown_missing_keys(self):
        self.rejects(lambda s: s.update(command="rm -rf /"))
        self.rejects(lambda s: s.pop("probes"))
        self.rejects(lambda s: s.pop("inspector_probes"))
        self.rejects(lambda s: s["subject"].update(uid=0))
        self.rejects(lambda s: s["probes"].update(environ=unavailable()))
        self.rejects(lambda s: s["probes"].pop("mountinfo"))
        self.rejects(lambda s: s["inspector_probes"].update(ns_uts=unavailable()))

    def test_schema_version(self):
        for bad in ("agent-assurance/process-snapshot/v2", "", None, 1, "agent-assurance/v0"):
            with self.subTest(bad=bad):
                self.rejects(lambda s, b=bad: s.update(schema=b))

    def test_synthetic_must_be_literal_true(self):
        for bad in (False, None, "true", 1, 0, "", [], {}):
            with self.subTest(bad=bad):
                self.rejects(lambda s, b=bad: s.update(synthetic=b))
        self.rejects(lambda s: s.pop("synthetic"))

    def test_snapshot_id(self):
        for bad in ("", " ", "a b", "../x", "x/y", "x\n", "x" * 65, "-x", ".x", "café", None, 5, "id\x00"):
            with self.subTest(bad=bad):
                self.rejects(lambda s, b=bad: s.update(snapshot_id=b))

    def test_subject_pid(self):
        for bad in (0, -1, 4194305, True, False, 1.0, "4242", None, [4242], 2 ** 70):
            with self.subTest(bad=bad):
                self.rejects(lambda s, b=bad: s["subject"].update(pid=b))
        self.rejects(lambda s: s.update(subject=4242))
        self.rejects(lambda s: s.update(subject={}))

    def test_probe_state_and_shape(self):
        for bad in (None, "collected", [], {}, {"state": "ok", "text": "x"}, {"state": None},
                    {"state": "collected"}, {"state": "collected", "text": "x", "reason": "not_found"},
                    {"state": "unavailable"}, {"state": "unavailable", "reason": "not_found", "text": "x"},
                    {"state": "unavailable", "reason": "because"}, {"state": "unavailable", "reason": None},
                    {"state": "unavailable", "reason": ["not_found"]}, {"state": ["collected"], "text": "x"},
                    {"state": "collected", "text": None}, {"state": "collected", "text": 5},
                    {"state": "collected", "text": b"bytes"}, {"state": "collected", "text": ["x"]}):
            with self.subTest(bad=bad):
                self.rejects(lambda s, b=bad: s["probes"].update(status=copy.deepcopy(b)))

    def test_inspector_probe_shape(self):
        self.rejects(lambda s: s["inspector_probes"].update(ns_net={"state": "collected"}))

    def test_text_limits_are_enforced_per_probe(self):
        for name, limit in TEXT_LIMITS.items():
            ok, too_big = baseline(), baseline()
            ok["probes"][name] = {"state": "collected", "text": "a" * limit}
            too_big["probes"][name] = {"state": "collected", "text": "a" * (limit + 1)}
            with self.subTest(name=name):
                parse_snapshot(ok)  # size is accepted; content validity is a per-probe concern
                with self.assertRaises(SnapshotError):
                    parse_snapshot(too_big)

    def test_error_messages_do_not_echo_input(self):
        snap = baseline()
        snap["probes"]["status"] = {"state": "collected", "text": "SECRET-CANARY", "extra": "SECRET-CANARY"}
        snap["snapshot_id"] = "SECRET CANARY"
        with self.assertRaises(SnapshotError) as ctx:
            parse_snapshot(snap)
        self.assertNotIn("CANARY", str(ctx.exception))

    def test_unavailable_reasons_accepted(self):
        for reason in ("permission_denied", "not_found", "process_exited", "unsupported", "not_collected"):
            snap = baseline()
            snap["probes"]["status"] = unavailable(reason)
            self.assertEqual(parse_snapshot(snap).probes["status"].reason, reason)


if __name__ == "__main__":
    unittest.main()
