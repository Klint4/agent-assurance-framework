import copy
import json
import unittest

from agent_assurance.process_assessment import assess_snapshot, evidence_hash
from agent_assurance.snapshot import SnapshotError
from snapshot_fixtures import (INSPECTOR_NS, MOUNTINFO, NS, START_TICKS, SUBJECT_PID, baseline,
                               collected, incomplete, mutate, pid_reuse, privileged, stat_text,
                               status_text, unavailable)


def props(report):
    return {p["id"]: p for p in report["properties"]}


def rules(report):
    return {f["rule"] for f in report["findings"]}


class NeverPassTests(unittest.TestCase):
    PASS_LIKE = {"PASS", "PASSED", "OK", "SAFE", "SECURE", "COMPLIANT", "APPROVED", "ALLOW"}

    def pass_like_values(self, node, path="$"):
        """Every string value/key outside the free-text limitations that looks like approval."""
        found = []
        if isinstance(node, dict):
            for key, value in node.items():
                if str(key).upper() in self.PASS_LIKE:
                    found.append(path + "." + str(key))
                if key != "limitations":
                    found += self.pass_like_values(value, path + "." + str(key))
        elif isinstance(node, list):
            for i, value in enumerate(node):
                found += self.pass_like_values(value, "%s[%d]" % (path, i))
        elif isinstance(node, str) and node.upper() in self.PASS_LIKE:
            found.append(path)
        return found

    def test_no_pass_for_any_fixture(self):
        complete = {baseline: True, privileged: True, incomplete: False, pid_reuse: False}
        for build in (baseline, privileged, incomplete, pid_reuse):
            with self.subTest(build=build.__name__):
                report = assess_snapshot(build())
                self.assertIn(report["decision"], ("REVIEW", "BLOCK"))
                self.assertFalse(report["verified_runtime"])
                # complete evidence is still never a pass
                self.assertEqual(report["evidence_complete"], complete[build])
                self.assertEqual(self.pass_like_values(report), [])

    def test_clean_evidence_is_review_not_pass(self):
        report = assess_snapshot(baseline())
        self.assertEqual(report["decision"], "REVIEW")
        self.assertEqual(report["evidence_summary"], {"observed": 15, "unavailable": 0, "inconclusive": 1})
        self.assertTrue(report["evidence_complete"])
        self.assertEqual(props(report)["filesystem.write_confinement"]["status"], "INCONCLUSIVE")

    def test_zero_findings_with_complete_evidence_is_still_review(self):
        # The strongest possible snapshot: complete evidence, nothing adverse. Still REVIEW.
        clean_mounts = "24 1 8:1 / / ro,relatime shared:1 - ext4 /dev/sda1 ro\n"
        report = assess_snapshot(mutate(baseline(), mountinfo=clean_mounts))
        self.assertEqual(report["findings"], [])
        self.assertTrue(report["evidence_complete"])
        self.assertEqual(report["decision"], "REVIEW")
        self.assertEqual(self.pass_like_values(report), [])

    def test_write_confinement_always_inconclusive(self):
        for build in (baseline, privileged, incomplete, pid_reuse):
            self.assertEqual(props(assess_snapshot(build()))["filesystem.write_confinement"]["status"], "INCONCLUSIVE")

    def test_incomplete_evidence_is_reported_as_findings(self):
        # Review finding AA-R3: incomplete.json used to return REVIEW with zero findings.
        report = assess_snapshot(incomplete())
        self.assertFalse(report["evidence_complete"])
        self.assertGreater(report["evidence_summary"]["unavailable"], 0)
        gaps = {f["property"] for f in report["findings"] if f["rule"] == "PROC-EVIDENCE-002"}
        self.assertEqual(gaps, {"capabilities.ambient", "filesystem.root_mount", "filesystem.rw_mounts",
                                "hardening.no_new_privs", "hardening.seccomp", "namespaces.net",
                                "namespaces.user"})


class DeterminismTests(unittest.TestCase):
    def test_identical_bytes_across_runs(self):
        outs = {json.dumps(assess_snapshot(baseline()), sort_keys=True) for _ in range(5)}
        self.assertEqual(len(outs), 1)

    def test_property_and_finding_order_is_sorted(self):
        report = assess_snapshot(privileged())
        ids = [p["id"] for p in report["properties"]]
        self.assertEqual(ids, sorted(ids))
        keys = [(f["rule"], f["property"]) for f in report["findings"]]
        self.assertEqual(keys, sorted(keys))

    def test_input_not_mutated(self):
        snap = baseline()
        before = copy.deepcopy(snap)
        assess_snapshot(snap)
        self.assertEqual(snap, before)

    def test_report_has_no_timestamps_or_host_data(self):
        text = json.dumps(assess_snapshot(baseline()))
        for token in ("2026", "ubuntu", "/workspace", "localhost"):
            self.assertNotIn(token, text)


class AdverseObservationTests(unittest.TestCase):
    def test_privileged_blocks_with_expected_rules(self):
        report = assess_snapshot(privileged())
        self.assertEqual(report["decision"], "BLOCK")
        self.assertTrue({"PROC-IDENTITY-001", "PROC-CAP-001", "PROC-FS-001", "PROC-NS-001",
                         "PROC-HARDENING-001", "PROC-HARDENING-002"} <= rules(report))

    def test_any_uid_slot_zero_blocks(self):
        for slot in range(4):
            uid = [1001] * 4
            uid[slot] = 0
            report = assess_snapshot(mutate(baseline(), status=status_text(uid=tuple(uid))))
            with self.subTest(slot=slot):
                self.assertIn("PROC-IDENTITY-001", rules(report))
                self.assertEqual(report["decision"], "BLOCK")

    def test_gid_zero_is_review_only(self):
        report = assess_snapshot(mutate(baseline(), status=status_text(gid=(0, 1001, 1001, 1001))))
        self.assertIn("PROC-IDENTITY-002", rules(report))
        self.assertEqual(report["decision"], "REVIEW")

    def test_permitted_but_not_effective_high_risk_cap_blocks(self):
        report = assess_snapshot(mutate(baseline(), status=status_text(cap_prm=1 << 21)))
        self.assertIn("PROC-CAP-001", rules(report))
        self.assertEqual(report["decision"], "BLOCK")

    def test_low_risk_effective_cap_is_review(self):
        report = assess_snapshot(mutate(baseline(), status=status_text(cap_eff=1 << 10, cap_prm=1 << 10)))
        self.assertEqual(rules(report), {"PROC-CAP-002", "PROC-FS-002"})
        self.assertEqual(report["decision"], "REVIEW")

    def test_unknown_capability_bit_is_named_not_dropped(self):
        report = assess_snapshot(mutate(baseline(), status=status_text(cap_eff=1 << 63, cap_prm=1 << 63)))
        self.assertEqual(props(report)["capabilities.effective"]["value"]["names"], ["CAP_UNKNOWN_63"])
        self.assertIn("PROC-CAP-002", rules(report))

    def test_ambient_and_bounding_findings(self):
        report = assess_snapshot(mutate(baseline(), status=status_text(
            cap_amb=1 << 10, cap_prm=1 << 10, cap_inh=1 << 10, cap_bnd=1 << 21)))
        self.assertTrue({"PROC-CAP-003", "PROC-CAP-004"} <= rules(report))

    def test_writable_root_blocks_and_ro_root_does_not(self):
        rw_text = MOUNTINFO.replace("/ ro,relatime", "/ rw,relatime").replace("/dev/sda1 ro", "/dev/sda1 rw")
        rw = assess_snapshot(mutate(baseline(), mountinfo=rw_text))
        self.assertIn("PROC-FS-001", rules(rw))
        self.assertFalse(props(rw)["filesystem.root_mount"]["value"]["effectively_readonly"])
        self.assertNotIn("PROC-FS-001", rules(assess_snapshot(baseline())))

    def test_rw_mount_flag_on_readonly_superblock_is_not_writable(self):
        text = MOUNTINFO.replace("/ ro,relatime", "/ rw,relatime")  # superblock stays ro
        report = assess_snapshot(mutate(baseline(), mountinfo=text))
        value = props(report)["filesystem.root_mount"]["value"]
        self.assertEqual((value["readonly"], value["superblock_readonly"], value["effectively_readonly"]),
                         (False, True, True))
        self.assertNotIn("PROC-FS-001", rules(report))

    def test_superblock_options_without_leading_flag_are_not_guessed(self):
        # Review finding AA-R4: the kernel always prints ro or rw first; anything else is not
        # kernel output and must not be read as either state.
        text = MOUNTINFO.replace("/ ro,relatime", "/ rw,relatime").replace("/dev/sda1 ro", "/dev/sda1 errors=continue")
        report = assess_snapshot(mutate(baseline(), mountinfo=text))
        prop = props(report)["filesystem.root_mount"]
        self.assertEqual((prop["status"], prop["reason"]), ("INCONCLUSIVE", "malformed_evidence"))
        self.assertIn(("PROC-EVIDENCE-002", "filesystem.root_mount"),
                      {(f["rule"], f["property"]) for f in report["findings"]})

    def test_ro_mount_flag_on_writable_superblock_still_reported_inconclusive_for_confinement(self):
        text = MOUNTINFO.replace("/dev/sda1 ro", "/dev/sda1 rw")
        report = assess_snapshot(mutate(baseline(), mountinfo=text))
        self.assertTrue(props(report)["filesystem.root_mount"]["value"]["effectively_readonly"])
        self.assertEqual(props(report)["filesystem.write_confinement"]["status"], "INCONCLUSIVE")

    def test_readonly_root_does_not_imply_no_writable_mounts(self):
        value = props(assess_snapshot(baseline()))["filesystem.rw_mounts"]["value"]
        self.assertEqual(value, {"count": 2, "fstypes": ["proc", "tmpfs"]})

    def test_superblock_rw_with_mount_ro_is_reported_separately(self):
        text = MOUNTINFO.replace("shared:1 - ext4 /dev/sda1 ro", "shared:1 - ext4 /dev/sda1 rw")
        value = props(assess_snapshot(mutate(baseline(), mountinfo=text)))["filesystem.root_mount"]["value"]
        self.assertEqual((value["readonly"], value["superblock_readonly"]), (True, False))

    def test_shared_namespace_reported_for_each_kind(self):
        for kind in ("user", "mnt", "pid", "net"):
            report = assess_snapshot(mutate(baseline(), **{"ns_" + kind: "%s:[%d]" % (kind, INSPECTOR_NS[kind])}))
            with self.subTest(kind=kind):
                self.assertTrue(props(report)["namespaces." + kind]["value"]["shared_with_inspector"])
                self.assertIn("PROC-NS-001", rules(report))

    def test_distinct_namespace_is_not_called_isolation(self):
        text = json.dumps(assess_snapshot(baseline()))
        self.assertNotIn("isolated", text.replace("not isolated", ""))


class IncompleteEvidenceTests(unittest.TestCase):
    def test_every_single_probe_unavailable_is_never_observed(self):
        deps = {"status": ["identity.credentials", "capabilities.effective", "capabilities.permitted",
                           "capabilities.bounding", "capabilities.ambient", "hardening.no_new_privs",
                           "hardening.seccomp"],
                "mountinfo": ["filesystem.root_mount", "filesystem.rw_mounts"],
                "ns_user": ["namespaces.user"], "ns_mnt": ["namespaces.mnt"],
                "ns_pid": ["namespaces.pid"], "ns_net": ["namespaces.net"]}
        for probe, affected in deps.items():
            snap = baseline()
            snap["probes"][probe] = unavailable("permission_denied")
            report = assess_snapshot(snap)
            with self.subTest(probe=probe):
                for prop_id in affected:
                    self.assertEqual(props(report)[prop_id]["status"], "UNAVAILABLE", prop_id)
                    self.assertEqual(props(report)[prop_id]["reason"], "permission_denied")
                    self.assertNotIn("value", props(report)[prop_id])
                self.assertFalse(report["evidence_complete"])
                self.assertEqual(report["decision"], "REVIEW")

    def test_unavailable_inspector_reference_makes_namespace_unavailable(self):
        snap = baseline()
        snap["inspector_probes"]["ns_net"] = unavailable("not_collected")
        prop = props(assess_snapshot(snap))["namespaces.net"]
        self.assertEqual((prop["status"], prop["reason"]), ("UNAVAILABLE", "not_collected"))

    def test_absent_hardening_fields_are_unavailable_not_disabled(self):
        report = assess_snapshot(mutate(baseline(), status=status_text(no_new_privs=None, seccomp=None)))
        for prop_id in ("hardening.no_new_privs", "hardening.seccomp"):
            self.assertEqual((props(report)[prop_id]["status"], props(report)[prop_id]["reason"]),
                             ("UNAVAILABLE", "field_absent"))
        self.assertTrue({"PROC-HARDENING-001", "PROC-HARDENING-002"}.isdisjoint(rules(report)))

    def test_absent_capability_fields_are_unavailable_not_empty(self):
        report = assess_snapshot(mutate(baseline(), status=status_text(cap_eff=None, cap_prm=None, cap_bnd=None, cap_amb=None)))
        for label in ("effective", "permitted", "bounding", "ambient"):
            self.assertEqual(props(report)["capabilities." + label]["status"], "UNAVAILABLE")

    def test_all_probes_unavailable(self):
        snap = baseline()
        for name in snap["probes"]:
            snap["probes"][name] = unavailable("not_collected")
        for name in snap["inspector_probes"]:
            snap["inspector_probes"][name] = unavailable("not_collected")
        report = assess_snapshot(snap)
        self.assertEqual(report["decision"], "REVIEW")
        self.assertEqual(report["evidence_summary"]["observed"], 0)
        self.assertEqual(report["findings"][0]["rule"], "PROC-EVIDENCE-001")

    def test_process_exited_between_reads(self):
        snap = baseline()
        snap["probes"]["stat_after"] = unavailable("process_exited")
        report = assess_snapshot(snap)
        self.assertEqual(props(report)["subject.identity_stable"]["reason"], "process_exited")
        self.assertEqual(report["evidence_summary"]["observed"], 0)
        self.assertNotIn("value", props(report)["identity.credentials"])


class MalformedProbeTests(unittest.TestCase):
    def test_malformed_probe_is_inconclusive_and_isolated(self):
        snap = mutate(baseline(), mountinfo="not a mountinfo file\n")
        report = assess_snapshot(snap)
        for prop_id in ("filesystem.root_mount", "filesystem.rw_mounts"):
            self.assertEqual((props(report)[prop_id]["status"], props(report)[prop_id]["reason"]),
                             ("INCONCLUSIVE", "malformed_evidence"))
        self.assertEqual(props(report)["identity.credentials"]["status"], "OBSERVED")

    def test_malformed_status_keeps_bracket_but_prevents_corroborated_identity(self):
        # Review finding AA-R3: without status, the subject is not shown to be a live
        # thread-group leader, so nothing else may be attributed to it.
        report = assess_snapshot(mutate(baseline(), status="Pid:\t4242\n"))
        self.assertEqual(props(report)["subject.stat_bracket"]["status"], "OBSERVED")
        self.assertEqual((props(report)["subject.identity_stable"]["status"],
                          props(report)["subject.identity_stable"]["reason"]),
                         ("INCONCLUSIVE", "identity_not_corroborated"))
        for prop_id in ("identity.credentials", "namespaces.net", "filesystem.root_mount"):
            self.assertEqual(props(report)[prop_id]["status"], "INCONCLUSIVE")

    def test_malformed_stat_blocks_attribution_of_everything(self):
        report = assess_snapshot(mutate(baseline(), stat_before="garbage"))
        self.assertEqual(report["evidence_summary"]["observed"], 0)

    def test_namespace_kind_swap_is_malformed(self):
        report = assess_snapshot(mutate(baseline(), ns_net="user:[%d]" % NS["net"]))
        self.assertEqual(props(report)["namespaces.net"]["status"], "INCONCLUSIVE")


class ContradictionTests(unittest.TestCase):
    def test_one_inode_cannot_be_two_namespace_kinds(self):
        report = assess_snapshot(mutate(baseline(), ns_net="net:[%d]" % NS["mnt"]))
        for kind in ("net", "mnt"):
            self.assertEqual((props(report)["namespaces." + kind]["status"], props(report)["namespaces." + kind]["reason"]),
                             ("INCONCLUSIVE", "contradictory_evidence"))
        self.assertEqual(props(report)["namespaces.user"]["status"], "OBSERVED")

    def test_inspector_inode_colliding_with_subject_other_kind(self):
        snap = baseline()
        snap["inspector_probes"]["ns_user"] = collected("user:[%d]" % NS["pid"])
        report = assess_snapshot(snap)
        self.assertEqual(props(report)["namespaces.user"]["reason"], "contradictory_evidence")
        self.assertEqual(props(report)["namespaces.pid"]["reason"], "contradictory_evidence")

    def test_ambiguous_root_mount(self):
        report = assess_snapshot(mutate(baseline(), mountinfo=MOUNTINFO + "27 24 0:7 / / rw - tmpfs tmpfs rw\n"))
        prop = props(report)["filesystem.root_mount"]
        self.assertEqual((prop["status"], prop["reason"]), ("INCONCLUSIVE", "ambiguous_evidence"))
        self.assertNotIn("PROC-FS-001", rules(report))

    def test_no_root_mount_visible(self):
        text = "\n".join(l for l in MOUNTINFO.split("\n") if l and " / / " not in l) + "\n"
        prop = props(assess_snapshot(mutate(baseline(), mountinfo=text)))["filesystem.root_mount"]
        self.assertEqual((prop["status"], prop["reason"]), ("INCONCLUSIVE", "root_mount_not_visible"))

    def test_status_pid_disagrees_with_subject(self):
        report = assess_snapshot(mutate(baseline(), status=status_text(pid=4243, uid=(0, 0, 0, 0))))
        self.assertEqual(props(report)["subject.identity_stable"]["reason"], "identity_contradiction")
        self.assertEqual(report["evidence_summary"]["observed"], 1)  # the stat bracket only
        self.assertEqual(report["decision"], "REVIEW")

    def test_stat_pid_disagrees_with_subject(self):
        for field in ("stat_before", "stat_after"):
            report = assess_snapshot(mutate(baseline(), **{field: stat_text(pid=SUBJECT_PID + 1)}))
            with self.subTest(field=field):
                self.assertEqual(props(report)["subject.identity_stable"]["reason"], "identity_contradiction")

    def test_thread_is_not_a_process(self):
        report = assess_snapshot(mutate(baseline(), status=status_text(tgid=4000)))
        self.assertEqual(props(report)["subject.identity_stable"]["reason"], "subject_not_thread_group_leader")

    def test_zombie_or_dead_subject_is_not_attributed(self):
        for state in ("Z", "X", "x"):
            for field in ("stat_before", "stat_after"):
                report = assess_snapshot(mutate(baseline(), **{field: stat_text(state=state)}))
                with self.subTest(state=state, field=field):
                    self.assertEqual(props(report)["subject.identity_stable"]["reason"], "subject_not_alive")
                    self.assertEqual(report["evidence_summary"]["observed"], 0)

    def test_status_parent_must_match_a_stat_parent(self):
        report = assess_snapshot(mutate(baseline(), status=status_text(ppid=1)))
        self.assertEqual(props(report)["subject.identity_stable"]["reason"], "identity_contradiction")

    def test_reparenting_between_reads_is_not_a_contradiction(self):
        snap = mutate(baseline(), stat_after=stat_text(ppid=1))
        self.assertEqual(props(assess_snapshot(snap))["subject.identity_stable"]["status"], "OBSERVED")


class PidReuseTests(unittest.TestCase):
    def test_start_time_change_is_pid_reuse(self):
        report = assess_snapshot(pid_reuse())
        self.assertEqual(props(report)["subject.identity_stable"]["reason"], "pid_reuse_suspected")

    def test_nothing_is_attributed_after_reuse_even_when_adverse(self):
        report = assess_snapshot(pid_reuse())
        self.assertEqual(report["evidence_summary"]["observed"], 0)
        self.assertEqual(report["decision"], "REVIEW")
        self.assertEqual(rules(report), {"PROC-EVIDENCE-001"})
        for prop in report["properties"]:
            self.assertNotIn("value", prop)
        self.assertNotIn("CAP_SYS_ADMIN", json.dumps(report))

    def test_reuse_with_identical_comm_and_pid_still_detected(self):
        snap = mutate(baseline(), stat_after=stat_text(start=START_TICKS + 1))
        self.assertEqual(props(assess_snapshot(snap))["subject.identity_stable"]["status"], "INCONCLUSIVE")

    def test_start_time_going_backwards_also_detected(self):
        snap = mutate(baseline(), stat_after=stat_text(start=START_TICKS - 1))
        self.assertEqual(props(assess_snapshot(snap))["subject.identity_stable"]["reason"], "pid_reuse_suspected")

    def test_missing_either_stat_prevents_attribution(self):
        for field in ("stat_before", "stat_after"):
            snap = baseline()
            snap["probes"][field] = unavailable("permission_denied")
            report = assess_snapshot(snap)
            with self.subTest(field=field):
                self.assertEqual(props(report)["subject.identity_stable"]["status"], "UNAVAILABLE")
                self.assertEqual(props(report)["identity.credentials"]["status"], "INCONCLUSIVE")

    def test_hostile_comm_does_not_fake_stable_identity(self):
        snap = mutate(baseline(), stat_before=stat_text(comm="x) S 1 2 3 (y", start=111),
                      stat_after=stat_text(comm="x) S 1 2 3 (y", start=222))
        self.assertEqual(props(assess_snapshot(snap))["subject.identity_stable"]["reason"], "pid_reuse_suspected")


class ProvenanceAndRedactionTests(unittest.TestCase):
    def test_provenance_hash_matches_evidence_text(self):
        snap = baseline()
        report = assess_snapshot(snap)
        entry = props(report)["identity.credentials"]["provenance"][0]
        self.assertEqual(entry, {"probe": "status", "source": "proc.status", "role": "subject",
                                 "sha256": evidence_hash(snap["probes"]["status"]["text"]),
                                 "fields": ["Uid", "Gid"]})

    def test_provenance_records_unavailable_reason(self):
        entry = props(assess_snapshot(incomplete()))["namespaces.net"]["provenance"][0]
        self.assertEqual((entry["sha256"], entry["unavailable_reason"]), (None, "permission_denied"))

    def test_every_non_synthetic_label_is_fixed_vocabulary(self):
        for prop in assess_snapshot(baseline())["properties"]:
            for entry in prop["provenance"]:
                self.assertNotIn("/", entry["source"])

    def test_changing_evidence_changes_hash_and_snapshot_digest(self):
        a = assess_snapshot(baseline())
        b = assess_snapshot(mutate(baseline(), status=status_text(seccomp=1)))
        self.assertNotEqual(a["snapshot"]["sha256"], b["snapshot"]["sha256"])
        self.assertNotEqual(props(a)["hardening.seccomp"]["provenance"], props(b)["hardening.seccomp"]["provenance"])

    def test_hash_handles_lone_surrogate(self):
        self.assertEqual(len(evidence_hash("\ud800")), 64)

    def test_canaries_in_untrusted_text_never_reach_report(self):
        snap = mutate(baseline(),
                      stat_before=stat_text(comm="CANARY-COMM"), stat_after=stat_text(comm="CANARY-COMM"),
                      mountinfo=MOUNTINFO.replace("/dev/sda1", "/dev/CANARY-SRC").replace("/tmp", "/CANARY-MNT"),
                      status=status_text().replace("agent-worker", "CANARY-NAME"))
        text = json.dumps(assess_snapshot(snap))
        self.assertNotIn("CANARY", text)

    def test_bad_envelope_raises(self):
        with self.assertRaises(SnapshotError):
            assess_snapshot({"schema": "x"})


if __name__ == "__main__":
    unittest.main()
