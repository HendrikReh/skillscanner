"""Synthetic fixtures only. No corpus, scanner, network or VM required."""

import io
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

import benchmark as bench


def label(judgment, *risks):
    return dict(judgment=judgment, base_category="test", risk_labels=list(risks))


def report(decision="pass", gaps=False):
    item = dict(decision=decision, coverage=dict(gaps=["gap"] if gaps else [], missing_checks=[]))
    return dict(api_version=7, cancelled=False, problems=[], elsewhere=[], items=[item])


class BenchmarkTests(unittest.TestCase):
    def test_bad_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data"
            path.write_bytes(b"one")
            with self.assertRaises(ValueError):
                bench.verified(path, bench.digest(b"two"))

    def package(self, name):
        row = dict(id="1", skill_path="cases/1", **label("normal"))
        with zipfile.ZipFile(io.BytesIO(), "w") as archive:
            archive.writestr(bench.PREFIX + "labels", "normal")
            info = zipfile.ZipInfo(bench.PREFIX + "cases/1/" + name)
            info.external_attr = 0o100644 << 16
            archive.writestr(info, "text")
            return bench.packages(json.dumps(row), archive, expected=1)

    def test_only_package_files_reach_scanner(self):
        self.assertEqual(self.package("SKILL.md")["1"][1], {"SKILL.md": b"text"})

    def test_reject_unsafe_or_missing_members(self):
        for name in ("../SKILL.md", "/SKILL.md", "sub\\SKILL.md", "README.md"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.package(name)

    def test_families_stay_together_and_overlap_propagates(self):
        def case(name, extra=b""):
            return {}, {"SKILL.md": b"name: " + name, "script": extra}

        shared = b"a" * 300
        cases = {"0": case(b"solo"), "1": case(b"held"), "2": case(b"HELD"),
                 "3": case(b"old", shared), "4": case(b"other", shared), "5": case(b"other")}
        prior = [bench.features({"SKILL.md": b"name: old\nedited"})]
        for order in (cases, dict(reversed(list(cases.items())))):
            self.assertEqual(bench.partition(order, prior), ({"0"}, {"1", "2"}, {"3", "4", "5"}))

    def test_edited_document_can_match_without_name(self):
        body = b" ".join(str(i).encode() for i in range(50))
        self.assertTrue(bench.related(bench.features({"SKILL.md": body}),
                                      bench.features({"SKILL.md": b"added " + body})))

    def test_severity_and_coverage_are_independent(self):
        data = report("review", gaps=True)
        data["items"] += report("block")["items"]
        self.assertEqual(bench.summarize(data, 1), ("block", True))
        data = report()
        data["elsewhere"] = ["remote"]
        self.assertEqual(bench.summarize(data, 3), ("incomplete", True))

    def test_gap_counts_are_per_case_and_do_not_echo_data(self):
        data = report("review")
        item = data["items"][0]
        item["coverage"]["gaps"] = [
            {"reason": "needs a package that was not read: private"},
            {"reason": "header is not valid YAML: private"},
            {"reason": "code partly not understood by the parser"},
            {"reason": "private code, only searched for known patterns"},
            {"reason": "started by the item, but not a part of it"},
            {"reason": "unrecognized private diagnostic"},
        ]
        data["items"].append(item)
        self.assertEqual(bench.gap_kinds(data),
                         {"dependency", "header", "parser", "unsupported_language", "missing_program", "other"})

    def test_gap_counts_include_non_file_gaps(self):
        data = report()
        self.assertEqual(bench.gap_kinds(data), set())
        data["elsewhere"] = ["remote"]
        data["items"][0]["coverage"]["missing_checks"] = ["code"]
        self.assertEqual(bench.gap_kinds(data), {"report", "missing_check"})
        self.assertEqual(bench.gap_kinds(report("incomplete")), {"other"})

    def test_failed_or_empty_scan_is_never_a_pass(self):
        for data, code in [(report(), 2), (report("block"), 0), (dict(report(), items=[]), 0)]:
            with self.assertRaises(ValueError):
                bench.summarize(data, code)

    def test_abstentions_and_overlapping_risks(self):
        scores = bench.metrics([
            (label("normal"), "block", False),
            (label("suspicious", "A", "B"), "review", True),
            (label("malicious", "B"), "incomplete", True),
        ])
        self.assertEqual(scores["false_blocks"], 1)
        self.assertEqual(scores["partial"], 2)
        self.assertEqual(scores["categories"]["test"], scores["flagged"])
        self.assertEqual(scores["flagged"]["recall"], 0.5)
        self.assertEqual(scores["risk_vs_normal"]["A"]["precision"], 0.5)
        self.assertEqual(scores["risk_vs_normal"]["A"]["recall"], 1)
        self.assertEqual(scores["risk_vs_normal"]["B"]["recall"], 0.5)
        self.assertIsNone(scores["classes"]["normal"]["precision"])
        self.assertEqual(scores["classes"]["malicious"]["recall"], 0)
