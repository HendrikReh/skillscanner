"""Small checks for the benchmark itself. No compilation or external services."""

from collections import Counter
import json
from pathlib import Path
import tempfile
import unittest

import measure


class BaselineTests(unittest.TestCase):
    def test_digest_ignores_only_disposable_home(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            first = measure.generate(Path(a), 10)
            self.assertEqual(first, measure.generate(Path(b), 10))
            rows, _ = first
            self.assertEqual(rows.total(), 10)
            self.assertEqual(sum(row[2] for row in rows.elements()), 2)
            self.assertEqual(len(rows), 9)  # two agents share one skill

    def test_rejects_partial_inventory_groups(self):
        with tempfile.TemporaryDirectory() as home:
            for n in (0, -10, 11):
                with self.assertRaises(ValueError):
                    measure.generate(Path(home), n)

    def test_nearest_rank_and_peak(self):
        samples = [{"ns": n * 1_000_000, "peak_bytes": 100 - n} for n in range(20, 0, -1)]
        stats = measure.summarize(samples, 20)
        self.assertEqual((stats["median_ms"], stats["p95_ms"], stats["peak_bytes"]), (10.5, 19, 99))
        for rows in ([], samples[:-1], samples + samples, samples + [{"ns": 0, "peak_bytes": 0}]):
            with self.assertRaises(ValueError):
                measure.summarize(rows, 20)
        with self.assertRaises(ValueError):
            measure.summarize([{"ns": 1, "peak_bytes": 0}] * 20, 20)

    def test_rejects_unusable_output(self):
        for status, output in [(1, b"Usage: skillscanner scan"), (0, b"")]:
            with self.assertRaises(ValueError):
                measure.validate(status, output, None)
        for output in (b"", b'{"items": ['):
            with self.assertRaises(ValueError):
                measure.validate(0, output, Counter())

    def test_verifies_identities_counts_gaps_and_exit(self):
        row = {"item": {"id": "a", "name": "sort"}, "decision": "incomplete", "lookups": [],
               "coverage": {"files": 2, "gaps": [{}], "missing_checks": []}}
        report = {"items": [row], "summary": {"incomplete": 1}, "problems": [], "elsewhere": [],
                  "left_out": {}, "cancelled": False}
        expected = Counter({("sort", "incomplete", 1, 2): 1})
        measure.validate(3, json.dumps(report), expected)
        for change in ({"items": []}, {"cancelled": True}, {"summary": {}}, {"problems": ["missing"]}):
            with self.assertRaises(ValueError):
                measure.validate(3, json.dumps(report | change), expected)
        with self.assertRaises(ValueError):
            measure.validate(0, json.dumps(report), expected)
        duplicate = report | {"items": [row, row], "summary": {"incomplete": 2}}
        with self.assertRaises(ValueError):
            measure.validate(3, json.dumps(duplicate), expected + expected)
        for field in ("gaps", "files"):
            with self.assertRaises(ValueError):
                wrong = row | {"coverage": row["coverage"] | {field: [] if field == "gaps" else 1}}
                measure.validate(3, json.dumps(report | {"items": [wrong]}), expected)
