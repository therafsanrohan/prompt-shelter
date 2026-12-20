"""Checks for report boundaries, spreadsheet safety, and preview storage."""

import csv
import io
import tempfile
import unittest
from datetime import date
from pathlib import Path

from reporting import export_csv, filter_scans
from storage import get_scans, save_scan


class TestReports(unittest.TestCase):
    def setUp(self):
        self.rows = [
            dict(id=3, scanned_at="2026-12-04T00:00:00+00:00", classification="SAFE",
                 risk_score=0, matched_rules=[], prompt_preview=None),
            dict(id=2, scanned_at="2026-12-03T23:59:59+00:00", classification="MALICIOUS",
                 risk_score=70, matched_rules=["Rule A", "Rule B"], prompt_preview="বাংলা, demo"),
            dict(id=1, scanned_at="2026-12-02T06:00:00+06:00", classification="SUSPICIOUS",
                 risk_score=30, matched_rules=["Rule A"], prompt_preview="=1+1"),
        ]

    def test_inclusive_utc_period_and_combined_search(self):
        period = (date(2026, 12, 2), date(2026, 12, 3))
        self.assertEqual(filter_scans(self.rows, period=period), self.rows[1:])
        self.assertEqual(filter_scans(self.rows, period=period, query=" RULE A ",
                                      classification="MALICIOUS"), self.rows[1:2])
        self.assertEqual(filter_scans(self.rows, query="বাংলা"), self.rows[1:2])
        self.assertEqual(filter_scans(self.rows, query="absent"), [])

    def test_order_and_export(self):
        for order, ids in [("Oldest First", [1, 2, 3]), ("Lowest Risk", [3, 1, 2]),
                           ("Highest Risk", [2, 1, 3]), ("Newest First", [3, 2, 1])]:
            ordered = filter_scans(self.rows, order=order)
            self.assertEqual([row["id"] for row in ordered], ids)
        data = export_csv(filter_scans(self.rows, query="rule"))
        rows = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
        self.assertEqual([row["id"] for row in rows], ["2", "1"])
        self.assertEqual(rows[0]["prompt_preview"], "বাংলা, demo")
        self.assertEqual(rows[0]["matched_rules"], "Rule A, Rule B")
        self.assertEqual(rows[1]["prompt_preview"], "'=1+1")

    def test_csv_formula_prefixes_and_missing_previews(self):
        for marker in ("+", "-", "@", "=", " \t="):
            row = dict(self.rows[0], prompt_preview=marker + "test")
            data = export_csv([row, self.rows[0]]).decode("utf-8-sig")
            records = list(csv.DictReader(io.StringIO(data)))
            self.assertEqual(records[0]["prompt_preview"], "'" + marker + "test")
            self.assertEqual(records[1]["prompt_preview"], "")

    def test_opt_in_redaction(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "history.db"
            text = 'Authorization: Bearer demo-token "password": "two words" access_token=abc api-key=xyz'
            save_scan(text, 0, "SAFE", [], True, db)
            preview = get_scans(db)[0]["prompt_preview"]
            self.assertEqual(preview.count("[secret]"), 4)
            for value in ("demo-token", "two", "words", "abc", "xyz"):
                self.assertNotIn(value, preview)
