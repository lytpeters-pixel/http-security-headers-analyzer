from contextlib import redirect_stdout
from io import StringIO
import json
import unittest

from headers_analyzer.__main__ import main
from headers_analyzer.policy import Check
from headers_analyzer.report import render


class ReportTests(unittest.TestCase):
    def test_html_is_standalone_and_escapes_all_dynamic_text(self):
        report = render([Check("<control>", "review", "a & b", "check <script>")], "capture", None, "html")
        for expected in ["<!doctype html>", "&lt;control&gt;", "a &amp; b", "&lt;script&gt;", "</table>"]:
            self.assertIn(expected, report)
        self.assertNotIn("<script>", report)

    def test_legacy_json_matches_format_flag(self):
        outputs = []
        for flags in [["--json"], ["--format", "json"]]:
            stream = StringIO()
            with redirect_stdout(stream):
                self.assertEqual(main(["--file", "lab/hardened.headers", "--scheme", "http"] + flags), 0)
            outputs.append(json.loads(stream.getvalue()))
        self.assertEqual(outputs[0], outputs[1])

    def test_html_cli_includes_evidence_summary(self):
        stream = StringIO()
        with redirect_stdout(stream):
            self.assertEqual(main(["--file", "lab/baseline.headers", "--scheme", "http", "--format", "html"]), 0)
        self.assertIn("Saved header section", stream.getvalue())
        self.assertIn("<td>missing</td>", stream.getvalue())


class ConfigurationReviewTests(unittest.TestCase):
    def test_report_only_and_broad_sources_have_distinct_explanations(self):
        from headers_analyzer.policy import analyze

        report_only = analyze([("Content-Security-Policy-Report-Only", "script-src 'self'")], True)
        broad = analyze([("Content-Security-Policy", "script-src *")], True)
        self.assertEqual(report_only[0].status, "missing")
        self.assertIn("report-only", report_only[0].observation)
        self.assertEqual(broad[0].status, "review")
        self.assertIn("broad", broad[0].observation)
