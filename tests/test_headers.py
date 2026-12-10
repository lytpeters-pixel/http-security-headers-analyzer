import contextlib
from http.server import HTTPServer
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

from headers_analyzer.__main__ import fetch_local, main
from headers_analyzer.policy import analyze, read_capture
from lab.server import Handler


class HeaderTests(unittest.TestCase):
    def statuses(self, text, https=False):
        return [check.status for check in analyze(read_capture(text), https)]

    def test_offline_baseline_and_hardening(self):
        baseline = Path("lab/baseline.headers").read_text()
        hardened = Path("lab/hardened.headers").read_text()
        self.assertEqual(self.statuses(baseline), ["missing", "missing", "not_applicable",
                                                  "missing", "missing", "missing"])
        self.assertEqual(self.statuses(hardened), ["review", "pass", "not_applicable",
                                                  "pass", "pass", "review"])

    def test_hsts_transport_and_duplicates(self):
        field = "strict-transport-security: max-age=31536000\r\n"
        self.assertEqual(self.statuses(field)[2], "not_applicable")
        self.assertEqual(self.statuses(field, True)[2], "pass")
        self.assertEqual(self.statuses(field + field, True)[2], "review")
        self.assertEqual(self.statuses(field.replace("31536000", "0"), True)[2], "review")

    def test_report_only_csp_and_body_are_ignored(self):
        report = "Content-Security-Policy-Report-Only: frame-ancestors 'none'\r\n"
        self.assertEqual(self.statuses(report + "\r\nX-Frame-Options: DENY")[:2],
                         ["missing", "missing"])

    def test_frame_ancestors_precedes_xfo(self):
        text = "Content-Security-Policy: frame-ancestors *; frame-ancestors 'none'\n"
        self.assertEqual(self.statuses(text + "X-Frame-Options: DENY")[1], "review")

    def test_duplicates_are_preserved_without_exporting_cookie(self):
        text = "X-Content-Type-Options: nosniff\nx-content-type-options: nosniff\n"
        self.assertEqual(self.statuses(text)[3], "review")
        output = io.StringIO()
        with TemporaryDirectory() as directory:
            capture = Path(directory) / "response.headers"
            capture.write_text(text + "Set-Cookie: session=synthetic-secret\n", encoding="utf-8")
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["--file", str(capture), "--scheme", "http", "--json"]), 0)
        self.assertEqual(len(json.loads(output.getvalue())["checks"]), 6)
        self.assertNotIn("synthetic-secret", output.getvalue())

    def test_invalid_capture_is_rejected(self):
        for invalid in ["bad header", " folded: value", "Header: \x00"]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                read_capture(invalid)

    def test_out_of_scope_urls_never_open_a_connection(self):
        with patch("headers_analyzer.__main__.HTTPConnection") as connection:
            for target in ["http://example.invalid", "https://127.0.0.1", "http://localhost",
                           "http://127.0.0.1:0", "http://x@127.0.0.1", "http://127.0.0.1?q=1",
                           "http://127.0.0.1//example.invalid"]:
                with self.subTest(target=target), self.assertRaises(ValueError):
                    fetch_local(target)
            connection.assert_not_called()

    def test_capture_requires_transport(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            main(["--file", "lab/https-example.headers"])
        self.assertEqual(caught.exception.code, 2)


class LoopbackTests(unittest.TestCase):
    def test_fixture_and_redirect(self):
        try:
            server = HTTPServer(("127.0.0.1", 0), Handler)
        except PermissionError:
            self.skipTest("execution environment blocks loopback sockets")
        with server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"
            try:
                self.assertEqual(fetch_local(base + "/baseline")[0], 200)
                status, fields = fetch_local(base + "/hardened")
                self.assertEqual(status, 200)
                self.assertEqual(analyze(fields, False)[1].status, "pass")
                self.assertEqual(fetch_local(base + "/redirect")[0], 302)
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()
