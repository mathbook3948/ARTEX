import contextlib
import importlib.util
import io
import json
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parent.parent / "skills" / "cve-research" / "scripts" / "cve_lookup.py"
spec = importlib.util.spec_from_file_location("cve_lookup", SCRIPT)
cve_lookup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cve_lookup)


def cve(number, score, kev="", status="Analyzed", criteria="cpe:2.3:a:acme:shop:*:*:*:*:*:*:*:*", **bounds):
    record = {
        "id": f"CVE-2024-{number}",
        "published": "2024-05-01T10:00:00.000",
        "vulnStatus": status,
        "descriptions": [{"lang": "es", "value": "hola"}, {"lang": "en", "value": "A flaw\nin Shop."}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "version": "3.1", "baseScore": score, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N"}}]},
        "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": criteria, **bounds},
            {"vulnerable": True, "criteria": "cpe:2.3:o:acme:os:1.0:*:*:*:*:*:*:*"},
            {"vulnerable": False, "criteria": "cpe:2.3:h:acme:box:-:*:*:*:*:*:*:*"},
        ]}]}],
        "references": [{"url": "https://example.com/advisory"}],
    }
    if kev:
        record["cisaExploitAdd"] = kev
    return record


class CVELookupTest(unittest.TestCase):
    def setUp(self):
        self.records, self.requests, self.status, self.page = [], [], 200, 2
        test = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
                test.requests.append(query)
                start = int(query["startIndex"])
                body = json.dumps({
                    "totalResults": len(test.records),
                    "vulnerabilities": [{"cve": r} for r in test.records[start:start + test.page]],
                }).encode()
                self.send_response(test.status)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        for patcher in (
            mock.patch.object(cve_lookup, "API", f"http://127.0.0.1:{server.server_port}/cves"),
            mock.patch.dict("os.environ", {"no_proxy": "127.0.0.1"}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_script(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cve_lookup.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_reads_every_page_and_ranks_exploited_then_severe(self):
        self.records = [cve(1001, 5.0), cve(1002, 7.0, kev="2024-06-01"), cve(1003, 9.8),
                        cve(1004, 9.9, status="Rejected"), cve(1005, 8.1)]
        code, out, _ = self.run_script("--keyword", "shop", "--json", "--limit", "3")
        result = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual([c["id"] for c in result["cves"]], ["CVE-2024-1002", "CVE-2024-1003", "CVE-2024-1005"])
        self.assertEqual((result["total"], result["shown"]), (4, 3))
        self.assertEqual([q["startIndex"] for q in self.requests], ["0", "2", "4"])

    def test_cpe_is_completed_and_ranges_are_limited_to_the_product(self):
        self.records = [cve(1001, 5.0, versionStartIncluding="1.0", versionEndExcluding="1.4.2")]
        code, out, _ = self.run_script("--cpe", "cpe:2.3:a:acme:shop:1.4")
        self.assertEqual(code, 0)
        self.assertEqual(self.requests[0]["virtualMatchString"], "cpe:2.3:a:acme:shop:1.4:*:*:*:*:*:*:*")
        self.assertIn("affected: acme:shop >= 1.0 < 1.4.2\n", out)
        self.assertIn("A flaw in Shop.", out)

    def test_cpe_accepts_escaped_dots_upper_case_and_a_wildcard_vendor(self):
        self.records = [cve(1001, 5.0, criteria="cpe:2.3:a:acme:shop:2.0:beta9:*:*:*:*:*:*")]
        _, out, _ = self.run_script("--cpe", r"cpe:2.3:a:*:Shop:2\.0\.0\.1")
        self.assertEqual(self.requests[0]["virtualMatchString"], "cpe:2.3:a:*:shop:2.0.0.1:*:*:*:*:*:*:*")
        self.assertIn("affected: acme:shop 2.0 beta9\n", out)

    def test_primary_score_wins_over_a_newer_secondary_one(self):
        record = cve(1001, 9.8)
        record["metrics"]["cvssMetricV40"] = [
            {"type": "Secondary", "cvssData": {"version": "4.0", "baseScore": 6.9, "baseSeverity": "MEDIUM"}}]
        self.assertEqual(cve_lookup.severity(record)["score"], 9.8)
        del record["metrics"]["cvssMetricV31"]
        self.assertEqual(cve_lookup.severity(record)["score"], 6.9)

    def test_kev_filter(self):
        self.records = [cve(1001, 9.8), cve(1002, 4.0, kev="2024-06-01")]
        _, out, _ = self.run_script("--keyword", "shop", "--kev")
        self.assertIn("1 CVEs, showing 1", out)
        self.assertIn("KNOWN EXPLOITED since 2024-06-01", out)

    def test_cve_id_is_normalized(self):
        self.run_script("--cve", "cve-2024-1001")
        self.assertEqual(self.requests[0]["cveId"], "CVE-2024-1001")

    def test_failures_are_not_reported_as_no_results(self):
        self.status = 503
        code, out, err = self.run_script("--keyword", "shop")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("HTTP 503", err)

    def test_rejects_malformed_identifiers(self):
        for argv in (["--cve", "2024-1"], ["--cpe", "acme shop"], ["--cpe", "cpe:2.3:a:acme"], []):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                cve_lookup.main(argv)
        self.assertEqual(self.requests, [])


if __name__ == "__main__":
    unittest.main()
