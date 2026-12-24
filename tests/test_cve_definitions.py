#!/usr/bin/env python3
"""Tests for the global CVE definitions updater (CISA KEV)."""
import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "collector"))
import sentinel_cve as cve  # noqa: E402

SAMPLE = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2024.01.01",
    "dateReleased": "2024-01-01T00:00:00Z",
    "count": 2,
    "vulnerabilities": [
        {"cveID": "CVE-2024-1234", "vendorProject": "Citrix", "product": "NetScaler",
         "vulnerabilityName": "Citrix NetScaler RCE", "dateAdded": "2024-01-01",
         "shortDescription": "remote code execution", "requiredAction": "patch",
         "dueDate": "2024-01-22", "knownRansomwareCampaignUse": "Known",
         "cwes": ["CWE-94"]},
        {"cveID": "cve-2023-5678", "vendorProject": "OpenSSL", "product": "OpenSSL",
         "vulnerabilityName": "OpenSSL issue", "shortDescription": "example"},
        {"cveID": "NOT-A-CVE", "vendorProject": "x", "product": "y"},
    ],
}


class _Server:
    def __init__(self, body):
        payload = body if isinstance(body, bytes) else json.dumps(body).encode()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/kev.json"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class TestCveDefinitions(unittest.TestCase):
    def test_normalize_kev_skips_invalid_and_normalizes(self):
        doc = cve.normalize_kev(SAMPLE, "local")
        self.assertEqual(doc["count"], 2)
        self.assertEqual(doc["skipped"], 1)
        self.assertEqual(doc["catalog_version"], "2024.01.01")
        first = doc["entries"][0]
        self.assertEqual(first["cve"], "CVE-2024-1234")
        self.assertEqual(first["vendor"], "Citrix")
        self.assertEqual(first["ransomware"], "Known")
        self.assertEqual(doc["entries"][1]["cve"], "CVE-2023-5678")

    def test_normalize_rejects_empty_or_malformed(self):
        with self.assertRaises(cve.CveUpdateError):
            cve.normalize_kev({})
        with self.assertRaises(cve.CveUpdateError):
            cve.normalize_kev({"vulnerabilities": [{"cveID": "nope"}]})

    def test_update_from_http_and_search(self):
        srv = _Server(SAMPLE)
        path = str(Path(tempfile.mkdtemp()) / "cve.json")
        try:
            result = cve.update_definitions(force=True, url=srv.url, path=path)
            self.assertEqual(result["status"], "updated")
            self.assertEqual(result["count"], 2)
            self.assertTrue(os.path.exists(path))
            self.assertEqual(cve.summary(path)["count"], 2)
            found = cve.search("citrix", path=path)
            self.assertEqual(found["total"], 1)
            self.assertEqual(found["entries"][0]["cve"], "CVE-2024-1234")
            # Fresh data must not refetch (bad URL proves no network call).
            fresh = cve.update_definitions(force=False, url="http://127.0.0.1:1/nope",
                                           path=path)
            self.assertEqual(fresh["status"], "fresh")
            self.assertEqual(cve.update_if_due(url="http://127.0.0.1:1/nope",
                                               path=path)["status"], "fresh")
        finally:
            srv.close()

    def test_failed_update_preserves_old_definitions(self):
        srv = _Server(SAMPLE)
        path = str(Path(tempfile.mkdtemp()) / "cve.json")
        try:
            cve.update_definitions(force=True, url=srv.url, path=path)
            with self.assertRaises(cve.CveUpdateError):
                cve.update_definitions(force=True, timeout=1,
                                       url="http://127.0.0.1:1/nope", path=path)
            self.assertEqual(cve.summary(path)["count"], 2)
        finally:
            srv.close()

    def test_invalid_http_payload_rejected(self):
        srv = _Server(b"not json")
        path = str(Path(tempfile.mkdtemp()) / "cve.json")
        try:
            with self.assertRaises(cve.CveUpdateError):
                cve.update_definitions(force=True, url=srv.url, path=path)
            self.assertFalse(os.path.exists(path))
        finally:
            srv.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
