"""
Tests for the Notebook and the first tool.
"""

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import gate
import notebook
import scanner


class Handler(BaseHTTPRequestHandler):
    """A tiny fake website used only for testing."""

    def do_GET(self):
        host = (self.headers.get("Host") or "").lower()

        if host.startswith("admin."):
            body = b"<html><head><title>Admin Portal</title></head><body>ok</body></html>"
        elif host.startswith("api."):
            body = b"<html><head><title>API</title></head><body>ok</body></html>"
        else:
            body = b"<html><head><title>Home</title></head><body>hello</body></html>"

        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "TexaTenet-Test")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


# ------------------------------------------------------------------ notebook

class TestNotebook(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.book = notebook.Notebook(os.path.join(self.tmp, "notebook.jsonl"))

    def test_assets_are_saved_and_read_back(self):
        self.book.add_asset({"host": "api.example.com", "status": 200})

        records = self.book.assets()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["host"], "api.example.com")
        self.assertIn("recorded_at", records[0])

    def test_nothing_is_ever_overwritten(self):
        self.book.add_asset({"host": "a.example.com"})
        self.book.add_asset({"host": "b.example.com"})

        self.assertEqual(len(self.book.assets()), 2)

    def test_each_web_address_is_listed_once(self):
        self.book.add_asset({"host": "api.example.com"})
        self.book.add_asset({"host": "api.example.com"})
        self.book.add_asset({"host": "admin.example.com"})

        self.assertEqual(len(self.book.hosts()), 2)

    def test_findings_and_assets_are_kept_separate(self):
        self.book.add_asset({"host": "api.example.com"})
        self.book.add_finding({"title": "Something", "severity": "high"})

        self.assertEqual(len(self.book.assets()), 1)
        self.assertEqual(len(self.book.findings()), 1)

    def test_summary_is_readable(self):
        self.book.add_asset({"host": "api.example.com", "title": "API"})
        self.book.add_finding({"title": "Old admin panel exposed", "severity": "high"})

        text = self.book.summary()
        self.assertIn("api.example.com", text)
        self.assertIn("Old admin panel exposed", text)


# ------------------------------------------------------------------- scanner

class TestScanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def make_gate(self, approved_hosts=None, approved_domains=None, requests_per_second=50):
        tmp = tempfile.mkdtemp()

        scope = {
            "engagement": "test-engagement",
            "approved_hosts": approved_hosts or [],
            "approved_domains": approved_domains or [],
            "approved_ips": ["127.0.0.1"],
            "max_requests_per_second": requests_per_second,
            "evidence_dir": os.path.join(tmp, "evidence"),
            "max_redirects": 3,
        }

        scope_path = os.path.join(tmp, "scope.json")
        with open(scope_path, "w") as f:
            json.dump(scope, f)

        return gate.Gate(scope_path, kill_file=os.path.join(tmp, "KILLED"))

    def test_candidate_urls_are_built_and_cleaned_up(self):
        urls = scanner.candidate_urls("Example.COM", ["api", "www", "api", ""])
        self.assertEqual(urls, ["https://api.example.com", "https://www.example.com"])

    def test_finds_addresses_that_answer(self):
        traffic = self.make_gate()
        base = f"http://127.0.0.1:{self.port}"

        results = scanner.probe(traffic, [base + "/", base + "/x", base + "/y"])

        self.assertEqual(len(results), 3)
        self.assertTrue(all(r["answered"] for r in results))
        self.assertEqual(results[0]["status"], 200)

    def test_records_why_an_address_was_blocked(self):
        traffic = self.make_gate(approved_domains=["example.com"])

        results = scanner.probe(traffic, ["https://evil.com/"])

        self.assertEqual(len(results), 1)
        self.assertFalse(results[0]["answered"])
        self.assertIn("not on the approved list", results[0]["reason"])

    def test_captures_title_and_software_name(self):
        traffic = self.make_gate()
        base = f"http://127.0.0.1:{self.port}"

        results = scanner.probe(traffic, [base + "/"])

        self.assertEqual(results[0]["title"], "Home")
        self.assertEqual(results[0]["server"], "TexaTenet-Test")
