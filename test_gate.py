"""
Tests for the Gate.

These try to trick the traffic cop and prove it doesn't fall for it.
GitHub runs these automatically every time we save a change.
"""

import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import gate


class Handler(BaseHTTPRequestHandler):
    """A tiny fake website used only for testing."""

    def do_GET(self):
        if self.path == "/redirect-out":
            self.send_response(302)
            self.send_header("Location", "http://notapproved.example/steal")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        body = b"hello from the local test server"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def make_gate(tmp, approved_hosts=None, requests_per_second=50):
    scope = {
        "engagement": "test-engagement",
        "approved_hosts": approved_hosts or ["127.0.0.1"],
        "approved_domains": ["example.com"],
        "approved_ips": [],
        "max_requests_per_second": requests_per_second,
        "evidence_dir": os.path.join(tmp, "evidence"),
        "max_redirects": 3,
    }
    scope_path = os.path.join(tmp, "scope.json")
    with open(scope_path, "w") as f:
        json.dump(scope, f)
    return gate.Gate(scope_path, kill_file=os.path.join(tmp, "KILLED"))


# ------------------------------------------------------------------ scope rules

class TestScopeRules(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gate = make_gate(self.tmp)

    def test_exact_host_is_allowed(self):
        allowed, _ = self.gate.check("https://127.0.0.1:8080/anything")
        self.assertTrue(allowed)

    def test_subdomain_is_allowed(self):
        allowed, _ = self.gate.check("https://api.example.com/anything")
        self.assertTrue(allowed)

    def test_similar_but_wrong_domain_is_blocked(self):
        allowed, reason = self.gate.check("https://notexample.com/anything")
        self.assertFalse(allowed)
        self.assertIn("not on the approved list", reason)

    def test_unknown_host_is_blocked(self):
        allowed, _ = self.gate.check("https://evil.com/anything")
        self.assertFalse(allowed)

    def test_kill_switch_blocks_everything(self):
        self.gate.kill()
        allowed, reason = self.gate.check("https://example.com/")
        self.assertFalse(allowed)
        self.assertIn("kill switch", reason)

    def test_resume_turns_the_kill_switch_off(self):
        self.gate.kill()
        self.gate.resume()
        allowed, _ = self.gate.check("https://example.com/")
        self.assertTrue(allowed)


# --------------------------------------------------------------------- requests

class TestFetch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gate = make_gate(self.tmp, requests_per_second=50)
        self.base = f"http://127.0.0.1:{self.port}"

    def test_fetch_saves_proof(self):
        record = self.gate.fetch(self.base + "/hello")
        self.assertEqual(record["status"], 200)
        self.assertTrue(record["allowed"])
        self.assertTrue((self.gate.evidence_dir / "requests.jsonl").exists())

    def test_redirect_to_a_place_we_never_approved_is_blocked(self):
        record = self.gate.fetch(self.base + "/redirect-out")

        self.assertEqual(len(record["hops"]), 2)
        self.assertTrue(record["hops"][0]["allowed"])
        self.assertFalse(record["hops"][1]["allowed"])
        self.assertIsNone(record["hops"][1]["status"])

    def test_kill_switch_stops_requests_mid_run(self):
        self.gate.kill()
        record = self.gate.fetch(self.base + "/hello")
        self.assertIsNone(record["status"])
        self.assertIn("kill switch", record["reason"])

    def test_rate_limit_slows_requests_down(self):
        tmp = tempfile.mkdtemp()
        slow_gate = make_gate(tmp, requests_per_second=5)

        slow_gate.fetch("http://127.0.0.1:1/x")   # will fail to connect, still rate limited
        start = time.monotonic()
        slow_gate.fetch("http://127.0.0.1:1/x")
        slow_gate.fetch("http://127.0.0.1:1/x")
        elapsed = time.monotonic() - start

        self.assertGreaterEqual(elapsed, 0.2)


# ------------------------------------------------------------------- evidence

class TestEvidence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gate = make_gate(self.tmp)

    def test_blocked_requests_are_still_recorded(self):
        record = self.gate.fetch("https://evil.com/nope")

        self.assertFalse(record["allowed"])
        self.assertIsNone(record["status"])

        evidence_file = self.gate.evidence_dir / "requests.jsonl"
        self.assertTrue(evidence_file.exists())

        lines = evidence_file.read_text().strip().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["requested_url"], "https://evil.com/nope")
