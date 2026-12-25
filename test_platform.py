"""
Tests for the Notebook and the first tool.

These also carry two promises that must never break quietly:

  - the scanner and the toolbox use ONE rule about status codes
  - "we never asked" is never used to mean "we asked and got bounced"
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
import toolbox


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


class StatusHandler(BaseHTTPRequestHandler):
    """
    A fake website that returns whatever status code the path asks for.
    A request to /404 replies 404, /401 replies 401, and so on.
    Used to prove the scanner labels each outcome correctly.
    """

    def do_GET(self):
        try:
            code = int(self.path.strip("/"))
        except ValueError:
            code = 200

        body = b"<html><head><title>Test</title></head><body>x</body></html>"
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "TexaTenet-Test")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class RedirectHandler(BaseHTTPRequestHandler):
    """
    A fake website that sends every request somewhere we never approved.

    This is the case the old report called "out of scope", as if we had
    never asked. We did ask. We just got bounced.
    """

    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "https://somewhere.else/away")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def _make_gate(approved_hosts=None, approved_domains=None, approved_ips=None,
               requests_per_second=50):
    tmp = tempfile.mkdtemp()

    scope = {
        "engagement": "test-engagement",
        "approved_hosts": approved_hosts or [],
        "approved_domains": approved_domains or [],
        "approved_ips": approved_ips if approved_ips is not None else ["127.0.0.1"],
        "max_requests_per_second": requests_per_second,
        "evidence_dir": os.path.join(tmp, "evidence"),
        "max_redirects": 3,
    }

    scope_path = os.path.join(tmp, "scope.json")
    with open(scope_path, "w") as f:
        json.dump(scope, f)

    return gate.Gate(scope_path, kill_file=os.path.join(tmp, "KILLED"))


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
        self.book.add_finding({"title": "Old admin panel exposed",
                               "severity": "high"})

        text = self.book.summary()
        self.assertIn("api.example.com", text)
        self.assertIn("Old admin panel exposed", text)


# ------------------------------------------------------------------- scanner

class TestScanner(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def make_gate(self, approved_hosts=None, approved_domains=None,
                  requests_per_second=50):
        return _make_gate(
            approved_hosts=approved_hosts,
            approved_domains=approved_domains,
            approved_ips=["127.0.0.1"],
            requests_per_second=requests_per_second,
        )

    def test_candidate_urls_are_built_and_cleaned_up(self):
        urls = scanner.candidate_urls("Example.COM", ["api", "www", "api", ""])
        self.assertEqual(urls, ["https://api.example.com",
                                "https://www.example.com"])

    def test_finds_addresses_that_answer(self):
        traffic = self.make_gate()
        base = "http://127.0.0.1:%d" % self.port

        results = scanner.probe(traffic,
                                [base + "/", base + "/x", base + "/y"])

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
        base = "http://127.0.0.1:%d" % self.port

        results = scanner.probe(traffic, [base + "/"])

        self.assertEqual(results[0]["title"], "Home")
        self.assertEqual(results[0]["server"], "TexaTenet-Test")


# --------------------------------------------------- outcome classification

class TestClassification(unittest.TestCase):
    """A 404 or a 400 must NOT be counted as a find. A 401 must be."""

    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), StatusHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def outcome_for(self, code):
        traffic = _make_gate(approved_ips=["127.0.0.1"])
        base = "http://127.0.0.1:%d" % self.port
        result = scanner.probe(traffic, ["%s/%d" % (base, code)])[0]
        return result["outcome"]

    def test_200_is_answered(self):
        self.assertEqual(self.outcome_for(200), "answered")

    def test_a_locked_401_is_answered(self):
        self.assertEqual(self.outcome_for(401), "answered")

    def test_a_locked_403_is_answered(self):
        self.assertEqual(self.outcome_for(403), "answered")

    def test_404_is_not_found(self):
        self.assertEqual(self.outcome_for(404), "not-found")

    def test_400_is_not_found(self):
        self.assertEqual(self.outcome_for(400), "not-found")

    def test_a_broken_500_is_answered(self):
        # Something is there and it is failing. That is not "nothing there".
        self.assertEqual(self.outcome_for(500), "answered")

    def test_out_of_scope_is_blocked(self):
        traffic = _make_gate(approved_domains=["example.com"], approved_ips=[])
        result = scanner.probe(traffic, ["https://evil.com/"])[0]
        self.assertEqual(result["outcome"], "blocked")

    def test_could_not_connect_is_an_error(self):
        # Port 1 has nothing listening, so the connection fails.
        traffic = _make_gate(approved_ips=["127.0.0.1"])
        result = scanner.probe(traffic, ["http://127.0.0.1:1/"])[0]
        self.assertEqual(result["outcome"], "error")

    def test_run_keeps_only_real_finds(self):
        traffic = _make_gate(approved_ips=["127.0.0.1"])
        base = "http://127.0.0.1:%d" % self.port

        results = scanner.probe(
            traffic,
            ["%s/200" % base, "%s/404" % base, "%s/403" % base])
        answered = [r for r in results if r["answered"]]

        # The 200 and the 403 count. The 404 does not.
        self.assertEqual(len(answered), 2)


# ------------------------------------------------- asked versus never asked

class TestRedirectHonesty(unittest.TestCase):
    """
    "We never asked" and "we asked and got bounced" are different facts.

    The old report printed one number for both, which made the platform
    look like it had done less than it had.
    """

    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), RedirectHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def base(self):
        return "http://127.0.0.1:%d/" % self.port

    def test_being_bounced_out_is_not_called_never_asked(self):
        traffic = _make_gate(approved_ips=["127.0.0.1"])

        result = scanner.probe(traffic, [self.base()])[0]

        self.assertEqual(result["outcome"], "redirected-out")
        self.assertTrue(result["contacted"])
        self.assertFalse(result["answered"])

    def test_a_host_the_gate_refused_is_still_called_blocked(self):
        traffic = _make_gate(approved_ips=["127.0.0.1"])

        result = scanner.probe(traffic, ["https://evil.com/"])[0]

        self.assertEqual(result["outcome"], "blocked")
        self.assertFalse(result["contacted"])

    def test_the_two_cases_are_never_counted_as_the_same_thing(self):
        traffic = _make_gate(approved_ips=["127.0.0.1"])

        results = scanner.probe(traffic, [self.base(), "https://evil.com/"])
        outcomes = sorted(r["outcome"] for r in results)

        self.assertEqual(outcomes, ["blocked", "redirected-out"])


# ----------------------------------------------------- one rule, two files

class TestOneRule(unittest.TestCase):
    """
    The scanner and the toolbox used to disagree about a 500. One called
    it "nothing there", the other called it "something there".

    This walks every status code from 0 to 599 and fails if they ever
    drift apart again, so the bug cannot come back quietly.
    """

    def record_for(self, code):
        return {
            "allowed": True,
            "error": "",
            "status": code,
            "reason": "",
            "hops": [{"url": "https://example.test/", "allowed": True}],
        }

    def test_both_files_agree_about_every_status_code(self):
        for code in range(0, 600):
            from_scanner = scanner.classify(self.record_for(code))[0]
            from_toolbox = toolbox.classify(code)

            self.assertEqual(
                from_scanner, from_toolbox,
                "code %d: scanner says %s but toolbox says %s"
                % (code, from_scanner, from_toolbox))

    def test_the_rule_never_invents_a_new_word(self):
        allowed_words = {"answered", "not-found", "error"}

        for code in range(0, 600):
            outcome = scanner.classify(self.record_for(code))[0]
            self.assertIn(outcome, allowed_words)


if __name__ == "__main__":
    unittest.main()

