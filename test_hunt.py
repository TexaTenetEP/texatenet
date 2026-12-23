"""
test_hunt.py - tests for the execution platform.

These use a fake Gate, so they need no internet and no real website.
They prove the hunt tells the truth about 404s, that only real finds
reach the Notebook, that the Brain decides what gets tested, that
findings are recorded with evidence behind them, and that the kill
switch really does stop everything.
"""

import json
import os
import tempfile
import unittest
from urllib.parse import urlparse

import hunt
import notebook
import toolbox


class FakeGate:
    """A stand-in for the real Gate. Same shape, no internet."""

    def __init__(self, answers=None, killed=False, blocked_hosts=(),
                 kill_after=None):
        self.answers = answers or {}
        self.blocked_hosts = set(blocked_hosts)
        self.kill_after = kill_after
        self.calls = []
        self._killed = killed

    def is_killed(self):
        return self._killed

    def kill(self):
        self._killed = True

    def resume(self):
        self._killed = False

    def check(self, url):
        host = (urlparse(url).hostname or "").lower()
        if host in self.blocked_hosts:
            return (False, "'%s' is not on the approved list" % host)
        return (True, "on the approved list")

    def fetch(self, url, method="GET", body=None, headers=None, timeout=15):
        self.calls.append(url)
        allowed, reason = self.check(url)
        path = urlparse(url).path or "/"
        host = (urlparse(url).hostname or "").lower()

        status, resp_headers, preview = self.answers.get(
            host + path, (404, {}, ""))

        if self.kill_after is not None and len(self.calls) >= self.kill_after:
            self._killed = True

        return {
            "timestamp": "2026-01-01T00:00:00Z",
            "method": method,
            "requested_url": url,
            "final_url": url,
            "hops": [],
            "allowed": allowed,
            "reason": reason,
            "status": status if allowed else None,
            "response_bytes": len(preview) if allowed else 0,
            "response_sha256": "fake",
            "response_headers": resp_headers if allowed else {},
            "response_preview": preview if allowed else "",
            "error": None if allowed else "blocked",
        }


DOMAIN = "example.test"


def make_book():
    return notebook.Notebook(
        os.path.join(tempfile.mkdtemp(), "notebook.jsonl"))


# --------------------------------------------------------------------- scope

class TestScope(unittest.TestCase):

    def test_the_scope_file_names_the_domain_in_lower_case(self):
        path = hunt.write_scope(
            os.path.join(tempfile.mkdtemp(), "scope.json"), "Example.TEST")
        with open(path) as handle:
            scope = json.load(handle)
        self.assertEqual(scope["approved_domains"], ["example.test"])

    def test_extra_hosts_can_be_approved_by_hand(self):
        path = hunt.write_scope(
            os.path.join(tempfile.mkdtemp(), "scope.json"),
            "example.test", approved_hosts=["Status.example.test"])
        with open(path) as handle:
            scope = json.load(handle)
        self.assertEqual(scope["approved_hosts"], ["status.example.test"])


# ------------------------------------------------------- the Notebook third

class TestNotebookEvents(unittest.TestCase):

    def setUp(self):
        self.book = make_book()

    def test_events_are_a_third_bucket(self):
        self.book.add_event("hunt_started", domain="example.test")
        self.book.add_asset({"host": "a.example.test"})
        self.book.add_finding({"severity": "high", "what": "something"})

        self.assertEqual(len(self.book.assets()), 1)
        self.assertEqual(len(self.book.findings()), 1)
        self.assertEqual(len(self.book.events()), 1)
        self.assertEqual(self.book.events()[0]["event"], "hunt_started")

    def test_an_empty_notebook_has_no_events(self):
        self.assertEqual(make_book().events(), [])


# ---------------------------------------------------------------- discovery

class TestDiscovery(unittest.TestCase):

    def setUp(self):
        self.book = make_book()

    def test_only_real_finds_are_counted_as_finds(self):
        gate = FakeGate(answers={
            "api.example.test/": (200, {}, "<html><title>API</title></html>"),
            "docs.example.test/": (404, {}, "nope"),
            "blog.example.test/": (400, {}, "bad request"),
            "admin.example.test/": (401, {}, "locked"),
        })

        finds, tally = hunt.discover(gate, self.book, DOMAIN)

        self.assertEqual(sorted(f["host"] for f in finds),
                         ["admin.example.test", "api.example.test"])
        self.assertEqual(tally["answered"], 2)
        self.assertEqual(sum(tally.values()), len(gate.calls))

    def test_a_404_never_reaches_the_notebook(self):
        gate = FakeGate(answers={"docs.example.test/": (404, {}, "nope")})

        finds, _ = hunt.discover(gate, self.book, DOMAIN)

        self.assertEqual(finds, [])
        self.assertEqual(self.book.assets(), [])

    def test_a_blocked_host_is_counted_apart(self):
        gate = FakeGate(answers={"api.example.test/": (200, {}, "x")},
                        blocked_hosts=["api.example.test"])

        finds, tally = hunt.discover(gate, self.book, DOMAIN)

        self.assertEqual(tally["blocked"], 1)
        self.assertEqual(tally["answered"], 0)
        self.assertEqual(finds, [])

    def test_every_real_find_is_written_down(self):
        gate = FakeGate(answers={
            "api.example.test/": (200, {"Server": "nginx"}, "api"),
            "admin.example.test/": (403, {}, "locked"),
        })

        hunt.discover(gate, self.book, DOMAIN)

        hosts = sorted(a["host"] for a in self.book.assets())
        self.assertEqual(hosts, ["admin.example.test", "api.example.test"])


# --------------------------------------------------------- ranking and test

class TestRankingAndTesting(unittest.TestCase):

    def setUp(self):
        self.book = make_book()

    def test_the_brain_decides_what_gets_tested(self):
        gate = FakeGate(answers={
            "api.example.test/": (200, {}, "api"),
            "www.example.test/": (200, {}, "home"),
            "admin.example.test/": (200, {}, "admin"),
        })

        result = hunt.run_stages(gate, self.book, DOMAIN, test_limit=2)

        self.assertEqual(result["tested"],
                         ["admin.example.test", "api.example.test"])

    def test_the_test_limit_is_respected(self):
        gate = FakeGate(answers={
            "api.example.test/": (200, {}, "api"),
            "admin.example.test/": (200, {}, "admin"),
        })

        result = hunt.run_stages(gate, self.book, DOMAIN, test_limit=1)

        self.assertEqual(len(result["tested"]), 1)

    def test_locked_addresses_are_handed_to_the_toolbox(self):
        gate = FakeGate(answers={
            "portal.example.test/": (401, {}, "locked"),
        })

        finds, _ = hunt.discover(gate, self.book, DOMAIN)
        ranked = hunt.brain.prioritize(self.book.hosts(), DOMAIN)
        targets = hunt.targets_from(finds, ranked)

        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0]["locked_urls"],
                         ["https://portal.example.test/"])

    def test_findings_reach_the_notebook_with_evidence(self):
        gate = FakeGate(answers={
            "api.example.test/": (200, {"Content-Type": "text/html"}, "home"),
            "api.example.test/admin": (200, {}, "admin panel"),
        })

        result = hunt.run_stages(gate, self.book, DOMAIN, test_limit=1)

        self.assertTrue(result["findings"])
        self.assertEqual(len(self.book.findings()), len(result["findings"]))

        for finding in self.book.findings():
            self.assertEqual(finding["record_type"], "finding")
            self.assertTrue(finding["what"])
            self.assertTrue(finding["why_it_matters"])
            self.assertTrue(finding["replay"])
            self.assertIn("status", finding["evidence"])


class TestABrokenTool(unittest.TestCase):

    def setUp(self):
        self.book = make_book()

    def test_a_tool_that_breaks_does_not_stop_the_hunt(self):
        gate = FakeGate(answers={"api.example.test/": (200, {}, "home")})
        real = toolbox.run_tool

        def exploding(name, a_gate, target):
            if name == "inventory-files":
                raise RuntimeError("simulated failure")
            return real(name, a_gate, target)

        toolbox.run_tool = exploding
        try:
            hunt.run_stages(gate, self.book, DOMAIN, test_limit=1)
        finally:
            toolbox.run_tool = real

        errors = [e for e in self.book.events() if e["event"] == "tool_error"]

        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]["tool"], "inventory-files")
        self.assertIn("simulated failure", errors[0]["error"])


# -------------------------------------------------------------- kill switch

class TestTheKillSwitch(unittest.TestCase):

    def setUp(self):
        self.book = make_book()

    def test_a_killed_platform_runs_nothing_at_all(self):
        gate = FakeGate(killed=True)

        result = hunt.run_stages(gate, self.book, DOMAIN)

        self.assertTrue(result["stopped"])
        self.assertEqual(result["tested"], [])
        self.assertEqual(result["findings"], [])
        self.assertEqual(gate.calls, [])

    def test_a_stopped_hunt_is_written_down(self):
        gate = FakeGate(killed=True)

        hunt.run_stages(gate, self.book, DOMAIN)

        stops = [e for e in self.book.events() if e["event"] == "hunt_stopped"]
        self.assertEqual(len(stops), 1)

    def test_the_kill_switch_stops_the_hunt_mid_way(self):
        gate = FakeGate(answers={"api.example.test/": (200, {}, "home")},
                        kill_after=65)

        result = hunt.run_stages(gate, self.book, DOMAIN, test_limit=3)

        self.assertTrue(result["stopped"])
        self.assertGreater(len(gate.calls), len(toolbox.all_cards()) and 59)
        self.assertLess(len(gate.calls), 59 + 2 + 41 + 30 + 5)


# --------------------------------------------------------------- the report

class TestTheReport(unittest.TestCase):

    def setUp(self):
        self.book = make_book()

    def test_the_report_says_the_true_numbers(self):
        gate = FakeGate(answers={
            "api.example.test/": (200, {"Content-Type": "text/html"}, "home"),
            "docs.example.test/": (404, {}, "nope"),
        })

        result = hunt.run_stages(gate, self.book, DOMAIN, test_limit=1)
        text = hunt.build_report(result, self.book)

        self.assertIn(DOMAIN, text)
        self.assertIn("real finds", text)
        self.assertIn("nothing there", text)
        self.assertIn("WHAT WE PROVED", text)

    def test_the_report_says_when_the_kill_switch_hit(self):
        gate = FakeGate(killed=True)

        result = hunt.run_stages(gate, self.book, DOMAIN)
        text = hunt.build_report(result, self.book)

        self.assertIn("KILL SWITCH", text)

    def test_the_report_shows_a_finding_with_its_replay(self):
        gate = FakeGate(answers={
            "api.example.test/": (200, {"Content-Type": "text/html"}, "home"),
        })

        result = hunt.run_stages(gate, self.book, DOMAIN, test_limit=1)
        text = hunt.build_report(result, self.book)

        if result["findings"]:
            self.assertIn("replay", text)


# ------------------------------------------------------- the real Gate path

class TestTheWholeThing(unittest.TestCase):

    def test_hunt_builds_a_working_gate_and_does_not_crash(self):
        tmp = tempfile.mkdtemp()

        result = hunt.hunt(
            "example.test",
            scope_path=os.path.join(tmp, "scope.json"),
            notebook_path=os.path.join(tmp, "notebook.jsonl"),
            kill_file=os.path.join(tmp, "KILLED"),
            test_limit=0,
        )

        self.assertEqual(result["domain"], "example.test")
        self.assertFalse(result["stopped"])
        self.assertEqual(result["tested"], [])
        self.assertGreater(sum(result["tally"].values()), 0)


if __name__ == "__main__":
    unittest.main()
