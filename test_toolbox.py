"""
test_toolbox.py - Tests for the toolbox.

These tests use a fake Gate, so they need no internet and no scope
file. They prove the toolbox tells the truth about 404s, that it
respects the kill switch, that it cannot reach out of scope, that no
tool can exist without a complete card, and that a redirect is never
mistaken for an open door.
"""

import os
import unittest
from urllib.parse import urlparse

import toolbox
from toolbox import ToolCard, classify


class FakeGate(object):
    """A stand-in for the real Gate. Same shape, no internet.

    "lands" maps a path we ask for to a path the server sends us to.
    It is how a test can fake a redirect.
    """

    def __init__(self, host="target.example", answers=None,
                 blocked_hosts=(), kill_after=None, lands=None):
        self.host = host
        self.answers = answers or {}
        self.blocked_hosts = set(blocked_hosts)
        self.kill_after = kill_after
        self.lands = lands or {}
        self.calls = []
        self._killed = False

    def is_killed(self):
        return self._killed

    def kill(self):
        self._killed = True

    def resume(self):
        self._killed = False

    def _allowed(self, url):
        host = urlparse(url).hostname or ""
        return host == self.host and host not in self.blocked_hosts

    def check(self, url):
        if self._allowed(url):
            return (True, "on the approved list")
        return (False, "not on the approved list")

    def fetch(self, url, method="GET", body=None, headers=None, timeout=15):
        allowed = self._allowed(url)
        self.calls.append(url)
        path = urlparse(url).path or "/"
        if self.kill_after is not None and len(self.calls) >= self.kill_after:
            self._killed = True
        status, resp_headers, preview = self.answers.get(path, (404, {}, ""))
        if path in self.lands:
            final_url = "https://%s%s" % (self.host, self.lands[path])
        else:
            final_url = url
        return {
            "requested_url": url,
            "final_url": final_url,
            "allowed": allowed,
            "reason": "on the approved list" if allowed else "blocked",
            "status": status if allowed else None,
            "response_headers": resp_headers if allowed else {},
            "response_preview": preview if allowed else "",
            "response_bytes": len(preview) if allowed else 0,
            "response_sha256": "fake" if allowed else "",
            "hops": [],
            "error": None if allowed else "blocked",
        }


class TestClassification(unittest.TestCase):
    """BUG 1: a 404 is not a find, and a 401 is."""

    def test_something_there_counts_as_answered(self):
        for code in (200, 201, 204, 401, 403, 500):
            self.assertEqual(classify(code), "answered", str(code))

    def test_nothing_there_counts_as_not_found(self):
        for code in (400, 404, 406, 410):
            self.assertEqual(classify(code), "not-found", str(code))

    def test_unclear_counts_as_error(self):
        for code in (301, 408, 429, None, "abc", True):
            self.assertEqual(classify(code), "error", str(code))


class TestCards(unittest.TestCase):

    def test_every_card_is_complete(self):
        for tool_card in toolbox.all_cards():
            self.assertEqual(tool_card.problems(), [], tool_card.name)

    def test_every_card_is_read_only(self):
        for tool_card in toolbox.all_cards():
            self.assertIsInstance(tool_card.writes, bool)
            self.assertFalse(tool_card.writes,
                             tool_card.name + " writes, and nothing has "
                             "approved writes yet")

    def test_no_card_costs_money(self):
        for tool_card in toolbox.all_cards():
            self.assertEqual(float(tool_card.cost_usd_month), 0.0)

    def test_the_whole_toolbox_fits_the_request_budget(self):
        total = sum(c.max_requests for c in toolbox.all_cards())
        self.assertLessEqual(total, 200)

    def test_a_half_filled_card_is_refused(self):
        bad = ToolCard(name="x",
                       purpose="a purpose long enough to read properly",
                       what_it_touches="",
                       risk="probably fine",
                       writes=False, max_requests=0, expected_seconds=0,
                       proves="short", replay="short", run=None)
        problems = bad.problems()
        self.assertTrue(any("touch" in p for p in problems), str(problems))
        self.assertTrue(any("risk" in p for p in problems), str(problems))
        self.assertTrue(any("limit" in p for p in problems), str(problems))
        self.assertTrue(any("repeat" in p for p in problems), str(problems))
        self.assertTrue(any("function" in p for p in problems), str(problems))

    def test_two_tools_cannot_share_a_name(self):
        duplicate = ToolCard(name="inventory-files",
                             purpose="another tool wanting the same name here",
                             what_it_touches="nothing", risk="safe",
                             writes=False, max_requests=1,
                             expected_seconds=1, proves="something",
                             replay="do this by hand", run=lambda g, t: [])
        self.assertRaises(ValueError, toolbox.register, duplicate)

    def test_an_unknown_tool_name_is_refused(self):
        self.assertRaises(KeyError, toolbox.card, "time-machine")


class TestTheToolboxCannotCheat(unittest.TestCase):

    def test_the_toolbox_never_opens_its_own_connection(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "toolbox.py")) as handle:
            source = handle.read()
        for banned in ("urllib.request", "http.client", "import socket",
                       "import requests", "socket.socket"):
            self.assertNotIn(banned, source)

    def test_an_out_of_scope_host_is_never_asked_for(self):
        gate = FakeGate(host="target.example",
                        answers={"/admin": (200, {}, "yes")})
        list(toolbox._ask_the_gate(gate, [
            "https://target.example/admin",
            "https://elsewhere.example/admin",
        ], 10))
        self.assertEqual(gate.calls, ["https://target.example/admin"])


class TestFindingsTellTheTruthAboutRedirects(unittest.TestCase):
    """A redirect is not an open door, and an empty file is not a finding."""

    def test_a_page_that_redirects_is_not_called_an_open_door(self):
        gate = FakeGate(answers={"/admin": (200, {}, "login page")},
                        lands={"/admin": "/login"})

        findings = toolbox.run_tool("well-known-paths", gate,
                                    {"host": "target.example"})

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "low")
        self.assertNotIn("answered openly", findings[0]["what"])
        self.assertIn("/login", findings[0]["what"])
        self.assertEqual(findings[0]["url"], "https://target.example/admin")
        self.assertEqual(findings[0]["evidence"]["redirected_to"],
                         "https://target.example/login")

    def test_a_plain_open_door_is_still_called_an_open_door(self):
        gate = FakeGate(answers={"/admin": (200, {}, "admin")})

        findings = toolbox.run_tool("well-known-paths", gate,
                                    {"host": "target.example"})

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["evidence"]["redirected_to"], "")

    def test_an_empty_published_file_is_not_a_finding(self):
        gate = FakeGate(answers={"/robots.txt": (200, {}, "User-agent: *\n"),
                                 "/sitemap.xml": (200, {}, "")})

        findings = toolbox.run_tool("inventory-files", gate,
                                    {"host": "target.example"})

        self.assertEqual(findings, [])
        self.assertEqual(len(gate.calls), 2)

    def test_a_locked_door_is_only_broken_when_it_really_opens(self):
        gate = FakeGate(answers={"/admin/": (200, {}, "login page")},
                        lands={"/admin/": "/login"})
        target = {"host": "target.example",
                  "locked_urls": ["https://target.example/admin"]}

        findings = toolbox.run_tool("locked-door-bypass", gate, target)

        self.assertEqual(findings, [])


class TestToolsAgainstAFakeGate(unittest.TestCase):

    def test_a_404_is_not_reported_as_a_find(self):
        gate = FakeGate(answers={
            "/admin": (404, {}, "not here"),
            "/.env": (400, {}, "bad request"),
            "/dev": (410, {}, "gone"),
        })
        findings = toolbox.run_tool("well-known-paths", gate,
                                    {"host": "target.example"})
        self.assertEqual(findings, [])

    def test_an_open_admin_panel_is_a_high_finding(self):
        gate = FakeGate(answers={"/admin": (200, {}, "<html>admin</html>")})
        findings = toolbox.run_tool("well-known-paths", gate,
                                    {"host": "target.example"})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertTrue(findings[0]["needs_human_review"])

    def test_a_locked_door_is_recorded_without_alarm(self):
        gate = FakeGate(answers={"/admin": (401, {}, "login required")})
        findings = toolbox.run_tool("well-known-paths", gate,
                                    {"host": "target.example"})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "info")
        self.assertFalse(findings[0]["needs_human_review"])

    def test_every_finding_carries_evidence_and_a_replay(self):
        gate = FakeGate(answers={
            "/robots.txt": (200, {}, "User-agent: *\nDisallow: /private/\n"),
            "/admin": (200, {}, "admin"),
            "/": (200, {}, "home"),
        })
        target = {"host": "target.example"}
        findings = []
        for name in ("inventory-files", "well-known-paths",
                     "response-hygiene"):
            findings.extend(toolbox.run_tool(name, gate, target))
        self.assertTrue(findings)
        for finding in findings:
            self.assertEqual(finding["record_type"], "finding")
            for key in ("tool", "host", "url", "severity", "what",
                        "why_it_matters", "evidence", "replay",
                        "needs_human_review"):
                self.assertIn(key, finding, key)
            self.assertTrue(finding["replay"])
            self.assertTrue(finding["why_it_matters"])

    def test_inventory_files_reads_both_files(self):
        gate = FakeGate(answers={
            "/robots.txt": (200, {},
                            "User-agent: *\nDisallow: /private/\n"
                            "Disallow: /old-admin\n"),
        })
        findings = toolbox.run_tool("inventory-files", gate,
                                    {"host": "target.example"})
        self.assertEqual(len(findings), 1)
        self.assertIn("/private/", findings[0]["what"])
        self.assertEqual(len(gate.calls), 2)

    def test_missing_protections_are_reported(self):
        gate = FakeGate(answers={
            "/": (200, {"Content-Type": "text/html",
                        "Server": "nginx/1.18.0"}, "home"),
        })
        findings = toolbox.run_tool("response-hygiene", gate,
                                    {"host": "target.example"})
        said = [f["what"] for f in findings]
        self.assertTrue(any("strict-transport-security" in s for s in said))
        self.assertTrue(any("server" in s for s in said))
        self.assertEqual(len(gate.calls), 1)

    def test_a_fully_protected_page_reports_nothing(self):
        gate = FakeGate(answers={"/": (200, {
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'self'",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
        }, "home")})
        findings = toolbox.run_tool("response-hygiene", gate,
                                    {"host": "target.example"})
        self.assertEqual(findings, [])

    def test_a_bypassed_locked_door_is_a_high_finding(self):
        gate = FakeGate(answers={
            "/admin": (401, {}, "locked"),
            "/admin/": (200, {}, "open"),
        })
        target = {"host": "target.example",
                  "locked_urls": ["https://target.example/admin"]}
        findings = toolbox.run_tool("locked-door-bypass", gate, target)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertTrue(findings[0]["needs_human_review"])

    def test_a_door_that_stays_locked_reports_nothing(self):
        gate = FakeGate(answers={"/admin": (403, {}, "locked")})
        target = {"host": "target.example",
                  "locked_urls": ["https://target.example/admin"]}
        findings = toolbox.run_tool("locked-door-bypass", gate, target)
        self.assertEqual(findings, [])

    def test_the_request_limit_is_respected(self):
        gate = FakeGate(answers={"/admin": (200, {}, "yes")})
        toolbox.run_tool("well-known-paths", gate, {"host": "target.example"})
        self.assertEqual(len(gate.calls), len(toolbox.WELL_KNOWN_PATHS))


class TestTheKillSwitch(unittest.TestCase):

    def test_a_killed_platform_runs_nothing_at_all(self):
        gate = FakeGate(answers={"/admin": (200, {}, "yes"),
                                 "/": (200, {}, "home")})
        gate.kill()
        findings = toolbox.run_tool("well-known-paths", gate,
                                    {"host": "target.example"})
        self.assertEqual(findings, [])
        self.assertEqual(gate.calls, [])
        self.assertEqual(toolbox.run_all(gate, {"host": "target.example"}), [])

    def test_the_kill_switch_stops_a_tool_part_way_through(self):
        gate = FakeGate(host="target.example", kill_after=3,
                        answers={"/admin": (200, {}, "yes"),
                                 "/login": (200, {}, "yes")})
        toolbox.run_tool("well-known-paths", gate, {"host": "target.example"})
        self.assertEqual(len(gate.calls), 3)

    def test_the_kill_switch_stops_the_whole_run(self):
        gate = FakeGate(answers={"/robots.txt": (200, {}, ""),
                                 "/sitemap.xml": (200, {}, "")},
                        kill_after=2)
        toolbox.run_all(gate, {"host": "target.example"})
        self.assertEqual(len(gate.calls), 2)


class TestThePlan(unittest.TestCase):

    def test_the_plan_lists_every_tool_and_costs_nothing(self):
        plan = toolbox.toolbox_plan()
        for tool_card in toolbox.all_cards():
            self.assertIn(tool_card.name, plan)
        self.assertIn("$0", plan)
        self.assertIn("THE TOOLSBOX", plan)


if __name__ == "__main__":
    unittest.main()

