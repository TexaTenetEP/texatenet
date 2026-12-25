"""
test_findings.py - tests for fingerprints, states and de-duplication.

These prove that the same flaw is written down once and not forty
times, that a changing number does not create a new finding, and that
a flaw which stops turning up is reported as gone rather than quietly
dropped.
"""

import os
import tempfile
import unittest
from urllib.parse import urlparse

import findings
import hunt
import notebook


class FakeGate(object):
    """A stand-in for the real Gate. Same shape, no internet."""

    def __init__(self, answers=None):
        self.answers = answers or {}
        self.calls = []

    def is_killed(self):
        return False

    def kill(self):
        pass

    def resume(self):
        pass

    def check(self, url):
        host = (urlparse(url).hostname or "").lower()
        if host.endswith(".example.test"):
            return (True, "on the approved list")
        return (False, "'%s' is not on the approved list" % host)

    def fetch(self, url, method="GET", body=None, headers=None, timeout=15):
        self.calls.append(url)
        allowed, reason = self.check(url)
        path = urlparse(url).path or "/"
        host = (urlparse(url).hostname or "").lower()
        status, resp_headers, preview = self.answers.get(
            host + path, (404, {}, ""))
        return {
            "timestamp": "2026-01-01T00:00:00Z",
            "method": method,
            "requested_url": url,
            "final_url": url,
            "hops": [{"url": url, "allowed": allowed, "reason": reason,
                      "status": status if allowed else None}],
            "allowed": allowed,
            "reason": reason,
            "status": status if allowed else None,
            "response_bytes": len(preview) if allowed else 0,
            "response_sha256": "fake",
            "response_headers": resp_headers if allowed else {},
            "response_preview": preview if allowed else "",
            "error": None if allowed else "blocked",
        }


def make_book():
    return notebook.Notebook(
        os.path.join(tempfile.mkdtemp(), "notebook.jsonl"))


def one_finding(tool="response-hygiene", host="a.example.test",
                what="The header permissions-policy is missing"):
    return {
        "record_type": "finding",
        "tool": tool,
        "host": host,
        "url": "https://%s/" % host,
        "severity": "low",
        "what": what,
        "why_it_matters": "a browser protection is absent",
        "evidence": {"status": 200, "response_bytes": 10},
        "replay": "Open https://%s/ and look at the headers." % host,
        "needs_human_review": False,
    }


# ---------------------------------------------------------------- normalise

class TestNormalise(unittest.TestCase):

    def test_a_plain_sentence_is_only_lower_cased(self):
        self.assertEqual(
            findings.normalise("The Header Is Missing"),
            "the header is missing")

    def test_urls_are_stripped(self):
        first = findings.normalise("see https://one.example.test/page now")
        second = findings.normalise("see https://two.example.test/other now")

        self.assertEqual(first, second)
        self.assertIn("<url>", first)

    def test_numbers_are_stripped(self):
        self.assertEqual(
            findings.normalise("answered with a 200"),
            "answered with a <n>")

    def test_extra_spaces_are_collapsed(self):
        self.assertEqual(
            findings.normalise("too    many   spaces"),
            "too many spaces")

    def test_an_empty_sentence_becomes_empty(self):
        self.assertEqual(findings.normalise(None), "")


# -------------------------------------------------------------- fingerprint

class TestFingerprints(unittest.TestCase):

    def test_the_same_finding_gets_the_same_code(self):
        first = findings.fingerprint(one_finding())
        second = findings.fingerprint(one_finding())

        self.assertEqual(first, second)

    def test_a_changing_number_does_not_create_a_new_finding(self):
        first = findings.fingerprint(
            one_finding(what="The address /admin answered with a 200"))
        second = findings.fingerprint(
            one_finding(what="The address /admin answered with a 203"))

        self.assertEqual(first, second)

    def test_a_changing_url_does_not_create_a_new_finding(self):
        first = findings.fingerprint(
            one_finding(what="The file lists https://a.example.test/x"))
        second = findings.fingerprint(
            one_finding(what="The file lists https://b.example.test/y"))

        self.assertEqual(first, second)

    def test_a_different_host_is_a_different_finding(self):
        first = findings.fingerprint(one_finding(host="a.example.test"))
        second = findings.fingerprint(one_finding(host="b.example.test"))

        self.assertNotEqual(first, second)

    def test_a_different_tool_is_a_different_finding(self):
        first = findings.fingerprint(one_finding(tool="response-hygiene"))
        second = findings.fingerprint(one_finding(tool="well-known-paths"))

        self.assertNotEqual(first, second)

    def test_a_different_sentence_is_a_different_finding(self):
        first = findings.fingerprint(
            one_finding(what="The header server is missing"))
        second = findings.fingerprint(
            one_finding(what="The header referrer-policy is missing"))

        self.assertNotEqual(first, second)

    def test_a_code_is_short_and_readable(self):
        code = findings.fingerprint(one_finding())

        self.assertEqual(len(code), findings.CODE_LENGTH)
        self.assertTrue(code.isalnum())


# ---------------------------------------------------------------- root cause

class TestRootCause(unittest.TestCase):

    def test_the_same_problem_on_three_hosts_is_one_root_cause(self):
        a = findings.root_cause(one_finding(host="a.example.test"))
        b = findings.root_cause(one_finding(host="b.example.test"))
        c = findings.root_cause(one_finding(host="c.example.test"))

        self.assertEqual(a, b)
        self.assertEqual(b, c)

    def test_a_different_host_still_changes_a_fingerprint(self):
        a = findings.fingerprint(one_finding(host="a.example.test"))
        b = findings.fingerprint(one_finding(host="b.example.test"))

        self.assertNotEqual(a, b)

    def test_grouping_lists_every_host_under_one_problem(self):
        produced = [
            one_finding(host="a.example.test"),
            one_finding(host="b.example.test"),
            one_finding(host="c.example.test"),
            one_finding(host="a.example.test",
                        what="The header referrer-policy is missing"),
        ]

        grouped = findings.group_by_root_cause(produced)

        self.assertEqual(len(grouped), 2)

        biggest = grouped[0]
        self.assertEqual(len(biggest["hosts"]), 3)
        self.assertEqual(biggest["hosts"],
                         ["a.example.test", "b.example.test",
                          "c.example.test"])

    def test_grouping_an_empty_list_gives_nothing(self):
        self.assertEqual(findings.group_by_root_cause([]), [])


# ------------------------------------------------------------ the finding log

class TestTheFindingLog(unittest.TestCase):

    def setUp(self):
        self.book = make_book()
        self.log = findings.FindingLog(self.book)

    def test_a_fresh_log_writes_everything_as_new(self):
        state, code = self.log.record(one_finding())

        self.assertEqual(state, findings.STATE_NEW)
        self.assertEqual(len(code), findings.CODE_LENGTH)
        self.assertEqual(len(self.book.findings()), 1)

    def test_the_state_and_code_are_written_onto_the_record(self):
        state, code = self.log.record(one_finding())

        record = self.book.findings()[0]
        self.assertEqual(record["fingerprint"], code)
        self.assertEqual(record["state"], state)

    def test_the_same_finding_is_never_written_twice(self):
        self.log.record(one_finding())
        state, _code = self.log.record(one_finding())

        self.assertEqual(state, findings.STATE_SEEN_AGAIN)
        self.assertEqual(len(self.book.findings()), 1)

    def test_a_finding_seen_again_is_written_down_as_an_event(self):
        self.log.record(one_finding())
        self.log.record(one_finding())

        again = [event for event in self.book.events()
                 if event.get("event") == "finding_seen_again"]

        self.assertEqual(len(again), 1)
        self.assertEqual(again[0]["host"], "a.example.test")

    def test_two_different_findings_are_both_written(self):
        self.log.record(one_finding(host="a.example.test"))
        self.log.record(one_finding(host="b.example.test"))

        self.assertEqual(len(self.book.findings()), 2)

    def test_a_finding_from_an_earlier_run_is_not_written_again(self):
        first_book = make_book()
        first_log = findings.FindingLog(first_book)
        first_log.record(one_finding())

        # A second run reads the same Notebook, so it already knows.
        second_book = notebook.Notebook(first_book.path)
        second_log = findings.FindingLog(second_book)
        state, _code = second_log.record(one_finding())

        self.assertEqual(state, findings.STATE_SEEN_AGAIN)
        self.assertEqual(len(second_book.findings()), 1)

    def test_a_finding_that_does_not_come_back_is_reported_as_gone(self):
        book = make_book()
        first_log = findings.FindingLog(book)

        # record() returns the STATE first and the CODE second.
        _state, first_code = first_log.record(
            one_finding(host="a.example.test"))
        _state, second_code = first_log.record(
            one_finding(host="b.example.test"))

        self.assertNotEqual(first_code, second_code)
        self.assertEqual(len(book.findings()), 2)

        # The next run only finds the one on host b.
        next_book = notebook.Notebook(book.path)
        next_log = findings.FindingLog(next_book)
        state, _code = next_log.record(one_finding(host="b.example.test"))

        self.assertEqual(state, findings.STATE_SEEN_AGAIN)
        self.assertEqual(len(next_book.findings()), 2)

        gone = next_log.went_missing({second_code})

        self.assertEqual(len(gone), 1)
        self.assertEqual(gone[0], first_code)
        self.assertEqual(next_log.describe(gone[0])["host"],
                         "a.example.test")

    def test_everything_coming_back_reports_nothing_gone(self):
        book = make_book()
        first_log = findings.FindingLog(book)

        _state, first_code = first_log.record(
            one_finding(host="a.example.test"))
        _state, second_code = first_log.record(
            one_finding(host="b.example.test"))

        next_book = notebook.Notebook(book.path)
        next_log = findings.FindingLog(next_book)
        next_log.record(one_finding(host="a.example.test"))
        next_log.record(one_finding(host="b.example.test"))

        self.assertEqual(next_log.went_missing({first_code, second_code}), [])


# ------------------------------------------------------- the whole platform

class TestTheWholeHuntTwice(unittest.TestCase):

    def setUp(self):
        self.book = make_book()

    def answers(self):
        return {
            "api.example.test/": (200, {}, "home"),
            "api.example.test/admin": (200, {}, "admin panel"),
        }

    def test_a_second_run_writes_nothing_new(self):
        gate = FakeGate(answers=self.answers())

        first = hunt.run_stages(gate, self.book, "example.test", test_limit=1)
        written = len(self.book.findings())

        self.assertTrue(written > 0)
        self.assertTrue(first["findings"])

        # The second run reads the same Notebook, so it already knows
        # everything the first run wrote down.
        second_book = notebook.Notebook(self.book.path)
        second = hunt.run_stages(gate, second_book, "example.test",
                                 test_limit=1)

        self.assertEqual(len(second_book.findings()), written)
        self.assertTrue(second["findings"])

        for state in second["states"].values():
            self.assertEqual(state, findings.STATE_SEEN_AGAIN)

        again = [event for event in second_book.events()
                 if event.get("event") == "finding_seen_again"]
        self.assertTrue(again)

    def test_a_first_run_writes_every_finding_as_new(self):
        gate = FakeGate(answers=self.answers())

        result = hunt.run_stages(gate, self.book, "example.test", test_limit=1)

        for state in result["states"].values():
            self.assertEqual(state, findings.STATE_NEW)

        self.assertEqual(result["gone"], [])


if __name__ == "__main__":
    unittest.main()

