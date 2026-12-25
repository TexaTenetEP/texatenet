"""
The tests for the one part of the platform that listens to a human.

A decision has to do three things and no more: stop the platform
raising a finding somebody has written off, put the reason in the
history next to it, and do all of that without deleting anything.

These tests are written against a real Notebook in a temporary
directory, because the whole point is what ends up written down.
"""

import tempfile
import unittest
from pathlib import Path

import decisions
import findings


def a_finding(what="the header server announces Varnish",
              host="api.example.test", tool="response-hygiene"):
    """
    One finding, shaped exactly the way the Toolbox shapes them.

    The code is left off on purpose. In real life the platform stamps
    it, and FindingLog does that itself, so a test that stamped it
    would be testing nothing.
    """
    return {
        "record_type": "finding",
        "tool": tool,
        "host": host,
        "url": "https://" + host + "/",
        "severity": "info",
        "what": what,
        "why_it_matters": "because it says so",
        "evidence": {"status": 200, "response_bytes": 2262},
        "replay": "Open the address and look at the headers.",
        "needs_human_review": False,
    }


def a_log(book=None, store=None):
    """A real FindingLog over a real Notebook, with a chosen store."""
    return findings.FindingLog(
        book if book is not None else make_book(), store=store)


def make_book():
    """A real Notebook in its own temporary directory."""
    return notebook.Notebook(
        str(Path(tempfile.mkdtemp()) / "notebook.jsonl"))


def an_empty_store():
    """
    A decision file holding nothing.

    Always pointed at a temporary path, so these tests never read a
    decisions.jsonl that happens to be sitting in the working
    directory of whoever runs them.
    """
    return decisions.DecisionStore(
        str(Path(tempfile.mkdtemp()) / "decisions.jsonl"))


def a_store_with(code, decision, reason):
    """A decision file holding exactly one decision."""
    store = an_empty_store()
    store.decide(code, decision, reason)
    return store


import notebook  # noqa: E402  imported last so the helpers above read in order


class TestAWrittenOffFinding(unittest.TestCase):

    def test_a_written_off_finding_is_not_written_down(self):
        """
        The finding is skipped, not deleted from anything. It simply
        does not get a new line in the Notebook any more.
        """
        book = make_book()
        store = a_store_with(findings.fingerprint(a_finding()),
                             decisions.FALSE_POSITIVE,
                             "one rate limiter, not a real door")

        state, code = a_log(book, store).record(a_finding())

        self.assertEqual(state, findings.STATE_FALSE_POSITIVE)
        self.assertEqual(code, findings.fingerprint(a_finding()))
        self.assertEqual([one["what"] for one in book.findings()], [])

    def test_the_reason_is_written_into_the_history(self):
        """
        The reason goes next to the finding it is about, so anybody
        reading the Notebook in a year can see why we stopped.
        """
        book = make_book()
        store = a_store_with(findings.fingerprint(a_finding()),
                             decisions.FALSE_POSITIVE,
                             "one rate limiter, not a real door")

        a_log(book, store).record(a_finding())

        told = [one for one in book.events()
                if one.get("event") == findings.WRITTEN_OFF_EVENT]

        self.assertEqual(len(told), 1)
        self.assertEqual(told[0]["reason"],
                         "one rate limiter, not a real door")
        self.assertEqual(told[0]["host"], "api.example.test")

    def test_it_is_announced_once_and_not_every_run(self):
        """
        Two runs in a row. The first says we stopped raising it. The
        second stays quiet, because the fact did not change.
        """
        book = make_book()
        store = a_store_with(findings.fingerprint(a_finding()),
                             decisions.FALSE_POSITIVE,
                             "one rate limiter, not a real door")

        a_log(book, store).record(a_finding())
        a_log(book, store).record(a_finding())

        told = [one for one in book.events()
                if one.get("event") == findings.WRITTEN_OFF_EVENT]

        self.assertEqual(len(told), 1)


class TestWhatIsLeftAlone(unittest.TestCase):

    def test_an_undecided_finding_is_still_written_as_new(self):
        book = make_book()

        state, _ = a_log(book, an_empty_store()).record(a_finding())

        self.assertEqual(state, findings.STATE_NEW)
        self.assertEqual(len(book.findings()), 1)

    def test_a_confirmed_finding_is_still_written(self):
        """
        "A human looked at it" is not a reason to stop reporting it.
        It is the opposite: it means the finding is real and should
        carry on being raised until it is fixed.
        """
        book = make_book()
        store = a_store_with(findings.fingerprint(a_finding()),
                             decisions.CONFIRMED, "a human looked at it")

        state, _ = a_log(book, store).record(a_finding())

        self.assertEqual(state, findings.STATE_NEW)
        self.assertEqual(len(book.findings()), 1)

    def test_a_fixed_finding_is_still_written(self):
        """
        "It is fixed" is a claim about the site, not about whether the
        finding matters. If it comes back, the customer needs to hear
        it come back.
        """
        book = make_book()
        store = a_store_with(findings.fingerprint(a_finding()),
                             decisions.FIXED, "the vendor shipped a patch")

        state, _ = a_log(book, store).record(a_finding())

        self.assertEqual(state, findings.STATE_NEW)
        self.assertEqual(len(book.findings()), 1)

    def test_a_decision_about_another_finding_changes_nothing(self):
        """
        A decision is attached to one code. A decision about a different
        finding must not silence this one.
        """
        book = make_book()
        store = a_store_with("some-other-code", decisions.FALSE_POSITIVE,
                             "something else entirely")

        state, _ = a_log(book, store).record(a_finding())

        self.assertEqual(state, findings.STATE_NEW)
        self.assertEqual(len(book.findings()), 1)


class TestSeeingAgainStillWorks(unittest.TestCase):

    def test_a_written_off_finding_is_not_counted_as_seen_again(self):
        """
        The decision is checked BEFORE the history. A written-off
        finding is not "seen again", it is written off, and saying the
        wrong word would put it back in the report.
        """
        book = make_book()
        finding = a_finding()

        a_log(book, an_empty_store()).record(finding)

        store = a_store_with(findings.fingerprint(finding),
                             decisions.FALSE_POSITIVE, "not a real problem")

        state, _ = a_log(book, store).record(finding)

        self.assertEqual(state, findings.STATE_FALSE_POSITIVE)

    def test_a_seen_again_finding_is_still_an_event_not_a_second_line(self):
        book = make_book()
        finding = a_finding()

        a_log(book, an_empty_store()).record(finding)
        state, _ = a_log(book, an_empty_store()).record(finding)

        self.assertEqual(state, findings.STATE_SEEN_AGAIN)
        self.assertEqual(len(book.findings()), 1)


if __name__ == "__main__":
    unittest.main()
