"""
The tests for the customer report.

They check three things above all: that a finding cannot change the
page it is printed on, that the count is honest rather than flattering,
and that the platform never claims something it did not go and look at.
"""

import tempfile
import unittest
from pathlib import Path

import changes
import findings
import notebook
import report


DOMAIN = "example.test"


def one_finding(host, what, severity="high", tool="well-known-paths",
                status=200, size=100, replay="Open the address and look",
                code=None):
    """
    One proved finding.

    The size is given by the caller on purpose, so a test that means to
    build separate facts can never accidentally build a pile.
    """
    record = {
        "tool": tool,
        "host": host,
        "url": "https://" + host + "/",
        "severity": severity,
        "what": what,
        "why_it_matters": "because " + what,
        "evidence": {
            "status": status,
            "response_sha256": "",
            "response_bytes": size,
            "response_headers": {},
            "preview": "",
            "redirected_to": "",
        },
        "replay": replay,
        "needs_human_review": True,
    }

    if code:
        record["fingerprint"] = code

    return record


def identical(host, count, tool="well-known-paths", status=403, size=277):
    """
    Findings that are one single answer written down many times.

    Every one gets its own stamped code on purpose, and this is the part
    that cost a red cycle to find out: findings.normalise() turns every
    digit into <n>, so "path number 1" and "path number 2" make the
    SAME fingerprint. Without a stamped code the platform would be right
    to see one finding instead of ten, and the test would measure
    nothing at all.
    """
    return [
        one_finding(host, "path number %d" % number, severity="info",
                    tool=tool, status=status, size=size,
                    code="pile-%d" % number)
        for number in range(count)
    ]


def make_book(findings_list=(), events_list=()):
    """A real Notebook in a temporary directory."""
    directory = tempfile.mkdtemp()
    book = notebook.Notebook(str(Path(directory) / "notebook.jsonl"))

    for record in findings_list:
        book.add_finding(record)

    for event in events_list:
        kind = event.get("event")
        book.add_event(kind, **{key: value
                                for key, value in event.items()
                                if key != "event"})

    return book


def result_for(findings_list=(), tested=(), domain=DOMAIN, tally=None):
    """The shape hunt.py hands to the report."""
    return {
        "domain": domain,
        "stopped": False,
        "finds": [],
        "tally": dict(tally or {}),
        "ranked": [],
        "tested": list(tested),
        "findings": list(findings_list),
        "states": {},
        "gone": [],
    }


def page_for(record, states=None, tested=None):
    """Render a page holding exactly one finding."""
    book = make_book([record])
    result = result_for([record], tested or [record["host"]])

    if states:
        result["states"] = states

    return report.render(result, book)


class TestEscaping(unittest.TestCase):

    def test_a_finding_cannot_inject_a_tag(self):
        record = one_finding("a.test", "<script>alert(1)</script>")
        text = page_for(record)

        self.assertNotIn("<script>", text)
        self.assertIn("&lt;script&gt;", text)

    def test_an_ampersand_is_written_as_an_entity(self):
        record = one_finding("a.test", "headers & cookies")

        self.assertIn("headers &amp; cookies", page_for(record))

    def test_a_quote_inside_a_replay_is_written_safely(self):
        record = one_finding("a.test", "a quote",
                             replay='Open "this" address')

        self.assertIn("&quot;this&quot;", page_for(record))


class TestTheHonestCount(unittest.TestCase):

    def test_a_pile_is_counted_once_not_ten_times(self):
        pile = identical("api.example.test", 10)
        real = one_finding("docs.example.test", "a real finding")
        known = pile + [real]

        counts = report.honest_counts(make_book(known),
                                      changes.analyse(known, [], [], []))

        self.assertEqual(counts["total"], 11)
        self.assertEqual(counts["set_aside"], 10)
        self.assertEqual(counts["real"], 1)

    def test_the_headline_is_the_real_count_not_the_total(self):
        pile = identical("api.example.test", 10)
        real = one_finding("docs.example.test", "a real finding")
        known = pile + [real]

        book = make_book(known)
        result = result_for([real], ["docs.example.test"])
        text = report.render(result, book)

        self.assertIn('<span class="big">1</span>', text)
        self.assertIn('<span class="big">10</span>', text)

    def test_the_severity_breakdown_only_counts_real_findings(self):
        pile = identical("api.example.test", 10)
        real = one_finding("docs.example.test", "a real finding",
                           severity="high")
        known = pile + [real]

        counts = report.honest_counts(make_book(known),
                                      changes.analyse(known, [], [], []))

        self.assertEqual(counts["by_severity"], {"high": 1})

    def test_an_empty_notebook_says_zero_rather_than_nothing(self):
        book = make_book([])
        text = report.render(report.notebook_result(book, DOMAIN), book)

        self.assertIn('<span class="big">0</span>', text)

    def test_a_record_with_no_fingerprint_still_has_one_code(self):
        record = one_finding("a.test", "something")

        self.assertEqual(report.code_of(record),
                         findings.fingerprint(record))


class TestItIsOneFile(unittest.TestCase):

    def test_the_page_needs_no_other_files(self):
        text = page_for(one_finding("a.test", "something"))

        self.assertNotIn("<link", text)
        self.assertNotIn("src=", text)
        self.assertNotIn("@import", text)

    def test_the_page_is_one_complete_document(self):
        text = page_for(one_finding("a.test", "something"))

        self.assertTrue(text.startswith("<!doctype html>"))
        self.assertTrue(text.endswith("</body></html>"))

    def test_every_finding_carries_a_replay_instruction(self):
        record = one_finding("a.test", "something",
                             replay="Do this exact thing")
        text = page_for(record)

        self.assertIn("How to check this yourself", text)
        self.assertIn("Do this exact thing", text)


class TestTheFindingsAreThere(unittest.TestCase):

    def test_a_finding_shows_its_severity(self):
        text = page_for(one_finding("a.test", "something",
                                    severity="critical"))

        self.assertIn('<span class="sev">critical</span>', text)

    def test_a_finding_shows_the_address_it_was_on(self):
        text = page_for(one_finding("api.example.test", "something"))

        self.assertIn("api.example.test", text)

    def test_a_finding_shows_why_it_matters(self):
        text = page_for(one_finding("a.test", "a locked door"))

        self.assertIn("because a locked door", text)

    def test_a_finding_seen_before_is_marked_as_seen_before(self):
        record = one_finding("a.test", "something", code="abc123")
        text = page_for(record, states={"abc123": findings.STATE_SEEN_AGAIN})

        self.assertIn("also seen on an earlier run", text)


class TestTheHonestSentences(unittest.TestCase):

    def test_gone_is_said_as_did_not_come_back(self):
        old = one_finding("a.test", "old thing", code="code-one")
        book = make_book([old])

        text = report.render(result_for([], ["a.test"]), book)

        self.assertIn("DID NOT COME BACK", text)
        self.assertIn("old thing on a.test", text)

    def test_findings_we_never_rechecked_are_named(self):
        old = one_finding("a.test", "old thing", code="code-one")
        book = make_book([old])

        text = report.render(result_for([], []), book)

        self.assertIn("WE DID NOT GO BACK AND LOOK AT THESE", text)

    def test_a_pile_is_explained_as_one_answer_and_leaves_no_real_findings(self):
        """
        A notebook holding nothing but one answer written down ten times
        must report ZERO real findings, and say why.
        """
        pile = identical("api.example.test", 10)
        book = make_book(pile)

        text = report.render(report.notebook_result(book, DOMAIN), book)

        self.assertIn("WE PUT SOME OLD FINDINGS IN ONE BOX", text)
        self.assertIn('<span class="big">0</span>', text)
        self.assertNotIn("path number", text)

    def test_a_uniform_host_is_said_as_cannot_see_behind_it(self):
        produced = identical("api.example.test", 6)
        book = make_book([])

        text = report.render(result_for(produced, ["api.example.test"]),
                             book)

        self.assertIn("WE CANNOT SEE BEHIND THESE ADDRESSES", text)

    def test_a_notebook_only_page_says_so(self):
        book = make_book([])

        text = report.render(report.notebook_result(book, DOMAIN), book)

        self.assertIn("the saved notebook, with no new scan", text)


class TestWritingTheFile(unittest.TestCase):

    def test_write_creates_a_file_that_reads_back(self):
        directory = tempfile.mkdtemp()
        path = str(Path(directory) / "report.html")

        report.write(path, "<p>hello</p>")

        self.assertEqual(Path(path).read_text(encoding="utf-8"),
                         "<p>hello</p>")

    def test_a_notebook_only_result_marks_itself(self):
        result = report.notebook_result(make_book([]), DOMAIN)

        self.assertTrue(result["from_notebook_only"])
        self.assertEqual(result["domain"], DOMAIN)


if __name__ == "__main__":
    unittest.main()
