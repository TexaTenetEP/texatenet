"""
The tests for the customer report.

They check four things above all: that a finding cannot change the page
it is printed on, that the count is honest rather than flattering, that
the platform never claims something it did not go and look at, and that
a human decision changes the count instead of being ignored.

The last class holds the contract between hunt.py and report.py, which
is one small JSON file. If that file ever changes shape, these fail.
"""

import tempfile
import unittest
from pathlib import Path

import changes
import decisions
import findings
import hunt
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


def a_live_result():
    """The shape hunt.save_result writes, and the report reads."""
    return {
        "domain": DOMAIN,
        "stopped": False,
        "finds": [],
        "tally": {"answered": 2, "not-found": 3},
        "ranked": [],
        "tested": ["api.example.test"],
        "findings": [
            one_finding("api.example.test", "a real finding",
                        code="live-one"),
        ],
        "states": {},
        "gone": [],
    }


def an_empty_store():
    """
    A decision file that holds nothing.

    A fresh store points at decisions.jsonl in the working directory,
    which may or may not exist on whoever runs the tests. This one is
    always empty, so the tests never depend on the machine.
    """
    return decisions.DecisionStore(
        str(Path(tempfile.mkdtemp()) / "decisions.jsonl"))


def a_store_with(code, decision, reason):
    """A decision file holding exactly one decision."""
    store = an_empty_store()
    store.decide(code, decision, reason)
    return store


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


def path_in(name):
    """A path inside its own temporary directory."""
    return str(Path(tempfile.mkdtemp()) / name)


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


class TestHumanDecisions(unittest.TestCase):
    """
    A human decision has to change the number, not just get written
    down somewhere. Otherwise the customer decides something and the
    platform keeps counting it anyway, which is the nagging problem
    decisions.jsonl exists to solve.

    These assertions are written against the exact markup, not against
    a phrase. The decision box repeats the finding's own sentence, so a
    test looking for the sentence alone would pass whether or not the
    finding was really left out of the proved list.
    """

    def test_a_written_off_finding_is_not_counted_as_real(self):
        record = one_finding("a.test", "a locked door", code="code-one")
        book = make_book([record])
        store = a_store_with("code-one", decisions.FALSE_POSITIVE,
                             "one rate limiter, not a door")

        counts = report.honest_counts(book,
                                      changes.analyse([record], [], [], []),
                                      store)

        self.assertEqual(counts["real"], 0)
        self.assertEqual(counts["decided"], 1)

    def test_the_page_prints_the_reason_a_human_gave(self):
        record = one_finding("a.test", "a locked door", code="code-one")
        book = make_book([record])
        store = a_store_with("code-one", decisions.FALSE_POSITIVE,
                             "one rate limiter, not a door")

        text = report.render(report.notebook_result(book, DOMAIN), book,
                             store)

        self.assertIn("What a human has already decided", text)
        self.assertIn("one rate limiter, not a door", text)

    def test_a_written_off_finding_is_not_listed_as_proved(self):
        """
        The proved list is checked by its own markup. A plain
        '<p class="what">a locked door</p>' can only come from the
        proved list, because the decision box prefixes the sentence
        with the decision.
        """
        record = one_finding("a.test", "a locked door", code="code-one")
        book = make_book([record])
        store = a_store_with("code-one", decisions.FALSE_POSITIVE,
                             "one rate limiter, not a door")

        text = report.render(report.notebook_result(book, DOMAIN), book,
                             store)

        self.assertIn('<p class="what">false positive &mdash; a locked door'
                      "</p>", text)
        self.assertNotIn('<p class="what">a locked door</p>', text)

    def test_a_confirmed_finding_is_still_counted_as_real(self):
        record = one_finding("a.test", "a locked door", code="code-one")
        book = make_book([record])
        store = a_store_with("code-one", decisions.CONFIRMED,
                             "a human looked at it")

        counts = report.honest_counts(book,
                                      changes.analyse([record], [], [], []),
                                      store)

        self.assertEqual(counts["real"], 1)
        self.assertEqual(counts["decided"], 0)

    def test_an_undecided_finding_is_still_counted_as_real(self):
        record = one_finding("a.test", "a locked door", code="code-one")
        book = make_book([record])

        counts = report.honest_counts(book,
                                      changes.analyse([record], [], [], []),
                                      a_store_with("other",
                                                   decisions.CONFIRMED,
                                                   "something else"))

        self.assertEqual(counts["real"], 1)
        self.assertEqual(counts["decided"], 0)

    def test_no_decisions_at_all_means_no_decision_box(self):
        """
        An empty store, not a store holding an unrelated decision. The
        earlier version of this test handed itself a confirmed decision
        and then complained that the box appeared.
        """
        record = one_finding("a.test", "a locked door", code="code-one")
        book = make_book([record])

        text = report.render(report.notebook_result(book, DOMAIN), book,
                             an_empty_store())

        self.assertNotIn("What a human has already decided", text)

    def test_a_decision_about_something_else_is_still_printed(self):
        """
        A decision is attached to a finding code, never to a run. A
        decision about a finding this notebook does not hold is still a
        fact, and it is still shown rather than quietly dropped.
        """
        record = one_finding("a.test", "a locked door", code="code-one")
        book = make_book([record])

        text = report.render(report.notebook_result(book, DOMAIN), book,
                             a_store_with("other", decisions.CONFIRMED,
                                          "something else"))

        self.assertIn("What a human has already decided", text)
        self.assertIn("something else", text)

    def test_a_reason_cannot_inject_a_tag_into_the_page(self):
        record = one_finding("a.test", "a locked door", code="code-one")
        book = make_book([record])
        store = a_store_with("code-one", decisions.FALSE_POSITIVE,
                             "<script>alert(1)</script>")

        text = report.render(report.notebook_result(book, DOMAIN), book,
                             store)

        self.assertNotIn("<script>", text)
        self.assertIn("&lt;script&gt;", text)


class TestTheSavedRun(unittest.TestCase):
    """
    The hunt and the report talk to each other through one small file.
    These tests hold that contract, so the two can never quietly drift
    apart and leave the customer reading a page with no scan numbers.
    """

    def test_a_saved_run_reads_back_with_its_numbers(self):
        path = path_in("hunt-result.json")

        hunt.save_result(a_live_result(), path)
        saved = report.load_result(path)

        self.assertEqual(saved["domain"], DOMAIN)
        self.assertEqual(saved["tally"], {"answered": 2, "not-found": 3})
        self.assertEqual(len(saved["findings"]), 1)
        self.assertFalse(saved["from_notebook_only"])

    def test_a_missing_saved_run_returns_nothing(self):
        self.assertIsNone(report.load_result(path_in("nothing.json")))

    def test_a_damaged_saved_run_returns_nothing(self):
        path = path_in("hunt-result.json")

        with open(path, "w") as handle:
            handle.write("{ this is not json")

        self.assertIsNone(report.load_result(path))

    def test_a_page_built_from_a_saved_run_says_it_was_a_live_run(self):
        path = path_in("hunt-result.json")

        hunt.save_result(a_live_result(), path)
        result = report.load_result(path)
        text = report.render(result, make_book(result["findings"]))

        self.assertIn("a live run", text)
        self.assertIn("Names tried", text)

    def test_a_page_built_from_a_saved_run_shows_what_it_proved(self):
        path = path_in("hunt-result.json")

        hunt.save_result(a_live_result(), path)
        result = report.load_result(path)
        text = report.render(result, make_book(result["findings"]))

        self.assertIn("a real finding", text)


class TestWritingTheFile(unittest.TestCase):

    def test_write_creates_a_file_that_reads_back(self):
        path = path_in("report.html")

        report.write(path, "<p>hello</p>")

        self.assertEqual(Path(path).read_text(encoding="utf-8"),
                         "<p>hello</p>")

    def test_a_notebook_only_result_marks_itself(self):
        result = report.notebook_result(make_book([]), DOMAIN)

        self.assertTrue(result["from_notebook_only"])
        self.assertEqual(result["domain"], DOMAIN)


if __name__ == "__main__":
    unittest.main()


