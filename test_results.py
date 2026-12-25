"""
The tests for human decisions.

Three things matter most here: that a bad decision is refused instead of
silently accepted, that nothing is ever deleted, and that a finding
nobody has looked at is never treated as if somebody had.
"""

import json
import tempfile
import unittest
from pathlib import Path

import decisions


CODE = "abc123def4567890"


def a_store():
    """A decision file in its own temporary directory."""
    return decisions.DecisionStore(str(Path(tempfile.mkdtemp()) / "decisions.jsonl"))


def a_finding(code=CODE, what="a locked door"):
    """
    One finding, stamped with a code, shaped the way the platform
    stamps them for real.
    """
    return {
        "record_type": "finding",
        "fingerprint": code,
        "tool": "well-known-paths",
        "host": "api.example.test",
        "severity": "info",
        "what": what,
        "why_it_matters": "because it is locked",
        "evidence": {"status": 403, "response_bytes": 277},
        "replay": "Open the address and look.",
    }


class TestDeciding(unittest.TestCase):

    def test_a_confirmed_finding_is_accepted(self):
        store = a_store()

        record = store.decide(CODE, decisions.CONFIRMED, "a human looked")

        self.assertEqual(record["decision"], decisions.CONFIRMED)
        self.assertEqual(record["fingerprint"], CODE)
        self.assertEqual(store.state(CODE), decisions.CONFIRMED)

    def test_a_false_positive_is_accepted(self):
        store = a_store()

        store.decide(CODE, decisions.FALSE_POSITIVE, "it was one rate limiter")

        self.assertEqual(store.state(CODE), decisions.FALSE_POSITIVE)

    def test_a_fixed_finding_is_accepted(self):
        store = a_store()

        store.decide(CODE, decisions.FIXED, "the vendor shipped a patch")

        self.assertEqual(store.state(CODE), decisions.FIXED)

    def test_a_decision_we_do_not_understand_is_refused(self):
        store = a_store()

        with self.assertRaises(ValueError):
            store.decide(CODE, "probably fine", "a guess")

    def test_a_decision_with_no_reason_is_refused(self):
        store = a_store()

        with self.assertRaises(ValueError):
            store.decide(CODE, decisions.FALSE_POSITIVE, "   ")

    def test_a_decision_with_no_finding_is_refused(self):
        store = a_store()

        with self.assertRaises(ValueError):
            store.decide("", decisions.CONFIRMED, "a human looked")

    def test_a_refused_decision_is_never_written_down(self):
        store = a_store()

        try:
            store.decide(CODE, "maybe", "a guess")
        except ValueError:
            pass

        self.assertEqual(store.read(), [])


class TestReadingBack(unittest.TestCase):

    def test_a_file_that_does_not_exist_reads_as_nothing(self):
        self.assertEqual(a_store().read(), [])

    def test_an_undecided_finding_is_open_and_not_a_decision(self):
        store = a_store()

        self.assertEqual(store.state(CODE), decisions.OPEN)
        self.assertEqual(store.reason_for(CODE), "")

    def test_the_newest_decision_is_the_one_that_counts(self):
        store = a_store()

        store.decide(CODE, decisions.FALSE_POSITIVE, "we thought it was noise")
        store.decide(CODE, decisions.CONFIRMED, "we were wrong, it is real")

        self.assertEqual(store.state(CODE), decisions.CONFIRMED)
        self.assertEqual(store.reason_for(CODE), "we were wrong, it is real")

    def test_a_damaged_line_does_not_cost_a_later_decision(self):
        store = a_store()

        store.path.write_text("{ this is not json\n")
        store.decide(CODE, decisions.CONFIRMED, "a human looked")

        self.assertEqual(len(store.read()), 1)
        self.assertEqual(store.state(CODE), decisions.CONFIRMED)

    def test_a_line_with_no_finding_is_skipped(self):
        store = a_store()

        store.path.write_text(json.dumps({"decision": decisions.CONFIRMED}) + "\n")

        self.assertEqual(store.read(), [])


class TestSeparating(unittest.TestCase):

    def test_a_written_false_positive_goes_into_the_box(self):
        store = a_store()
        store.decide(CODE, decisions.FALSE_POSITIVE, "one rate limiter, not 41 doors")

        kept, set_aside = decisions.separate([a_finding()], store)

        self.assertEqual(kept, [])
        self.assertEqual(len(set_aside), 1)
        self.assertEqual(set_aside[0]["decision"], decisions.FALSE_POSITIVE)

    def test_the_box_carries_the_reason_that_put_it_there(self):
        store = a_store()
        store.decide(CODE, decisions.FALSE_POSITIVE, "one rate limiter",
                     decided_by="the customer")

        _, set_aside = decisions.separate([a_finding()], store)

        self.assertEqual(set_aside[0]["decision_reason"], "one rate limiter")

    def test_a_confirmed_finding_is_still_shown(self):
        store = a_store()
        store.decide(CODE, decisions.CONFIRMED, "a human looked")

        kept, set_aside = decisions.separate([a_finding()], store)

        self.assertEqual(len(kept), 1)
        self.assertEqual(set_aside, [])

    def test_an_undecided_finding_is_still_shown(self):
        kept, set_aside = decisions.separate([a_finding()], a_store())

        self.assertEqual(len(kept), 1)
        self.assertEqual(set_aside, [])

    def test_a_finding_with_no_code_is_never_put_in_the_box(self):
        """
        A finding that was never stamped cannot be matched to a
        decision, so it is shown rather than silently swallowed.
        """
        record = a_finding()
        del record["fingerprint"]

        kept, set_aside = decisions.separate([record], a_store())

        self.assertEqual(len(kept), 1)
        self.assertEqual(set_aside, [])

    def test_separating_an_empty_list_gives_nothing(self):
        kept, set_aside = decisions.separate([], a_store())

        self.assertEqual(kept, [])
        self.assertEqual(set_aside, [])


class TestTheWordsItPrints(unittest.TestCase):

    def test_an_empty_store_says_none_yet(self):
        text = decisions.describe(a_store())

        self.assertIn("none yet", text)

    def test_a_decision_prints_its_reason_and_who_made_it(self):
        store = a_store()
        store.decide(CODE, decisions.FALSE_POSITIVE, "one rate limiter",
                     decided_by="the customer")

        text = decisions.describe(store)

        self.assertIn("false positive", text)
        self.assertIn("one rate limiter", text)
        self.assertIn("the customer", text)

    def test_counts_add_up_per_finding_not_per_decision(self):
        store = a_store()

        store.decide(CODE, decisions.FALSE_POSITIVE, "one rate limiter")
        store.decide("other1234567890", decisions.CONFIRMED, "a human looked")
        store.decide(CODE, decisions.FIXED, "now it is patched")

        counts = store.counts()

        self.assertEqual(counts, {decisions.FIXED: 1, decisions.CONFIRMED: 1})

    def test_a_summary_of_nothing_says_so(self):
        self.assertEqual(a_store().summary(), "no decisions recorded yet")


class TestNothingIsLost(unittest.TestCase):

    def test_deciding_twice_keeps_both_records(self):
        store = a_store()

        store.decide(CODE, decisions.FALSE_POSITIVE, "we thought it was noise")
        store.decide(CODE, decisions.CONFIRMED, "we were wrong")

        self.assertEqual(len(store.read()), 2)

    def test_an_earlier_decision_is_never_overwritten(self):
        store = a_store()

        store.decide(CODE, decisions.FALSE_POSITIVE, "we thought it was noise")
        first = store.read()[0]

        store.decide(CODE, decisions.CONFIRMED, "we were wrong")

        self.assertEqual(store.read()[0], first)


if __name__ == "__main__":
    unittest.main()
