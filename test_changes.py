"""
Tests for changes.py.

These tests are about honesty, not about arithmetic. Every one of them
checks that the platform refuses to say something the evidence does
not support.
"""

import unittest

import changes


# ---------------------------------------------------------------- helpers

def known(code, host, what=None, status=403, size=None):
    """
    A finding we recorded on an earlier run.

    Each one gets its own byte count unless told otherwise, because
    findings that all saw the same answer are a different case.
    """
    if what is None:
        what = "the address /%s on %s" % (code, host)

    if size is None:
        size = 100 + len(code)

    return {"record_type": "finding", "fingerprint": code,
            "host": host, "what": what, "tool": "well-known-paths",
            "evidence": {"status": status, "response_bytes": size}}


def proved(code, host, status=200, size=100, what=None,
           tool="well-known-paths"):
    """A finding this run produced, with evidence attached."""
    if what is None:
        what = "something we proved about %s" % host

    return {"record_type": "finding", "fingerprint": code,
            "host": host, "what": what, "tool": tool,
            "evidence": {"status": status, "response_bytes": size}}


def many(prefix, host, count, **kwargs):
    """A list of made-up findings for one address."""
    return [known("%s%d" % (prefix, number), host, **kwargs)
            for number in range(count)]


def identical(host, count, tool="well-known-paths", status=403, size=277):
    """A pile of answers that are all byte for byte the same."""
    return [proved("c%d" % number, host, status=status, size=size,
                   what="the address /thing%d on %s" % (number, host),
                   tool=tool)
            for number in range(count)]


def announced_event(host):
    """The event we write the first time we tell someone about a host."""
    return {"record_type": "event", "event": "target_changed_under_us",
            "host": host}


# ------------------------------------------------------------------ tests

class TestSplit(unittest.TestCase):

    def test_a_finding_that_did_not_come_back_is_gone(self):
        result = changes.split([known("aaa", "a.test")], [], ["a.test"])

        self.assertEqual(len(result["gone"]), 1)
        self.assertEqual(len(result["not_retested"]), 0)

    def test_a_finding_on_an_address_we_did_not_test_is_not_claimed(self):
        result = changes.split([known("aaa", "a.test")], [], ["b.test"])

        self.assertEqual(len(result["gone"]), 0)
        self.assertEqual(len(result["not_retested"]), 1)

    def test_a_finding_that_came_back_is_in_neither_list(self):
        result = changes.split([known("aaa", "a.test")],
                               [proved("aaa", "a.test")],
                               ["a.test"])

        self.assertEqual(result["gone"], [])
        self.assertEqual(result["not_retested"], [])

    def test_nothing_known_gives_nothing(self):
        result = changes.split([], [], ["a.test"])

        self.assertEqual(result["gone"], [])
        self.assertEqual(result["not_retested"], [])

    def test_nothing_tested_puts_everything_in_not_retested(self):
        result = changes.split(many("aaa", "a.test", 3), [], [])

        self.assertEqual(len(result["gone"]), 0)
        self.assertEqual(len(result["not_retested"]), 3)


class TestCollapse(unittest.TestCase):

    def test_every_identical_answer_becomes_one_blind_spot(self):
        kept, blind_spots = changes.collapse(identical("a.test", 41))

        self.assertEqual(kept, [])
        self.assertEqual(len(blind_spots), 1)
        self.assertEqual(blind_spots[0]["answers_that_were_identical"], 41)

    def test_mixed_answers_are_left_alone(self):
        produced = identical("a.test", 10) + [
            proved("extra", "a.test", status=404, size=90)]

        kept, blind_spots = changes.collapse(produced)

        self.assertEqual(blind_spots, [])
        self.assertEqual(len(kept), 11)

    def test_too_few_identical_answers_are_left_alone(self):
        kept, blind_spots = changes.collapse(identical("a.test", 9))

        self.assertEqual(blind_spots, [])
        self.assertEqual(len(kept), 9)

    def test_a_different_tool_is_not_touched(self):
        produced = (identical("a.test", 10, tool="well-known-paths")
                    + identical("a.test", 3, tool="response-hygiene"))

        kept, blind_spots = changes.collapse(produced)

        self.assertEqual(len(blind_spots), 1)
        self.assertEqual(blind_spots[0]["tool"], "well-known-paths")
        self.assertEqual(len(kept), 3)

    def test_the_blind_spot_carries_evidence_and_a_replay(self):
        _, blind_spots = changes.collapse(identical("a.test", 12))

        spot = blind_spots[0]

        self.assertEqual(spot["record_type"], "finding")
        self.assertEqual(spot["host"], "a.test")
        self.assertEqual(spot["severity"], "info")
        self.assertEqual(spot["evidence"]["status"], 403)
        self.assertEqual(spot["evidence"]["response_bytes"], 277)
        self.assertIn("gave the same answer to 12 questions", spot["what"])
        self.assertTrue(spot["replay"])
        self.assertIn("a.test", spot["replay"])

    def test_nothing_to_collapse_returns_nothing(self):
        kept, blind_spots = changes.collapse([])

        self.assertEqual(kept, [])
        self.assertEqual(blind_spots, [])

    def test_two_hosts_are_judged_separately(self):
        produced = (identical("a.test", 12)
                    + identical("b.test", 4, status=404, size=90))

        kept, blind_spots = changes.collapse(produced)

        self.assertEqual(len(blind_spots), 1)
        self.assertEqual(blind_spots[0]["host"], "a.test")
        self.assertEqual(len(kept), 4)


class TestSuspectPiles(unittest.TestCase):

    def test_a_pile_of_identical_old_findings_is_a_suspect_pile(self):
        rows = changes.suspect_piles(identical("a.test", 41))

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["host"], "a.test")
        self.assertEqual(rows[0]["count"], 41)
        self.assertEqual(rows[0]["status"], 403)
        self.assertEqual(rows[0]["bytes"], 277)

    def test_findings_that_each_saw_a_different_answer_are_not_a_pile(self):
        rows = changes.suspect_piles(many("aaa", "a.test", 12))

        self.assertEqual(rows, [])

    def test_a_host_that_answered_several_ways_is_not_a_pile(self):
        records = (identical("a.test", 12)
                   + [proved("extra", "a.test", status=200, size=51)])

        self.assertEqual(changes.suspect_piles(records), [])

    def test_the_biggest_pile_is_listed_first(self):
        records = (identical("small.test", 11)
                   + identical("large.test", 30))

        rows = changes.suspect_piles(records)

        self.assertEqual([row["host"] for row in rows],
                         ["large.test", "small.test"])


class TestUnstable(unittest.TestCase):

    def test_one_address_losing_most_of_its_history_is_unstable(self):
        known_before = many("aaa", "a.test", 10)
        missing = many("aaa", "a.test", 8)

        rows = changes.unstable_hosts(known_before, missing)

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["host"], "a.test")
        self.assertEqual(rows[0]["gone"], 8)
        self.assertEqual(rows[0]["known"], 10)

    def test_one_address_losing_a_few_is_not_unstable(self):
        known_before = many("aaa", "a.test", 10)
        missing = many("aaa", "a.test", 2)

        rows = changes.unstable_hosts(known_before, missing)

        self.assertEqual(rows, [])

    def test_losing_a_small_number_is_not_unstable_even_if_most_of_them(self):
        known_before = many("aaa", "a.test", 4)
        missing = many("aaa", "a.test", 3)

        rows = changes.unstable_hosts(known_before, missing)

        self.assertEqual(rows, [])

    def test_the_worst_address_is_listed_first(self):
        known_before = many("aaa", "one.test", 6) + many("bbb", "two.test", 6)
        missing = (many("aaa", "one.test", 5)
                   + many("bbb", "two.test", 6))

        rows = changes.unstable_hosts(known_before, missing)

        self.assertEqual([row["host"] for row in rows],
                         ["two.test", "one.test"])

    def test_nothing_known_gives_no_unstable_addresses(self):
        self.assertEqual(changes.unstable_hosts([], []), [])


class TestUniform(unittest.TestCase):

    def test_an_address_that_answered_everything_the_same_is_flagged(self):
        rows = changes.uniform_hosts(identical("a.test", 5))

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["host"], "a.test")
        self.assertEqual(rows[0]["count"], 5)
        self.assertEqual(rows[0]["status"], 403)
        self.assertEqual(rows[0]["bytes"], 277)

    def test_different_answers_are_not_flagged(self):
        produced = identical("a.test", 4) + [
            proved("extra", "a.test", status=200, size=51)]

        self.assertEqual(changes.uniform_hosts(produced), [])

    def test_too_few_answers_to_judge_is_not_flagged(self):
        self.assertEqual(changes.uniform_hosts(identical("a.test", 4)), [])

    def test_one_address_flagged_and_one_not(self):
        produced = (identical("a.test", 5)
                    + [proved("b%d" % number, "b.test", status=200 + number,
                              size=100 + number)
                       for number in range(5)])

        rows = changes.uniform_hosts(produced)

        self.assertEqual([row["host"] for row in rows], ["a.test"])

    def test_the_most_answered_address_is_listed_first(self):
        rows = changes.uniform_hosts(
            identical("a.test", 5) + identical("b.test", 6))

        self.assertEqual([row["host"] for row in rows],
                         ["b.test", "a.test"])


class TestAlreadyReported(unittest.TestCase):

    def test_a_code_we_have_already_reported_is_not_reported_again(self):
        events = [
            {"record_type": "event", "event": "finding_gone",
             "fingerprint": "aaa"},
            {"record_type": "event", "event": "hunt_started"},
        ]

        self.assertEqual(changes.already_reported_gone(events), {"aaa"})

    def test_events_that_are_not_about_gone_findings_are_ignored(self):
        events = [
            {"record_type": "event", "event": "finding_seen_again",
             "fingerprint": "aaa"},
            {"record_type": "event", "event": "tool_error"},
            "not even a dictionary",
            {"record_type": "event", "event": "finding_gone"},
        ]

        self.assertEqual(changes.already_reported_gone(events), set())

    def test_no_events_means_nothing_has_been_reported(self):
        self.assertEqual(changes.already_reported_gone([]), set())


class TestAnnounced(unittest.TestCase):

    def test_an_address_we_have_already_announced_is_recognised(self):
        events = [announced_event("a.test"),
                  {"record_type": "event", "event": "hunt_started"}]

        self.assertEqual(changes.already_announced(events), {"a.test"})

    def test_no_events_means_nothing_has_been_announced(self):
        self.assertEqual(changes.already_announced([]), set())


class TestExplain(unittest.TestCase):

    def test_it_says_plainly_that_we_did_not_look(self):
        change = changes.analyse(many("aaa", "a.test", 3), [], [])

        words = changes.explain(change)

        self.assertIn("WE DID NOT GO BACK AND LOOK AT THESE", words)
        self.assertIn("a.test", words)

    def test_it_refuses_to_list_a_wall_of_gone_items(self):
        known_before = many("aaa", "a.test", 10)
        change = changes.analyse(known_before, [], ["a.test"])

        words = changes.explain(change)

        self.assertIn("THE TARGET CHANGED UNDER US", words)
        self.assertNotIn("the address /aaa0 on a.test", words)
        self.assertNotIn("THESE WERE FOUND BEFORE", words)

    def test_it_says_it_cannot_see_behind_a_uniform_address(self):
        change = changes.analyse([], identical("a.test", 5), ["a.test"])

        words = changes.explain(change)

        self.assertIn("WE CANNOT SEE BEHIND THESE ADDRESSES", words)
        self.assertIn("all HTTP 403, all 277 bytes", words)

    def test_it_still_lists_a_short_gone_list(self):
        known_before = many("aaa", "a.test", 3)
        change = changes.analyse(known_before, [], ["a.test"])

        words = changes.explain(change)

        self.assertIn("THESE WERE FOUND BEFORE", words)
        self.assertIn("the address /aaa0 on a.test", words)

    def test_it_explains_a_pile_instead_of_just_blaming_the_site(self):
        known_before = identical("a.test", 41)
        change = changes.analyse(known_before, [], ["a.test"])

        words = changes.explain(change)

        self.assertIn("We think these were never real", words)
        self.assertIn("HTTP 403 and 277 bytes", words)
        self.assertIn("rate limiter or a firewall", words)

    def test_it_says_it_does_not_know_when_there_is_no_pile(self):
        known_before = many("aaa", "a.test", 10)
        change = changes.analyse(known_before, [], ["a.test"])

        words = changes.explain(change)

        self.assertIn("We do not know why", words)

    def test_it_stops_repeating_itself_for_an_address_it_already_told_us(self):
        known_before = many("aaa", "a.test", 10)
        change = changes.analyse(known_before, [], ["a.test"],
                                 [announced_event("a.test")])

        words = changes.explain(change)

        self.assertIn("WHAT ACTUALLY HAPPENED TO THESE", words)
        self.assertNotIn("THE TARGET CHANGED UNDER US", words)

    def test_an_empty_change_says_nothing_at_all(self):
        self.assertEqual(changes.explain(
            changes.analyse([], [], [])), "")

