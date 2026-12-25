"""
The tests for the certificate log tool.

The thing these tests exist to protect is the one rule: a name in a
certificate log is a LEAD, not a find. Every test that could pass by
over-claiming has been written so that over-claiming fails it.

No network. A fake Gate answers with exactly the text a real certificate
log sends back, including the awkward cases.
"""

import json
import unittest

import certlog


DOMAIN = "example.test"


class FakeGate:
    """
    The smallest Gate that can answer one question.

    It records what it was asked, so a test can prove the tool went
    through the Gate rather than opening its own connection.
    """

    def __init__(self, body="", status=200, allowed=True,
                 reason="", error=""):
        self.body = body
        self.status = status
        self.allowed = allowed
        self.reason = reason
        self.error = error
        self.asked = []

    def is_killed(self):
        return False

    def fetch(self, url, **kwargs):
        self.asked.append(url)

        return {
            "timestamp": "2026-01-01T00:00:00+00:00",
            "method": "GET",
            "requested_url": url,
            "final_url": url,
            "hops": [{"url": url, "allowed": self.allowed,
                      "reason": self.reason, "status": self.status}],
            "allowed": self.allowed,
            "reason": self.reason,
            "status": self.status,
            "response_bytes": len(self.body),
            "response_sha256": "",
            "response_headers": {},
            "response_preview": self.body,
            "error": self.error,
        }


def a_log(*names):
    """
    The shape a real certificate log answers with.

    Real entries often name several hosts in one certificate, separated
    by newlines, so this does that on purpose rather than one name per
    entry.
    """
    return json.dumps([{"name_value": name} for name in names])


def a_multi_log(entries):
    """Certificates where one entry names several hosts at once."""
    return json.dumps([{"name_value": "\n".join(entry)}
                       for entry in entries])


def a_lookup(body="", **kwargs):
    """Run the tool against a fake log and hand back both sides."""
    traffic = FakeGate(body, **kwargs)
    return certlog.lookup(traffic, DOMAIN), traffic


class TestTheRequest(unittest.TestCase):

    def test_it_asks_the_certificate_log_and_nothing_else(self):
        _, traffic = a_lookup(a_log("api.example.test"))

        self.assertEqual(len(traffic.asked), 1)
        self.assertIn("crt.sh", traffic.asked[0])

    def test_the_replay_is_a_link_a_human_can_open(self):
        result, _ = a_lookup(a_log("api.example.test"))

        self.assertIn("crt.sh", result["replay"])
        self.assertEqual(result["replay"].count("https://"), 1)

    def test_it_goes_to_an_intel_host_not_the_customer(self):
        result, _ = a_lookup(a_log("api.example.test"))

        self.assertEqual(result["host"], certlog.INTEL_HOST)
        self.assertNotIn(DOMAIN, result["host"])


class TestReadingAnAnswer(unittest.TestCase):

    def test_it_reads_the_names_out(self):
        result, _ = a_lookup(a_log("api.example.test", "www.example.test"))

        self.assertEqual(result["outcome"], certlog.OUTCOME_ANSWERED)
        self.assertEqual(result["names"],
                         ["api.example.test", "www.example.test"])

    def test_it_reads_several_hosts_out_of_one_certificate(self):
        result, _ = a_lookup(a_multi_log([["a.example.test",
                                           "b.example.test"]]))

        self.assertEqual(result["names"],
                         ["a.example.test", "b.example.test"])

    def test_it_strips_the_wildcard(self):
        result, _ = a_lookup(a_log("*.example.test"))

        self.assertEqual(result["names"], ["example.test"])

    def test_it_strips_a_leading_dot(self):
        result, _ = a_lookup(a_log(".example.test"))

        self.assertEqual(result["names"], ["example.test"])

    def test_it_lower_cases_what_it_reads(self):
        result, _ = a_lookup(a_log("API.Example.TEST"))

        self.assertEqual(result["names"], ["api.example.test"])

    def test_the_same_name_twice_is_one_name(self):
        result, _ = a_lookup(a_log("api.example.test",
                                   "api.example.test"))

        self.assertEqual(result["names"], ["api.example.test"])
        self.assertEqual(result["count"], 1)

    def test_the_names_come_back_in_order(self):
        result, _ = a_lookup(a_log("z.example.test", "a.example.test",
                                   "m.example.test"))

        self.assertEqual(result["names"],
                         ["a.example.test", "m.example.test",
                          "z.example.test"])


class TestWhatIsNotAName(unittest.TestCase):

    def test_an_empty_log_is_an_empty_answer(self):
        result, _ = a_lookup(json.dumps([]))

        self.assertEqual(result["outcome"], certlog.OUTCOME_EMPTY)
        self.assertEqual(result["count"], 0)

    def test_a_completely_empty_body_is_a_problem(self):
        result, _ = a_lookup("")

        self.assertEqual(result["outcome"], certlog.OUTCOME_UNCLEAR)
        self.assertTrue(result["problem"])

    def test_an_error_page_is_not_read_as_an_empty_result(self):
        """
        The difference matters. "No names" and "we could not read the
        answer" are two different sentences, and the second one must not
        be reported as the first.
        """
        result, _ = a_lookup("<html>too many requests</html>")

        self.assertEqual(result["outcome"], certlog.OUTCOME_UNCLEAR)
        self.assertEqual(result["count"], 0)
        self.assertTrue(result["problem"])

    def test_a_non_list_answer_is_a_problem(self):
        result, _ = a_lookup(json.dumps({"error": "nope"}))

        self.assertEqual(result["outcome"], certlog.OUTCOME_UNCLEAR)

    def test_a_status_that_is_not_200_is_a_problem(self):
        result, _ = a_lookup(a_log("api.example.test"), status=503)

        self.assertEqual(result["outcome"], certlog.OUTCOME_UNCLEAR)
        self.assertIn("503", result["problem"])

    def test_no_status_at_all_is_a_problem(self):
        result, _ = a_lookup(a_log("api.example.test"), status=None)

        self.assertEqual(result["outcome"], certlog.OUTCOME_UNCLEAR)


class TestTheGateIsStillTheGate(unittest.TestCase):

    def test_a_refused_request_is_reported_as_refused(self):
        result, _ = a_lookup(a_log("api.example.test"),
                             allowed=False,
                             reason="'crt.sh' is not on the approved list")

        self.assertEqual(result["outcome"], certlog.OUTCOME_BLOCKED)
        self.assertIn("approved list", result["problem"])

    def test_a_refused_request_reads_no_names(self):
        result, _ = a_lookup(a_log("api.example.test"),
                             allowed=False,
                             reason="no")

        self.assertEqual(result["names"], [])

    def test_a_connection_failure_is_an_error_not_an_empty_result(self):
        result, _ = a_lookup("", error="TimeoutError: timed out")

        self.assertEqual(result["outcome"], certlog.OUTCOME_ERROR)
        self.assertIn("timed out", result["problem"])


class TestInsideAndOutside(unittest.TestCase):
    """
    A shared certificate can name hosts that were never the customer's.
    Telling the two apart is the difference between something a customer
    can act on and a wall of names.
    """

    def test_the_customers_own_names_are_separated(self):
        result, _ = a_lookup(a_log("api.example.test",
                                   "someone-elses-site.test"))

        self.assertEqual(result["inside"], ["api.example.test"])
        self.assertEqual(result["outside"], ["someone-elses-site.test"])

    def test_the_customer_domain_itself_counts_as_inside(self):
        result, _ = a_lookup(a_log("example.test"))

        self.assertEqual(result["inside"], ["example.test"])

    def test_a_lookalike_domain_counts_as_outside(self):
        result, _ = a_lookup(a_log("example.test.evil.test"))

        self.assertEqual(result["outside"], ["example.test.evil.test"])
        self.assertEqual(result["inside"], [])

    def test_an_empty_answer_has_nothing_on_either_side(self):
        result, _ = a_lookup(json.dumps([]))

        self.assertEqual(result["inside"], [])
        self.assertEqual(result["outside"], [])


class TestNothingIsOverClaimed(unittest.TestCase):

    def test_a_long_log_is_capped_but_the_count_is_the_real_one(self):
        many = ["host%03d.example.test" % number for number in range(260)]

        result, _ = a_lookup(a_log(*many))

        self.assertEqual(result["count"], 260)
        self.assertEqual(len(result["names"]), certlog.MAX_NAMES)
        self.assertTrue(result["truncated"])

    def test_a_short_log_is_not_called_truncated(self):
        result, _ = a_lookup(a_log("api.example.test"))

        self.assertFalse(result["truncated"])

    def test_the_words_never_say_it_is_a_find(self):
        """
        The whole rule, checked against the words themselves. If this
        ever starts calling a log entry a finding, this fails.
        """
        result, _ = a_lookup(a_log("api.example.test"))
        text = certlog.describe(result)

        self.assertIn("LEAD, not a find", text)

    def test_an_empty_log_does_not_claim_there_are_no_hosts(self):
        result, _ = a_lookup(json.dumps([]))
        text = certlog.describe(result)

        self.assertIn("This does NOT mean there are no other hosts", text)

    def test_a_blocked_log_does_not_claim_anything_about_the_domain(self):
        result, _ = a_lookup(a_log("api.example.test"),
                             allowed=False, reason="no")
        text = certlog.describe(result)

        self.assertIn(certlog.OUTCOME_BLOCKED, text)
        self.assertNotIn("api.example.test", text)


if __name__ == "__main__":
    unittest.main()
