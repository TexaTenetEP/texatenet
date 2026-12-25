"""
The tests for the second approved list.

These check the Gate only, with no network at all, because the whole
job of the Gate is to decide before anything leaves the machine.

The two things that matter most: a customer's own systems and a public
reference service are allowed for DIFFERENT reasons, and a scope file
written before the intel list existed still works exactly as before.
"""

import json
import tempfile
import unittest
from pathlib import Path

import gate


def a_scope(**overrides):
    """
    Write a real scope file into a temporary directory and open a real
    Gate over it.

    The Gate opens the file in its constructor, so there is no way to
    fake it and still be testing anything worth testing.
    """
    scope = {
        "engagement": "texatenet test",
        "approved_hosts": [],
        "approved_domains": ["example.test"],
        "approved_ips": [],
        "max_requests_per_second": 100,
        "evidence_dir": "evidence",
        "max_redirects": 5,
    }
    scope.update(overrides)

    directory = tempfile.mkdtemp()
    path = str(Path(directory) / "scope.json")

    with open(path, "w") as handle:
        json.dump(scope, handle)

    return gate.Gate(path,
                     evidence_dir=str(Path(directory) / "evidence"),
                     kill_file=str(Path(directory) / "KILLED"))


class TestTheIntelList(unittest.TestCase):

    def test_an_approved_intel_host_is_allowed(self):
        traffic = a_scope(approved_intel_hosts=["crt.sh"])

        allowed, reason = traffic.check("https://crt.sh/")

        self.assertTrue(allowed)
        self.assertIn("intel", reason)

    def test_the_reason_says_it_is_a_reference_service(self):
        """
        "We touched the customer" and "we read a public reference
        service" are different facts, and the reason is the only place
        that difference is recorded.
        """
        traffic = a_scope(approved_intel_hosts=["crt.sh"])

        _, reason = traffic.check("https://crt.sh/")

        self.assertIn("public reference service", reason)

    def test_a_subdomain_of_an_intel_domain_is_allowed(self):
        traffic = a_scope(approved_intel_domains=["nvd.nist.gov"])

        allowed, _ = traffic.check("https://www.nvd.nist.gov/")

        self.assertTrue(allowed)

    def test_an_intel_host_is_case_insensitive(self):
        traffic = a_scope(approved_intel_hosts=["CRT.SH"])

        allowed, _ = traffic.check("https://Crt.Sh/")

        self.assertTrue(allowed)

    def test_a_host_on_neither_list_is_still_refused(self):
        traffic = a_scope(approved_intel_hosts=["crt.sh"])

        allowed, reason = traffic.check("https://somewhere.else/")

        self.assertFalse(allowed)
        self.assertIn("not on the approved list", reason)


class TestTheCustomerListIsUntouched(unittest.TestCase):

    def test_an_ordinary_host_is_still_allowed(self):
        traffic = a_scope(approved_domains=["example.test"])

        allowed, reason = traffic.check("https://api.example.test/")

        self.assertTrue(allowed)
        self.assertIn("approved domain", reason)

    def test_an_exact_host_is_still_allowed(self):
        traffic = a_scope(approved_hosts=["only.test"])

        allowed, reason = traffic.check("https://only.test/")

        self.assertTrue(allowed)
        self.assertEqual(reason, "exact host match")

    def test_an_approved_ip_is_still_allowed(self):
        traffic = a_scope(approved_ips=["127.0.0.1"])

        allowed, reason = traffic.check("http://127.0.0.1/")

        self.assertTrue(allowed)
        self.assertEqual(reason, "approved IP")

    def test_the_customer_list_is_checked_first(self):
        """
        A host on BOTH lists is reported as the customer's own, because
        that is the more important fact about it.
        """
        traffic = a_scope(approved_hosts=["shared.test"],
                          approved_intel_hosts=["shared.test"])

        _, reason = traffic.check("https://shared.test/")

        self.assertEqual(reason, "exact host match")


class TestAnOldScopeFileStillWorks(unittest.TestCase):
    """
    The hunt writes scope.json on every run. Until the hunt is taught to
    fill in the intel list, every scope file on earth has no intel keys
    in it at all, and every one of those must keep working.
    """

    def test_a_scope_file_with_no_intel_keys_at_all(self):
        traffic = a_scope()

        allowed, reason = traffic.check("https://crt.sh/")

        self.assertFalse(allowed)
        self.assertIn("not on the approved list", reason)

    def test_both_intel_lists_default_to_empty(self):
        traffic = a_scope()

        self.assertEqual(traffic.approved_intel_hosts, set())
        self.assertEqual(traffic.approved_intel_domains, [])

    def test_an_empty_intel_list_does_not_allow_anything_extra(self):
        traffic = a_scope(approved_intel_hosts=[],
                          approved_intel_domains=[])

        self.assertFalse(traffic.check("https://crt.sh/")[0])
        self.assertTrue(traffic.check("https://api.example.test/")[0])


class TestTheKillSwitchBeatsEverything(unittest.TestCase):

    def test_an_intel_host_is_refused_while_killed(self):
        traffic = a_scope(approved_intel_hosts=["crt.sh"])

        traffic.kill()

        allowed, reason = traffic.check("https://crt.sh/")

        self.assertFalse(allowed)
        self.assertIn("kill switch", reason)

    def test_resuming_lets_the_intel_host_back_in(self):
        traffic = a_scope(approved_intel_hosts=["crt.sh"])

        traffic.kill()
        traffic.resume()

        self.assertTrue(traffic.check("https://crt.sh/")[0])


if __name__ == "__main__":
    unittest.main()
