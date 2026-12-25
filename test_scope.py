"""
The tests for the scope file.

The scope is the only thing the Gate trusts, and it is rewritten on
every single run. That makes it the most important file in the
repository to get right, and the easiest one to get quietly wrong.

These tests read the file back off disk, because a test that only
checked the dictionary in memory would not notice a file that was
never written properly.
"""

import json
import tempfile
import unittest
from pathlib import Path

import gate
import hunt


DOMAIN = "example.test"


def written_to(directory=".", name="scope.json"):
    """A path for a scope file inside a fresh temporary directory."""
    return str(Path(tempfile.mkdtemp(directory and "" or "")) / name) \
        if False else str(Path(tempfile.mkdtemp()) / name)


def read_scope(path):
    """
    The scope file as it sits on disk.

    Read straight from the file, not from the dictionary that produced
    it, so a file that was never flushed cannot pass.
    """
    with open(path) as handle:
        return json.load(handle)


class TestTheScopeFile(unittest.TestCase):

    def test_it_names_the_customer_domain_in_lower_case(self):
        path = written_to()

        hunt.write_scope(path, "Example.TEST.")

        scope = read_scope(path)

        self.assertEqual(scope["approved_domains"], [DOMAIN])

    def test_it_names_the_intel_services(self):
        path = written_to()

        hunt.write_scope(path, DOMAIN)

        scope = read_scope(path)

        self.assertIn("crt.sh", scope["approved_intel_hosts"])

    def test_the_intel_list_is_sorted(self):
        """
        Sorted so the file is byte-identical run to run for the same
        inputs. That makes two runs comparable by hand, which is the
        whole point of writing the scope down.
        """
        path = written_to()

        hunt.write_scope(path, DOMAIN)

        listed = read_scope(path)["approved_intel_hosts"]

        self.assertEqual(listed, sorted(listed))

    def test_the_intel_list_is_lower_cased(self):
        path = written_to()

        hunt.write_scope(path, DOMAIN)

        listed = read_scope(path)["approved_intel_hosts"]

        self.assertEqual(listed, [host.lower() for host in listed])

    def test_no_intel_service_is_listed_twice(self):
        path = written_to()

        hunt.write_scope(path, DOMAIN)

        listed = read_scope(path)["approved_intel_hosts"]

        self.assertEqual(len(listed), len(set(listed)))

    def test_every_intel_service_carries_a_written_reason(self):
        """
        A host on the list with no reason next to it is a host a human
        has to take on trust. Every one of these is there because
        somebody wrote down why.
        """
        for host, reason in hunt.INTEL_SERVICES:
            self.assertTrue(host.strip(), host)
            self.assertTrue(reason.strip(), host)
            self.assertNotEqual(reason.strip(), host)

    def test_no_intel_service_is_the_customer(self):
        """
        The customer's own domain must never appear on the intel list.
        If it did, the reason recorded against a request would stop
        meaning anything.
        """
        path = written_to()

        hunt.write_scope(path, DOMAIN)

        scope = read_scope(path)

        self.assertNotIn(DOMAIN, scope["approved_intel_hosts"])

    def test_extra_approved_hosts_are_written_too(self):
        path = written_to()

        hunt.write_scope(path, DOMAIN, approved_hosts=["Extra.TEST"])

        scope = read_scope(path)

        self.assertEqual(scope["approved_hosts"], ["extra.test"])

    def test_writing_it_twice_leaves_no_duplicates(self):
        """
        The file is rewritten every run. A list that grew by one entry
        a night would be a slow lie.
        """
        path = written_to()

        hunt.write_scope(path, DOMAIN)
        hunt.write_scope(path, DOMAIN)

        scope = read_scope(path)
        listed = scope["approved_intel_hosts"]

        self.assertEqual(len(listed), len(set(listed)))
        self.assertEqual(listed, hunt.intel_hosts())

    def test_the_file_is_readable_json_a_human_can_open(self):
        path = written_to()

        hunt.write_scope(path, DOMAIN)

        with open(path) as handle:
            text = handle.read()

        self.assertIn("\n", text)
        self.assertIn("approved_domains", text)
        self.assertEqual(json.loads(text)["approved_domains"], [DOMAIN])


class TestTheGateOverAWrittenScope(unittest.TestCase):
    """
    The real test. Write the file, open a Gate over it, and ask what it
    allows. Everything else is a detail compared to this.
    """

    def traffic_for(self, domain=DOMAIN, **kwargs):
        directory = tempfile.mkdtemp()
        path = str(Path(directory) / "scope.json")

        hunt.write_scope(path, domain, **kwargs)

        return gate.Gate(path,
                         evidence_dir=str(Path(directory) / "evidence"),
                         kill_file=str(Path(directory) / "KILLED"))

    def test_a_customer_subdomain_is_allowed(self):
        traffic = self.traffic_for()

        allowed, reason = traffic.check("https://api.example.test/")

        self.assertTrue(allowed)
        self.assertIn("approved domain", reason)

    def test_an_intel_service_is_allowed(self):
        traffic = self.traffic_for()

        allowed, reason = traffic.check("https://crt.sh/")

        self.assertTrue(allowed)
        self.assertIn("intel", reason)

    def test_every_intel_service_in_the_file_is_allowed_by_the_gate(self):
        """
        The two must agree. A host the file names but the Gate refuses
        would be a promise the platform cannot keep.
        """
        traffic = self.traffic_for()

        for host in hunt.intel_hosts():
            self.assertTrue(traffic.check("https://%s/" % host)[0], host)

    def test_a_host_on_neither_list_is_refused(self):
        traffic = self.traffic_for()

        allowed, reason = traffic.check("https://somewhere.else/")

        self.assertFalse(allowed)
        self.assertIn("not on the approved list", reason)

    def test_a_similar_but_wrong_domain_is_refused(self):
        traffic = self.traffic_for()

        self.assertFalse(traffic.check("https://example.com/")[0])

    def test_the_intel_list_does_not_leak_into_the_customer_list(self):
        """
        crt.sh must never be treated as part of the customer's scope,
        or the customer would be told we tested their crt.sh.
        """
        traffic = self.traffic_for()

        self.assertNotIn("crt.sh", traffic.approved_hosts)
        self.assertNotIn("crt.sh", traffic.approved_domains)

        self.assertIn("crt.sh", traffic.approved_intel_hosts)


if __name__ == "__main__":
    unittest.main()
