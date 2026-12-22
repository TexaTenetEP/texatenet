"""
Tests for the brain.
"""

import unittest

import brain


def asset(host, status=200, title="", server=""):
    return {"host": host, "status": status, "title": title, "server": server}


class TestBrain(unittest.TestCase):
    def test_admin_names_score_higher_than_plain_names(self):
        admin_score, admin_why = brain.score(asset("admin.acme.io"), "acme.io")
        plain_score, _ = brain.score(asset("www.acme.io"), "acme.io")

        self.assertGreater(admin_score, plain_score)
        self.assertTrue(admin_why)

    def test_the_customer_domain_itself_is_not_counted_as_interesting(self):
        score, reasons = brain.score(asset("www.github.com"), "github.com")

        self.assertEqual(score, 0)
        self.assertEqual(reasons, [])

    def test_a_locked_door_is_still_interesting(self):
        score, reasons = brain.score(asset("portal.acme.io", status=403), "acme.io")

        self.assertGreater(score, 0)
        self.assertIn("locked", " ".join(reasons))

    def test_page_titles_are_used(self):
        score, reasons = brain.score(
            asset("x.acme.io", title="Welcome to Jenkins"), "acme.io"
        )

        self.assertGreater(score, 0)
        self.assertTrue(reasons)

    def test_best_targets_come_first(self):
        assets = [
            asset("www.acme.io"),
            asset("admin.acme.io"),
        ]

        ranked = brain.prioritize(assets, "acme.io")

        self.assertEqual(ranked[0]["host"], "admin.acme.io")
        self.assertEqual(ranked[0]["interest"], 3)

    def test_an_empty_list_does_not_crash(self):
        self.assertIn("Nothing found", brain.plan([], "acme.io"))

    def test_the_plan_explains_itself_in_plain_english(self):
        text = brain.plan([asset("api.acme.io")], "acme.io")

        self.assertIn("api.acme.io", text)
        self.assertIn("API", text)
