"""
Tests for the Toolbox.
"""

import unittest

import scanner
import toolbox


def a_tool(name="x", cost="free", danger="read-only"):
    return toolbox.Tool(
        name=name,
        purpose="does a thing",
        touches="nothing much",
        cost=cost,
        danger=danger,
        run=lambda gate, target: ["ran"],
    )


class TestTool(unittest.TestCase):
    def test_a_card_reads_in_plain_english(self):
        card = a_tool(name="subdomain-scan").card()

        self.assertIn("subdomain-scan", card)
        self.assertIn("What it does", card)
        self.assertIn("Cost", card)
        self.assertIn("Danger", card)


class TestToolbox(unittest.TestCase):
    def setUp(self):
        self.box = toolbox.Toolbox()

    def test_a_tool_can_be_added_and_fetched_by_name(self):
        self.box.add(a_tool(name="scanner"))
        self.assertEqual(self.box.get("scanner").name, "scanner")

    def test_two_tools_cannot_share_a_name(self):
        self.box.add(a_tool(name="scanner"))
        with self.assertRaises(ValueError):
            self.box.add(a_tool(name="scanner"))

    def test_an_unknown_danger_level_is_refused(self):
        with self.assertRaises(ValueError):
            self.box.add(a_tool(danger="mild"))

    def test_an_unknown_cost_level_is_refused(self):
        with self.assertRaises(ValueError):
            self.box.add(a_tool(cost="expensive"))

    def test_asking_for_a_missing_tool_is_an_error(self):
        with self.assertRaises(KeyError):
            self.box.get("does-not-exist")

    def test_names_lists_every_tool(self):
        self.box.add(a_tool(name="one"))
        self.box.add(a_tool(name="two"))
        self.assertEqual(self.box.names(), ["one", "two"])


class TestDefaultToolbox(unittest.TestCase):
    def test_the_scanner_is_in_the_default_toolbox(self):
        box = toolbox.build_default_toolbox()
        self.assertIn("subdomain-scan", box.names())

    def test_the_scanner_tool_is_described_as_read_only_and_free(self):
        tool = toolbox.build_default_toolbox().get("subdomain-scan")
        self.assertEqual(tool.danger, "read-only")
        self.assertEqual(tool.cost, "free")

    def test_the_scanner_tool_runs_through_the_gate_we_give_it(self):
        """
        The tool must pass OUR gate and target straight to the scanner,
        so nothing can reach the internet except through the Gate.
        We swap in a fake scanner.run to watch what it is handed.
        """
        tool = toolbox.build_default_toolbox().get("subdomain-scan")

        seen = {}
        original = scanner.run

        def fake_run(gate, domain, words=None):
            seen["gate"] = gate
            seen["domain"] = domain
            return ["one result"]

        scanner.run = fake_run
        try:
            out = tool.run("THE-GATE", "example.com")
        finally:
            scanner.run = original

        self.assertEqual(seen["gate"], "THE-GATE")
        self.assertEqual(seen["domain"], "example.com")
        self.assertEqual(out, ["one result"])


if __name__ == "__main__":
    unittest.main()
