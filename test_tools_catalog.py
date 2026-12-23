"""
test_tools_catalog.py - tests for the tool catalog.
"""

import unittest

import tools_catalog as tc


EXPECTED_TOOLS = 115     # update this number on purpose when you add a tool


class TestShape(unittest.TestCase):

    def test_tool_count_is_as_expected(self):
        self.assertEqual(len(tc.CARDS), EXPECTED_TOOLS)

    def test_every_card_has_every_field(self):
        for card in tc.CARDS:
            for field in tc._FIELDS:
                self.assertIn(field, card)

    def test_no_row_is_silently_short(self):
        for row in tc._ROWS:
            self.assertEqual(len(row), len(tc._FIELDS),
                             "card %r is missing values" % row[0])

    def test_ids_are_unique(self):
        ids = [card["id"] for card in tc.CARDS]
        self.assertEqual(len(ids), len(set(ids)))

    def test_names_are_unique(self):
        names = [card["name"] for card in tc.CARDS]
        self.assertEqual(len(names), len(set(names)))


class TestEveryCardIsHonest(unittest.TestCase):

    def test_status_is_a_known_stage(self):
        for card in tc.CARDS:
            self.assertIn(card["status"], tc._STATUSES)

    def test_layer_is_a_known_layer(self):
        for card in tc.CARDS:
            self.assertIn(card["layer"], tc._LAYERS)

    def test_danger_is_declared(self):
        for card in tc.CARDS:
            self.assertIn(card["danger"], tc._DANGERS,
                          "tool %s has an undeclared danger level"
                          % card["name"])

    def test_cost_is_declared(self):
        for card in tc.CARDS:
            self.assertIn(card["cost"], tc._COSTS)

    def test_target_is_known(self):
        for card in tc.CARDS:
            self.assertIn(card["target"], tc._TARGETS)

    def test_explanation_is_readable(self):
        for card in tc.CARDS:
            for field in ("what", "touches", "proves"):
                self.assertTrue(len(card[field]) > 4,
                                "tool %s has a stub in %r"
                                % (card["name"], field))

    def test_request_budget_is_a_number(self):
        for card in tc.CARDS:
            self.assertIsInstance(card["requests_per_host"], int)
            self.assertGreaterEqual(card["requests_per_host"], 0)


class TestNothingIsStuckWithoutAReason(unittest.TestCase):

    def test_every_needs_gate_tool_says_what_the_gate_must_add(self):
        for card in tc.with_status("needs-gate"):
            self.assertTrue(card["gate_needed"],
                            "tool %s needs a Gate change but does not say which"
                            % card["name"])

    def test_every_planned_tool_says_what_it_is_waiting_for(self):
        for card in tc.with_status("planned"):
            self.assertTrue(card["gate_needed"],
                            "tool %s is planned but does not say what for"
                            % card["name"])

    def test_blocked_list_is_not_empty_and_is_useful(self):
        blocked = tc.blocked_why()
        self.assertTrue(len(blocked) > 0)
        for card in blocked:
            self.assertTrue(len(card["gate_needed"]) > 8)


class TestThePlatformCanReadItself(unittest.TestCase):

    def test_counts_add_up_to_the_total(self):
        tally = tc.counts()
        self.assertEqual(sum(tally.values()), len(tc.CARDS))

    def test_at_least_one_tool_already_works(self):
        self.assertTrue(len(tc.with_status("working")) >= 1)

    def test_buildable_now_includes_working_and_ready(self):
        self.assertEqual(
            len(tc.buildable_now()),
            len(tc.with_status("working")) + len(tc.with_status("ready")))

    def test_lookup_by_id_and_name_agree(self):
        for card in tc.CARDS:
            self.assertIs(tc.by_id(card["id"]), card)
            self.assertIs(tc.by_name(card["name"]), card)

    def test_unknown_lookup_returns_nothing(self):
        self.assertIsNone(tc.by_id("99.99"))
        self.assertIsNone(tc.by_name("not_a_tool"))

    def test_every_layer_has_tools(self):
        for layer in tc._LAYERS:
            self.assertTrue(len(tc.in_layer(layer)) > 0)

    def test_cost_summary_is_consistent(self):
        money = tc.cost_summary()
        self.assertEqual(money["free"] + money["paid"], money["total"])
        self.assertEqual(money["total"], len(tc.CARDS))


class TestItCanBePrinted(unittest.TestCase):

    def test_plain_text_names_every_tool(self):
        text = tc.catalog_text()
        for card in tc.CARDS:
            self.assertIn(card["name"], text)

    def test_plain_text_states_the_total(self):
        self.assertIn("%d tools planned" % len(tc.CARDS), tc.catalog_text())

    def test_markdown_has_a_row_per_tool(self):
        text = tc.to_markdown()
        for card in tc.CARDS:
            self.assertIn(card["id"], text)
            self.assertIn(card["name"], text)

    def test_markdown_is_a_table(self):
        self.assertIn("| # | Tool |", tc.to_markdown())

    def test_no_tool_is_undocumented(self):
        for card in tc.CARDS:
            self.assertTrue(card["what"])
            self.assertTrue(card["proves"])


if __name__ == "__main__":
    unittest.main()
