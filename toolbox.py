"""
The Toolbox.

A platform is more than a pile of scripts. It is a known set of tools, each
with a description card that says—in plain English—what the tool does, what
it costs to run, what it is allowed to touch, and how dangerous it is.

This file holds:
  - Tool:    one tool and its description card
  - Toolbox: the list of tools we have, looked up by name

Nothing here touches the internet. Tools still run through the Gate, the same
as everything else. The Toolbox only keeps track of what tools exist and lets
us run one by its name.
"""

from dataclasses import dataclass
from typing import Callable

import scanner


# How dangerous a tool is, from safest to most serious.
#   read-only   - only looks, changes nothing (the scanner is this)
#   active      - interacts with a target but does not try to break in
#   intrusive   - actively tries to prove a weakness
#   destructive - could change or damage data (never run without sign-off)
DANGER_LEVELS = ("read-only", "active", "intrusive", "destructive")

# What a tool costs each time it runs.
#   free      - no money, runs on our own machines
#   cheap     - small compute cost
#   paid-api  - calls a paid outside service (needs a key and a budget)
COST_LEVELS = ("free", "cheap", "paid-api")


@dataclass
class Tool:
    """One tool, and the card that describes it."""

    name: str          # short id, e.g. "subdomain-scan"
    purpose: str       # what it does, in plain English
    touches: str       # what it is allowed to touch
    cost: str          # one of COST_LEVELS
    danger: str        # one of DANGER_LEVELS
    run: Callable      # how to actually run it: run(gate, target) -> results
    needs_network: bool = True

    def card(self):
        """A plain-English description card a human can read."""
        lines = [
            f"Tool: {self.name}",
            f"  What it does:   {self.purpose}",
            f"  What it touches:{self.touches}",
            f"  Cost:           {self.cost}",
            f"  Danger:         {self.danger}",
            f"  Needs network:  {'yes' if self.needs_network else 'no'}",
        ]
        return "\n".join(lines)


class Toolbox:
    """The set of tools we have. Tools are looked up by name."""

    def __init__(self):
        self._tools = {}

    def add(self, tool):
        """Register a tool. Refuses anything that is not described properly."""
        if tool.name in self._tools:
            raise ValueError(f"a tool named '{tool.name}' already exists")
        if tool.cost not in COST_LEVELS:
            raise ValueError(f"'{tool.cost}' is not a known cost level")
        if tool.danger not in DANGER_LEVELS:
            raise ValueError(f"'{tool.danger}' is not a known danger level")

        self._tools[tool.name] = tool
        return tool

    def get(self, name):
        """Fetch a tool by name, or raise if we do not have it."""
        if name not in self._tools:
            raise KeyError(f"no tool named '{name}'")
        return self._tools[name]

    def names(self):
        """The names of every tool we have, in the order they were added."""
        return list(self._tools.keys())

    def cards(self):
        """Every tool's description card, as one block of text."""
        return "\n\n".join(self._tools[name].card() for name in self._tools)


# ------------------------------------------------------------- the default set

def _run_subdomain_scan(gate, target, words=None):
    """Run the subdomain scanner against a domain, through the Gate."""
    return scanner.run(gate, target, words=words)


def build_default_toolbox():
    """The toolbox TexaTenet ships with today."""
    box = Toolbox()

    box.add(Tool(
        name="subdomain-scan",
        purpose="Guesses common subdomain names for a domain and reports which ones are really there.",
        touches=" web addresses inside the approved scope only",
        cost="free",
        danger="read-only",
        run=_run_subdomain_scan,
    ))

    return box
