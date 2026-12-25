"""
decisions.py - when a human says something, it sticks.

The platform can prove a lot of things and still be wrong about what
they mean. A customer looking at forty-two locked doors that were
really one rate limiter has a right to say "we know, stop telling us".
Today there is no way to say that, so the platform nags forever and the
customer stops reading.

This file is the way to say it.

A decision is attached to the fingerprint of one finding, never to one
run, so it survives the site changing and the platform being upgraded.
It carries four things:

  decision   confirmed, false positive, or fixed
  reason     in the human's own words, because a decision with no
             reason behind it is impossible to audit two years later
  who        so the reason can be chased up
  when       so the order of events can be reconstructed

Three rules:

  1. Nothing is deleted. A false positive is skipped and counted, and
     its reason is printed. The finding stays in the Notebook.
  2. A decision we do not recognise is refused, not guessed at.
  3. A decision with no written reason is refused.

This file writes decisions.jsonl. It changes no other file, and it
reads no other file, so it can be tested with no network and no
platform at all.
"""

import json
from datetime import datetime, timezone
from pathlib import Path


# Where a human's decisions live. Its own file on purpose: the Notebook
# is the platform's record of what it did, and this is the customer's
# record of what they decided. The two should never be confused.
DECISIONS_PATH = "decisions.jsonl"

CONFIRMED = "confirmed"
FALSE_POSITIVE = "false positive"
FIXED = "fixed"

DECISIONS = (CONFIRMED, FALSE_POSITIVE, FIXED)

# What we call a finding nobody has looked at yet. It is not a decision,
# it is the absence of one, and it is a different sentence.
OPEN = "open"


def _now():
    return datetime.now(timezone.utc).isoformat()


def problem_with(decision, reason):
    """
    Plain English about why a decision is not acceptable, or "" if it is.

    Kept separate from decide() so the rule can be tested on its own
    and so the same words can be shown to whoever made the mistake.
    """
    if decision not in DECISIONS:
        return ("'%s' is not one of the three decisions we accept: %s"
                % (decision, ", ".join(DECISIONS)))

    if not str(reason or "").strip():
        return "a decision with no written reason is not accepted"

    return ""


class DecisionStore:
    """
    The things a human has decided, read from decisions.jsonl.

    Append only, like the Notebook. The newest decision for a code is
    the one that counts, so a mistake can be corrected without erasing
    the mistake that came before it.
    """

    def __init__(self, path=DECISIONS_PATH):
        self.path = Path(path)

    # ------------------------------------------------------------- writing

    def decide(self, code, decision, reason, decided_by=""):
        """
        Record one human decision.

        Raises ValueError with a plain-English message if the decision
        is not one we accept, or if there is no reason. This one raises
        on purpose: a human typing a command should be told immediately
        that it was not understood, rather than have it vanish.
        """
        code = str(code or "").strip()

        if not code:
            raise ValueError("a decision has to say which finding it is about")

        problem = problem_with(decision, reason)

        if problem:
            raise ValueError(problem)

        return self._append({
            "record_type": "decision",
            "fingerprint": code,
            "decision": decision,
            "reason": str(reason).strip(),
            "decided_by": str(decided_by or "").strip(),
            "decided_at": _now(),
        })

    def _append(self, record):
        record = dict(record)
        record.setdefault("decided_at", _now())

        with open(self.path, "a") as handle:
            handle.write(json.dumps(record) + "\n")

        return record

    # -------------------------------------------------------------- reading

    def read(self):
        """
        Every decision ever written, oldest first.

        A damaged line is skipped and never treated as the end of the
        file, for the same reason the Notebook does it that way: one
        bad line must not cost a customer a year of decisions.
        """
        if not self.path.exists():
            return []

        records = []

        with open(self.path) as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except ValueError:
                    continue

        return [record for record in records
                if isinstance(record, dict) and record.get("fingerprint")]

    def latest(self):
        """One entry per finding code, the newest decision winning."""
        newest = {}

        for record in self.read():
            newest[record["fingerprint"]] = record

        return newest

    def state(self, code):
        """
        The decision on one finding, or OPEN if nobody has decided.

        OPEN is not a decision. It is the honest name for "we do not
        know yet", and the platform is never allowed to treat it as one.
        """
        record = self.latest().get(str(code or ""))

        if not record:
            return OPEN

        return record.get("decision") or OPEN

    def reason_for(self, code):
        """The written reason behind one decision, or "" if there is none."""
        record = self.latest().get(str(code or ""))

        if not record:
            return ""

        return record.get("reason") or ""

    def counts(self):
        """How many findings sit under each decision."""
        counts = {}

        for record in self.latest().values():
            key = record.get("decision") or OPEN
            counts[key] = counts.get(key, 0) + 1

        return counts

    def summary(self):
        """A short count, for the top of a report."""
        counts = self.counts()

        if not counts:
            return "no decisions recorded yet"

        return ", ".join("%s: %d" % (key, counts[key])
                         for key in sorted(counts))


# ------------------------------------------------------------------- using it

def separate(records, store):
    """
    Split findings into the ones worth showing and the ones a human has
    already put to bed.

    Returns (kept, set_aside).

    Nothing is deleted and nothing is dropped on a guess. Only a code
    with a written "false positive" goes into set_aside, and each entry
    carries the reason that put it there, so the decision can be argued
    with later. A confirmed finding and an undecided finding are both
    kept, because neither of them is a reason to stop saying it.
    """
    kept = []
    set_aside = []

    for record in records or []:
        code = str(record.get("fingerprint") or "")

        if not code:
            kept.append(record)
            continue

        if store.state(code) != FALSE_POSITIVE:
            kept.append(record)
            continue

        copy = dict(record)
        copy["decision"] = FALSE_POSITIVE
        copy["decision_reason"] = store.reason_for(code)
        set_aside.append(copy)

    return kept, set_aside


def describe(store):
    """
    Plain English about the decisions on record.

    Printed next to the count, so a customer can see exactly what we
    stopped reporting and why, in their own words, and can change their
    mind without having to guess what we meant.
    """
    lines = []
    lines.append("DECISIONS A HUMAN HAS MADE")

    counts = store.counts()

    if not counts:
        lines.append("  none yet, so nothing here has been put to bed")
        return "\n".join(lines)

    for decision in DECISIONS:
        if decision in counts:
            lines.append("  %-14s %d" % (decision, counts[decision]))

    for code in sorted(store.latest()):
        record = store.latest()[code]
        lines.append("")
        lines.append("  %s  (%s)" % (code, record.get("decision")))
        lines.append("      reason : %s" % record.get("reason"))
        if record.get("decided_by"):
            lines.append("      by     : %s" % record["decided_by"])
        lines.append("      when   : %s" % record.get("decided_at"))

    return "\n".join(lines)
