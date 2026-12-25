"""
findings.py - fingerprints, states, and the noise problem.

A finding on its own is just a sentence. Sent forty times, it is noise,
and a customer stops reading. This file gives every finding a stable
code so the platform can tell the difference between:

  a new problem          never seen before, write it down
  the same problem again already written down, do not write it twice
  a problem gone         it was there, it is not now

Since decisions.jsonl exists, there is one more case:

  a problem a human has written off
                         a person looked at it, said it is not a
                         problem, and wrote down why. We stop raising
                         it, and we say once that we stopped.

The code is the same in every one of those cases, which is the whole
point. It never changes, so a decision made tonight still applies to
the next run, the run after that, and the site after it is upgraded.

Nothing here is deleted. The Notebook is still append only. What
changes is that we stop adding the same sentence over and over.

The codes are short on purpose: 16 characters, easy to read out loud,
easy to search for by hand.
"""

import hashlib
import re

import decisions


FINGERPRINT_VERSION = "0.1.0"

# The states a finding can be in.
STATE_NEW = "new"
STATE_SEEN_AGAIN = "seen again"
STATE_GONE = "gone"

# These two are set by a human, in decisions.jsonl, never by the
# platform. STATE_FALSE_POSITIVE is the one that changes behaviour: a
# written-off finding is skipped and counted. STATE_FIXED is a fact
# about the site, so the platform still reports it if it comes back.
STATE_FALSE_POSITIVE = "false positive"
STATE_FIXED = "fixed"

# How many characters of the code we keep.
CODE_LENGTH = 16

# The one event we write when we stop raising something, so the reason
# is in the history next to the finding it is about.
WRITTEN_OFF_EVENT = "finding_written_off_by_a_human"


_URL = re.compile(r"https?://\S+")
_DIGITS = re.compile(r"\d+")
_SPACES = re.compile(r"\s+")


def normalise(text):
    """
    Strip the parts of a sentence that change from run to run.

    A web address changes when the site reorganises. A number changes
    when the site upgrades. Neither change means it is a different
    problem, so both are replaced with a placeholder before we make
    the code.
    """
    text = str(text or "").lower().strip()
    text = _URL.sub("<url>", text)
    text = _DIGITS.sub("<n>", text)
    text = _SPACES.sub(" ", text)
    return text.strip()


def fingerprint(finding):
    """
    A short stable code for ONE finding on ONE host.

    The same flaw on the same host gets the same code every time, for
    ever. A different host is a different code, because a customer
    fixes them separately.
    """
    tool = str(finding.get("tool") or "?")
    host = str(finding.get("host") or "?")
    what = normalise(finding.get("what") or finding.get("title") or "")

    raw = "%s|%s|%s" % (tool, host, what)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:CODE_LENGTH]


def root_cause(finding):
    """
    A short stable code for the SAME KIND of problem, ignoring the host.

    This is how one missing header across three addresses becomes one
    ticket with three addresses on it, instead of three tickets.
    """
    tool = str(finding.get("tool") or "?")
    what = normalise(finding.get("what") or finding.get("title") or "")

    raw = "%s|%s" % (tool, what)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:CODE_LENGTH]


def group_by_root_cause(findings):
    """
    One entry per KIND of problem, listing every host it turned up on.

    Sorted so the problems that appear on the most addresses come
    first. That is where a customer should start.
    """
    groups = {}

    for finding in findings:
        key = root_cause(finding)
        group = groups.get(key)

        if group is None:
            group = {
                "root_cause": key,
                "tool": finding.get("tool"),
                "what": finding.get("what"),
                "hosts": [],
            }
            groups[key] = group

        host = finding.get("host")
        if host and host not in group["hosts"]:
            group["hosts"].append(host)

    for group in groups.values():
        group["hosts"].sort()

    return sorted(groups.values(),
                  key=lambda group: (str(group.get("tool") or ""),
                                     -len(group["hosts"]),
                                     str(group.get("what") or "")))


class FindingLog(object):
    """
    Writes findings without writing the same one twice, and without
    raising anything a human has already put to bed.

    It is given a Notebook. It reads everything already in that
    Notebook, so it knows what was found before. Then for every new
    finding it either writes it down as new, records that we have seen
    it before, or skips it because a human has written it off.

    The decisions come from decisions.jsonl. Passing a store in is for
    the tests only; in real life it opens the file in the working
    directory, and a missing file simply means nobody has decided
    anything yet.

    Nothing is ever deleted or overwritten. The Notebook still only
    grows.
    """

    def __init__(self, book, store=None):
        self.book = book
        self._seen = {}
        self._describe = {}
        self._store = (decisions.DecisionStore() if store is None
                       else store)
        self._told_about = set()

        for record in book.findings():
            self._remember(record)

        # A story is told once. Reading the Notebook for the events we
        # have already told is what stops a written-off finding being
        # announced again on every single run.
        for event in book.events():
            if event.get("event") != WRITTEN_OFF_EVENT:
                continue
            code = event.get("fingerprint")
            if code:
                self._told_about.add(code)

    def _remember(self, record):
        code = record.get("fingerprint") or fingerprint(record)

        if code not in self._seen:
            self._seen[code] = record.get("recorded_at") or ""
            self._describe[code] = {
                "tool": record.get("tool"),
                "host": record.get("host"),
                "what": record.get("what"),
            }

    def known(self):
        """Every code we have already written down, and when."""
        return dict(self._seen)

    def describe(self, code):
        """The tool, host and sentence behind one code."""
        return dict(self._describe.get(code, {}))

    # ------------------------------------------------------- human decisions

    def code_of(self, finding):
        """The code for one finding, whether or not it is stamped."""
        return finding.get("fingerprint") or fingerprint(finding)

    def written_off(self, finding):
        """
        True only when a human has written a reason next to this exact
        finding and said it is not a problem.

        A confirmed finding is NOT written off. Neither is a fixed one.
        Only a written "false positive" stops us, because that is the
        only decision that means "this is not a finding at all".
        """
        return (self._store.state(self.code_of(finding))
                == decisions.FALSE_POSITIVE)

    def reason_for(self, finding):
        """The written reason behind one finding, or "" if there is none."""
        return self._store.reason_for(self.code_of(finding))

    def _tell_about_once(self, code, finding):
        """
        Write down that we stopped raising this, with the reason.

        Once. Not every night, because a written-off finding does not
        un-write itself, and repeating it would fill the Notebook with
        a fact that stopped being news a long time ago.
        """
        if code in self._told_about:
            return

        self._told_about.add(code)

        self.book.add_event(
            WRITTEN_OFF_EVENT,
            fingerprint=code,
            tool=finding.get("tool"),
            host=finding.get("host"),
            what=finding.get("what"),
            reason=self.reason_for(finding),
        )

    # ---------------------------------------------------------------- writing

    def record(self, finding):
        """
        Write one finding down, once.

        Returns (state, code). The state is one of:

          "new"             first time we have ever seen it
          "seen again"      already in the Notebook
          "false positive"  a human has written it off, with a reason

        A finding that is seen again is NOT written a second time. An
        event is written instead, so the history still shows it.

        A finding a human has written off is NOT written at all, and is
        announced once so the customer can see why it disappeared.
        """
        code = fingerprint(finding)

        if self.written_off(finding):
            self._tell_about_once(code, finding)
            return STATE_FALSE_POSITIVE, code

        if code in self._seen:
            self.book.add_event(
                "finding_seen_again",
                fingerprint=code,
                tool=finding.get("tool"),
                host=finding.get("host"),
                what=finding.get("what"),
                first_seen=self._seen[code],
            )
            return STATE_SEEN_AGAIN, code

        stamped = dict(finding)
        stamped["fingerprint"] = code
        stamped["state"] = STATE_NEW

        written = self.book.add_finding(stamped)
        self._seen[code] = written.get("recorded_at") or ""
        self._describe[code] = {
            "tool": finding.get("tool"),
            "host": finding.get("host"),
            "what": finding.get("what"),
        }

        return STATE_NEW, code

    def went_missing(self, codes_now):
        """
        Codes we knew about that did NOT come back this run.

        These are the candidates for "fixed". We do not claim they are
        fixed, because we only test what we test. We say they did not
        come back, and let a human decide.
        """
        return sorted(set(self.known()) - set(codes_now))
