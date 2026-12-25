"""
findings.py - fingerprints, states, and the noise problem.

A finding on its own is just a sentence. Sent forty times, it is noise,
and a customer stops reading. This file gives every finding a stable
code so the platform can tell the difference between:

  a new problem          never seen before, write it down
  the same problem again already written down, do not write it twice
  a problem gone         it was there, it is not now

Nothing here is deleted. The Notebook is still append only. What
changes is that we stop adding the same sentence over and over.

The codes are short on purpose: 16 characters, easy to read out loud,
easy to search for by hand.
"""

import hashlib
import re


FINGERPRINT_VERSION = "0.1.0"

# The states a finding can be in.
STATE_NEW = "new"
STATE_SEEN_AGAIN = "seen again"
STATE_GONE = "gone"

# Two more states, for a human to set by hand later.
STATE_FALSE_POSITIVE = "false positive"
STATE_FIXED = "fixed"

# How many characters of the code we keep.
CODE_LENGTH = 16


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
    Writes findings without writing the same one twice.

    It is given a Notebook. It reads everything already in that
    Notebook, so it knows what was found before. Then for every new
    finding it either writes it down as new, or records that we have
    seen it before.

    Nothing is ever deleted or overwritten. The Notebook still only
    grows.
    """

    def __init__(self, book):
        self.book = book
        self._seen = {}
        self._describe = {}

        for record in book.findings():
            self._remember(record)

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

    def record(self, finding):
        """
        Write one finding down, once.

        Returns (state, code). The state is "new" if this is the first
        time we have ever seen it, and "seen again" if it was already
        in the Notebook.

        A finding that is seen again is NOT written a second time. An
        event is written instead, so the history still shows it.
        """
        code = fingerprint(finding)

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
