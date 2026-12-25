"""
report.py - one file a customer can open.

hunt.py prints a report to a log. A log is for us. A customer wants a
file they can double-click, read on a phone, and forward to somebody
else.

This file makes that file. It is one HTML document with the styling
inside it, so there is nothing else to download and nothing to install.

It reads the run that just happened out of hunt-result.json. If that
file is missing or damaged, it falls back to the Notebook and says so
on the page, because a report is never allowed to guess.

It also reads decisions.jsonl, which is where a human's decisions live.
A finding somebody has written off is not counted as real, and the
reason they gave is printed next to it rather than hidden.

Four rules, the same four the rest of the platform follows:

  1. It never shows one big number. "51 findings" was wrong more often
     than it was right, because one answer was being counted once for
     every question we asked. It shows the real count and the set-aside
     counts, separately, every time.
  2. Every finding carries the instruction to check it yourself. A
     finding you cannot replay is an opinion.
  3. It says "did not come back", never "fixed". And it names the ones
     it never went back to look at.
  4. A decision a human made is printed with their reason attached, and
     it stops that finding being counted as real.

Run it by hand with:   python report.py
It writes report.html.
"""

import html
import json
import os
from datetime import datetime, timezone

import changes
import decisions
import findings
import notebook


REPORT_NAME = "report.html"

# The file hunt.py writes so the report can read the run it just did.
RESULT_NAME = "hunt-result.json"

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

SEVERITY_CLASS = {
    "critical": "sev-critical",
    "high": "sev-high",
    "medium": "sev-medium",
    "low": "sev-low",
    "info": "sev-info",
}

STYLE = """
body { font-family: Georgia, "Times New Roman", serif; color: #17181a;
       background: #ffffff; margin: 0 auto; padding: 24px 18px 72px;
       max-width: 900px; line-height: 1.5; }
h1 { font-size: 26px; margin: 0 0 4px; }
h2 { font-size: 19px; margin: 34px 0 8px;
     border-bottom: 2px solid #17181a; padding-bottom: 4px; }
.sub { color: #4a4d52; margin: 0 0 14px; }
table.facts { border-collapse: collapse; margin: 8px 0 0; width: 100%; }
table.facts th { text-align: left; width: 34%; vertical-align: top;
                 padding: 3px 8px 3px 0; color: #4a4d52;
                 font-weight: normal; }
table.facts td { padding: 3px 0; }
.countbox { border: 1px solid #c9ccd1; padding: 4px 14px; margin: 12px 0; }
.count { padding: 12px 0; border-bottom: 1px solid #e6e8eb; }
.count:last-child { border-bottom: 0; }
.big { font-size: 34px; font-weight: bold; display: block; }
.label { color: #4a4d52; }
.finding { border: 1px solid #c9ccd1; border-left-width: 6px;
           padding: 2px 14px 12px; margin: 14px 0; }
.sev-critical { border-left-color: #8b1a1a; }
.sev-high { border-left-color: #b8560f; }
.sev-medium { border-left-color: #8a7413; }
.sev-low { border-left-color: #4a6b8a; }
.sev-info { border-left-color: #8a8d92; }
.fhead { margin: 12px 0 4px; }
.sev { text-transform: uppercase; font-size: 12px; letter-spacing: 1px;
       font-weight: bold; }
.host { font-family: monospace; font-size: 14px; margin-left: 10px; }
.state { color: #4a4d52; font-size: 13px; margin-left: 10px; }
.what { font-size: 17px; margin: 6px 0; }
.why { margin: 6px 0; }
.review { background: #f3f4f6; padding: 6px 10px; font-size: 14px; }
.replay { background: #f7f6f1; border: 1px dashed #b3ab90;
          padding: 6px 10px; margin-top: 10px; font-size: 14px; }
.replay p { margin: 4px 0 0; font-family: monospace; }
ul.hosts, ul.plain { margin: 4px 0 0 18px; padding: 0; }
.none { color: #4a4d52; }
pre.change { background: #f7f8f9; border: 1px solid #e0e2e6;
             padding: 12px; overflow-x: auto; font-size: 13px;
             line-height: 1.35; white-space: pre-wrap; }
.foot { margin-top: 40px; border-top: 2px solid #17181a;
        padding-top: 10px; font-size: 14px; color: #33363b; }
"""


# ------------------------------------------------------------------- helpers

def escape(text):
    """
    Make any text safe to put inside the page.

    A finding can contain a slice of the customer's own web page. If we
    paste that in raw, the website decides what our report looks like.
    """
    return html.escape(str(text if text is not None else ""))


def code_of(record):
    """The stable code for one finding, stamped or not."""
    return record.get("fingerprint") or findings.fingerprint(record)


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _row(label, value):
    return "<tr><th>%s</th><td>%s</td></tr>" % (escape(label), escape(value))


def _table(rows):
    if not rows:
        return ""
    parts = ['<table class="facts">']
    for label, value in rows:
        parts.append(_row(label, value))
    parts.append("</table>")
    return "".join(parts)


def _open_store(store):
    """
    The decisions to use, or a fresh empty one.

    A missing decisions.jsonl is the normal state of affairs, not an
    error, so there is nothing to catch here.
    """
    return store if store is not None else decisions.DecisionStore()


# ------------------------------------------------------- reading the run

def load_result(path=RESULT_NAME):
    """
    Read back the result of the hunt that ran on this machine.

    Returns a dictionary, or None. None is a normal answer: the very
    first time, or a run that died before finishing, genuinely has no
    result to read. The caller falls back to the Notebook and says so
    on the page rather than inventing numbers.
    """
    if not os.path.exists(path):
        return None

    try:
        with open(path) as handle:
            saved = json.load(handle)
    except (OSError, ValueError):
        return None

    if not isinstance(saved, dict):
        return None

    saved.setdefault("from_notebook_only", False)

    return saved


# ------------------------------------------------------------------- counts

def honest_counts(book, change, store=None):
    """
    The counts the customer is allowed to be told.

    total        every finding line in the Notebook
    real         the ones that are a separate proved thing
    set_aside    the ones we worked out were one answer written down
                 many times, and which are now in one box
    decided      the ones a human has written off, with a reason

    The total is never the headline, because the total is the number
    that used to be wrong. A finding a human has decided is a false
    positive is not real either, so it leaves that number too.
    """
    known = list(book.findings() or [])
    store = _open_store(store)

    set_aside_codes = set()
    for pile in (change or {}).get("piles") or []:
        set_aside_codes.update(pile.get("codes") or set())

    real = []
    asides = []
    decided = []

    for record in known:
        code = code_of(record)

        if store.state(code) == decisions.FALSE_POSITIVE:
            decided.append(record)
        elif code in set_aside_codes:
            asides.append(record)
        else:
            real.append(record)

    by_severity = {}
    for record in real:
        key = str(record.get("severity") or "info")
        by_severity[key] = by_severity.get(key, 0) + 1

    return {
        "total": len(known),
        "real": len(real),
        "set_aside": len(asides),
        "decided": len(decided),
        "real_records": real,
        "decided_records": decided,
        "by_severity": by_severity,
    }


def change_for(book, result):
    """
    Work out what changed, or say plainly that we cannot.

    A report built from the Notebook alone holds no run, so there is
    nothing to compare against. The piles are still worked out, because
    they change the count the customer reads.
    """
    known = list(book.findings() or [])

    if result.get("from_notebook_only"):
        return {
            "gone": [],
            "not_retested": [],
            "set_aside": [],
            "piles": changes.suspect_piles(known),
            "unstable": [],
            "uniform": [],
            "announced": set(),
        }

    return changes.analyse(known,
                           list(result.get("findings") or []),
                           list(result.get("tested") or []),
                           book.events())


def notebook_result(book, domain=""):
    """
    The shape hunt.py hands to the report, built from the Notebook
    alone. Marked, so the page says where it came from instead of
    pretending it watched a hunt happen.
    """
    return {
        "domain": domain,
        "stopped": False,
        "finds": [],
        "tally": {},
        "ranked": [],
        "tested": [],
        "findings": list(book.findings() or []),
        "states": {},
        "gone": [],
        "from_notebook_only": True,
    }


def _bounced(book):
    """
    One entry per address we were bounced out of scope by, counted
    rather than printed once per run.
    """
    order = []
    counts = {}

    for event in book.events():
        if event.get("event") != "redirected_out_of_scope":
            continue

        host = event.get("host") or "?"

        if host not in counts:
            counts[host] = {"host": host, "times": 0,
                            "reason": event.get("reason", "")}
            order.append(host)

        counts[host]["times"] += 1

    return [counts[host] for host in order]


def _what_was(book, code):
    """
    The sentence behind one decision code.

    A sixteen character code means nothing to a customer. The finding
    it belongs to means everything, so we print that instead.
    """
    for record in book.findings():
        if code_of(record) == code:
            return str(record.get("what") or "")

    return ""


# ------------------------------------------------------------------ sections

def _counts_section(counts):
    parts = []
    parts.append("<h2>The count, and why it is not one number</h2>")
    parts.append("<p>Earlier versions of this platform printed one number. "
                 "That number was wrong more often than it was right, "
                 "because a single answer was being counted once for every "
                 "question we asked. So we print each kind separately, and "
                 "we never round any of them up.</p>")

    parts.append('<div class="countbox">')
    parts.append('<div class="count"><span class="big">%d</span>'
                 '<span class="label">real findings, each one proved and '
                 'replayable</span></div>' % counts["real"])
    parts.append('<div class="count"><span class="big">%d</span>'
                 '<span class="label">older entries that turned out to be '
                 'one single answer. They sit in one box and are not '
                 'counted twice</span></div>' % counts["set_aside"])

    if counts["decided"]:
        parts.append('<div class="count"><span class="big">%d</span>'
                     '<span class="label">findings a human has written off, '
                     'each with a written reason, listed at the bottom of '
                     'this page</span></div>' % counts["decided"])

    parts.append("</div>")

    if counts["by_severity"]:
        parts.append("<p>By severity, counting each real finding once.</p>")
        rows = []
        for severity in SEVERITY_ORDER:
            if severity in counts["by_severity"]:
                rows.append((severity, counts["by_severity"][severity]))
        for severity in sorted(counts["by_severity"]):
            if severity not in SEVERITY_ORDER:
                rows.append((severity, counts["by_severity"][severity]))
        parts.append(_table(rows))

    return parts


def _finding_block(one, states):
    severity = str(one.get("severity") or "info")
    klass = SEVERITY_CLASS.get(severity, "sev-info")
    evidence = one.get("evidence") or {}

    parts = []
    parts.append('<div class="finding %s">' % klass)
    parts.append('<div class="fhead">'
                 '<span class="sev">%s</span>'
                 '<span class="host">%s</span>'
                 % (escape(severity), escape(one.get("host"))))

    if states.get(code_of(one)) == findings.STATE_SEEN_AGAIN:
        parts.append('<span class="state">also seen on an earlier '
                     'run</span>')

    parts.append("</div>")
    parts.append('<p class="what">%s</p>' % escape(one.get("what")))
    parts.append('<p class="why"><b>Why it matters.</b> %s</p>'
                 % escape(one.get("why_it_matters")))

    parts.append(_table([
        ("The answer we got", "HTTP %s" % evidence.get("status")),
        ("Size of that answer", "%s bytes" % evidence.get("response_bytes")),
        ("Tool that found it", one.get("tool")),
    ]))

    if evidence.get("redirected_to"):
        parts.append('<p class="why"><b>It sent us to.</b> %s</p>'
                     % escape(evidence.get("redirected_to")))

    if one.get("needs_human_review"):
        parts.append('<p class="review">A human has to confirm this before '
                     'we call it a problem. We are not asking you to take '
                     'our word for it.</p>')

    parts.append('<div class="replay"><b>How to check this yourself</b>'
                 '<p>%s</p></div>' % escape(one.get("replay")))
    parts.append("</div>")

    return parts


def _findings_section(listed, states):
    parts = []
    parts.append("<h2>What we proved</h2>")

    if not listed:
        parts.append('<p class="none">No proved findings to show. That is '
                     'an honest answer, not a missing one.</p>')
        return parts

    ordered = sorted(
        listed,
        key=lambda one: (
            SEVERITY_ORDER.index(str(one.get("severity") or "info"))
            if str(one.get("severity") or "info") in SEVERITY_ORDER
            else len(SEVERITY_ORDER),
            str(one.get("host") or ""),
        ),
    )

    for one in ordered:
        parts.extend(_finding_block(one, states))

    return parts


def _group_section(listed):
    groups = findings.group_by_root_cause(listed)

    if not groups:
        return []

    parts = []
    parts.append("<h2>Several addresses, one problem</h2>")
    parts.append("<p>The same flaw on more than one address is one ticket, "
                 "not several. Sorted by how many addresses it touches.</p>")

    for group in groups:
        hosts = list(group.get("hosts") or [])
        parts.append('<div class="finding sev-info">')
        parts.append('<p class="what">%s</p>' % escape(group.get("what")))
        parts.append('<p class="why">Found on %d address%s.</p>'
                     % (len(hosts), "" if len(hosts) == 1 else "es"))
        parts.append('<ul class="hosts">%s</ul>'
                     % "".join("<li>%s</li>" % escape(host)
                               for host in hosts))
        parts.append("</div>")

    return parts


def _change_section(change):
    text = changes.explain(change)

    if not text:
        return []

    parts = []
    parts.append("<h2>What changed, and what we are not claiming</h2>")
    parts.append('<pre class="change">%s</pre>' % escape(text))
    return parts


def _decisions_section(store, book):
    """
    Print every decision on record, with the reason attached.

    Nothing is hidden and nothing is deleted. A customer who disagrees
    with one of these can read exactly what we stopped reporting and
    why, which is the whole point of asking for a reason.
    """
    latest = store.latest()

    if not latest:
        return []

    parts = []
    parts.append("<h2>What a human has already decided</h2>")
    parts.append("<p>These are not counted as real findings above, and we "
                 "are not going to keep raising them. The reason under each "
                 "one is the customer's own words, not ours.</p>")

    for code in sorted(latest):
        record = latest[code]
        what = _what_was(book, code)

        parts.append('<div class="finding sev-info">')
        parts.append('<p class="what">%s%s</p>'
                     % (escape(record.get("decision")),
                        " &mdash; %s" % escape(what) if what else ""))

        parts.append('<p class="why"><b>The reason.</b> %s</p>'
                     % escape(record.get("reason")))

        rows = [("Decided on", record.get("decided_at"))]
        if record.get("decided_by"):
            rows.append(("Decided by", record["decided_by"]))
        parts.append(_table(rows))

        parts.append("</div>")

    return parts


def _coverage_section(result):
    tally = result.get("tally") or {}

    parts = []
    parts.append("<h2>What we looked at</h2>")

    if not tally:
        parts.append('<p class="none">This file was built from the saved '
                     'notebook, so it carries no fresh scan numbers. Run '
                     'the hunt to get them.</p>')
        return parts

    parts.append(_table([
        ("Names tried", sum(tally.values())),
        ("Answered for real", tally.get("answered", 0)),
        ("Nothing there", tally.get("not-found", 0)),
        ("Sent us out of scope", tally.get("redirected-out", 0)),
        ("We never asked", tally.get("blocked", 0)),
        ("No answer", tally.get("error", 0)),
    ]))

    return parts


def _bounced_section(book):
    bounced = _bounced(book)

    if not bounced:
        return []

    parts = []
    parts.append("<h2>Where we were sent somewhere we were not allowed</h2>")
    parts.append("<p>These answered, then handed us to another domain. We "
                 "did ask, and we stopped at the door. Approving these "
                 "domains would let us see where they land.</p>")
    parts.append('<ul class="plain">')

    for entry in bounced:
        parts.append("<li>%s &mdash; seen %d time%s. %s</li>"
                     % (escape(entry["host"]), entry["times"],
                        "" if entry["times"] == 1 else "s",
                        escape(entry["reason"])))

    parts.append("</ul>")

    return parts


def _foot():
    parts = []
    parts.append('<div class="foot">')
    parts.append("<h2>How to read this</h2>")
    parts.append('<ul class="plain">')
    parts.append("<li>Every request we made is written out in full to "
                 "evidence/requests.jsonl.</li>")
    parts.append("<li>Nothing on your systems was changed. Every tool we "
                 "ran only read.</li>")
    parts.append("<li>If something here looks wrong, the replay line under "
                 "it tells you how to check it in your own browser.</li>")
    parts.append("</ul>")
    parts.append("</div>")

    return parts


# --------------------------------------------------------------------- page

def render(result, book, store=None):
    """
    Build the whole page as one string.

    One document, styling inside it, no outside files, nothing to
    install. A customer can email it to somebody and it will still open
    exactly like this.
    """
    result = dict(result or {})
    live = not result.get("from_notebook_only")
    domain = str(result.get("domain") or "")
    store = _open_store(store)

    change = change_for(book, result)
    counts = honest_counts(book, change, store)
    states = result.get("states") or {}

    if live:
        listed = list(result.get("findings") or [])
    else:
        listed = counts["real_records"]

    listed = [one for one in listed
              if store.state(code_of(one)) != decisions.FALSE_POSITIVE]

    parts = []
    parts.append("<!doctype html>")
    parts.append('<html lang="en"><head>')
    parts.append('<meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width, '
                 'initial-scale=1">')
    parts.append("<title>TexaTenet hunt report</title>")
    parts.append("<style>%s</style>" % STYLE)
    parts.append("</head><body>")

    parts.append('<div class="head">')
    parts.append("<h1>TexaTenet hunt report</h1>")
    parts.append('<p class="sub">What we looked at, what we proved, and '
                 'what we do not know.</p>')
    parts.append(_table([
        ("Target", domain or "not recorded"),
        ("Generated", _now()),
        ("Built from", "a live run" if live
                       else "the saved notebook, with no new scan"),
    ]))
    parts.append("</div>")

    parts.extend(_counts_section(counts))
    parts.extend(_findings_section(listed, states))
    parts.extend(_group_section(listed))
    parts.extend(_change_section(change))
    parts.extend(_decisions_section(store, book))
    parts.extend(_coverage_section(result))
    parts.extend(_bounced_section(book))

    if result.get("stopped"):
        parts.append("<h2>The hunt was stopped</h2>")
        parts.append("<p>The kill switch was thrown, so the platform stopped "
                     "mid-run. Everything above is real; everything it did "
                     "not reach, it did not reach.</p>")

    parts.extend(_foot())
    parts.append("</body></html>")

    return "".join(parts)


def write(path, text):
    """Write the page. One file, nothing else."""
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)

    return path


def main():
    domain = os.environ.get("TEXATENET_DOMAIN", "github.com")
    path = os.environ.get("TEXATENET_REPORT", REPORT_NAME)

    book = notebook.Notebook("notebook.jsonl")
    result = load_result() or notebook_result(book, domain)

    write(path, render(result, book))

    print("wrote %s" % path)
    print("open it in any browser")


if __name__ == "__main__":
    main()
