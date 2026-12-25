"""
changes.py - what changed, and how much of it should we believe?

Now that the platform has memory, every run can compare itself with
every run before it. That is powerful, and it is also dangerous,
because "this is not here any more" has several very different
meanings:

  gone          we went back and looked, and it really is not there
  not retested  we did not go back and look at all
  unstable      most of one address vanished at once, so the address
                changed or started refusing us, and listing forty
                items would be a wall of bad news that means nothing
  uniform       every answer from one address came back identical, so
                something in front of the site is answering for it and
                we cannot see behind it

This file works out which of those we are looking at. It changes
nothing and writes nothing. It only decides what the report is
allowed to say.
"""

import findings


# How many identical answers on one address means we are not really
# seeing the address at all. Below this we say nothing rather than
# guess from a handful.
UNIFORM_MINIMUM = 5

# How many findings must vanish from one address before we call the
# address itself unstable rather than dozens of separate fixes.
UNSTABLE_MINIMUM = 5

# The share of one address's history that must vanish before we call
# the address unstable rather than a handful of fixes.
UNSTABLE_SHARE = 0.75

# How many "did not come back" items the report lists one by one
# before it collapses them into a single honest sentence.
LIST_LIMIT = 15


def code_of(record):
    """The stable code for one finding, stamped or not."""
    return record.get("fingerprint") or findings.fingerprint(record)


def host_of(record):
    """The address one finding belongs to."""
    return str(record.get("host") or "")


def split(known, produced, tested_hosts):
    """
    Sort everything we knew before into two honest buckets.

    known      every finding we have ever recorded
    produced   the findings this run proved
    tested     the addresses this run actually went to

    Returns {"gone": [...], "not_retested": [...]}.

    A finding only counts as gone if we went back to its address and
    looked. If we did not go back, we say so, and we claim nothing.
    """
    tested = {str(host) for host in (tested_hosts or [])}

    seen = set()
    for record in produced or []:
        seen.add(code_of(record))

    gone = []
    not_retested = []

    for record in known or []:
        if code_of(record) in seen:
            continue

        if host_of(record) in tested:
            gone.append(record)
        else:
            not_retested.append(record)

    return {"gone": gone, "not_retested": not_retested}


def unstable_hosts(known, gone, minimum=UNSTABLE_MINIMUM,
                   share=UNSTABLE_SHARE):
    """
    Find addresses that changed wholesale rather than getting fixed.

    When most of what we knew about one address disappears in a single
    run, the honest reading is that the address changed, or started
    refusing us. It is almost never dozens of separate problems being
    repaired overnight.

    Returns a list of {"host", "known", "gone"}, worst first.
    """
    known_by_host = {}
    for record in known or []:
        known_by_host.setdefault(host_of(record), set()).add(code_of(record))

    gone_by_host = {}
    for record in gone or []:
        gone_by_host.setdefault(host_of(record), set()).add(code_of(record))

    rows = []

    for host, codes in known_by_host.items():
        if not codes:
            continue

        missing = gone_by_host.get(host) or set()

        if len(missing) < minimum:
            continue

        if float(len(missing)) / float(len(codes)) < share:
            continue

        rows.append({"host": host, "known": len(codes),
                     "gone": len(missing)})

    rows.sort(key=lambda row: (-row["gone"], row["host"]))

    return rows


def uniform_hosts(produced, minimum=UNIFORM_MINIMUM):
    """
    Find addresses that answered every question the same way.

    Forty paths that all come back with the same code and the same
    number of bytes are not forty separate doors. They are one answer
    to forty questions, which usually means something in front of the
    site is answering on the site's behalf, and we cannot see behind it.

    Returns a list of {"host", "count", "status", "bytes"}.
    """
    answers = {}

    for record in produced or []:
        evidence = record.get("evidence") or {}
        answers.setdefault(host_of(record), []).append(
            (evidence.get("status"), evidence.get("response_bytes")))

    rows = []

    for host, given in answers.items():
        if len(given) < minimum:
            continue

        if len(set(given)) != 1:
            continue

        status, size = given[0]
        rows.append({"host": host, "count": len(given),
                     "status": status, "bytes": size})

    rows.sort(key=lambda row: (-row["count"], row["host"]))

    return rows


def analyse(known, produced, tested_hosts):
    """
    Everything at once, in one call.

    This is what the report uses. Splitting it out means the report
    never has to remember the order of the calls, and it means the
    whole judgement can be tested in one place.
    """
    buckets = split(known, produced, tested_hosts)

    return {
        "gone": buckets["gone"],
        "not_retested": buckets["not_retested"],
        "unstable": unstable_hosts(known, buckets["gone"]),
        "uniform": uniform_hosts(produced),
    }


def explain(change):
    """
    Plain English about what changed, for a human with no security
    background. Every sentence here is one the evidence supports, and
    not one more.
    """
    gone = change.get("gone") or []
    not_retested = change.get("not_retested") or []
    unstable = change.get("unstable") or []
    uniform = change.get("uniform") or []

    lines = []

    if not_retested:
        lines.append("  WE DID NOT GO BACK AND LOOK AT THESE")
        lines.append("  They sit on addresses this run did not test, so we")
        lines.append("  claim nothing about them. They are simply unchecked.")
        by_host = {}
        for detail in not_retested:
            host = detail.get("host") or "?"
            by_host[host] = by_host.get(host, 0) + 1
        for host in sorted(by_host):
            lines.append("    %-30s %d" % (host, by_host[host]))
        lines.append("")

    if unstable:
        lines.append("  THE TARGET CHANGED UNDER US")
        lines.append("  Most of what we knew about these addresses vanished in")
        lines.append("  a single run. When that many go at once, the honest")
        lines.append("  reading is that the site changed or started refusing")
        lines.append("  us, not that dozens of problems were fixed overnight.")
        lines.append("  Listing them one by one would look like a wall of bad")
        lines.append("  news and mean very little, so we do not.")
        for row in unstable:
            lines.append("    %-30s %d of %d did not come back"
                         % (row["host"], row["gone"], row["known"]))
        lines.append("")

    if uniform:
        lines.append("  WE CANNOT SEE BEHIND THESE ADDRESSES")
        lines.append("  Every answer from these came back with the same code")
        lines.append("  and the same number of bytes. That is one answer to")
        lines.append("  many questions, and it usually means something in front")
        lines.append("  of the site is answering on the site's behalf.")
        for row in uniform:
            lines.append("    %-30s %d answers, all HTTP %s, all %s bytes"
                         % (row["host"], row["count"],
                            row["status"], row["bytes"]))
        lines.append("")

    if gone and not unstable:
        lines.append("  THESE WERE FOUND BEFORE AND DID NOT COME BACK")
        lines.append("  We went back and looked. We do not claim they are")
        lines.append("  fixed. We only say they did not turn up this time.")
        for detail in gone[:LIST_LIMIT]:
            lines.append("    %s on %s"
                         % (detail.get("what"), detail.get("host")))
        if len(gone) > LIST_LIMIT:
            lines.append("    ... and %d more, all still in the notebook"
                         % (len(gone) - LIST_LIMIT))
        lines.append("")

    return "\n".join(lines)
