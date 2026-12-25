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

This file also decides when a pile of answers is really one answer,
when a story has already been told once and should not be told again
every night, and when a pile of OLD findings was never real in the
first place.

It changes nothing and writes nothing. It only decides what the
platform is allowed to say.
"""

import findings


# How many identical answers on one address means we are not really
# seeing the address at all. Below this we say nothing rather than
# guess from a handful.
UNIFORM_MINIMUM = 5

# How many identical answers before we stop treating them as separate
# findings and record one honest fact instead.
COLLAPSE_MINIMUM = 10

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


def tool_of(record):
    """The tool that produced one finding."""
    return str(record.get("tool") or "?")


def _answer_of(record):
    """
    What one finding actually saw: the answer code and its size.

    Two answers that share both are very likely the same answer,
    whatever question was asked to get it.
    """
    evidence = record.get("evidence") or {}
    return (evidence.get("status"), evidence.get("response_bytes"))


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


def _blind_spot(host, tool, status, size, count):
    """
    The one honest fact that replaces a pile of identical answers.

    It is shaped exactly like every other finding, so the rest of the
    platform never has to treat it as a special case.
    """
    return {
        "record_type": "finding",
        "tool": tool,
        "host": host,
        "url": "https://" + host,
        "severity": "info",
        "what": ("This address gave the same answer to %d questions: "
                 "HTTP %s, %s bytes, every single time"
                 % (count, status, size)),
        "why_it_matters": ("one answer to many questions means something in "
                           "front of the site is answering on the site's "
                           "behalf, so we cannot see what is really behind "
                           "it, and we are not going to claim a separate "
                           "finding for every question we asked"),
        "evidence": {
            "status": status,
            "response_sha256": "",
            "response_bytes": size,
            "response_headers": {},
            "preview": "",
            "redirected_to": "",
            "answers_that_were_identical": count,
        },
        "replay": ("Open several different addresses on https://%s and "
                   "compare the answers. If they are byte for byte the same, "
                   "the site is not answering per address." % host),
        "needs_human_review": False,
        "answers_that_were_identical": count,
    }


def _group_by_answer(records):
    """
    Pile up findings by the answer they saw, keeping the order they
    arrived in so the output is stable from run to run.
    """
    groups = {}
    order = []

    for record in records or []:
        key = (host_of(record), tool_of(record), _answer_of(record))

        if key not in groups:
            groups[key] = []
            order.append(key)

        groups[key].append(record)

    return groups, order


def _another_answer_exists(groups, key):
    """
    True when the same tool on the same address gave a DIFFERENT
    answer to some other question.

    If it did, the address really is answering per question, and a
    shared answer to a handful of them is a real answer, not a wall.
    """
    for other in groups:
        if other[0] != key[0]:
            continue
        if other[1] != key[1]:
            continue
        if other != key:
            return True

    return False


def collapse(produced, minimum=COLLAPSE_MINIMUM):
    """
    Turn a pile of identical answers into one honest finding.

    Forty-one different addresses that all come back with the same code
    and the same number of bytes are not forty-one separate doors.
    They are one answer to forty-one questions, which almost always
    means something in front of the site is answering on its behalf: a
    rate limiter, a firewall, or a catch-all page.

    Recording forty-one facts about that is forty facts too many, and
    it drowns the findings that are real.

    Only an address where EVERY answer from one tool is identical gets
    collapsed. An address that answers some questions one way and
    others another way is answering per question, so we leave it alone.

    Returns (kept, blind_spots). blind_spots is a list, and is empty
    when there is nothing to collapse.
    """
    groups, order = _group_by_answer(produced)

    keep = []
    blind_spots = []

    for key in order:
        members = groups[key]

        if len(members) < minimum:
            keep.extend(members)
            continue

        if _another_answer_exists(groups, key):
            keep.extend(members)
            continue

        host, tool, answer = key
        blind_spots.append(
            _blind_spot(host, tool, answer[0], answer[1], len(members)))

    return keep, blind_spots


def suspect_piles(records, minimum=COLLAPSE_MINIMUM):
    """
    Find OLD findings that were almost certainly one answer.

    A pile of findings on one address, from one tool, all carrying the
    same answer code and the same number of bytes, is not a pile. It is
    one answer, written down once per question we asked.

    This looks at everything we have EVER recorded, so it can explain
    findings from runs that happened before we knew to look. It is how
    forty-one rate limiter answers get put back into one box.

    Returns a list of {"host", "tool", "status", "bytes", "count"},
    biggest first.
    """
    groups, order = _group_by_answer(records)

    rows = []

    for key in order:
        members = groups[key]

        if len(members) < minimum:
            continue

        if _another_answer_exists(groups, key):
            continue

        rows.append({
            "host": key[0],
            "tool": key[1],
            "status": key[2][0],
            "bytes": key[2][1],
            "count": len(members),
        })

    rows.sort(key=lambda row: (-row["count"], row["host"]))

    return rows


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
        answers.setdefault(host_of(record), []).append(_answer_of(record))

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


def already_reported_gone(events):
    """
    The codes we have already told the truth about once.

    A finding that is missing tends to stay missing, so telling the
    same story again every night would fill the Notebook without
    adding a single new fact. We say it once, and count it every night
    after that.
    """
    reported = set()

    for event in events or []:
        if not isinstance(event, dict):
            continue
        if event.get("event") != "finding_gone":
            continue

        code = event.get("fingerprint")
        if code:
            reported.add(code)

    return reported


def already_announced(events):
    """
    The addresses we have already told the customer about.

    "The site changed under us" is worth saying once. Saying it every
    night for months is not information, it is noise.
    """
    announced = set()

    for event in events or []:
        if not isinstance(event, dict):
            continue
        if event.get("event") != "target_changed_under_us":
            continue

        host = event.get("host")
        if host:
            announced.add(host)

    return announced


def analyse(known, produced, tested_hosts, events=None):
    """
    Everything at once, in one call.

    This is what the report uses. Splitting it out means the report
    never has to remember the order of the calls, and it means the
    whole judgement can be tested in one place.
    """
    buckets = split(known, produced, tested_hosts)

    piles_by_host = {}
    for pile in suspect_piles(known):
        piles_by_host[pile["host"]] = pile

    return {
        "gone": buckets["gone"],
        "not_retested": buckets["not_retested"],
        "unstable": unstable_hosts(known, buckets["gone"]),
        "uniform": uniform_hosts(produced),
        "piles_by_host": piles_by_host,
        "announced": already_announced(events),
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
    piles_by_host = change.get("piles_by_host") or {}
    announced = change.get("announced") or set()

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
        lines.append("  WHAT ACTUALLY HAPPENED TO THESE")
        for row in unstable:
            lines.append("    %-30s %d of %d did not come back"
                         % (row["host"], row["gone"], row["known"]))

            pile = piles_by_host.get(row["host"])

            if pile is None:
                lines.append("        We do not know why. The address answered")
                lines.append("        differently this time, and we have no")
                lines.append("        better explanation than that.")
                lines.append("")
                continue

            lines.append("        We think these were never real. %d findings"
                         % pile["count"])
            lines.append("        on this address, all from one tool, all came")
            lines.append("        back with HTTP %s and %s bytes."
                         % (pile["status"], pile["bytes"]))
            lines.append("        That is one answer written down once per")
            lines.append("        question, not %d separate findings."
                         % pile["count"])
            lines.append("        Most likely something in front of the site")
            lines.append("        was answering on the site's behalf, such as")
            lines.append("        a rate limiter or a firewall.")
            lines.append("")

        new_ones = [row for row in unstable
                    if row["host"] not in announced]

        if new_ones:
            lines.append("  THE TARGET CHANGED UNDER US")
            lines.append("  Most of what we knew about these addresses vanished")
            lines.append("  in a single run. When that many go at once, the")
            lines.append("  honest reading is that the site changed, or started")
            lines.append("  refusing us, not that dozens of problems were")
            lines.append("  fixed overnight.")
            for row in new_ones:
                lines.append("    %-30s %d of %d"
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
