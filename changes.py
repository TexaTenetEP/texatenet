"""
changes.py - what changed, and how much of it should we believe?

Now that the platform has memory, every run can compare itself with
every run before it. That is powerful, and it is also dangerous,
because "this is not here any more" has several very different
meanings:

  gone          we went back and looked, and it really is not there
  not retested  we did not go back and look at all
  set aside     we worked out it was never as many findings as it looked
  unstable      most of one address vanished at once, so the address
                changed or started refusing us
  uniform       every answer from one address came back identical, so
                something in front of the site is answering for it and
                we cannot see behind it

This file also decides when a pile of answers is really one answer,
and when a story has already been told once and should not be told
again every night.

It changes nothing and writes nothing. It only decides what the
platform is allowed to say.
"""

import findings


# How many identical answers on one address means we are not really
# seeing the address at all. Below this we say nothing rather than
# guess from a handful.
UNIFORM_MINIMUM = 5

# How many answers before we stop treating them as separate findings.
COLLAPSE_MINIMUM = 10

# How far apart two answer sizes may be and still be the same answer.
# A page that says "you have made too many requests" changes its length
# by a byte or two every time, and that does not make it a different
# answer.
SAME_ANSWER_SPREAD = 256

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


def status_of(record):
    """The answer code one finding saw, or None if it saw nothing."""
    evidence = record.get("evidence") or {}
    return evidence.get("status")


def size_of(record):
    """How many bytes one finding came back with, or None."""
    evidence = record.get("evidence") or {}
    return evidence.get("response_bytes")


def _is_a_number(value):
    """True for a real number, and not for True or False."""
    return isinstance(value, int) and not isinstance(value, bool)


def _answer_of(record):
    """
    What one finding actually saw: the answer code and its size.

    Used for the live run, where a byte for byte match means the same
    page came back.
    """
    return (status_of(record), size_of(record))


def _largest_close_cluster(records, spread):
    """
    The biggest group of answers whose sizes are all close together.

    A page that says "you have made too many requests" changes its
    length by a byte or two every single time. Sorting by size and
    keeping the longest run that fits inside the spread finds that
    group, without being thrown off by answers that are genuinely a
    different size.

    Records with no size at all are always included, because we cannot
    judge them, and over-explaining is better than under-explaining.
    """
    sized = []
    unsized = []

    for record in records:
        size = size_of(record)

        if _is_a_number(size):
            sized.append((size, record))
        else:
            unsized.append(record)

    if not sized:
        return list(records)

    sized.sort(key=lambda pair: pair[0])

    best_start = 0
    best_end = 0
    start = 0

    for end in range(len(sized)):
        if sized[end][0] - sized[start][0] > spread:
            start = end

        if (end - start) > (best_end - best_start):
            best_start = start
            best_end = end

    cluster = [pair[1] for pair in sized[best_start:best_end + 1]]
    cluster.extend(unsized)

    return cluster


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
                   "compare the answers. If they are nearly the same, the "
                   "site is not answering per address." % host),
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


def suspect_piles(records, minimum=COLLAPSE_MINIMUM,
                  spread=SAME_ANSWER_SPREAD):
    """
    Find OLD findings that were almost certainly one answer.

    The answer code has to match exactly. The size only has to be
    CLOSE, because a page that says "you have made too many requests"
    changes its length by a byte or two every time, and that does not
    make it a different answer.

    This looks at everything we have EVER recorded, so it can explain
    findings from runs that happened before we knew to look.

    Returns a list of rows, biggest first. Each row carries the codes
    of the findings inside it, so the caller can set them aside.
    """
    groups = {}
    order = []

    for record in records or []:
        key = (host_of(record), tool_of(record))

        if key not in groups:
            groups[key] = []
            order.append(key)

        groups[key].append(record)

    rows = []

    for key in order:
        group = groups[key]

        statuses = set()
        for record in group:
            statuses.add(status_of(record))

        if len(statuses) != 1:
            continue

        cluster = _largest_close_cluster(group, spread)

        codes = set()
        for record in cluster:
            codes.add(code_of(record))

        if len(codes) < minimum:
            continue

        sizes = [size_of(record) for record in cluster
                 if _is_a_number(size_of(record))]

        rows.append({
            "host": key[0],
            "tool": key[1],
            "status": list(statuses)[0],
            "count": len(codes),
            "smallest": min(sizes) if sizes else None,
            "largest": max(sizes) if sizes else None,
            "codes": codes,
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

    Forty paths that all come back with the same code and nearly the
    same number of bytes are not forty separate doors. They are one
    answer to forty questions, which usually means something in front
    of the site is answering on the site's behalf.

    Returns a list of {"host", "count", "status", "smallest", "largest"}.
    """
    answers = {}

    for record in produced or []:
        answers.setdefault(host_of(record), []).append(
            (status_of(record), size_of(record)))

    rows = []

    for host, given in answers.items():
        if len(given) < minimum:
            continue

        statuses = set(status for status, size in given)
        if len(statuses) != 1:
            continue

        sizes = [size for status, size in given if _is_a_number(size)]

        if sizes and (max(sizes) - min(sizes)) > SAME_ANSWER_SPREAD:
            continue

        rows.append({"host": host, "count": len(given),
                     "status": list(statuses)[0],
                     "smallest": min(sizes) if sizes else None,
                     "largest": max(sizes) if sizes else None})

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

    Findings we have worked out were one answer in disguise are put in
    a box and left there. They are not compared again, so they stop
    reappearing every night as things that vanished.
    """
    piles = suspect_piles(known)

    asides = set()
    for pile in piles:
        asides.update(pile["codes"])

    set_aside = []
    worth_comparing = []

    for record in known or []:
        if code_of(record) in asides:
            set_aside.append(record)
        else:
            worth_comparing.append(record)

    buckets = split(worth_comparing, produced, tested_hosts)

    return {
        "gone": buckets["gone"],
        "not_retested": buckets["not_retested"],
        "set_aside": set_aside,
        "piles": piles,
        "unstable": unstable_hosts(worth_comparing, buckets["gone"]),
        "uniform": uniform_hosts(produced),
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
    set_aside = change.get("set_aside") or []
    piles = change.get("piles") or []
    unstable = change.get("unstable") or []
    uniform = change.get("uniform") or []
    announced = change.get("announced") or set()

    piled_hosts = set(pile["host"] for pile in piles)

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

    if piles:
        lines.append("  WE PUT SOME OLD FINDINGS IN ONE BOX")
        lines.append("  These were never as many findings as they looked like.")
        for pile in piles:
            lines.append("    %-30s %d findings, all HTTP %s"
                         % (pile["host"], pile["count"], pile["status"]))
            lines.append("        between %s and %s bytes"
                         % (pile["smallest"], pile["largest"]))
        lines.append("")
        lines.append("  One answer, written down once for every question we")
        lines.append("  asked. Most likely something in front of the site was")
        lines.append("  answering on the site's behalf, such as a rate limiter")
        lines.append("  or a firewall. We have stopped comparing them, so they")
        lines.append("  will not keep reappearing as things that vanished.")
        lines.append("")

    if unstable:
        lines.append("  WHAT ACTUALLY HAPPENED TO THESE")
        for row in unstable:
            lines.append("    %-30s %d of %d did not come back"
                         % (row["host"], row["gone"], row["known"]))

            if row["host"] in piled_hosts:
                lines.append("        See the box above. These are the same")
                lines.append("        answer being counted again.")
                lines.append("")
                continue

            lines.append("        We do not know why. The address answered")
            lines.append("        differently this time, and we have no")
            lines.append("        better explanation than that.")
            lines.append("")

        new_ones = [row for row in unstable
                    if row["host"] not in announced
                    and row["host"] not in piled_hosts]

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
        lines.append("  and nearly the same size. That is one answer to many")
        lines.append("  questions, and it usually means something in front of")
        lines.append("  the site is answering on the site's behalf.")
        for row in uniform:
            lines.append("    %-30s %d answers, all HTTP %s, between %s and %s"
                         " bytes"
                         % (row["host"], row["count"], row["status"],
                            row["smallest"], row["largest"]))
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

    if set_aside and not piles:
        lines.append("  %d OLD FINDINGS ARE IN ONE BOX AND NOT COMPARED"
                     % len(set_aside))
        lines.append("")

    return "\n".join(lines)

