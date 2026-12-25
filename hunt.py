"""
hunt.py - the execution platform.

Everything else in this repository is a part. This is the thing that
puts the parts together and runs them, in order, while the Gate watches.

A hunt does seven things, always in this order:

  1. DISCOVER  find which web names really answer
  2. RECORD    write every real find into the Notebook
  3. CONSULT   ask the certificate logs which names have ever existed
  4. RANK      ask the Brain which are worth an attacker's time
  5. TEST      run the Toolbox against the best of them
  6. RECORD    write every finding into the Notebook, once each
  7. REPORT    print a plain-English summary a human can act on

Every stage checks the kill switch before it starts. Every request goes
through the Gate, so scope, rate limiting and evidence are automatic.
Nothing is deleted, because the Notebook is append only.

The scope written on every run carries TWO lists, on purpose.

  approved_domains      the customer's own systems, which is what we
                        were authorised to test
  approved_intel_hosts  public reference services that know things
                        ABOUT the customer, which we only read from

Keeping them apart means the reason recorded against every request says
which one happened. "We touched the customer" is not "we asked a public
certificate log".

The report never rounds a fact up. "We never asked" and "we asked and
got bounced out of scope" are two different sentences, and both are
printed. "New" and "seen before" are two different words too. And
"it is gone" is a fourth thing again, which we only say when we went
back and actually looked.

A name from a certificate log is a LEAD, not a find, and it is never
written into the Notebook as an asset. It is recorded as what it is.

The Notebook is also only allowed to say something once. A story that
has already been told is counted, not told again.

The result of a run is also written to hunt-result.json, which is how
report.py builds the customer's file without running the hunt twice.

Run it by hand with:   python hunt.py
Or point it somewhere else:  TEXATENET_DOMAIN=example.com python hunt.py
"""

import json
import os

import brain
import certlog
import changes
import findings
import gate
import intel
import notebook
import scanner
import toolbox
from findings import FindingLog, fingerprint
from intel import INTEL_SERVICES, intel_hosts


SCOPE_TEMPLATE = {
    "engagement": "texatenet hunt",
    "approved_hosts": [],
    "approved_domains": [],
    "approved_ips": [],
    "approved_intel_hosts": [],
    "max_requests_per_second": 10,
    "evidence_dir": "evidence",
    "max_redirects": 5,
}

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

# The file the customer report reads a finished run out of.
RESULT_NAME = "hunt-result.json"


# --------------------------------------------------------------------- scope

def write_scope(path, domain, approved_hosts=None, requests_per_second=10):
    """
    Write the scope file the Gate reads.

    The scope is written down, never guessed. If a host is not in this
    file, the Gate will not contact it, and no tool can talk it into it.

    Both lists are written every time, from the intel module and the
    arguments, so the file always says exactly what the run was allowed
    to do and nothing is carried over from last time.
    """
    scope = dict(SCOPE_TEMPLATE)
    scope["approved_domains"] = [str(domain).lower().strip().strip(".")]
    scope["approved_hosts"] = sorted(
        {str(host).lower().strip() for host in (approved_hosts or [])}
    )
    scope["approved_intel_hosts"] = intel_hosts()
    scope["max_requests_per_second"] = requests_per_second

    with open(path, "w") as handle:
        json.dump(scope, handle, indent=2)

    return path


# ------------------------------------------------------------------- stage 1

def discover(traffic, book, domain):
    """
    Find which names really answer, and record every real find.

    Returns (finds, tally). The tally counts every outcome, so the
    report can say honestly how much of the scan was noise, how much
    was nothing there, and how much was us getting bounced out of
    scope by a redirect.
    """
    results = scanner.probe(traffic, scanner.candidate_urls(domain))

    tally = {}
    finds = []

    for result in results:
        outcome = result["outcome"]
        tally[outcome] = tally.get(outcome, 0) + 1

        if outcome == "redirected-out":
            # We did make contact. The host answered and then sent us
            # somewhere we had not approved. That is worth writing down,
            # because it is the list of extra domains we may need.
            book.add_event("redirected_out_of_scope",
                           host=result["host"],
                           url=result["url"],
                           reason=result["reason"])
            continue

        if not result["answered"]:
            continue

        finds.append(result)
        book.add_asset({
            "host": result["host"],
            "url": result["url"],
            "status": result["status"],
            "title": result["title"],
            "server": result["server"],
            "source": "web_discovery",
        })

    return finds, tally


# ------------------------------------------------------------------- stage 3

def _consult_the_certificate_logs(traffic, book, domain):
    """
    Ask the public certificate logs which names have ever been issued.

    A name in a certificate log is a LEAD, not a find. The log says a
    certificate was once issued for that name. It does not say the name
    answers today, and it may be long dead. So nothing here becomes an
    asset and nothing here becomes a finding.

    What came back is written down once, with the count and the names,
    and a human decides what to do with it.

    A certificate log that is slow, down, or refusing us is recorded as
    exactly that. It never stops the hunt, and it is never reported as
    "there are no other hosts".
    """
    if traffic.is_killed():
        book.add_event("certificate_log_skipped", domain=domain,
                       reason="the kill switch was on")
        return None

    try:
        result = certlog.lookup(traffic, domain)
    except Exception as exc:
        book.add_event("certificate_log_error", domain=domain,
                       error="%s: %s" % (type(exc).__name__, exc))
        return None

    book.add_event("certificate_log_checked",
                   domain=domain,
                   outcome=result["outcome"],
                   names_seen=result["count"],
                   names=result["names"],
                   inside=result["inside"],
                   outside=result["outside"],
                   problem=result["problem"])

    return result


def _last_certificate_log(book):
    """
    The most recent thing the certificate logs told us, or None.

    Read back out of the Notebook rather than passed in, so the report
    and the history can never disagree about what happened.
    """
    for event in reversed(book.events()):
        if event.get("event") == "certificate_log_checked":
            return event

    return None


def targets_from(finds, ranked):
    """
    Turn the Brain's ranking into a list of things to test.

    Best first. Each target carries its own locked addresses, because a
    locked door is worth trying six other spellings of.
    """
    by_host = {}
    for result in finds:
        by_host.setdefault(result["host"], []).append(result)

    targets = []
    for entry in ranked:
        host = entry.get("host")
        results = by_host.get(host)
        if not results:
            continue

        targets.append({
            "host": host,
            "interest": entry.get("interest", 0),
            "why": entry.get("why", []),
            "locked_urls": [
                result["url"] for result in results
                if result.get("status") in toolbox.LOCKED_STATUSES
            ],
        })

    return targets


def _record_blind_spots(book, blind_spots):
    """
    Write down the fact that an address answered everything the same.
    """
    for blind_spot in blind_spots:
        evidence = blind_spot.get("evidence") or {}

        book.add_event("host_answers_everything_the_same",
                       host=blind_spot.get("host"),
                       tool=blind_spot.get("tool"),
                       status=evidence.get("status"),
                       response_bytes=evidence.get("response_bytes"),
                       answers_that_were_identical=(
                           blind_spot.get("answers_that_were_identical")))


def _announce_changes(book, change):
    """
    Record, once, that an address changed under us.

    The first time we see it, we tell the customer. Every night after,
    we count it quietly instead of telling the same story again.
    """
    announced = change.get("announced") or set()

    for row in change.get("unstable") or []:
        host = row.get("host")

        if not host or host in announced:
            continue

        book.add_event("target_changed_under_us",
                       host=host,
                       known=row.get("known"),
                       gone=row.get("gone"))

    return announced


# ------------------------------------------------------------------- stage 5

def test_targets(traffic, book, targets, limit=3):
    """
    Run every card in the Toolbox against the best addresses.

    A tool that breaks is written down and skipped. It does not stop the
    hunt, because one broken tool is not a reason to stop looking.
    The kill switch does stop the hunt.

    A pile of identical answers is replaced by one honest finding, so a
    rate limiter cannot pretend to be forty separate locked doors.

    Every finding gets a fingerprint. A finding we have already written
    down is NOT written a second time; an event is written instead.

    A story we have already told is not told again.

    Returns (findings, states, gone, tested_hosts, stopped).
    """
    produced_findings = []
    states = {}
    tested = []
    stopped = False

    log = FindingLog(book)

    for target in targets[:limit]:
        tested.append(target["host"])

        for tool_card in toolbox.all_cards():
            if traffic.is_killed():
                stopped = True
                break

            try:
                produced = toolbox.run_tool(tool_card.name, traffic, target)
            except Exception as exc:
                book.add_event(
                    "tool_error",
                    tool=tool_card.name,
                    host=target["host"],
                    error="%s: %s" % (type(exc).__name__, exc),
                )
                continue

            kept, blind_spots = changes.collapse(produced)

            if blind_spots:
                _record_blind_spots(book, blind_spots)
                produced = list(kept) + list(blind_spots)
            else:
                produced = kept

            for one in produced:
                one["fingerprint"] = fingerprint(one)
                state, code = log.record(one)
                one["state"] = state
                states[code] = state
                produced_findings.append(one)

        if stopped:
            break

    codes_now = set(states)
    gone = []
    reported = changes.already_reported_gone(book.events())

    for code in log.went_missing(codes_now):
        detail = log.describe(code)
        detail["fingerprint"] = code
        gone.append(detail)

        if code in reported:
            continue

        book.add_event("finding_gone",
                       fingerprint=code,
                       tool=detail.get("tool"),
                       host=detail.get("host"),
                       what=detail.get("what"))

    return produced_findings, states, gone, tested, stopped


# ------------------------------------------------------- the whole platform

def run_stages(traffic, book, domain, test_limit=3):
    """
    The seven stages, given a Gate and a Notebook.

    Split out from hunt() so it can be tested without any internet.
    """
    book.add_event("hunt_started", domain=domain,
                   tools=len(toolbox.all_cards()))

    if traffic.is_killed():
        book.add_event("hunt_stopped", domain=domain,
                       reason="the kill switch was already on")
        return {"domain": domain, "stopped": True, "finds": [],
                "tally": {}, "ranked": [], "tested": [], "findings": [],
                "states": {}, "gone": [], "change": None,
                "certificate_log": None}

    finds, tally = discover(traffic, book, domain)
    book.add_event("discovery_finished", domain=domain, finds=len(finds),
                   tally=json.dumps(tally, sort_keys=True))

    certificate_log = _consult_the_certificate_logs(traffic, book, domain)

    ranked = brain.prioritize(book.hosts(), domain)
    targets = targets_from(finds, ranked)

    produced, states, gone, tested, stopped = test_targets(
        traffic, book, targets, limit=test_limit)

    # Work out what the platform is allowed to claim, then record the
    # part of it that the customer has not been told about yet.
    change = changes.analyse(book.findings(), produced, tested,
                             book.events())

    _announce_changes(book, change)

    book.add_event("hunt_finished", domain=domain, stopped=stopped,
                   tested=len(tested), findings=len(produced))

    return {"domain": domain, "stopped": stopped, "finds": finds,
            "tally": tally, "ranked": ranked, "tested": tested,
            "findings": produced, "states": states, "gone": gone,
            "change": change, "certificate_log": certificate_log}


def hunt(domain, scope_path="scope.json", notebook_path="notebook.jsonl",
         kill_file="KILLED", requests_per_second=10, test_limit=3):
    """Write the scope, open the Gate, and run the whole platform."""
    write_scope(scope_path, domain, requests_per_second=requests_per_second)

    traffic = gate.Gate(scope_path, kill_file=kill_file)
    book = notebook.Notebook(notebook_path)

    return run_stages(traffic, book, domain, test_limit=test_limit)


# ------------------------------------------------------------------ stage 7

def _count_states(states):
    counts = {}
    for state in states.values():
        counts[state] = counts.get(state, 0) + 1
    return counts


def _bounced_once(book):
    """
    One entry per address we were bounced out of scope by.

    The Notebook now keeps history, so the same address appears once
    for every run. Printing it three times would make one fact look
    like three, so we count instead.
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


def build_report(result, book):
    """A plain-English report. Nothing in it needs a security background."""
    domain = result["domain"]
    tally = result["tally"]
    finds = result["finds"]
    ranked = result["ranked"]
    produced = result["findings"]
    states = result.get("states") or {}
    tested = result["tested"]

    counts = _count_states(states)

    change = result.get("change")

    if change is None:
        change = changes.analyse(book.findings(), produced, tested,
                                 book.events())

    lines = []
    lines.append("=" * 68)
    lines.append("TEXATENET HUNT REPORT")
    lines.append("=" * 68)
    lines.append("domain         %s" % domain)
    lines.append("names tried    %d" % sum(tally.values()))
    lines.append("")

    lines.append("STEP 1 AND 2 - WHAT ACTUALLY ANSWERED")
    lines.append("  real finds             %d" % tally.get("answered", 0))
    lines.append("  nothing there          %d" % tally.get("not-found", 0))
    lines.append("  sent us out of scope   %d" % tally.get("redirected-out", 0))
    lines.append("  never asked            %d" % tally.get("blocked", 0))
    lines.append("  no answer              %d" % tally.get("error", 0))
    lines.append("")

    for found in finds:
        detail = []
        if found["title"]:
            detail.append("title: %s" % found["title"])
        if found["server"]:
            detail.append("server: %s" % found["server"])
        suffix = ("   " + " | ".join(detail)) if detail else ""
        lines.append("  FINDS  %-30s HTTP %-4s%s"
                     % (found["host"], found["status"], suffix))
    lines.append("")

    bounced = _bounced_once(book)

    if bounced:
        lines.append("  These answered, then sent us somewhere we had NOT")
        lines.append("  approved. We did ask. Approving these domains would")
        lines.append("  let us see where they land:")
        for entry in bounced:
            lines.append("    %-30s seen %d time%s"
                         % (entry["host"], entry["times"],
                            "" if entry["times"] == 1 else "s"))
            lines.append("        %s" % entry["reason"])
        lines.append("")

    consulted = _last_certificate_log(book)

    if consulted:
        lines.append("STEP 3 - WHAT THE CERTIFICATE LOGS KNOW")
        lines.append("  outcome            %s" % consulted.get("outcome"))
        lines.append("  names seen         %s" % consulted.get("names_seen"))
        lines.append("  inside scope       %s" % len(consulted.get("inside")
                                                       or []))
        lines.append("  outside scope      %s" % len(consulted.get("outside")
                                                       or []))

        if consulted.get("problem"):
            lines.append("  problem            %s" % consulted["problem"])

        lines.append("")
        lines.append("  A name in a certificate log is a LEAD, not a find.")
        lines.append("  It says a certificate was once issued for that name.")
        lines.append("  It does not say the name answers today.")
        lines.append("")

    lines.append("STEP 4 - WHAT THE BRAIN RANKED FIRST")
    interesting = [entry for entry in ranked if entry.get("interest", 0) > 0]
    if not interesting:
        lines.append("  nothing stood out yet")
    for entry in interesting[:5]:
        lines.append("  %-30s interest %d"
                     % (entry["host"], entry["interest"]))
        for reason in entry["why"]:
            lines.append("      - %s" % reason)
    lines.append("")

    lines.append("STEP 5 - WHAT WE ACTUALLY TESTED")
    if not tested:
        lines.append("  nothing, because the kill switch was on")
    for host in tested:
        lines.append("  %s" % host)
    lines.append("")

    lines.append("STEP 6 - WHAT WE PROVED")
    lines.append("  new this run            %d"
                 % counts.get(findings.STATE_NEW, 0))
    lines.append("  seen on an earlier run  %d"
                 % counts.get(findings.STATE_SEEN_AGAIN, 0))
    lines.append("  did not come back       %d" % len(change["gone"]))
    lines.append("  did not re-check        %d" % len(change["not_retested"]))
    lines.append("")

    if not produced:
        lines.append("  no findings this run")
    else:
        by_severity = {}
        for one in produced:
            by_severity[one["severity"]] = \
                by_severity.get(one["severity"], 0) + 1
        for severity in SEVERITY_ORDER:
            if severity in by_severity:
                lines.append("  %-9s %d" % (severity, by_severity[severity]))
        lines.append("")

        for one in produced:
            mark = ""
            if states.get(one.get("fingerprint")) == findings.STATE_SEEN_AGAIN:
                mark = "   (also seen on an earlier run)"
            lines.append("  [%s] %s%s" % (one["severity"], one["what"], mark))
            lines.append("      why      : %s" % one["why_it_matters"])
            lines.append("      evidence : HTTP %s, %s bytes"
                         % (one["evidence"].get("status"),
                            one["evidence"].get("response_bytes")))
            if one["evidence"].get("redirected_to"):
                lines.append("      sent to  : %s"
                             % one["evidence"]["redirected_to"])
            lines.append("      replay   : %s" % one["replay"])
    lines.append("")

    explanation = changes.explain(change)
    if explanation:
        lines.append(explanation)
        lines.append("")

    grouped = findings.group_by_root_cause(produced)
    if grouped:
        lines.append("WHAT IS ACTUALLY ONE PROBLEM")
        lines.append("The same flaw on several addresses is one ticket, not")
        lines.append("several. Sorted by how many addresses it touches.")
        lines.append("")
        for group in grouped:
            lines.append("  %s" % group["what"])
            lines.append("      tool : %s" % group["tool"])
            lines.append("      %d address%s"
                         % (len(group["hosts"]),
                            "" if len(group["hosts"]) == 1 else "es"))
            for host in group["hosts"]:
                lines.append("        %s" % host)
            lines.append("")

    if result["stopped"]:
        lines.append("THE HUNT WAS STOPPED BY THE KILL SWITCH")
        lines.append("")

    lines.append(book.summary())
    lines.append("")
    lines.append("Every request above is written to evidence/requests.jsonl.")
    lines.append("=" * 68)

    return "\n".join(lines)


# ------------------------------------------------------- what the report reads

def save_result(result, path=RESULT_NAME):
    """
    Write the part of a finished run that the customer report needs.

    report.py builds the file the customer opens. Running the whole
    hunt a second time to fill it would cost another few hundred
    requests, so the run hands its result over in a small file instead.

    Only the keys the report actually reads are saved, and every one of
    them is already plain text or a number, so this can never fail on a
    set or a date.
    """
    saved = {
        "domain": str(result.get("domain") or ""),
        "stopped": bool(result.get("stopped")),
        "tally": dict(result.get("tally") or {}),
        "tested": list(result.get("tested") or []),
        "findings": list(result.get("findings") or []),
        "states": dict(result.get("states") or {}),
        "from_notebook_only": False,
    }

    with open(path, "w") as handle:
        json.dump(saved, handle)

    return path


def main():
    domain = os.environ.get("TEXATENET_DOMAIN", "github.com")
    test_limit = int(os.environ.get("TEXATENET_TEST_LIMIT", "3"))

    result = hunt(domain, test_limit=test_limit)
    book = notebook.Notebook("notebook.jsonl")

    save_result(result)
    print(build_report(result, book))


if __name__ == "__main__":
    main()
