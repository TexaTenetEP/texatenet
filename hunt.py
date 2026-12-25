"""
hunt.py - the execution platform.

Everything else in this repository is a part. This is the thing that
puts the parts together and runs them, in order, while the Gate watches.

A hunt does six things, always in this order:

  1. DISCOVER  find which web names really answer
  2. RECORD    write every real find into the Notebook
  3. RANK      ask the Brain which are worth an attacker's time
  4. TEST      run the Toolbox against the best of them
  5. RECORD    write every finding into the Notebook
  6. REPORT    print a plain-English summary a human can act on

Every stage checks the kill switch before it starts. Every request goes
through the Gate, so scope, rate limiting and evidence are automatic.
Nothing is deleted, because the Notebook is append only.

The report never rounds a fact up. "We never asked" and "we asked and
got bounced out of scope" are two different sentences, and both are
printed.

Run it by hand with:   python hunt.py
Or point it somewhere else:  TEXATENET_DOMAIN=example.com python hunt.py
"""

import json
import os

import brain
import gate
import notebook
import scanner
import toolbox


SCOPE_TEMPLATE = {
    "engagement": "texatenet hunt",
    "approved_hosts": [],
    "approved_domains": [],
    "approved_ips": [],
    "max_requests_per_second": 10,
    "evidence_dir": "evidence",
    "max_redirects": 5,
}

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


# --------------------------------------------------------------------- scope

def write_scope(path, domain, approved_hosts=None, requests_per_second=10):
    """
    Write the scope file the Gate reads.

    The scope is written down, never guessed. If a host is not in this
    file, the Gate will not contact it, and no tool can talk it into it.
    """
    scope = dict(SCOPE_TEMPLATE)
    scope["approved_domains"] = [str(domain).lower().strip().strip(".")]
    scope["approved_hosts"] = sorted(
        {str(host).lower().strip() for host in (approved_hosts or [])}
    )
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


# ------------------------------------------------------------------- stage 4

def test_targets(traffic, book, targets, limit=3):
    """
    Run every card in the Toolbox against the best addresses.

    A tool that breaks is written down and skipped. It does not stop the
    hunt, because one broken tool is not a reason to stop looking.
    The kill switch does stop the hunt.

    Returns (findings, tested_hosts, stopped).
    """
    findings = []
    tested = []
    stopped = False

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

            for finding in produced:
                book.add_finding(finding)
                findings.append(finding)

        if stopped:
            break

    return findings, tested, stopped


# ------------------------------------------------------- the whole platform

def run_stages(traffic, book, domain, test_limit=3):
    """
    The six stages, given a Gate and a Notebook.

    Split out from hunt() so it can be tested without any internet.
    """
    book.add_event("hunt_started", domain=domain,
                   tools=len(toolbox.all_cards()))

    if traffic.is_killed():
        book.add_event("hunt_stopped", domain=domain,
                       reason="the kill switch was already on")
        return {"domain": domain, "stopped": True, "finds": [],
                "tally": {}, "ranked": [], "tested": [], "findings": []}

    finds, tally = discover(traffic, book, domain)
    book.add_event("discovery_finished", domain=domain, finds=len(finds),
                   tally=json.dumps(tally, sort_keys=True))

    ranked = brain.prioritize(book.hosts(), domain)
    targets = targets_from(finds, ranked)

    findings, tested, stopped = test_targets(
        traffic, book, targets, limit=test_limit)

    book.add_event("hunt_finished", domain=domain, stopped=stopped,
                   tested=len(tested), findings=len(findings))

    return {"domain": domain, "stopped": stopped, "finds": finds,
            "tally": tally, "ranked": ranked, "tested": tested,
            "findings": findings}


def hunt(domain, scope_path="scope.json", notebook_path="notebook.jsonl",
         kill_file="KILLED", requests_per_second=10, test_limit=3):
    """Write the scope, open the Gate, and run the whole platform."""
    write_scope(scope_path, domain, requests_per_second=requests_per_second)

    traffic = gate.Gate(scope_path, kill_file=kill_file)
    book = notebook.Notebook(notebook_path)

    return run_stages(traffic, book, domain, test_limit=test_limit)


# ------------------------------------------------------------------ stage 6

def build_report(result, book):
    """A plain-English report. Nothing in it needs a security background."""
    domain = result["domain"]
    tally = result["tally"]
    finds = result["finds"]
    ranked = result["ranked"]
    findings = result["findings"]
    tested = result["tested"]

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

    bounced = [event for event in book.events()
               if event.get("event") == "redirected_out_of_scope"]

    if bounced:
        lines.append("  These answered, then sent us somewhere we had NOT")
        lines.append("  approved. We did ask. Approving these domains would")
        lines.append("  let us see where they land:")
        for event in bounced:
            lines.append("    %-30s %s"
                         % (event.get("host", ""), event.get("reason", "")))
        lines.append("")

    lines.append("STEP 3 - WHAT THE BRAIN RANKED FIRST")
    interesting = [entry for entry in ranked if entry.get("interest", 0) > 0]
    if not interesting:
        lines.append("  nothing stood out yet")
    for entry in interesting[:5]:
        lines.append("  %-30s interest %d"
                     % (entry["host"], entry["interest"]))
        for reason in entry["why"]:
            lines.append("      - %s" % reason)
    lines.append("")

    lines.append("STEP 4 - WHAT WE ACTUALLY TESTED")
    if not tested:
        lines.append("  nothing, because the kill switch was on")
    for host in tested:
        lines.append("  %s" % host)
    lines.append("")

    lines.append("STEP 5 - WHAT WE PROVED")
    if not findings:
        lines.append("  no findings yet")
    else:
        by_severity = {}
        for finding in findings:
            by_severity[finding["severity"]] = \
                by_severity.get(finding["severity"], 0) + 1
        for severity in SEVERITY_ORDER:
            if severity in by_severity:
                lines.append("  %-9s %d" % (severity, by_severity[severity]))
        lines.append("")
        for finding in findings:
            lines.append("  [%s] %s" % (finding["severity"], finding["what"]))
            lines.append("      why      : %s" % finding["why_it_matters"])
            lines.append("      evidence : HTTP %s, %s bytes"
                         % (finding["evidence"].get("status"),
                            finding["evidence"].get("response_bytes")))
            if finding["evidence"].get("redirected_to"):
                lines.append("      sent to  : %s"
                             % finding["evidence"]["redirected_to"])
            lines.append("      replay   : %s" % finding["replay"])
    lines.append("")

    if result["stopped"]:
        lines.append("THE HUNT WAS STOPPED BY THE KILL SWITCH")
        lines.append("")

    lines.append(book.summary())
    lines.append("")
    lines.append("Every request above is written to evidence/requests.jsonl.")
    lines.append("=" * 68)

    return "\n".join(lines)


def main():
    domain = os.environ.get("TEXATENET_DOMAIN", "github.com")
    test_limit = int(os.environ.get("TEXATENET_TEST_LIMIT", "3"))

    result = hunt(domain, test_limit=test_limit)
    book = notebook.Notebook("notebook.jsonl")

    print(build_report(result, book))


if __name__ == "__main__":
    main()

