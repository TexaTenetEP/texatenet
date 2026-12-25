"""
certlog.py - ask the public certificate logs what has ever been issued.

Every time a browser is handed a certificate for a domain, that
certificate is written into a public log, and anyone can read it. It
names hosts nobody guessed, including hosts that are switched off now.

This is the cheapest real discovery there is: one request, no key, no
cost, and it answers a question the Scanner cannot. The Scanner tries
names it has heard of. The certificate log tells us which names EXIST.

The one rule this file lives by:

    A name in a certificate log is a LEAD, not a find.

The log says a certificate was once issued for that name. It does not
say the name answers today, it does not say the name is still ours, and
it may well be dead. So nothing in here becomes an asset and nothing in
here becomes a finding. What came back is written down, with the count,
and a human decides what to do with it.

It talks to the internet only through the Gate, like everything else,
and it goes to an INTEL host, so the reason recorded against the request
says we read a reference service rather than touched the customer.

Run it by hand with:   python certlog.py example.com
"""

import json
import os
import urllib.parse


# The reference service this tool asks. It must be on the intel list in
# scope.json, or the Gate will refuse and we will say so.
INTEL_HOST = "crt.sh"

# Certificate logs are slow. Twenty-five seconds is still polite.
TIMEOUT = 25

# A busy domain can have thousands of certificate entries. We keep the
# first few hundred and say how many there really were, rather than
# filling the Notebook with a wall of names.
MAX_NAMES = 200


# What came back, in our own words.
OUTCOME_ANSWERED = "answered with names"
OUTCOME_EMPTY = "answered with nothing"
OUTCOME_BLOCKED = "the Gate refused before we asked"
OUTCOME_ERROR = "no answer we could use"
OUTCOME_UNCLEAR = "an answer we could not make sense of"


def lookup_url(domain):
    """
    The address we ask, for one domain.

    Written out here so a test can check the exact thing the platform
    sends, and so a human can paste it into a browser and see the same
    answer we got.
    """
    return "https://%s/?q=%s&output=json" % (
        INTEL_HOST, urllib.parse.quote(str(domain).lower().strip()))


def _clean(name):
    """
    One name out of a certificate, in the shape we compare with.

    Certificate logs write names in three different ways: with a
    wildcard in front, with a dot in front, and with the wrong capital
    letters. All three mean the same host.
    """
    text = str(name or "").strip().lower()
    text = text.lstrip("*")
    text = text.lstrip(".")
    return text.strip()


def names_from(text):
    """
    Every host name in a certificate log answer.

    Returns (names, problem). names is sorted and de-duplicated.
    problem is "" when the answer was perfectly readable.

    A certificate log answer is a list of entries, and each entry can
    name several hosts at once, separated by newlines. Anything else
    means we did not get what we asked for, and we say so rather than
    reporting an empty list as if it were an empty result.
    """
    body = str(text or "").strip()

    if not body:
        return [], "the answer was completely empty"

    try:
        parsed = json.loads(body)
    except ValueError:
        return [], ("the answer was not the JSON we asked for, so it was "
                    "probably an error page or a rate limit")

    if not isinstance(parsed, list):
        return [], ("the answer was not a list of certificates, so we "
                    "cannot read it")

    names = set()

    for entry in parsed:
        if not isinstance(entry, dict):
            continue

        for raw in str(entry.get("name_value") or "").splitlines():
            cleaned = _clean(raw)
            if cleaned:
                names.add(cleaned)

    if not parsed:
        return [], ""

    return sorted(names), ""


def split_inside_outside(names, domain):
    """
    Which of these names belong to the customer, and which do not.

    The ones that do not are the interesting ones and also the
    suspicious ones: a shared certificate can name hosts that were
    never ours at all. Saying which is which is the honest thing to do,
    because a customer can act on their own names and has to judge the
    others.
    """
    own = str(domain or "").lower().strip().strip(".")

    inside = []
    outside = []

    for name in names:
        if own and (name == own or name.endswith("." + own)):
            inside.append(name)
        else:
            outside.append(name)

    return inside, outside


def lookup(gate, domain):
    """
    Ask the certificate logs about one domain, through the Gate.

    Returns a dictionary that always says exactly what happened, in one
    of five plain-English outcomes. It never raises, because a
    certificate log that is down is a fact about the log, not a broken
    platform, and it must never stop the hunt.
    """
    result = {
        "host": INTEL_HOST,
        "domain": str(domain or ""),
        "url": lookup_url(domain),
        "outcome": OUTCOME_ERROR,
        "names": [],
        "count": 0,
        "truncated": False,
        "inside": [],
        "outside": [],
        "status": None,
        "problem": "",
        "replay": ("Open %s in a browser. It is the same answer we got, "
                   "and you can read it without trusting us."
                   % lookup_url(domain)),
    }

    record = gate.fetch(result["url"], timeout=TIMEOUT)

    result["status"] = record.get("status")

    if not record.get("allowed"):
        result["outcome"] = OUTCOME_BLOCKED
        result["problem"] = record.get("reason") or ""
        return result

    if record.get("error"):
        result["outcome"] = OUTCOME_ERROR
        result["problem"] = record["error"]
        return result

    status = record.get("status")

    if not isinstance(status, int):
        result["outcome"] = OUTCOME_UNCLEAR
        result["problem"] = "the answer carried no status code at all"
        return result

    if status != 200:
        result["outcome"] = OUTCOME_UNCLEAR
        result["problem"] = ("it replied HTTP %s instead of the answer we "
                             "asked for" % status)
        return result

    names, problem = names_from(record.get("response_preview") or "")

    if problem:
        result["outcome"] = OUTCOME_UNCLEAR
        result["problem"] = problem
        return result

    result["count"] = len(names)
    result["names"] = names[:MAX_NAMES]
    result["truncated"] = len(names) > MAX_NAMES

    result["inside"], result["outside"] = split_inside_outside(names,
                                                               domain)

    if names:
        result["outcome"] = OUTCOME_ANSWERED
    else:
        result["outcome"] = OUTCOME_EMPTY

    return result


def describe(result):
    """
    Plain English about what the certificate logs told us.

    Every sentence here is one the answer supports, and not one more.
    In particular, an empty answer is never turned into "there are no
    other hosts", because the log only knows about certificates.
    """
    lines = []
    lines.append("WHAT THE CERTIFICATE LOGS KNOW")
    lines.append("  asked         %s" % result.get("url"))
    lines.append("  outcome       %s" % result.get("outcome"))
    lines.append("  names seen    %d" % (result.get("count") or 0))

    if result.get("truncated"):
        lines.append("  (only the first %d are kept, so the count above is "
                     "the real one)" % MAX_NAMES)

    if result.get("problem"):
        lines.append("  problem       %s" % result["problem"])

    inside = result.get("inside") or []
    outside = result.get("outside") or []

    if inside:
        lines.append("")
        lines.append("  Names that belong to the customer:")
        for name in inside:
            lines.append("    %s" % name)

    if outside:
        lines.append("")
        lines.append("  Names that do NOT look like the customer's. A shared"
                     " certificate can name hosts that were never ours, so"
                     " these are for a human to judge:")
        for name in outside:
            lines.append("    %s" % name)

    if result.get("outcome") == OUTCOME_EMPTY:
        lines.append("")
        lines.append("  This does NOT mean there are no other hosts. It only"
                     " means no certificate has ever been issued for a name"
                     " we can read here.")

    lines.append("")
    lines.append("  A name in a certificate log is a LEAD, not a find. It"
                 " says a certificate was once issued. It does not say the"
                 " name answers today.")

    return "\n".join(lines)


def main():
    import gate as gate_module
    import notebook

    domain = os.environ.get("TEXATENET_DOMAIN", "")
    if len(os.sys.argv) > 1:
        domain = os.sys.argv[1]

    if not domain:
        print("usage: python certlog.py example.com")
        return

    traffic = gate_module.Gate("scope.json")
    book = notebook.Notebook("notebook.jsonl")

    result = lookup(traffic, domain)
    book.add_event("certificate_log_checked",
                   domain=domain,
                   outcome=result["outcome"],
                   names_seen=result["count"],
                   names=result["names"],
                   inside=result["inside"],
                   outside=result["outside"],
                   problem=result["problem"])

    print(describe(result))


if __name__ == "__main__":
    main()
