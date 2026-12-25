"""
The first tool: find web addresses.

We give it a customer's domain name. It tries a list of common subdomain
names, asks the Gate to check each one, and writes down every address
that actually answers.

This tool knows nothing about the internet. It can only ask the Gate.
That means it can never reach anywhere we did not approve.

Every answer is put into one of five honest buckets. Nothing is quietly
counted as a find when it is not one, and "we never asked" is never
used to mean "we asked and got bounced".
"""

import re
import urllib.parse


# A starter list of common subdomain names. Small on purpose.
# Later we replace this with a much bigger list, plus the customer's own records.
STARTER_WORDS = [
    "www", "api", "app", "admin", "portal", "stage", "staging", "dev", "develop",
    "test", "qa", "demo", "beta", "alpha", "preprod", "prod", "mail", "email",
    "vpn", "remote", "git", "gitlab", "github", "jenkins", "ci", "build",
    "docs", "wiki", "help", "support", "status", "blog", "shop", "store",
    "db", "database", "sql", "internal", "intranet", "sso", "login", "auth",
    "assets", "static", "cdn", "img", "images", "media", "files", "upload",
    "old", "new", "legacy", "v1", "v2", "sandbox", "lab", "corp", "office",
]

# Status codes that mean "something is really there".
#   2xx        -> a live page or service
#   401 / 403  -> it exists but is locked, which still matters to an attacker
#   5xx        -> it exists and it is broken, which is itself worth a look
#
# These two tuples are the SAME rule as the ones in toolbox.py. A test in
# test_platform.py walks every status code and fails if they ever drift.
ANSWERED_LOCKED = (401, 403)
NOT_FOUND_STATUSES = (400, 404, 406, 410)


def candidate_urls(domain, words=None):
    """Turn a domain name and a word list into a list of addresses to try."""
    domain = str(domain).lower().strip().strip(".")
    words = STARTER_WORDS if words is None else words

    urls = []
    seen = set()

    for word in words:
        word = str(word).lower().strip().strip(".")
        if not word:
            continue

        host = f"{word}.{domain}"
        if host in seen:
            continue

        seen.add(host)
        urls.append(f"https://{host}")

    return urls


def _host_from_url(url):
    return (urllib.parse.urlsplit(url).hostname or "").lower()


def _title(preview):
    """Pull the page title out of the start of a web page, if there is one."""
    match = re.search(r"<title[^>]*>(.*?)</title>", preview, re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()[:120]


def _was_contacted(record):
    """
    True if we reached at least one place before being stopped.

    The Gate walks redirects one hop at a time and records every hop.
    If any hop was allowed, we made real contact with something.
    That is the difference between "never asked" and "asked and bounced".
    """
    for hop in (record.get("hops") or []):
        if hop.get("allowed"):
            return True
    return False


def _status_outcome(status):
    """
    The one rule about what a status code means.

    This is deliberately identical to toolbox.classify(). A test in
    test_platform.py checks every code from 0 to 599 and fails if the
    two ever disagree.
    """
    if status is None or isinstance(status, bool):
        return "error", "no response"

    try:
        code = int(status)
    except (TypeError, ValueError):
        return "error", "we could not read the answer code"

    if 200 <= code <= 299:
        return "answered", ""

    if code in ANSWERED_LOCKED:
        return "answered", (
            f"locked ({code}): something is there, it is just locked")

    if 500 <= code <= 599:
        return "answered", (
            f"broken ({code}): something is there and it is failing")

    if code in NOT_FOUND_STATUSES:
        return "not-found", f"replied {code}: nothing useful there"

    if 300 <= code <= 399:
        return "error", f"replied {code}: a redirect we could not follow"

    return "error", f"replied {code}: we could not make sense of it"


def classify(record):
    """
    Decide what a single Gate record means, in our own terms.

    Returns one of five words, plus a short reason:

      "answered"        something is really there (2xx, 401, 403, or 5xx)
      "not-found"       it replied, but with nothing useful (404, 400, ...)
      "redirected-out"  we made contact, then it sent us somewhere we
                        never approved. We DID ask. We were bounced.
      "blocked"         the Gate refused before we ever made contact
      "error"           we could not connect, or could not make sense
                        of the answer
    """
    if not record["allowed"]:
        reason = record.get("reason") or ""

        if "kill switch" in reason:
            return "blocked", reason

        if _was_contacted(record):
            return "redirected-out", (
                "we were contacted, then sent somewhere we never approved: "
                + reason)

        return "blocked", reason

    if record["error"]:
        return "error", record["error"]

    return _status_outcome(record["status"])


def probe(gate, urls):
    """
    Ask the Gate for each address.

    Returns one result per address, each labelled with its outcome so
    nothing is silently counted as a find when it is not one.
    """
    results = []

    for url in urls:
        record = gate.fetch(url, timeout=8)

        headers = record.get("response_headers") or {}
        outcome, reason = classify(record)

        result = {
            "host": _host_from_url(url),
            "url": url,
            "outcome": outcome,
            "answered": outcome == "answered",
            "contacted": _was_contacted(record),
            "status": record["status"],
            "server": str(headers.get("server") or "").strip(),
            "title": _title(record.get("response_preview", "")),
            "reason": reason,
        }

        results.append(result)

    return results


def run(gate, domain, words=None):
    """Find web addresses for a domain. Returns only the ones that answered."""
    return [r for r in probe(gate, candidate_urls(domain, words)) if r["answered"]]

