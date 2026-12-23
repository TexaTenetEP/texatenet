"""
The first tool: find web addresses.

We give it a customer's domain name. It tries a list of common subdomain
names, asks the Gate to check each one, and writes down every address
that actually answers.

This tool knows nothing about the internet. It can only ask the Gate.
That means it can never reach anywhere we did not approve.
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
# Anything else with a status (404, 400, 410, 500, ...) means "nothing useful
# here" as far as finding real assets goes.
ANSWERED_LOCKED = (401, 403)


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


def classify(record):
    """
    Decide what a single Gate record means, in our own terms.

    Returns one of four words, plus a short reason:
      "answered"   - something is really there (2xx, or locked with 401/403)
      "not-found"  - the address replied, but with nothing useful (404, 400, ...)
      "blocked"    - the Gate refused to contact it (out of scope, kill switch)
      "error"      - we could not connect at all
    """
    if not record["allowed"]:
        return "blocked", record["reason"]

    if record["error"]:
        return "error", record["error"]

    status = record["status"]
    if status is None:
        return "error", "no response"

    if 200 <= status < 300:
        return "answered", ""

    if status in ANSWERED_LOCKED:
        return "answered", f"locked ({status}): something is there, it is just locked"

    return "not-found", f"replied {status}: nothing useful there"


def probe(gate, urls):
    """
    Ask the Gate for each address.

    Returns one result per address, each labelled with its outcome
    (answered / not-found / blocked / error) so nothing is silently
    counted as a find when it is not one.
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
