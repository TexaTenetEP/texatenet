"""
The Brain (version 1).

This is the part that makes us different from a scanner.

A scanner checks every address against every test and hands back a wall of
results. The brain looks at what we actually found, works out which bits are
worth an attacker's time, and says WHY in plain English.

It is deliberately simple: a set of rules, each carrying its own reason.
No mystery. If something is ranked highly, you can read the reason and judge
for yourself whether we are right.
"""

# Name parts that matter to an attacker, and why they matter.
INTERESTING_WORDS = {
    "admin": "may be an admin interface",
    "portal": "may be a staff portal",
    "jenkins": "Jenkins often holds code, secrets and build access",
    "gitlab": "GitLab often holds code and secrets",
    "github": "may expose code",
    "bitbucket": "may expose code",
    "git": "may expose code",
    "ci": "CI servers often hold secrets and signing keys",
    "build": "build servers often hold secrets",
    "staging": "staging often has weaker security than production",
    "stage": "staging often has weaker security than production",
    "dev": "dev often has weaker security than production",
    "develop": "dev often has weaker security than production",
    "test": "test systems often have weaker security",
    "qa": "test systems often have weaker security",
    "sandbox": "sandboxes often have weaker security",
    "lab": "lab systems often have weaker security",
    "internal": "internal systems may be reachable from outside",
    "intranet": "internal systems may be reachable from outside",
    "corp": "corporate systems may be exposed",
    "vpn": "a VPN is a door into the internal network",
    "remote": "remote access is a door into the internal network",
    "sso": "single sign-on controls access to everything",
    "login": "login pages are where attackers start",
    "auth": "authentication service",
    "api": "APIs expose data directly",
    "db": "database endpoints often leak data",
    "database": "database endpoints often leak data",
    "sql": "database endpoints often leak data",
    "legacy": "old systems are often forgotten and unpatched",
    "old": "old systems are often forgotten and unpatched",
    "mail": "mail servers can be abused",
    "smtp": "mail servers can be abused",
    "wiki": "wikis often hold internal documentation",
    "docs": "docs often leak internal detail",
    "status": "status pages can leak internal detail",
    "console": "management consoles are high value",
}

# Page title words that matter.
INTERESTING_TITLE_WORDS = {
    "admin": "the page calls itself an admin panel",
    "login": "this is a login page",
    "sign in": "this is a login page",
    "dashboard": "this is an application dashboard",
    "console": "this may be a management console",
    "index of": "the directory listing is open",
    "jenkins": "Jenkins is running",
    "gitlab": "GitLab is running",
    "welcome": "a live application, not a parked page",
}

# Server software that matters.
INTERESTING_SERVERS = {
    "jenkins": "Jenkins often holds code, secrets and build access",
    "tomcat": "Tomcat management interfaces have a history of exposure",
    "nginx": "a web server worth mapping",
    "apache": "a web server worth mapping",
    "cloudflare": "sits behind Cloudflare, so the real server is hidden",
}

LOCKED_STATUSES = (401, 403)


def _name_parts(host):
    """Break a hostname into the parts an attacker would read."""
    parts = []
    for label in str(host).lower().split("."):
        for piece in label.replace("_", "-").split("-"):
            if piece:
                parts.append(piece)
    return parts


def _domain_parts(domain):
    """The parts of the customer's own domain, which are not interesting."""
    return set(_name_parts(domain))


def score(asset, domain=""):
    """
    Return (interest_score, reasons).

    A higher score means more worth an attacker's time.
    The reasons are in plain English so a human can check our work.
    """
    score = 0
    reasons = []

    host = asset.get("host", "")
    title = str(asset.get("title") or "").lower()
    server = str(asset.get("server") or "").lower()
    status = asset.get("status")

    skip = _domain_parts(domain)

    for part in _name_parts(host):
        if part in skip:
            continue

        why = INTERESTING_WORDS.get(part)
        if why:
            score += 3
            reasons.append(f"the name contains '{part}': {why}")

    if status in LOCKED_STATUSES:
        score += 2
        reasons.append(f"it answered with {status}: something is there, it is just locked")

    for word, why in INTERESTING_TITLE_WORDS.items():
        if word in title:
            score += 2
            reasons.append(why)
            break

    for word, why in INTERESTING_SERVERS.items():
        if word in server:
            score += 1
            reasons.append(f"it runs {word}: {why}")
            break

    return score, reasons


def prioritize(assets, domain=""):
    """Return the same assets, best first, each with its reasons attached."""
    ranked = []

    for asset in assets:
        interest, reasons = score(asset, domain)

        entry = dict(asset)
        entry["interest"] = interest
        entry["why"] = reasons

        ranked.append(entry)

    ranked.sort(key=lambda a: (-a["interest"], a.get("host", "")))
    return ranked


def plan(assets, domain=""):
    """
    Produce a plain-English plan: what we found, and what to look at first.
    """
    ranked = prioritize(assets, domain)

    lines = []
    lines.append("=" * 60)
    lines.append("WHAT IS WORTH AN ATTACKER'S TIME")
    lines.append("=" * 60)
    lines.append("")

    if not ranked:
        lines.append("Nothing found yet.")
        lines.append("")
        return "\n".join(lines)

    interesting = [a for a in ranked if a["interest"] > 0]
    plain = [a for a in ranked if a["interest"] == 0]

    lines.append(f"Found {len(ranked)} web addresses.")
    lines.append(f"{len(interesting)} of them look worth attacking.")
    lines.append("")

    for asset in interesting[:5]:
        lines.append(f"* {asset.get('host', '')}  (interest {asset['interest']})")
        for reason in asset["why"]:
            lines.append(f"    - {reason}")
        lines.append("")

    if plain:
        names = ", ".join(a.get("host", "") for a in plain[:8])
        lines.append(f"Not interesting yet: {names}")
        lines.append("")

    lines.append("Next step: look closely at the top addresses, one by one.")
    lines.append("")

    return "\n".join(lines)
