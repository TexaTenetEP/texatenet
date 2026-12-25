"""
toolbox.py - The Toolbox.

A tool is a named piece of testing work. A tool only exists if it has
a card: what it does, what it may touch, how many requests it will
make, how dangerous it is, whether it changes anything, what a
successful run proves, and how a human can repeat it by hand.

The rule is simple: no card, no run.

Every tool talks to the outside world only through the Gate, so scope
is enforced in one place and not in forty. Every tool checks the kill
switch before every single request. Every tool is read only until a
human says otherwise.

Nothing in this file opens a connection of its own. It only asks the
Gate.
"""

from urllib.parse import urlparse

TOOLBOX_VERSION = "0.2.0"

RISK_SAFE = "safe"
RISK_LOW = "low"
RISK_MEDIUM = "medium"
RISK_HIGH = "high"
RISK_ORDER = (RISK_SAFE, RISK_LOW, RISK_MEDIUM, RISK_HIGH)

LOCKED_STATUSES = (401, 403)
NOT_FOUND_STATUSES = (400, 404, 406, 410)


# ---------------------------------------------------------------------
# 1. HONEST CLASSIFICATION OF WHAT CAME BACK
# ---------------------------------------------------------------------
# One rule, used everywhere, so that a 404 is never called a find.

def classify(status):
    """Put one answer code into one of four honest buckets.

    "answered"   something really is there
    "not-found"  nothing there
    "blocked"    the Gate refused before asking (the caller's job)
    "error"      we could not tell

    A 401 or 403 counts as answered: something exists, it is locked.
    A 500 counts as answered: something exists and it is broken, which
    is itself worth a look. A 400 or 404 counts as nothing there.
    """
    if status is None or isinstance(status, bool):
        return "error"
    try:
        code = int(status)
    except (TypeError, ValueError):
        return "error"

    if 200 <= code <= 299:
        return "answered"
    if code in LOCKED_STATUSES:
        return "answered"
    if 500 <= code <= 599:
        return "answered"
    if code in NOT_FOUND_STATUSES:
        return "not-found"
    if 300 <= code <= 399:
        return "error"
    if 400 <= code <= 499:
        return "error"
    return "error"


# ---------------------------------------------------------------------
# 2. THE CARD
# ---------------------------------------------------------------------

class ToolCard(object):
    """The description a tool must carry before the platform will run it."""

    def __init__(self, name, purpose, what_it_touches, risk, writes,
                 max_requests, expected_seconds, proves, replay,
                 cost_usd_month=0.0, run=None, version=TOOLBOX_VERSION):
        self.name = name
        self.purpose = purpose
        self.what_it_touches = what_it_touches
        self.risk = risk
        self.writes = writes
        self.max_requests = max_requests
        self.expected_seconds = expected_seconds
        self.proves = proves
        self.replay = replay
        self.cost_usd_month = cost_usd_month
        self.run = run
        self.version = version

    def __repr__(self):
        return "<ToolCard %s>" % (self.name or "?")

    def problems(self):
        """Plain-English list of reasons this card is not good enough."""
        bad = []
        if not (self.name or "").strip():
            bad.append("the card has no name")
        if len((self.purpose or "").strip()) < 20:
            bad.append("the purpose is missing or too short to read")
        if not (self.what_it_touches or "").strip():
            bad.append("the card does not say what it may touch")
        if self.risk not in RISK_ORDER:
            bad.append("the risk is not one of safe, low, medium, high")
        if not isinstance(self.writes, bool):
            bad.append("the card does not say yes or no on whether it writes")
        if not isinstance(self.max_requests, int) or self.max_requests < 1:
            bad.append("the request limit is missing")
        if not isinstance(self.expected_seconds, int) or self.expected_seconds < 1:
            bad.append("the time estimate is missing")
        if len((self.proves or "").strip()) < 10:
            bad.append("the card does not say what a good run proves")
        if len((self.replay or "").strip()) < 20:
            bad.append("a human cannot repeat this test by hand")
        try:
            if float(self.cost_usd_month) < 0:
                bad.append("the monthly cost is negative")
        except (TypeError, ValueError):
            bad.append("the monthly cost is not a number")
        if self.run is None or not callable(self.run):
            bad.append("the card has no working function behind it")
        return bad


_TOOLS = {}


def register(card):
    if card.name in _TOOLS:
        raise ValueError("two tools in the toolbox are both called " + card.name)
    _TOOLS[card.name] = card
    return card


def card(name):
    if name not in _TOOLS:
        raise KeyError("no tool in the toolbox is called " + str(name))
    return _TOOLS[name]


def all_cards():
    return list(_TOOLS.values())


def runnable_cards():
    return [c for c in all_cards() if not c.problems()]


def audit():
    lines = []
    for tool_card in all_cards():
        for problem in tool_card.problems():
            lines.append(tool_card.name + ": " + problem)
    return lines


# ---------------------------------------------------------------------
# 3. THE ONLY WAY A TOOL REACHES THE WORLD
# ---------------------------------------------------------------------

def _ask_the_gate(gate, urls, limit):
    """Hand each address to the Gate in turn and return what comes back.

    Stops the moment the kill switch is pressed. Stops at the limit.
    Skips anything the Gate says is out of scope. Has no other route
    to the internet, so it cannot cheat.
    """
    used = 0
    for url in urls:
        if gate.is_killed():
            return
        try:
            allowed, _reason = gate.check(url)
        except Exception:
            allowed = False
        if not allowed:
            continue
        record = gate.fetch(url)
        used += 1
        yield record
        if limit is not None and used >= limit:
            return


def _host_of(target):
    host = (target.get("host") or "").strip()
    if not host:
        raise ValueError("the target says which host to test, and it is empty")
    return host


def _base(target):
    scheme = target.get("scheme") or "https"
    return "%s://%s" % (scheme, _host_of(target))


# ---------------------------------------------------------------------
# 3b. WHERE WE ASKED VERSUS WHERE WE LANDED
# ---------------------------------------------------------------------
# A redirect is the difference between "this address is open" and "this
# address sent us somewhere else". Measuring the wrong one makes the
# report say things that are not true.

def _requested_url(record):
    """The address WE asked for. Not wherever it ended up."""
    return record.get("requested_url") or record.get("final_url") or ""


def _redirected_to(record):
    """Where the request finally landed, or "" if it never moved."""
    asked = record.get("requested_url") or ""
    landed = record.get("final_url") or ""
    if landed and landed != asked:
        return landed
    return ""


def _landed_path(record):
    """The path of wherever we ended up, for reading back to a human."""
    landed = _redirected_to(record)
    if not landed:
        return ""
    return urlparse(landed).path or "/"


def _finding(tool_name, host, url, severity, what, why, record, replay,
             human_review=False):
    return {
        "record_type": "finding",
        "tool": tool_name,
        "host": host,
        "url": url,
        "severity": severity,
        "what": what,
        "why_it_matters": why,
        "evidence": {
            "status": record.get("status"),
            "response_sha256": record.get("response_sha256"),
            "response_bytes": record.get("response_bytes"),
            "response_headers": record.get("response_headers") or {},
            "preview": (record.get("response_preview") or "")[:600],
            "redirected_to": _redirected_to(record),
        },
        "replay": replay,
        "needs_human_review": bool(human_review) or severity in ("high", "critical"),
    }


def _header_dict(raw):
    """Read the answer headers whatever shape the Gate stored them in."""
    out = {}
    if not raw:
        return out
    if hasattr(raw, "items"):
        pairs = list(raw.items())
    else:
        pairs = []
        for pair in raw:
            try:
                pairs.append((pair[0], pair[1]))
            except Exception:
                pass
    for key, value in pairs:
        out[str(key).lower()] = "" if value is None else str(value)
    return out


# ---------------------------------------------------------------------
# 4. TOOL ONE — the files the site publishes about itself
# ---------------------------------------------------------------------

INVENTORY_PATHS = (
    ("/robots.txt",
     "this file tells search engines where NOT to look, which is usually "
     "where the parts the owner would rather keep quiet are"),
    ("/sitemap.xml",
     "this is the site's own list of its pages, and it often includes "
     "pages that no menu links to"),
)


def _paths_mentioned(text):
    found = []
    for line in (text or "").splitlines():
        line = line.strip()
        low = line.lower()
        if low.startswith(("disallow:", "allow:", "sitemap:")):
            value = line.split(":", 1)[1].strip()
        elif low.startswith("<loc>"):
            value = line.split(">", 1)[-1].split("<", 1)[0].strip()
        else:
            continue
        if value:
            found.append(value)
    seen = set()
    kept = []
    for value in found:
        if value not in seen:
            seen.add(value)
            kept.append(value)
    return kept


def _run_inventory_files(gate, target):
    host = _host_of(target)
    base = _base(target)
    reasons = dict(INVENTORY_PATHS)
    urls = [base + path for path in reasons]
    findings = []

    for record in _ask_the_gate(gate, urls, limit=len(urls)):
        if classify(record.get("status")) != "answered":
            continue
        url = _requested_url(record)
        path = urlparse(url).path
        body = record.get("response_preview") or ""
        paths = _paths_mentioned(body)

        # A file that names nothing is not a finding. It is just a file.
        if not paths:
            continue

        why = reasons.get(path, "the site published a list of its own parts")
        shown = ", ".join(paths[:12])
        findings.append(_finding(
            "inventory-files", host, url, "info",
            "The site published a file that names %d addresses: %s"
            % (len(paths), shown),
            why, record,
            "Open %s in a browser and read it." % url))
    return findings


register(ToolCard(
    name="inventory-files",
    purpose=("Reads the two files every website publishes about itself. "
             "One says where not to look. The other lists every page."),
    what_it_touches=("Two files on the approved host, /robots.txt and "
                     "/sitemap.xml. Reads only. Changes nothing."),
    risk=RISK_SAFE,
    writes=False,
    max_requests=2,
    expected_seconds=5,
    proves=("Which addresses the site has told strangers to look at, or "
            "avoid. A file that names nothing is not reported at all."),
    replay=("Open https://THE_HOST/robots.txt in a browser. Everything "
            "listed there is exactly what this tool read."),
    run=_run_inventory_files,
))


# ---------------------------------------------------------------------
# 5. TOOL TWO — the addresses that turn up in real breaches
# ---------------------------------------------------------------------

WELL_KNOWN_PATHS = (
    ("/admin", "the admin panel, where half of a breach usually starts"),
    ("/administrator", "another common name for the admin panel"),
    ("/login", "the front door, where guessable passwords live"),
    ("/signin", "another name for the same door"),
    ("/wp-login.php", "the WordPress login, and old WordPress is a standing favourite"),
    ("/console", "a command console that sometimes needs no password at all"),
    ("/manager/html", "the Tomcat panel, often shipped with a default password"),
    ("/.env", "a settings file that very often holds the database password"),
    ("/.git/config", "a leftover code folder that can give up the whole history"),
    ("/.git/HEAD", "a second check for the same leftover code folder"),
    ("/.aws/credentials", "cloud keys left sitting in the public web folder"),
    ("/.htaccess", "server rules, left readable by mistake"),
    ("/server-status", "the server status page, showing every live request"),
    ("/server-info", "the server settings page, showing the whole setup"),
    ("/phpinfo.php", "a leftover test page that dumps the entire server"),
    ("/actuator/health", "a health page from a Spring application"),
    ("/actuator/env", "a Spring page that prints every setting, secrets included"),
    ("/metrics", "live numbers showing what the system is doing"),
    ("/debug", "a debug page that often shows errors and internals"),
    ("/trace", "a trace page that can echo back anything sent to it"),
    ("/api", "an application interface, listed openly"),
    ("/api/v1", "a versioned interface; old versions often stay switched on"),
    ("/api/docs", "developer documentation for the interface"),
    ("/swagger.json", "a machine readable description of the whole interface"),
    ("/openapi.json", "the newer name for the same description"),
    ("/graphql", "an interface that can be asked for anything in one call"),
    ("/health", "a health check that confirms the service is alive"),
    ("/backup.zip", "a copy of the whole site, left downloadable"),
    ("/backup.sql", "a copy of the database, left downloadable"),
    ("/db.sql", "another name for the same thing"),
    ("/dump.sql", "another name for the same thing"),
    ("/config.php", "a settings file that was never meant to be readable"),
    ("/web.config", "the same thing on Microsoft servers"),
    ("/.well-known/security.txt", "who to tell about a bug, and how"),
    ("/uploads/", "files people uploaded, sometimes open for listing"),
    ("/files/", "another upload folder, sometimes open for listing"),
    ("/private", "a folder named private that is not private"),
    ("/internal", "an internal page reachable from the outside"),
    ("/staging", "a copy of the site built before the real one"),
    ("/dev", "a development copy, usually the least protected of all"),
    ("/old", "an older copy of the site, usually forgotten"),
)

SENSITIVE_PATHS = (
    "/admin", "/administrator",
    "/.env", "/.git/config", "/.aws/credentials", "/actuator/env",
    "/backup.zip", "/backup.sql", "/db.sql", "/dump.sql",
    "/config.php", "/phpinfo.php", "/server-status", "/server-info",
    "/trace", "/debug", "/.htaccess", "/manager/html", "/console",
)


def _run_well_known_paths(gate, target):
    host = _host_of(target)
    base = _base(target)
    reasons = dict(WELL_KNOWN_PATHS)
    urls = [base + path for path in reasons]
    findings = []

    for record in _ask_the_gate(gate, urls, limit=len(urls)):
        status = record.get("status")
        if classify(status) != "answered":
            continue

        # Judge the address we ASKED for, never where it sent us.
        url = _requested_url(record)
        path = urlparse(url).path.rstrip("/") or "/"
        why = reasons.get(path,
                          "this address answers, and it is one attackers try first")
        landed = _redirected_to(record)

        if landed:
            # We asked for one thing and were sent somewhere else, so we
            # have NOT proved the original address is open. Say so.
            severity = "low"
            what = ("We asked for %s and the server sent us to %s with a %s"
                    % (path, _landed_path(record), status))
            why = ("this is a different page from the one we asked for, so "
                   "it is written down for a human to judge rather than "
                   "claimed as an open door")
        elif status in LOCKED_STATUSES:
            severity = "info"
            what = "The address %s exists but is locked with a %s" % (path, status)
        elif path in SENSITIVE_PATHS:
            severity = "high"
            what = "The address %s answered openly with a %s" % (path, status)
        else:
            severity = "medium"
            what = "The address %s answered with a %s" % (path, status)

        findings.append(_finding(
            "well-known-paths", host, url, severity, what, why, record,
            "Open %s in a browser." % url,
            human_review=(severity == "high")))
    return findings


register(ToolCard(
    name="well-known-paths",
    purpose=("Tries the list of addresses that turn up again and again in "
             "real breaches, and reports only the ones that really answer."),
    what_it_touches=("One host on the approved list, at %d fixed addresses. "
                     "Reads only. Nothing is submitted or changed."
     % len(WELL_KNOWN_PATHS)),
    risk=RISK_SAFE,
    writes=False,
    max_requests=len(WELL_KNOWN_PATHS),
    expected_seconds=30,
    proves=("Which of the doors attackers try first are open, locked, or "
            "not there. An address that only redirects is never called open."),
    replay=("Open https://THE_HOST/.env in a browser. If it shows text, the "
            "tool was right to report it."),
    run=_run_well_known_paths,
))


# ---------------------------------------------------------------------
# 6. TOOL THREE — what the server tells strangers about itself
# ---------------------------------------------------------------------

HEADER_CHECKS = (
    ("strict-transport-security",
     "this header tells the browser to always use the encrypted version",
     "low"),
    ("x-content-type-options",
     "this header stops the browser guessing what kind of file it has been sent",
     "low"),
    ("x-frame-options",
     "this header stops other sites embedding your page inside theirs",
     "low"),
    ("content-security-policy",
     "this header limits what is allowed to run inside the page",
     "medium"),
    ("referrer-policy",
     "this header controls how much of the address is passed on to other sites",
     "low"),
    ("permissions-policy",
     "this header switches off browser features the page does not need",
     "low"),
)

LEAKY_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator")
COOKIE_FLAGS = ("httponly", "secure", "samesite")


def _run_response_hygiene(gate, target):
    host = _host_of(target)
    url = _base(target) + "/"
    findings = []

    for record in _ask_the_gate(gate, [url], limit=1):
        if classify(record.get("status")) != "answered":
            continue
        headers = _header_dict(record.get("response_headers"))
        if not headers:
            continue
        replay = "Open %s and look at the answer headers." % url

        for name, why, severity in HEADER_CHECKS:
            if name in headers:
                continue
            if name == "x-frame-options" and "content-security-policy" in headers:
                continue
            findings.append(_finding(
                "response-hygiene", host, url, severity,
                "The header %s is missing" % name, why, record, replay))

        for name in LEAKY_HEADERS:
            if name in headers:
                findings.append(_finding(
                    "response-hygiene", host, url, "info",
                    "The header %s announces %s" % (name, headers[name][:80]),
                    "the server is telling strangers its exact software and "
                    "version, which tells an attacker what to look up",
                    record, replay))

        cookies = headers.get("set-cookie", "").lower()
        if cookies:
            for flag in COOKIE_FLAGS:
                if flag not in cookies:
                    findings.append(_finding(
                        "response-hygiene", host, url, "low",
                        "The cookie is missing the %s protection" % flag,
                        "without this, the cookie can be read by page code "
                        "or sent over an unencrypted connection",
                        record, replay))
    return findings


register(ToolCard(
    name="response-hygiene",
    purpose=("Looks at one page and reports the protections it is missing, "
             "and the ways the server is announcing itself."),
    what_it_touches="One page on the approved host, the home page. Reads only.",
    risk=RISK_SAFE,
    writes=False,
    max_requests=1,
    expected_seconds=5,
    proves=("Which standing protections are absent, and what the server is "
            "telling strangers about its own version."),
    replay=("Open https://THE_HOST/ in a browser, press the menu button, "
            "choose the inspect option, and look at the answer headers."),
    run=_run_response_hygiene,
))


# ---------------------------------------------------------------------
# 7. TOOL FOUR — a lock on one spelling is not a lock
# ---------------------------------------------------------------------

def _bypass_variations(path):
    clean = path.rstrip("/") or ""
    last = clean.rsplit("/", 1)[-1]
    prefix = clean[:len(clean) - len(last)]
    return (
        ("a slash at the end", clean + "/"),
        ("two slashes at the front", "//" + clean.lstrip("/")),
        ("a dot after the slash", clean + "/./"),
        ("a semicolon after the slash", clean + "/;/"),
        ("a dot written the long way", clean.replace(".", "%2e")),
        ("the last word in capitals", prefix + last.upper()),
    )


def _run_locked_door(gate, target):
    host = _host_of(target)
    scheme = target.get("scheme") or "https"
    locked = target.get("locked_urls") or []
    findings = []
    spent = 0

    for url in locked:
        if gate.is_killed():
            break
        path = urlparse(url).path or "/"
        seen = set()
        for name, variant in _bypass_variations(path):
            if variant in seen:
                continue
            seen.add(variant)
            candidate = "%s://%s%s" % (scheme, host, variant)
            records = list(_ask_the_gate(gate, [candidate], limit=1))
            spent += len(records)
            if not records:
                continue
            record = records[0]
            status = record.get("status")

            # A redirect is not a bypass. If the server sent us to a
            # different page, we have not proved the lock is broken.
            if (classify(status) == "answered"
                    and status not in LOCKED_STATUSES
                    and not _redirected_to(record)):
                findings.append(_finding(
                    "locked-door-bypass", host, candidate, "high",
                    "The address %s is locked with a %s, but writing it as "
                    "%s opens it with a %s" % (url, status, name, status),
                    "the lock is on one spelling of the address only, so an "
                    "attacker only has to try the other spellings",
                    record, "Open %s in a browser." % candidate,
                    human_review=True))
            if spent >= 30:
                break
        if spent >= 30:
            break
    return findings


register(ToolCard(
    name="locked-door-bypass",
    purpose=("Takes an address that answered 401 or 403, meaning locked, and "
             "tries six other ways of writing the same address."),
    what_it_touches=("Up to 30 addresses on the approved host, each a small "
                     "variation of one that was already found. All reads."),
    risk=RISK_LOW,
    writes=False,
    max_requests=30,
    expected_seconds=20,
    proves=("Whether a locked door is really locked, or locked in one "
            "spelling only. A redirect is never counted as a broken lock."),
    replay=("Open the locked address in a browser and note the code. Then "
            "open the same address with a slash added at the end."),
    run=_run_locked_door,
))


# ---------------------------------------------------------------------
# 8. RUNNING THINGS
# ---------------------------------------------------------------------

def run_tool(name, gate, target):
    """Run one named tool. The card is checked before anything happens."""
    tool_card = card(name)
    problems = tool_card.problems()
    if problems:
        raise ValueError("tool %s may not run: %s" % (name, "; ".join(problems)))
    if gate.is_killed():
        return []
    findings = tool_card.run(gate, target)
    for finding in findings:
        finding["tool"] = tool_card.name
        finding["tool_version"] = tool_card.version
        finding["card_risk"] = tool_card.risk
    return findings


def run_all(gate, target):
    """Run every card in order, stopping at the kill switch."""
    findings = []
    for tool_card in all_cards():
        if gate.is_killed():
            break
        if tool_card.problems():
            continue
        findings.extend(run_tool(tool_card.name, gate, target))
    return findings


def toolbox_plan():
    """A plain-English list of everything the toolbox can do right now."""
    lines = []
    lines.append("THE TOOLSBOX")
    lines.append("Version " + TOOLBOX_VERSION)
    lines.append("")
    total = 0
    for tool_card in all_cards():
        total += tool_card.max_requests
        lines.append("* %s" % tool_card.name)
        lines.append("    risk %s, at most %d requests, writes: %s"
                     % (tool_card.risk, tool_card.max_requests,
                        "yes" if tool_card.writes else "no"))
        lines.append("    does: %s" % tool_card.purpose)
        lines.append("    may touch: %s" % tool_card.what_it_touches)
        lines.append("    proves: %s" % tool_card.proves)
        lines.append("    repeat by: %s" % tool_card.replay)
        lines.append("")
    lines.append("A full run against one host costs at most %d requests "
                 "and $0 in fees." % total)
    bad = audit()
    if bad:
        lines.append("")
        lines.append("CARDS THAT ARE NOT READY")
        for line in bad:
            lines.append("  - " + line)
    return "\n".join(lines)

