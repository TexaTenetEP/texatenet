"""
The Gate.

Every web request TexaTenet makes goes through this. It does four jobs:

1. Only allow requests to places on the approved list (the "scope").
2. Slow requests down so we don't overwhelm the customer's systems.
3. Save proof of every request and response.
4. Stop everything instantly when the kill switch is thrown.

Nothing else in the system gets to talk to the internet directly.

There are TWO approved lists on purpose.

  approved_hosts / approved_domains
      the customer's own systems. This is what we were authorised to
      test, and it is the list that matters.

  approved_intel_hosts / approved_intel_domains
      public reference services that know things ABOUT the customer:
      certificate logs, vulnerability feeds, advisory watchers. We are
      not testing these. We are reading them. They never hold customer
      data and a request to one changes nothing.

Keeping them apart matters because the two lists mean different things
to a customer. "We touched your server 400 times" and "we asked a public
certificate log what certificates your domain has" are not the same
sentence, and the reason recorded against every request says which one
happened.
"""

import hashlib
import http.client
import json
import ssl
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path


DEFAULT_HEADERS = {
    "Accept-Encoding": "identity",
    "User-Agent": "TexaTenet-Gate/0.1",
}

REDIRECT_CODES = (301, 302, 303, 307, 308)


def _now():
    return datetime.now(timezone.utc).isoformat()


class Gate:
    def __init__(self, scope_path="scope.json", evidence_dir=None, kill_file="KILLED"):
        with open(scope_path) as f:
            self.scope = json.load(f)

        self.approved_hosts = {str(h).lower() for h in self.scope.get("approved_hosts", [])}
        self.approved_domains = [
            str(d).lower().lstrip(".") for d in self.scope.get("approved_domains", [])
        ]
        self.approved_ips = {str(ip) for ip in self.scope.get("approved_ips", [])}

        # The reference services, kept apart from the customer's own
        # systems. Both lists are empty unless something fills them in,
        # so a scope file written before this existed still works.
        self.approved_intel_hosts = {
            str(h).lower().strip() for h in self.scope.get("approved_intel_hosts", [])
        }
        self.approved_intel_domains = [
            str(d).lower().strip().lstrip(".")
            for d in self.scope.get("approved_intel_domains", [])
        ]

        self.max_redirects = int(self.scope.get("max_redirects", 5))

        requests_per_second = float(self.scope.get("max_requests_per_second", 2))
        self.min_interval = 1.0 / requests_per_second
        self._last_request = 0.0

        self.evidence_dir = Path(evidence_dir or self.scope.get("evidence_dir", "evidence"))
        self.evidence_dir.mkdir(parents=True, exist_ok=True)

        self.kill_file = Path(kill_file)

    # ---------------------------------------------------------------- off switch

    def is_killed(self):
        return self.kill_file.exists()

    def kill(self):
        self.kill_file.write_text("killed at " + _now() + "\n")

    def resume(self):
        if self.kill_file.exists():
            self.kill_file.unlink()

    # ------------------------------------------------------------- scope checks

    def _matches(self, host, names, domains):
        """
        True when a host is named exactly, or is a subdomain of a domain.

        Shared by both lists so the two can never drift into having
        different rules about what a subdomain means.
        """
        if host in names:
            return True

        for domain in domains:
            if host == domain or host.endswith("." + domain):
                return True

        return False

    def check(self, url):
        """
        Return (allowed, reason).

        A URL is allowed if its host is:
          - on the exact approved host list, OR
          - a subdomain of an approved domain, OR
          - on the approved IP list, OR
          - on the approved intel host list, OR
          - a subdomain of an approved intel domain.

        Everything else is blocked. The reason always says WHICH list let
        it through, because "we touched the customer" and "we read a
        public reference service" are different facts.
        """
        if self.is_killed():
            return False, "kill switch is on"

        try:
            parsed = urllib.parse.urlsplit(url)
        except ValueError:
            return False, "could not read the URL"

        if parsed.scheme not in ("http", "https"):
            return False, f"unsupported scheme '{parsed.scheme}'"

        host = (parsed.hostname or "").lower()
        if not host:
            return False, "no hostname in the URL"

        if host in self.approved_hosts:
            return True, "exact host match"

        for domain in self.approved_domains:
            if host == domain or host.endswith("." + domain):
                return True, f"subdomain of approved domain '{domain}'"

        if host in self.approved_ips:
            return True, "approved IP"

        if host in self.approved_intel_hosts:
            return True, "approved intel host, which is a public reference service"

        for domain in self.approved_intel_domains:
            if host == domain or host.endswith("." + domain):
                return True, (f"subdomain of approved intel domain '{domain}', "
                              "which is a public reference service")

        return False, f"'{host}' is not on the approved list"

    # ------------------------------------------------------------------ requests

    def _wait_for_rate_limit(self):
        wait = self.min_interval - (time.monotonic() - self._last_request)
        if wait > 0:
            time.sleep(wait)
        self._last_request = time.monotonic()

    def _open_connection(self, url, timeout):
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname

        if parts.scheme == "https":
            port = parts.port or 443
            context = ssl.create_default_context()
            return http.client.HTTPSConnection(host, port, timeout=timeout, context=context)

        port = parts.port or 80
        return http.client.HTTPConnection(host, port, timeout=timeout)

    def fetch(self, url, method="GET", body=None, headers=None, timeout=15):
        """
        Make a web request, but only after checking it is allowed.

        Redirects are followed BY HAND, so every hop is checked
        against the approved list before we touch it.

        Saves a full record of what happened, whether it was allowed or not.
        """
        record = {
            "timestamp": _now(),
            "method": method.upper(),
            "requested_url": url,
            "final_url": url,
            "hops": [],
            "allowed": False,
            "reason": "",
            "status": None,
            "response_bytes": 0,
            "response_sha256": hashlib.sha256(b"").hexdigest(),
            "response_preview": "",
            "error": "",
        }

        try:
            current = url

            for _ in range(self.max_redirects + 1):
                record["final_url"] = current

                allowed, reason = self.check(current)
                record["allowed"] = allowed
                record["reason"] = reason

                hop = {"url": current, "allowed": allowed, "reason": reason, "status": None}
                record["hops"].append(hop)

                if not allowed:
                    return self._write(record)

                if self.is_killed():
                    record["reason"] = "kill switch is on"
                    return self._write(record)

                self._wait_for_rate_limit()

                parts = urllib.parse.urlsplit(current)
                path = parts.path or "/"
                if parts.query:
                    path = path + "?" + parts.query

                send_headers = dict(DEFAULT_HEADERS)
                if headers:
                    for key, value in headers.items():
                        send_headers[key] = value

                if isinstance(body, str):
                    body = body.encode("utf-8")

                connection = self._open_connection(current, timeout)
                try:
                    connection.request(method.upper(), path, body=body, headers=send_headers)
                    response = connection.getresponse()
                    status = response.status
                    raw = response.read()
                    resp_headers = {k.lower(): v for k, v in response.getheaders()}
                finally:
                    connection.close()

                hop["status"] = status
                record["status"] = status
                record["response_bytes"] = len(raw)
                record["response_sha256"] = hashlib.sha256(raw).hexdigest()
                record["response_headers"] = resp_headers
                record["response_preview"] = raw[:2000].decode("utf-8", "replace")

                location = resp_headers.get("location")
                if status in REDIRECT_CODES and location:
                    current = urllib.parse.urljoin(current, location)
                    continue

                return self._write(record)

            record["error"] = "too many redirects"
            return self._write(record)

        except Exception as exc:
            record["error"] = f"{type(exc).__name__}: {exc}"
            return self._write(record)

    # ------------------------------------------------------------------- evidence

    def _write(self, record):
        path = self.evidence_dir / "requests.jsonl"
        with open(path, "a") as f:
            f.write(json.dumps(record) + "\n")
        return record

