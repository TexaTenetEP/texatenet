"""
The Notebook.

Everything TexaTenet learns gets written here: the web addresses we find,
the findings we prove, and the events the platform itself ran.

It is a simple text file with one record per line. That means:
  - you can open it and read it
  - nothing is ever silently overwritten
  - it is easy to back up and easy to check by hand

There are three kinds of record, kept in three separate buckets:
  asset    something we found: a web address, an API, a server
  finding  something we proved: a weakness with evidence behind it
  event    something the platform did: a hunt started, a tool broke,
           the kill switch was thrown
"""

import json
from datetime import datetime, timezone
from pathlib import Path


class Notebook:
    def __init__(self, path="notebook.jsonl"):
        self.path = Path(path)

    # ------------------------------------------------------------- writing

    def _append(self, record):
        record = dict(record)
        record.setdefault("recorded_at", datetime.now(timezone.utc).isoformat())

        with open(self.path, "a") as f:
            f.write(json.dumps(record) + "\n")

        return record

    def add_asset(self, asset):
        """An asset is something we found: a web address, an API, a server."""
        return self._append({"record_type": "asset", **asset})

    def add_finding(self, finding):
        """A finding is something we proved: a weakness with evidence behind it."""
        return self._append({"record_type": "finding", **finding})

    def add_event(self, kind, **fields):
        """
        An event is something the platform did to itself: a hunt started,
        a discovery finished, a tool broke, a run was stopped.

        Events are not findings and not assets. They are kept apart so a
        human can always see what was actually run, and when.
        """
        return self._append({"record_type": "event", "event": kind, **fields})

    # -------------------------------------------------------------- reading

    def read(self):
        if not self.path.exists():
            return []

        records = []
        with open(self.path) as f:
            for line in f:
                line = line.strip()
                if line:
                    records.append(json.loads(line))

        return records

    def assets(self):
        return [r for r in self.read() if r.get("record_type") == "asset"]

    def findings(self):
        return [r for r in self.read() if r.get("record_type") == "finding"]

    def events(self):
        return [r for r in self.read() if r.get("record_type") == "event"]

    def hosts(self):
        """One entry per unique web address, in the order we found them."""
        seen = {}
        for asset in self.assets():
            host = asset.get("host")
            if host and host not in seen:
                seen[host] = asset
        return list(seen.values())

    # -------------------------------------------------------------- summary

    def summary(self):
        """A short human-readable summary of everything in the notebook."""
        assets = self.hosts()
        findings = self.findings()
        events = self.events()

        lines = []
        lines.append("=" * 60)
        lines.append("WHAT WE FOUND")
        lines.append("=" * 60)
        lines.append("")
        lines.append(f"Web addresses found: {len(assets)}")

        for asset in sorted(assets, key=lambda a: a.get("host", "")):
            title = asset.get("title") or ""
            lines.append(f"  - {asset.get('host', '')}" + (f"   ({title})" if title else ""))

        lines.append("")
        lines.append(f"Findings: {len(findings)}")

        if not findings:
            lines.append("  (none yet)")

        for finding in findings:
            severity = finding.get("severity", "?")
            what = finding.get("what") or finding.get("title") or "(untitled)"
            lines.append(f"  - [{severity}] {what}")

        lines.append("")
        lines.append(f"Platform events recorded: {len(events)}")

        lines.append("")
        return "\n".join(lines)
