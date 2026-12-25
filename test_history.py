"""
Tests for history.py.

None of these tests touch the internet. The two places that would
normally talk to GitHub are handed a stand-in instead, so these tests
run anywhere, in any order, and always give the same answer.
"""

import io
import json
import tempfile
import unittest
import zipfile

from pathlib import Path

import history


# ---------------------------------------------------------------- helpers

def artifact(name, created_at, expired=False):
    """A made-up entry from GitHub's list of saved result files."""
    return {
        "name": name,
        "created_at": created_at,
        "expired": expired,
        "archive_download_url": "https://example.test/get/" + name,
    }


def make_archive(files):
    """Build a real zip archive in memory, the way GitHub's does."""
    buffer = io.BytesIO()

    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in files.items():
            archive.writestr(name, text)

    return buffer.getvalue()


def one_finding(code, host, what):
    """A complete finding record, with its code already stamped on."""
    return {
        "record_type": "finding",
        "fingerprint": code,
        "tool": "well-known-paths",
        "host": host,
        "what": what,
        "severity": "info",
        "why_it_matters": "because a human should look at it",
        "evidence": {"status": 403, "response_bytes": 277},
        "replay": "Open it in a browser.",
    }


def one_event(kind, host):
    """A made-up event record."""
    return {
        "record_type": "event",
        "event": kind,
        "host": host,
    }


def one_asset(host):
    """A made-up asset record: a web address we found."""
    return {
        "record_type": "asset",
        "host": host,
        "url": "https://" + host,
    }


def as_text(records):
    """Turn records into Notebook text, one per line."""
    return "".join(json.dumps(record) + "\n" for record in records)


def listing(*entries):
    """GitHub's answer to "what saved files exist"."""
    return json.dumps({"artifacts": list(entries)}).encode("utf-8")


def empty_work_dir():
    """A fresh folder that exists only for this one test."""
    return tempfile.mkdtemp()


# ------------------------------------------------------------------ tests

class TestParsing(unittest.TestCase):

    def test_a_damaged_line_is_counted_not_fatal(self):
        text = json.dumps(one_event("hunt_started", "a.test")) + "\n"
        text = text + "this is not json at all\n"
        text = text + json.dumps(one_finding("aaa", "a.test", "locked")) + "\n"

        records, damaged = history.parse_lines(text)

        self.assertEqual(len(records), 2)
        self.assertEqual(damaged, 1)

    def test_blank_lines_are_ignored(self):
        text = "\n\n" + json.dumps(one_event("hunt_started", "a.test")) + "\n\n"

        records, damaged = history.parse_lines(text)

        self.assertEqual(len(records), 1)
        self.assertEqual(damaged, 0)

    def test_no_text_gives_no_records(self):
        records, damaged = history.parse_lines("")

        self.assertEqual(records, [])
        self.assertEqual(damaged, 0)


class TestPickingThePreviousRun(unittest.TestCase):

    def test_it_picks_the_newest_one(self):
        payload = {"artifacts": [
            artifact("texatenet-results", "2024-01-01T00:00:00Z"),
            artifact("texatenet-results", "2024-03-01T00:00:00Z"),
            artifact("texatenet-results", "2024-02-01T00:00:00Z"),
        ]}

        chosen = history.pick_previous(payload)

        self.assertEqual(chosen["created_at"], "2024-03-01T00:00:00Z")

    def test_it_ignores_a_different_name(self):
        payload = {"artifacts": [
            artifact("tool-catalog", "2024-03-01T00:00:00Z"),
            artifact("texatenet-results", "2024-01-01T00:00:00Z"),
        ]}

        chosen = history.pick_previous(payload)

        self.assertEqual(chosen["created_at"], "2024-01-01T00:00:00Z")

    def test_it_ignores_an_expired_one(self):
        payload = {"artifacts": [
            artifact("texatenet-results", "2024-03-01T00:00:00Z", expired=True),
            artifact("texatenet-results", "2024-02-01T00:00:00Z"),
        ]}

        chosen = history.pick_previous(payload)

        self.assertEqual(chosen["created_at"], "2024-02-01T00:00:00Z")

    def test_nothing_to_bring_back_is_not_an_error(self):
        self.assertIsNone(history.pick_previous({"artifacts": []}))
        self.assertIsNone(history.pick_previous({}))
        self.assertIsNone(history.pick_previous("nonsense"))


class TestMerging(unittest.TestCase):

    def test_the_older_records_come_first(self):
        old = as_text([one_event("hunt_started", "a.test")])
        new = as_text([one_event("hunt_started", "b.test")])

        text, counts = history.merge(old, new)

        hosts = [json.loads(line)["host"] for line in text.splitlines()]

        self.assertEqual(hosts, ["a.test", "b.test"])

    def test_the_same_finding_is_only_kept_once(self):
        old = as_text([one_finding("aaa", "a.test", "locked")])
        new = as_text([one_finding("aaa", "a.test", "locked")])

        text, counts = history.merge(old, new)

        self.assertEqual(counts["findings_kept"], 1)
        self.assertEqual(counts["findings_dropped_as_duplicate"], 1)
        self.assertEqual(len(text.splitlines()), 1)

    def test_different_findings_are_all_kept(self):
        old = as_text([one_finding("aaa", "a.test", "locked")])
        new = as_text([one_finding("bbb", "b.test", "open")])

        text, counts = history.merge(old, new)

        self.assertEqual(counts["findings_kept"], 2)
        self.assertEqual(len(text.splitlines()), 2)

    def test_a_finding_with_no_code_is_matched_by_its_own_content(self):
        bare = {"record_type": "finding",
                "tool": "well-known-paths",
                "host": "a.test",
                "what": "the address /admin exists but is locked with a 403"}

        text, counts = history.merge(as_text([bare]), as_text([bare]))

        self.assertEqual(counts["findings_kept"], 1)
        self.assertEqual(counts["findings_dropped_as_duplicate"], 1)
        self.assertEqual(len(text.splitlines()), 1)

    def test_events_are_kept_every_time(self):
        old = as_text([one_event("hunt_started", "a.test")])
        new = as_text([one_event("hunt_started", "a.test")])

        text, counts = history.merge(old, new)

        self.assertEqual(counts["events_kept"], 2)
        self.assertEqual(len(text.splitlines()), 2)

    def test_web_addresses_are_dropped_on_purpose(self):
        old = as_text([one_asset("a.test")])

        text, counts = history.merge(old, "")

        self.assertEqual(counts["assets_dropped_on_purpose"], 1)
        self.assertEqual(counts["findings_kept"], 0)
        self.assertEqual(text, "")

    def test_a_damaged_line_does_not_stop_the_merge(self):
        old = as_text([one_event("hunt_started", "a.test")])
        old = old + "a line that is not json at all\n"
        new = as_text([one_event("hunt_finished", "a.test")])

        text, counts = history.merge(old, new)

        self.assertEqual(counts["events_kept"], 2)
        self.assertEqual(counts["damaged_lines_skipped"], 1)

    def test_merging_into_an_empty_notebook_keeps_everything(self):
        old = as_text([one_finding("aaa", "a.test", "locked"),
                       one_event("hunt_started", "a.test")])

        text, counts = history.merge(old, "")

        self.assertEqual(counts["findings_kept"], 1)
        self.assertEqual(counts["events_kept"], 1)
        self.assertEqual(len(text.splitlines()), 2)


class TestBringingItBack(unittest.TestCase):

    def test_no_history_yet_is_reported_honestly(self):
        outcome = history.restore(
            "me/repo", "token",
            work_dir=empty_work_dir(),
            list_reader=lambda url: listing(),
            file_reader=lambda url: b"",
        )

        self.assertFalse(outcome["brought_back"])
        self.assertIn("no saved result file", outcome["problem"])

    def test_it_writes_the_merged_notebook(self):
        old = as_text([one_finding("aaa", "a.test", "locked"),
                       one_event("hunt_started", "a.test")])

        outcome = history.restore(
            "me/repo", "token",
            work_dir=empty_work_dir(),
            list_reader=lambda url: listing(
                artifact("texatenet-results", "2024-03-01T00:00:00Z")),
            file_reader=lambda url: make_archive({"notebook.jsonl": old}),
        )

        self.assertTrue(outcome["brought_back"])
        self.assertEqual(outcome["findings_kept"], 1)
        self.assertEqual(outcome["events_kept"], 1)

    def test_it_keeps_a_notebook_that_was_already_there(self):
        work = empty_work_dir()
        Path(work, "notebook.jsonl").write_text(
            as_text([one_finding("bbb", "b.test", "open"),
                     one_event("hunt_started", "b.test")]))

        old = as_text([one_finding("aaa", "a.test", "locked"),
                       one_event("hunt_started", "a.test")])

        outcome = history.restore(
            "me/repo", "token",
            work_dir=work,
            list_reader=lambda url: listing(
                artifact("texatenet-results", "2024-03-01T00:00:00Z")),
            file_reader=lambda url: make_archive({"notebook.jsonl": old}),
        )

        written = Path(work, "notebook.jsonl").read_text()

        self.assertTrue(outcome["brought_back"])
        self.assertEqual(outcome["findings_kept"], 2)
        self.assertEqual(len(written.splitlines()), 4)
        self.assertIn("a.test", written.splitlines()[0])

    def test_an_archive_with_no_notebook_is_reported(self):
        outcome = history.restore(
            "me/repo", "token",
            work_dir=empty_work_dir(),
            list_reader=lambda url: listing(
                artifact("texatenet-results", "2024-03-01T00:00:00Z")),
            file_reader=lambda url: make_archive({"scope.json": "{}"}),
        )

        self.assertFalse(outcome["brought_back"])
        self.assertIn("holds no Notebook", outcome["problem"])

    def test_a_broken_answer_never_raises(self):
        def bad_list(url):
            raise OSError("no network on this machine")

        outcome = history.restore(
            "me/repo", "token",
            work_dir=empty_work_dir(),
            list_reader=bad_list,
            file_reader=lambda url: b"",
        )

        self.assertFalse(outcome["brought_back"])
        self.assertIn("could not ask GitHub", outcome["problem"])


class TestTheWordsItPrints(unittest.TestCase):

    def test_no_history_says_so_plainly(self):
        outcome = history.restore(
            "me/repo", "token",
            work_dir=empty_work_dir(),
            list_reader=lambda url: listing(),
            file_reader=lambda url: b"",
        )

        words = history.describe(outcome)

        self.assertIn("no saved result file", words)
        self.assertIn("carries on anyway", words)

    def test_a_brought_back_run_shows_the_facts(self):
        old = as_text([one_finding("aaa", "a.test", "locked"),
                       one_event("hunt_started", "a.test"),
                       one_asset("a.test")])

        outcome = history.restore(
            "me/repo", "token",
            work_dir=empty_work_dir(),
            list_reader=lambda url: listing(
                artifact("texatenet-results", "2024-03-01T00:00:00Z")),
            file_reader=lambda url: make_archive({"notebook.jsonl": old}),
        )

        words = history.describe(outcome)

        self.assertIn("texatenet-results", words)
        self.assertIn("2024-03-01T00:00:00Z", words)
        self.assertIn("findings carried", words)
        self.assertIn("dropped on purpose", words)
        self.assertEqual(outcome["assets_dropped_on_purpose"], 1)
