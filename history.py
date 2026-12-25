"""
history.py - make the memory survive.

GitHub wipes the machine between runs. That means every hunt starts
with an empty Notebook, so the platform can never say "we saw this
last night too".

This file brings the previous hunt's Notebook back and folds it into
the new one before the hunt starts. It does three things:

  1. ASK GitHub which saved result files exist, and pick the newest
  2. OPEN that file and read the old Notebook out of it
  3. MERGE the old Notebook into the new one

The merge keeps two kinds of record and drops the rest, on purpose:

  finding   kept once each, decided by fingerprint, because the same
            sentence forty times is noise and a customer stops reading
  event     kept every time, because events are the record of what the
            platform actually did, and repeating that is the point
  asset     dropped on purpose. Web addresses are re-found every run,
            and carrying them forward would make tonight's report
            claim it found something it only found last week.

Nothing is thrown away by accident. A damaged line is skipped and
counted, and is never treated as the end of the file.

Run it by hand with:   python history.py
It needs the GitHub address of this repository and a token, both of
which GitHub supplies automatically. On a machine with neither set it
prints one honest sentence and stops.
"""

import io
import json
import os
import urllib.request
import zipfile

from pathlib import Path

from findings import fingerprint


# The name the hunt workflow saves its results under.
ARTIFACT_NAME = "texatenet-results"

# The one file inside that archive we care about.
NOTEBOOK_NAME = "notebook.jsonl"

# Where GitHub's own answer lives.
API_ROOT = "https://api.github.com"


# ------------------------------------------------------------------ parsing

def parse_lines(text):
    """
    Read Notebook text into records.

    Returns (records, damaged). A damaged line is counted and skipped.
    It is never allowed to stop the rest of the file being read, and
    never allowed to make us claim a record we cannot actually see.
    """
    records = []
    damaged = 0

    for line in str(text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except ValueError:
            damaged += 1

    return records, damaged


# ---------------------------------------------------------------- choosing

def pick_previous(payload, name=ARTIFACT_NAME):
    """
    Choose the newest saved result file that carries our name.

    payload is GitHub's list of saved files: a dictionary with an
    "artifacts" list inside it.

    Returns the chosen entry, or None. None is a normal answer and not
    an error, because the very first hunt genuinely has nothing behind
    it.
    """
    if not isinstance(payload, dict):
        return None

    chosen = None

    for entry in payload.get("artifacts") or []:
        if not isinstance(entry, dict):
            continue
        if entry.get("name") != name:
            continue
        if entry.get("expired"):
            continue

        if chosen is None:
            chosen = entry
            continue

        if str(entry.get("created_at") or "") > str(chosen.get("created_at") or ""):
            chosen = entry

    return chosen


# ----------------------------------------------------------------- merging

def merge(old_text, new_text=""):
    """
    Fold an older Notebook into a newer one.

    Older records come first, because they happened first. Nothing is
    deleted. The same finding is kept only once, decided by its
    fingerprint, because the same sentence forty times is noise.

    Returns (merged_text, counts).
    """
    old_records, old_damaged = parse_lines(old_text)
    new_records, new_damaged = parse_lines(new_text)

    kept = []
    seen_codes = set()

    counts = {
        "findings_kept": 0,
        "findings_dropped_as_duplicate": 0,
        "events_kept": 0,
        "assets_dropped_on_purpose": 0,
        "damaged_lines_skipped": old_damaged + new_damaged,
    }

    for record in old_records + new_records:
        if not isinstance(record, dict):
            counts["damaged_lines_skipped"] += 1
            continue

        kind = record.get("record_type")

        if kind == "finding":
            code = record.get("fingerprint") or fingerprint(record)
            if code in seen_codes:
                counts["findings_dropped_as_duplicate"] += 1
                continue
            seen_codes.add(code)
            counts["findings_kept"] += 1
            kept.append(record)

        elif kind == "event":
            counts["events_kept"] += 1
            kept.append(record)

        else:
            counts["assets_dropped_on_purpose"] += 1

    lines = [json.dumps(record) for record in kept]
    text = "".join(line + "\n" for line in lines)

    return text, counts


# ----------------------------------------------------------------- archive

def read_notebook_from_archive(archive_bytes, wanted=NOTEBOOK_NAME):
    """
    Read one text file out of the saved result archive.

    Returns the text, or an empty string if the archive does not hold
    it. Python's own zipfile is used, so there is nothing extra to
    install and no outside program that can go wrong.
    """
    try:
        archive = zipfile.ZipFile(io.BytesIO(archive_bytes))
    except (zipfile.BadZipFile, ValueError):
        return ""

    text = ""

    try:
        for member in archive.namelist():
            if member.endswith("/"):
                continue
            if member.rsplit("/", 1)[-1] != wanted:
                continue
            with archive.open(member) as handle:
                text = handle.read().decode("utf-8", "replace")
            break
    finally:
        archive.close()

    return text


# --------------------------------------------------------------- the web

class _CarryNoSecret(urllib.request.HTTPRedirectHandler):
    """
    Follow a redirect, but stop carrying the token once we leave
    GitHub. A saved file is handed out through a one-time signed
    address that does not want, and does not need, our token.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        fresh = super().redirect_request(req, fp, code, msg, headers, newurl)

        if fresh is not None and "github.com" not in str(newurl):
            fresh.remove_header("Authorization")

        return fresh


def _read(url, token, timeout):
    """
    A plain read-only web request.

    This talks to GitHub about our own saved files. It is not the
    customer's systems, so it is not the Gate's business.
    """
    opener = urllib.request.build_opener(_CarryNoSecret())

    request = urllib.request.Request(url)
    request.add_header("Accept", "application/vnd.github+json")
    request.add_header("User-Agent", "TexaTenet-History/0.1")

    if token:
        request.add_header("Authorization", "Bearer " + token)

    handle = opener.open(request, timeout=timeout)

    try:
        return handle.read()
    finally:
        handle.close()


# ---------------------------------------------------------------- restore

def restore(repo, token, name=ARTIFACT_NAME, work_dir=".", timeout=30,
            list_reader=None, file_reader=None):
    """
    Bring back the newest saved result file and fold its Notebook into
    the one in work_dir.

    Returns a plain dictionary saying exactly what happened, so the log
    shows the truth rather than a guess. Nothing raises here: a hunt
    with no history is a normal first night, not a broken platform.

    list_reader and file_reader exist for the tests only. In real life
    both read from GitHub.
    """
    outcome = {
        "brought_back": False,
        "artifact": "",
        "created_at": "",
        "findings_kept": 0,
        "findings_dropped_as_duplicate": 0,
        "events_kept": 0,
        "assets_dropped_on_purpose": 0,
        "damaged_lines_skipped": 0,
        "problem": "",
    }

    read_list = list_reader or (lambda url: _read(url, token, timeout))
    read_file = file_reader or (lambda url: _read(url, token, timeout))

    list_url = "%s/repos/%s/actions/artifacts?per_page=30" % (API_ROOT, repo)

    try:
        payload = json.loads(read_list(list_url).decode("utf-8"))
    except Exception as exc:
        outcome["problem"] = ("could not ask GitHub what history exists: "
                              "%s: %s" % (type(exc).__name__, exc))
        return outcome

    chosen = pick_previous(payload, name)

    if chosen is None:
        outcome["problem"] = "there is no saved result file to bring back yet"
        return outcome

    outcome["artifact"] = str(chosen.get("name") or "")
    outcome["created_at"] = str(chosen.get("created_at") or "")

    url = chosen.get("archive_download_url")

    if not url:
        outcome["problem"] = "the saved result file does not say where to get it from"
        return outcome

    try:
        archive_bytes = read_file(url)
    except Exception as exc:
        outcome["problem"] = ("could not download the saved result file: "
                              "%s: %s" % (type(exc).__name__, exc))
        return outcome

    old_text = read_notebook_from_archive(archive_bytes)

    if not old_text.strip():
        outcome["problem"] = ("the saved result file holds no Notebook, so "
                              "there is nothing to bring back")
        return outcome

    target = Path(work_dir) / NOTEBOOK_NAME

    current_text = ""
    if target.exists():
        current_text = target.read_text(encoding="utf-8", errors="replace")

    merged_text, counts = merge(old_text, current_text)

    if str(target.parent):
        target.parent.mkdir(parents=True, exist_ok=True)

    target.write_text(merged_text, encoding="utf-8")

    outcome.update(counts)
    outcome["brought_back"] = True

    return outcome


# ------------------------------------------------------------ the words

def describe(outcome):
    """
    Plain English about what the history step did.

    Written out on its own so the words can be checked without a
    network connection.
    """
    lines = []
    lines.append("=" * 60)
    lines.append("BRINGING BACK LAST HUNT'S HISTORY")
    lines.append("=" * 60)

    if outcome["problem"]:
        lines.append("")
        lines.append(outcome["problem"])
        lines.append("")
        lines.append("This is normal on the first hunt, when there is no")
        lines.append("history behind us yet. The hunt carries on anyway.")
    else:
        lines.append("")
        lines.append("brought back        : %s" % outcome["artifact"])
        lines.append("saved at           : %s" % outcome["created_at"])
        lines.append("findings carried   : %d" % outcome["findings_kept"])
        lines.append("already in notebook: %d"
                     % outcome["findings_dropped_as_duplicate"])
        lines.append("events carried     : %d" % outcome["events_kept"])
        lines.append("addresses re-found : %d (dropped on purpose)"
                     % outcome["assets_dropped_on_purpose"])
        lines.append("damaged lines      : %d"
                     % outcome["damaged_lines_skipped"])

    lines.append("=" * 60)

    return "\n".join(lines)


def main():
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""

    if not repo:
        print("=" * 60)
        print("BRINGING BACK LAST HUNT'S HISTORY")
        print("=" * 60)
        print("This machine does not know which repository it is in, so")
        print("there is nothing to ask. That is normal off GitHub.")
        print("=" * 60)
        return

    print(describe(restore(repo, token)))


if __name__ == "__main__":
    main()
