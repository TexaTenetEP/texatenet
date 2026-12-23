"""
A demonstration you can watch.

Runs the whole pipeline against a real website on the public internet:

    approved list -> the Gate -> the tool -> the Notebook -> the Brain -> a plan

GitHub runs this automatically whenever we save one of these files.
"""

import json

import brain
import gate
import notebook
import scanner


DEMO_DOMAIN = "github.com"

SCOPE = {
    "engagement": "demo",
    "approved_domains": [DEMO_DOMAIN],
    "approved_hosts": [],
    "approved_ips": [],
    "max_requests_per_second": 10,
    "evidence_dir": "evidence",
    "max_redirects": 5,
}


def main():
    with open("scope.json", "w") as f:
        json.dump(SCOPE, f, indent=2)

    book = notebook.Notebook("notebook.jsonl")
    traffic = gate.Gate("scope.json")

    print("=" * 60)
    print(f"TexaTenet demo - scanning {DEMO_DOMAIN}")
    print("=" * 60)
    print()

    print(f"Approved scope: *.{DEMO_DOMAIN}")
    print(f"Trying {len(scanner.STARTER_WORDS)} names.")
    print()

    results = scanner.probe(traffic, urls=scanner.candidate_urls(DEMO_DOMAIN))

    answered = [r for r in results if r["outcome"] == "answered"]
    not_found = [r for r in results if r["outcome"] == "not-found"]
    blocked = [r for r in results if r["outcome"] == "blocked"]
    errored = [r for r in results if r["outcome"] == "error"]

    for result in answered:
        extra = []
        if result["title"]:
            extra.append(f"title: {result['title']}")
        if result["server"]:
            extra.append(f"server: {result['server']}")
        detail = ("   " + " | ".join(extra)) if extra else ""

        print(f"  FOUND   {result['host']:<28} status {result['status']}{detail}")

        book.add_asset({
            "host": result["host"],
            "url": result["url"],
            "status": result["status"],
            "title": result["title"],
            "server": result["server"],
            "source": "subdomain_scan",
        })

    print()
    print(f"{len(answered)} of {len(results)} names had something really there.")
    print(f"{len(not_found)} replied but had nothing useful (e.g. 404).")
    if blocked:
        print(f"{len(blocked)} were blocked by the Gate.")
    if errored:
        print(f"{len(errored)} could not be reached at all.")
    print()

    print(brain.plan(book.hosts(), DEMO_DOMAIN))


if __name__ == "__main__":
    main()
