"""
A demonstration you can watch.

This runs the whole pipeline against a real website on the public internet:

    approved list -> the Gate -> the tool -> the Notebook -> a readable summary

GitHub runs this for us automatically.
"""

import json

import gate
import notebook
import scanner


DEMO_DOMAIN = "github.com"

SCOPE = {
    "engagement": "demo",
    "approved_domains": [DEMO_DOMAIN],
    "approved_hosts": [],
    "approved_ips": [],
    "max_requests_per_second": 5,
    "evidence_dir": "evidence",
    "max_redirects": 5,
}


def main():
    with open("scope.json", "w") as f:
        json.dump(SCOPE, f, indent=2)

    book = notebook.Notebook("notebook.jsonl")
    traffic = gate.Gate("scope.json")

    print("=" * 60)
    print(f"TexaTenet demo - looking for web addresses at {DEMO_DOMAIN}")
    print("=" * 60)
    print()

    urls = scanner.candidate_urls(DEMO_DOMAIN, scanner.STARTER_WORDS[:20])
    print(f"Trying {len(urls)} names. Only {DEMO_DOMAIN} is approved.")
    print()

    results = scanner.probe(traffic, urls)

    for result in results:
        host = result["host"]

        if result["answered"]:
            title = result["title"]
            print(f"  FOUND   {host:<28} status {result['status']}  {title}")

            book.add_asset({
                "host": host,
                "url": result["url"],
                "status": result["status"],
                "title": title,
                "server": result["server"],
                "source": "subdomain_scan",
            })
        else:
            print(f"  nothing {host}")

    print()
    print(book.summary())


if __name__ == "__main__" == "__main__":
    main()
