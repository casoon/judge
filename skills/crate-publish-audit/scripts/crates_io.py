#!/usr/bin/env python3
"""Public crates.io data that shows where a crate stands.

  crates_io.py stats CRATE [CRATE ...]    downloads, version, age, users, dependencies
  crates_io.py rank CRATE TERM [TERM ...] rank of the crate per search term, and the first hits
  crates_io.py users CRATE                which crates depend on it

--json prints the raw data. At most one request per second, as
https://crates.io/data-access asks. Standard library only.
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://crates.io/api/v1/crates"
USER_AGENT = "crate-publish-audit/1.0 (+https://github.com/casoon/judge)"
PAGE = 100
RANK_PAGES = 2
_last = 0.0


def get(path, **query):
    """One response as JSON, None for 404."""
    global _last
    time.sleep(max(0.0, _last + 1.1 - time.monotonic()))
    url = API + path + ("?" + urllib.parse.urlencode(query) if query else "")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        sys.exit(f"crates.io answers {error.code} for {url}")
    except urllib.error.URLError as error:
        sys.exit(f"crates.io cannot be reached: {error.reason}")
    finally:
        _last = time.monotonic()


def quoted(name):
    return "/" + urllib.parse.quote(name, safe="")


def stats(names):
    rows = []
    for name in names:
        data = get(quoted(name))
        if data is None:
            rows.append({"name": name, "found": False})
            continue
        crate = data["crate"]
        # Newest version that is not yanked; None when all are.
        version = next((v for v in data["versions"] if not v["yanked"]), None)
        deps = get(f"{quoted(name)}/{version['num']}/dependencies") if version else None
        users = get(quoted(name) + "/reverse_dependencies", per_page=1)
        normal = [d["crate_id"] for d in (deps or {}).get("dependencies", []) if d["kind"] == "normal"]
        rows.append({
            "name": name,
            "found": True,
            "version": version and version["num"],
            "released": version and version["created_at"][:10],
            "first_release": crate["created_at"][:10],
            "downloads": crate["downloads"],
            "recent_downloads": crate["recent_downloads"],
            "used_by": users["meta"]["total"] if users else 0,
            "dependencies": normal,
            "msrv": version and version.get("rust_version"),
            "crate_kib": version and (version.get("crate_size") or 0) // 1024,
            "license": version and version.get("license"),
            "keywords": crate.get("keywords") or [],
            "categories": crate.get("categories") or [],
            "description": crate.get("description"),
        })
    return rows


def rank(name, terms):
    rows = []
    for term in terms:
        hits, total = [], 0
        for page in range(1, RANK_PAGES + 1):
            data = get("", q=term, per_page=PAGE, page=page)
            total = data["meta"]["total"]
            hits += [crate["name"] for crate in data["crates"]]
            if name in hits or len(hits) >= total:
                break
        rows.append({
            "term": term,
            "rank": hits.index(name) + 1 if name in hits else None,
            "searched": len(hits),
            "total": total,
            "top": hits[:5],
        })
    return rows


def users(name):
    data = get(quoted(name) + "/reverse_dependencies", per_page=PAGE)
    if data is None:
        sys.exit(f"{name} is not on crates.io")
    return {"total": data["meta"]["total"], "crates": sorted({v["crate"] for v in data["versions"]})}


def print_stats(rows):
    for row in rows:
        if not row["found"]:
            print(f"{row['name']}: not on crates.io\n")
            continue
        if row["version"] is None:
            print(f"{row['name']}: all versions yanked, {row['downloads']} downloads\n")
            continue
        print(f"{row['name']} {row['version']} ({row['released']}, first {row['first_release']})")
        print(f"  {row['downloads']} downloads, {row['recent_downloads']} in 90 days, used by {row['used_by']}")
        print(f"  {len(row['dependencies'])} dependencies, MSRV {row['msrv'] or '-'}, {row['crate_kib']} KiB, {row['license'] or '-'}")
        print(f"  Keywords: {', '.join(row['keywords']) or '-'} | Categories: {', '.join(row['categories']) or '-'}")
        print(f"  {row['description']}\n")


def print_rank(rows):
    for row in rows:
        place = f"rank {row['rank']}" if row["rank"] else f"not in the first {row['searched']}"
        print(f"{row['term']!r}: {place} of {row['total']} | first: {', '.join(row['top']) or '-'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--json", action="store_true")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("stats").add_argument("crates", nargs="+")
    rank_parser = commands.add_parser("rank")
    rank_parser.add_argument("crate")
    rank_parser.add_argument("terms", nargs="+")
    commands.add_parser("users").add_argument("crate")
    args = parser.parse_args()

    if args.command == "stats":
        result, show = stats(args.crates), print_stats
    elif args.command == "rank":
        result, show = rank(args.crate, args.terms), print_rank
    else:
        result = users(args.crate)
        show = lambda r: print(f"{r['total']} crates: {', '.join(r['crates']) or '-'}")
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        show(result)


if __name__ == "__main__":
    main()
