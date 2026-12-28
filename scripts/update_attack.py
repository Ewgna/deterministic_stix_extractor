#!/usr/bin/env python3
"""Download Enterprise ATT&CK releases and build the slim indexes ``--attack`` reads.

    python scripts/update_attack.py 17.1 19.2 latest        # Enterprise: specific releases and/or latest
    python scripts/update_attack.py 17                      # newest 17.x
    python scripts/update_attack.py --domain ics 17 latest  # ATT&CK for ICS (T08xx / TA01xx)
    python scripts/update_attack.py --domain all latest     # all three domains
    python scripts/update_attack.py --list                  # releases available upstream
    python scripts/update_attack.py 17.1 --cache-dir ./attack-cache

Source: https://github.com/mitre-attack/attack-stix-data (STIX 2.1). A release
is ~45 MB; only the ~5 MB index is kept unless ``--keep-full`` is given.
Nothing in the extractor fetches this implicitly.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dstix.attack import ATTACK_INDEX_URL, COLLECTION_NAMES, DEFAULT_CACHE_DIR, DOMAINS, build_index, index_path  # noqa: E402

UA = "deterministic_stix_extractor (+https://github.com/Ewgna/deterministic_stix_extractor)"


def _get(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=300) as r:
        return r.read()


def releases_for(domain: str, index: dict) -> list[dict]:
    coll = next(c for c in index["collections"] if c["name"] == COLLECTION_NAMES[domain])
    return coll["versions"]  # newest first: {"version","url","modified"}


def pick(releases: list[dict], want: str) -> dict:
    if want == "latest":
        return releases[0]
    exact = [r for r in releases if r["version"] == want]
    if exact:
        return exact[0]
    same_major = [r for r in releases if r["version"].split(".")[0] == want.split(".")[0]]
    if same_major:
        return same_major[0]
    raise SystemExit(f"no Enterprise ATT&CK release matches {want!r}; try --list")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("versions", nargs="*", help="e.g. 17.1, 17, latest")
    ap.add_argument("--domain", choices=[*DOMAINS, "all"], default="enterprise", help="ATT&CK domain (default enterprise)")
    ap.add_argument("--cache-dir", default=str(DEFAULT_CACHE_DIR))
    ap.add_argument("--list", action="store_true", help="list upstream releases and exit")
    ap.add_argument("--keep-full", action="store_true", help="also keep the full release bundle")
    ap.add_argument("--force", action="store_true", help="rebuild an index that already exists")
    args = ap.parse_args(argv)

    upstream = json.loads(_get(ATTACK_INDEX_URL))
    domains = list(DOMAINS) if args.domain == "all" else [args.domain]
    if args.list or not args.versions:
        for d in domains:
            print(f"== {COLLECTION_NAMES[d]}")
            for r in releases_for(d, upstream):
                print(f"{r['version']:>6}  {r['modified'][:10]}  {r['url'].rsplit('/', 1)[-1]}")
        return 0

    cache = Path(args.cache_dir)
    cache.mkdir(parents=True, exist_ok=True)
    for d in domains:
        releases = releases_for(d, upstream)
        for want in args.versions:
            rel = pick(releases, want)
            version = rel["version"]
            out = index_path(cache, version, d)
            if out.exists() and not args.force:
                print(f"{DOMAINS[d]} v{version}: index exists at {out}")
                continue
            print(f"{DOMAINS[d]} v{version}: downloading {rel['url']} …", flush=True)
            raw = _get(rel["url"])
            bundle = json.loads(raw)
            if args.keep_full:
                (cache / f"{DOMAINS[d]}-{version}.json").write_bytes(raw)
            index = build_index(bundle)
            out.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
            print(
                f"{DOMAINS[d]} v{version}: {len(bundle['objects']):,} objects -> {len(index['objects'])} techniques/tactics, "
                f"{len(index['revoked_by'])} revoked-by, {len(index['support'])} support objects, "
                f"{out.stat().st_size / 1e6:.1f} MB index at {out}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
