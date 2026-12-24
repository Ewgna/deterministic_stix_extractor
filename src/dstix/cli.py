"""Command-line entry point. See SPEC §8 for the contract and exit codes."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, extract
from .diff import diff_bundles, load_bundle
from .emit import ID_SCOPES, VALIDATOR_DISABLED, VALIDATOR_DISABLED_WITH_ATTACK, dumps
from .fetch import FetchError, alert_code_from_url, discover_sidecars, fetch_bytes, load_html
from .ids import DEFAULT_NAMESPACE, namespace_from
from .attack import DEFAULT_CACHE_DIR
from .kev import KEV_URL, load_kev
from .parse import ParseError

EXIT_OK, EXIT_USAGE, EXIT_VALIDATION, EXIT_FETCH, EXIT_EMPTY = 0, 1, 2, 3, 4


def _err(msg: str) -> None:
    print(f"dstix: {msg}", file=sys.stderr)


def cmd_extract(args: argparse.Namespace) -> int:
    try:
        html, url = load_html(args.source)
    except FetchError as exc:
        _err(str(exc))
        return EXIT_FETCH
    namespace = namespace_from(args.namespace) if args.namespace else DEFAULT_NAMESPACE
    kev = None
    if args.kev is not None:
        try:
            kev = load_kev(args.kev or KEV_URL)
        except (FetchError, OSError, ValueError) as exc:
            _err(f"could not load KEV catalog: {exc}")
            return EXIT_FETCH
    try:
        attack_cache = Path(args.attack or DEFAULT_CACHE_DIR) if args.attack is not None else None
        bundle, result = extract(
            html, url, namespace, tlp_clear=(args.tlp == "clear"), id_scope=args.id_scope, kev=kev, attack_cache=attack_cache
        )
    except ParseError as exc:
        _err(str(exc))
        return EXIT_EMPTY
    for w in result.warnings:
        _err(f"warning: {w}")
    if not bundle["objects"]:
        _err("no candidates extracted")
        return EXIT_EMPTY
    text = dumps(bundle)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        _err(f"wrote {len(bundle['objects'])} objects to {args.out}")
    else:
        sys.stdout.write(text)
    if result.meta.sidecar_urls:
        _err("sidecars: " + ", ".join(result.meta.sidecar_urls))
    return EXIT_OK


def cmd_diff(args: argparse.Namespace) -> int:
    res = diff_bundles(load_bundle(args.ours), load_bundle(args.theirs))
    if args.json:
        print(json.dumps(res.to_json(), indent=2))
    else:
        print(res.render())
    return EXIT_OK


def cmd_validate(args: argparse.Namespace) -> int:
    exe = shutil.which("stix2_validator")
    if not exe:
        _err("stix2_validator not found; pip install stix2-validator")
        return EXIT_USAGE
    disabled = VALIDATOR_DISABLED_WITH_ATTACK if args.attack else VALIDATOR_DISABLED
    cmd = [exe, "--strict", "--disable", disabled, *args.bundles]
    proc = subprocess.run(cmd, check=False)
    return EXIT_OK if proc.returncode == 0 else EXIT_VALIDATION


_ADVISORY_BASE = "https://www.cisa.gov/news-events/cybersecurity-advisories/"


def _advisory_url(ref: str) -> str:
    """Accept a full URL or a bare alert code (``AA26-281A`` / ``aa26-281a``)."""
    return ref if ref.lower().startswith("http") else _ADVISORY_BASE + ref.lower()


SIDECAR_FILENAMES = {"json": "sidecar.json", "xml": "sidecar.xml", "stix1": "sidecar.stix"}


def write_fixture(
    out_dir: Path,
    url: str,
    html: str,
    sidecars: list[tuple[str, str, bytes]],
    force: bool = False,
    note: str = "",
) -> Path:
    """Write ``tests/fixtures/<CODE>/`` from already-fetched content.

    ``sidecars`` is ``[(filename, source_url, bytes), ...]``. Shared by the
    stdlib fetcher and ``scripts/fetch_fixture_browser.py``.
    """
    code = alert_code_from_url(url)
    if not code:
        raise ValueError(f"cannot derive an alert code from {url}")
    out = out_dir / code
    if out.exists() and not force:
        raise FileExistsError(f"{out} exists; use --force to overwrite")
    out.mkdir(parents=True, exist_ok=True)
    (out / "page.html").write_text(html, encoding="utf-8")
    fetched = [url]
    # A revised advisory links the original sidecars and the revised ones. The
    # page is the revised text, so the LAST sidecar of each kind is the matching
    # ground truth and keeps the plain name; earlier ones are kept as
    # ``sidecar.prev1.json`` etc. for reference.
    last_of_kind = {name: i for i, (name, _, _) in enumerate(sidecars)}
    prev_seen: dict[str, int] = {}
    for i, (name, src, data) in enumerate(sidecars):
        if last_of_kind[name] != i:
            prev_seen[name] = prev_seen.get(name, 0) + 1
            stem, ext = name.rsplit(".", 1)
            name = f"{stem}.prev{prev_seen[name]}.{ext}"
        (out / name).write_bytes(data)
        fetched.append(f"{src}  -> {name}")
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [f"fetched {stamp}" + (f" {note}" if note else ""), *fetched]
    (out / "SOURCE").write_text("\n".join(lines) + "\n", encoding="utf-8")
    if not (out / "expect.json").exists():
        (out / "expect.json").write_text(json.dumps({"min_recall": 0.0, "max_extras": 10**6}, indent=2) + "\n", encoding="utf-8")
    return out


def _fetch_one_fixture(ref: str, out_dir: Path, force: bool) -> int:
    try:
        html, url = load_html(_advisory_url(ref))
    except FetchError as exc:
        _err(str(exc))
        return EXIT_FETCH
    sidecars: list[tuple[str, str, bytes]] = []
    for sc in discover_sidecars(html, url):
        try:
            sidecars.append((SIDECAR_FILENAMES[sc.kind], sc.url, fetch_bytes(sc.url)))
        except FetchError as exc:
            _err(f"warning: {exc}")
    try:
        out = write_fixture(out_dir, url, html, sidecars, force, note="via urllib")
    except (ValueError, FileExistsError) as exc:
        _err(str(exc))
        return EXIT_USAGE
    _err(f"wrote fixture {out} ({len(sidecars)} sidecar file(s))")
    return EXIT_OK


def cmd_fetch_fixture(args: argparse.Namespace) -> int:
    worst = EXIT_OK
    for ref in args.refs:
        worst = max(worst, _fetch_one_fixture(ref, Path(args.out), args.force))
    return worst


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dstix", description="Deterministic STIX 2.1 extraction from public CISA/JCDC publications.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    e = sub.add_parser("extract", help="advisory URL or saved HTML -> STIX 2.1 bundle")
    e.add_argument("source", help="https URL or path to saved page.html")
    e.add_argument("--out", help="write bundle here instead of stdout")
    e.add_argument("--namespace", help="UUID or URN for SDO id derivation (default: project namespace)")
    e.add_argument("--tlp", choices=["clear"], help="attach the TLP 2.0 marking")
    e.add_argument(
        "--attack", nargs="?", const="", metavar="CACHE_DIR",
        help=f"emit canonical ATT&CK objects from a cached release (default cache: {DEFAULT_CACHE_DIR}; "
             "populate with scripts/update_attack.py). The advisory's declared ATT&CK version is used when cached.",
    )
    e.add_argument(
        "--kev", nargs="?", const="", metavar="PATH_OR_URL",
        help="annotate vulnerabilities from the CISA KEV catalog (default: fetch the live feed; or give a saved JSON path)",
    )
    e.add_argument(
        "--id-scope",
        choices=ID_SCOPES,
        default="advisory",
        help="advisory (default): one indicator per value per advisory, self-contained provenance; "
             "global: one indicator per value anywhere, provenance via report.object_refs (TIP-style, what CISA's sidecars do)",
    )
    e.set_defaults(func=cmd_extract)

    d = sub.add_parser("diff", help="compare indicator pairs against a CISA sidecar")
    d.add_argument("ours")
    d.add_argument("theirs")
    d.add_argument("--json", action="store_true")
    d.set_defaults(func=cmd_diff)

    v = sub.add_parser("validate", help=f"stix2_validator --strict --disable {VALIDATOR_DISABLED}")
    v.add_argument("bundles", nargs="+")
    v.add_argument("--attack", action="store_true", help=f"bundle holds verbatim ATT&CK objects: also disable check 401 ({VALIDATOR_DISABLED_WITH_ATTACK})")
    v.set_defaults(func=cmd_validate)

    f = sub.add_parser("fetch-fixture", help="save page + sidecars under tests/fixtures/<CODE>/; run from a normal network")
    f.add_argument("refs", nargs="+", metavar="URL_OR_CODE", help="advisory URLs or bare alert codes, e.g. AA26-281A")
    f.add_argument("--out", default="tests/fixtures")
    f.add_argument("--force", action="store_true")
    f.set_defaults(func=cmd_fetch_fixture)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
