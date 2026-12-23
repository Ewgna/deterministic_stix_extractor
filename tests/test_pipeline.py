"""End-to-end tests on the synthetic advisory page (see conftest)."""

from __future__ import annotations

import json
from datetime import date

import pytest

from dstix import build_bundle, extract
from dstix.diff import comparison_set, diff_bundles
from dstix.emit import TLP_CLEAR, VALIDATOR_DISABLED, dumps, pattern_literal
from dstix.fetch import alert_code_from_url, discover_sidecars
from dstix.ids import namespace_from
from dstix.parse import parse_advisory
from dstix.parse.blocks import reduce_html


# --- blocks ----------------------------------------------------------------

def test_reduce_html_sections_tables_and_skips_scripts(synthetic_html):
    page = reduce_html(synthetic_html)
    assert page.title == "Synthetic Advisory Title"
    sections = {b.section for b in page.blocks}
    assert {"Summary", "Technical Details", "Indicators of Compromise", "Version History"} <= sections
    assert "should-not-appear" not in page.text()
    ioc_tables = page.tables("Indicators of Compromise")
    assert [t.caption for t in ioc_tables] == ["Table 6. Executable Hashes", "Table 7. DLL Binaries"]
    assert ioc_tables[0].header == ["Executables", "Type"]
    assert len(ioc_tables[0].rows) == 5


# --- fetch helpers ----------------------------------------------------------

def test_discover_sidecars_all_conventions_no_pdf_no_dupes(synthetic_html, synthetic_url):
    found = discover_sidecars(synthetic_html, synthetic_url)
    urls = [s.url for s in found]
    assert urls == [
        "https://www.cisa.gov/sites/default/files/2025-05/AA99-001A.stix_.xml",
        "https://www.cisa.gov/sites/default/files/2025-05/AA99-001A-Synthetic-Advisory.stix_.json",
        "https://www.cisa.gov/sites/default/files/2026-10/AA99-001A-stix.json",
        "https://www.cisa.gov/sites/default/files/2022-11/AA99-001A.stix",
    ]
    assert [s.kind for s in found] == ["xml", "json", "json", "stix1"]


def test_alert_code_from_url():
    assert alert_code_from_url("https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-141b") == "AA25-141B"
    assert alert_code_from_url("https://www.cisa.gov/news-events/alerts/2021/05/19/update") is None


# --- parser -----------------------------------------------------------------

def test_parse_meta(synthetic_html, synthetic_url):
    r = parse_advisory(synthetic_html, synthetic_url)
    assert r.meta.alert_code == "AA99-001A"
    assert r.meta.title == "Synthetic Advisory Title"
    assert r.meta.released == date(2025, 5, 21)
    assert r.meta.modified == date(2025, 6, 3), "latest Version History date wins"
    assert r.meta.created_ts == "2025-05-21T00:00:00.000Z"
    assert len(r.meta.sidecar_urls) == 4


def test_parse_candidates(synthetic_html, synthetic_url):
    r = parse_advisory(synthetic_html, synthetic_url)
    obs = {(c.kind, c.value, c.algorithm) for c in r.observables}
    assert obs == {
        ("hash", "4afdc05708b8b39c82e60abe3ace55db", "MD5"),
        ("hash", "3b267fa5e1d1b18411c22e97b367258986e871e5", "SHA-1"),
        ("hash", "ca47c8710c4ffb4908a42bd986b14cddcca39e30bb0b11ed5ca16fe8922a468b", "SHA-256"),
        ("hash", "98304:SQCt+uKTFy+XHBflMPzidUtyWmk60KAOmG:DCh0BfMEWt66DG", "SSDEEP"),
        ("domain", "pinkipinevazzey.pw", None),
        ("domain", "blast-hubs.com", None),
        ("domain", "fragnantbui.shop", None),
        ("ipv4", "198.51.100.0/24", None),
        ("ipv6", "2001:db8::1", None),
        ("email", "admin@evil-example.com", None),
        ("url", "http://198.51.100.9/x", None),
        # Outside the IOC section: single-token <code> and a bare hash cell.
        ("domain", "smm2021.net", None),
        ("hash", "c" * 32, "MD5"),
    }
    # The vertical property table is one file group, not two single hashes.
    assert [(g.name, g.hashes) for g in r.files] == [("stage1.exe", (("MD5", "a" * 32), ("SHA-256", "b" * 64)))]
    assert r.attack == {"T1566": "Phishing", "T1566.001": "Phishing: Spearphishing Attachment", "TA0010": "Exfiltration"}
    # Prose observables outside <code> and multi-token code spans are not extracted.
    assert not any(c.value.startswith("https://c2.evil-example.com") for c in r.observables)
    assert not any(c.value in ("203.0.113.7", "111.111.111.111") for c in r.observables)
    # Annotation and label conflict survive into the candidate.
    md5 = next(c for c in r.observables if c.value == "4afdc05708b8b39c82e60abe3ace55db")
    assert md5.note == "Loader.exe from November 2023"
    assert md5.provenance.describe() == "section 'Indicators of Compromise', Table 6. Executable Hashes, row 1"
    sha1 = next(c for c in r.observables if c.algorithm == "SHA-1")
    assert sha1.label_conflict == "TLSH"
    assert any("labeled TLSH" in w for w in r.warnings)
    # Whole-page sweeps.
    assert r.cves == ["CVE-2023-34362", "CVE-2024-0001"]
    assert r.attack_ids == ["T1566", "T1566.001", "TA0010"]


# --- emit -------------------------------------------------------------------

def test_pattern_literal_escapes():
    assert pattern_literal("it's a \\ path") == "'it\\'s a \\\\ path'"


def test_bundle_shape_and_determinism(synthetic_html, synthetic_url):
    b1, r1 = extract(synthetic_html, synthetic_url)
    b2, _ = extract(synthetic_html, synthetic_url)
    assert dumps(b1) == dumps(b2)
    types = sorted(o["type"] for o in b1["objects"])
    assert types.count("indicator") == 14
    assert types.count("vulnerability") == 2
    assert types.count("attack-pattern") == 3
    assert types.count("report") == 1
    assert "malware" not in types and "threat-actor" not in types and "relationship" not in types, "no subject in this title"
    fi = next(o for o in b1["objects"] if o["type"] == "indicator" and "file:name" in o["pattern"])
    assert fi["pattern"] == "[(file:hashes.'MD5' = '" + "a" * 32 + "' OR file:hashes.'SHA-256' = '" + "b" * 64 + "') AND file:name = 'stage1.exe']"
    assert fi["name"] == "file: stage1.exe"
    ap = next(o for o in b1["objects"] if o["type"] == "attack-pattern" and o["name"] == "Exfiltration")
    assert ap["external_references"][0] == {"source_name": "mitre-attack", "external_id": "TA0010", "url": "https://attack.mitre.org/tactics/TA0010/"}
    ids = [o["id"] for o in b1["objects"]]
    assert ids == sorted(ids, key=lambda i: (i.split("--")[0], i)), "objects sorted by (type, id)"
    report = next(o for o in b1["objects"] if o["type"] == "report")
    assert set(report["object_refs"]) == {o["id"] for o in b1["objects"] if o["type"] != "report"}
    assert report["name"] == "AA99-001A Synthetic Advisory Title"
    ind = next(o for o in b1["objects"] if o["type"] == "indicator" and "SHA-1" in o["pattern"])
    assert ind["pattern"] == "[file:hashes.'SHA-1' = '3b267fa5e1d1b18411c22e97b367258986e871e5']"
    assert "labeled this TLSH" in ind["description"]
    assert ind["modified"] == "2025-06-03T00:00:00.000Z"
    assert "object_marking_refs" not in ind


def test_indicator_ids_are_per_advisory(synthetic_html, synthetic_url):
    from dataclasses import replace
    from dstix.emit import indicator
    _, r = extract(synthetic_html, synthetic_url)
    c = next(c for c in r.observables if c.kind == "domain")
    a = indicator(c, r.meta)
    b = indicator(c, replace(r.meta, alert_code="AA99-002A"))
    assert a["pattern"] == b["pattern"]
    assert a["id"] != b["id"], "same pattern in two advisories must not collide"
    assert indicator(c, r.meta)["id"] == a["id"], "but the same advisory is stable"
    # Global scope: the advisory drops out of the key.
    g1 = indicator(c, r.meta, id_scope="global")
    g2 = indicator(c, replace(r.meta, alert_code="AA99-002A"), id_scope="global")
    assert g1["id"] == g2["id"] != a["id"]
    with pytest.raises(ValueError):
        indicator(c, r.meta, id_scope="per-user")


def test_global_scope_bundle_is_valid_and_report_carries_membership(synthetic_html, synthetic_url):
    stix2validator = pytest.importorskip("stix2validator")
    _, r = extract(synthetic_html, synthetic_url)
    g = build_bundle(r, id_scope="global")
    report = next(o for o in g["objects"] if o["type"] == "report")
    assert set(report["object_refs"]) == {o["id"] for o in g["objects"] if o["type"] != "report"}
    res = stix2validator.validate_string(dumps(g), stix2validator.ValidationOptions(strict=True, disabled=VALIDATOR_DISABLED))
    assert res.is_valid, [str(e) for e in res.errors] + [str(w) for w in res.warnings]


def test_namespace_override_and_tlp(synthetic_html, synthetic_url):
    _, r = extract(synthetic_html, synthetic_url)
    default = build_bundle(r)
    other = build_bundle(r, namespace_from("urn:example:other"), tlp_clear=True)
    assert {o["id"] for o in default["objects"]}.isdisjoint({o["id"] for o in other["objects"] if o["type"] != "marking-definition"})
    marks = [o for o in other["objects"] if o["type"] == "marking-definition"]
    assert marks == [TLP_CLEAR]
    assert all(o["object_marking_refs"] == [TLP_CLEAR["id"]] for o in other["objects"] if o["type"] != "marking-definition")


def test_bundle_passes_strict_validator(synthetic_html, synthetic_url):
    stix2validator = pytest.importorskip("stix2validator", reason="pip install stix2-validator for the conformance gate")
    for tlp in (False, True):
        _, r = extract(synthetic_html, synthetic_url)
        text = dumps(build_bundle(r, tlp_clear=tlp))
        opts = stix2validator.ValidationOptions(strict=True, disabled=VALIDATOR_DISABLED)
        results = stix2validator.validate_string(text, opts)
        problems = [str(e) for e in results.errors] + [str(w) for w in results.warnings]
        assert results.is_valid, problems


# --- subject and relationships -------------------------------------------------

def test_subject_and_relationships(synthetic_html, synthetic_url):
    from dstix.subject import subject_from_title
    assert subject_from_title("#StopRansomware: Medusa Ransomware").name == "Medusa"
    assert subject_from_title("Threat Actors Deploy LummaC2 Malware to Exfiltrate Data").name == "LummaC2"
    assert subject_from_title("Russian Military Cyber Actors Target US Infrastructure").kind == "threat-actor"
    assert subject_from_title("Threat Actors Do Things") is None
    assert subject_from_title("2023 Top Routinely Exploited Vulnerabilities") is None

    html = synthetic_html.replace("<h1>Synthetic Advisory Title</h1>", "<h1>#StopRansomware: Synthetica Ransomware</h1>")
    b, r = extract(html, synthetic_url)
    by_type = {}
    for o in b["objects"]:
        by_type.setdefault(o["type"], []).append(o)
    mal = by_type["malware"][0]
    assert mal["name"] == "Synthetica" and mal["is_family"] is True and mal["malware_types"] == ["ransomware"]
    rels = by_type["relationship"]
    kinds = {(x["relationship_type"], x["source_ref"].split("--")[0], x["target_ref"].split("--")[0]) for x in rels}
    assert kinds == {("indicates", "indicator", "malware"), ("uses", "malware", "attack-pattern"), ("exploits", "malware", "vulnerability")}
    assert sum(1 for x in rels if x["relationship_type"] == "indicates") == len(by_type["indicator"])
    assert all("Advisory-level attribution" in x["description"] for x in rels)
    report = by_type["report"][0]
    assert set(report["object_refs"]) == {o["id"] for o in b["objects"] if o["type"] != "report"}
    # Threat-actor subject uses "targets" for vulnerabilities.
    html2 = synthetic_html.replace("<h1>Synthetic Advisory Title</h1>", "<h1>Ruritanian State Cyber Actors Target Everything</h1>")
    b2, _ = extract(html2, synthetic_url)
    assert {x["relationship_type"] for x in b2["objects"] if x["type"] == "relationship"} == {"indicates", "uses", "targets"}
    assert next(o for o in b2["objects"] if o["type"] == "threat-actor")["name"] == "Ruritanian State Cyber Actors"


def test_kev_annotation(synthetic_html, synthetic_url):
    kev = {"CVE-2023-34362": {"cveID": "CVE-2023-34362", "dateAdded": "2023-06-02", "dueDate": "2023-06-23", "knownRansomwareCampaignUse": "Known"}}
    _, r = extract(synthetic_html, synthetic_url)
    b = build_bundle(r, kev=kev)
    v = {o["name"]: o for o in b["objects"] if o["type"] == "vulnerability"}
    assert any(ref["source_name"] == "cisa-kev" for ref in v["CVE-2023-34362"]["external_references"])
    assert "In CISA KEV since 2023-06-02; remediation due 2023-06-23; known ransomware campaign use." in v["CVE-2023-34362"]["description"]
    assert not any(ref["source_name"] == "cisa-kev" for ref in v["CVE-2024-0001"]["external_references"])


def test_subject_bundles_pass_strict_validator(synthetic_html, synthetic_url):
    stix2validator = pytest.importorskip("stix2validator")
    for title in ("#StopRansomware: Synthetica Ransomware", "Ruritanian State Cyber Actors Target Everything"):
        html = synthetic_html.replace("<h1>Synthetic Advisory Title</h1>", f"<h1>{title}</h1>")
        _, r = extract(html, synthetic_url)
        text = dumps(build_bundle(r, kev={"CVE-2023-34362": {"cveID": "CVE-2023-34362", "dateAdded": "2023-06-02"}}))
        res = stix2validator.validate_string(text, stix2validator.ValidationOptions(strict=True, disabled=VALIDATOR_DISABLED))
        assert res.is_valid, [str(e) for e in res.errors] + [str(w) for w in res.warnings]


# --- diff -------------------------------------------------------------------

def test_comparison_set_normalizes_hash_paths_and_case():
    cisa = ("[(file:hashes.'SHA-1' = 'E330E5B7F62CA55CB6E6C97406E0B56878806960' OR file:hashes.MD5 = '1BCF03B31489B63436D4216249BBF246' "
            "OR file:hashes.SSDEEP = '98304:SQCt+uKTFy+XHBflMPzidUtyWmk60KAOmG:DCh0BfMEWt66DG') AND file:name = '1bcf03b31489b63436d4216249bbf246.msi']")
    assert comparison_set(cisa) == {
        ("file:hashes.SHA-1", "e330e5b7f62ca55cb6e6c97406e0b56878806960"),
        ("file:hashes.MD5", "1bcf03b31489b63436d4216249bbf246"),
        ("file:hashes.SSDEEP", "98304:SQCt+uKTFy+XHBflMPzidUtyWmk60KAOmG:DCh0BfMEWt66DG"),
        ("file:name", "1bcf03b31489b63436d4216249bbf246.msi"),
    }
    ours = "[file:hashes.'MD5' = '1bcf03b31489b63436d4216249bbf246']"
    assert comparison_set(ours) <= comparison_set(cisa)
    assert comparison_set("[domain-name:value = 'Example.COM']") == {("domain-name:value", "example.com")}
    assert comparison_set("[url:value = 'https://x.example/CaseSensitive']") == {("url:value", "https://x.example/CaseSensitive")}
    # CISA quirk: bare hostnames and IPs under url:value compare as what they are.
    assert comparison_set("[url:value = 'S3crts.softether.net']") == {("domain-name:value", "s3crts.softether.net")}
    assert comparison_set("[url:value = '81.17.24.130']") == {("ipv4-addr:value", "81.17.24.130")}
    assert comparison_set("[url:value = 'https://3proxy.ru']") == {("domain-name:value", "3proxy.ru")}
    assert comparison_set("[url:value = 'https://3proxy.ru/x']") == {("url:value", "https://3proxy.ru/x")}


def test_diff_bundles(synthetic_html, synthetic_url):
    ours, _ = extract(synthetic_html, synthetic_url)
    theirs = {
        "type": "bundle",
        "id": "bundle--00000000-0000-4000-8000-000000000000",
        "objects": [
            {"type": "indicator", "pattern": "[file:hashes.MD5 = '4AFDC05708B8B39C82E60ABE3ACE55DB']"},
            {"type": "indicator", "pattern": "[domain-name:value = 'blast-hubs.com']"},
            {"type": "indicator", "pattern": "[domain-name:value = 'missing.example']"},
            {"type": "malware", "name": "ignored"},
        ],
    }
    res = diff_bundles(ours, theirs)
    assert res.theirs == 3 and res.ours == 14
    assert res.misses == {("domain-name:value", "missing.example")}
    assert ("file:hashes.MD5", "4afdc05708b8b39c82e60abe3ace55db") in res.shared
    assert res.recall == pytest.approx(2 / 3)
    assert json.dumps(res.to_json())  # serializable
    assert "MISSES" in res.render()
