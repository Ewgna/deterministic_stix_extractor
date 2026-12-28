"""ATT&CK index: version choice, resolution, and --attack bundle assembly."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dstix import build_bundle, extract
from dstix.attack import AttackIndex, build_index, choose_version, declared_version, index_path
from dstix.emit import VALIDATOR_DISABLED_WITH_ATTACK, dumps

MITRE_ID = "identity--c78cb6e5-0c4b-4611-8297-d1b8b55e40b5"
MARK_ID = "marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168"


def _ap(ext, name, uid, revoked=False, deprecated=False):
    return {
        "type": "attack-pattern", "spec_version": "2.1", "id": f"attack-pattern--{uid}",
        "created": "2020-01-01T00:00:00.000Z", "modified": "2025-04-15T00:00:00.000Z", "name": name,
        "description": f"{name}.", "created_by_ref": MITRE_ID, "object_marking_refs": [MARK_ID],
        "external_references": [{"source_name": "mitre-attack", "external_id": ext, "url": f"https://attack.mitre.org/techniques/{ext.replace('.', '/')}"}],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}],
        "x_mitre_version": "1.0", "x_mitre_attack_spec_version": "3.2.0", "x_mitre_domains": ["enterprise-attack"],
        "revoked": revoked, "x_mitre_deprecated": deprecated,
    }


def mini_release(version="17.1"):
    objs = [
        {"type": "x-mitre-collection", "spec_version": "2.1", "id": "x-mitre-collection--1", "name": "Enterprise ATT&CK", "x_mitre_version": version,
         "created": "2025-04-15T00:00:00.000Z", "modified": "2025-04-15T00:00:00.000Z", "x_mitre_contents": []},
        {"type": "identity", "spec_version": "2.1", "id": MITRE_ID, "created": "2017-06-01T00:00:00.000Z", "modified": "2017-06-01T00:00:00.000Z",
         "name": "The MITRE Corporation", "identity_class": "organization", "x_mitre_attack_spec_version": "3.2.0"},
        {"type": "marking-definition", "spec_version": "2.1", "id": MARK_ID, "created": "2017-06-01T00:00:00.000Z",
         "definition_type": "statement", "definition": {"statement": "Copyright MITRE"}},
        _ap("T1566", "Phishing", "a62747e3-dfe2-4cd6-9fef-0d4fd1c0c15b"),
        _ap("T1566.001", "Spearphishing Attachment", "2e34237d-8574-43f6-aace-ae2915de8597"),
        _ap("T1999", "Old Thing", "11111111-1111-4111-8111-111111111111", revoked=True),
        _ap("T1998", "Dusty Thing", "22222222-2222-4222-8222-222222222222", deprecated=True),
        {"type": "x-mitre-tactic", "spec_version": "2.1", "id": "x-mitre-tactic--9a4e74ab-5008-408c-84bf-a10dfbc53462",
         "created": "2018-10-17T00:00:00.000Z", "modified": "2022-04-25T00:00:00.000Z", "name": "Exfiltration", "x_mitre_shortname": "exfiltration",
         "created_by_ref": MITRE_ID, "object_marking_refs": [MARK_ID], "x_mitre_attack_spec_version": "3.2.0",
         "external_references": [{"source_name": "mitre-attack", "external_id": "TA0010", "url": "https://attack.mitre.org/tactics/TA0010"}]},
        {"type": "relationship", "spec_version": "2.1", "id": "relationship--33333333-3333-4333-8333-333333333333", "relationship_type": "revoked-by",
         "source_ref": "attack-pattern--11111111-1111-4111-8111-111111111111", "target_ref": "attack-pattern--a62747e3-dfe2-4cd6-9fef-0d4fd1c0c15b",
         "created": "2020-01-01T00:00:00.000Z", "modified": "2020-01-01T00:00:00.000Z"},
    ]
    return {"type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000001", "objects": objs}


@pytest.fixture
def cache(tmp_path: Path) -> Path:
    for v in ("16.1", "17.1"):
        index_path(tmp_path, v).write_text(json.dumps(build_index(mini_release(v))), encoding="utf-8")
    return tmp_path


def test_build_index_keeps_only_what_is_needed():
    idx = build_index(mini_release())
    assert idx["attack_version"] == "17.1"
    assert set(idx["objects"]) == {"T1566", "T1566.001", "T1999", "T1998", "TA0010"}
    assert idx["revoked_by"] == {"attack-pattern--11111111-1111-4111-8111-111111111111": "attack-pattern--a62747e3-dfe2-4cd6-9fef-0d4fd1c0c15b"}
    assert set(idx["support"]) == {MITRE_ID, MARK_ID}


def test_choose_version(cache: Path):
    assert choose_version(cache, "17") == "17.1"
    assert choose_version(cache, "17.1") == "17.1"
    assert choose_version(cache, "16") == "16.1"
    assert choose_version(cache, "20") == "17.1", "unknown major falls back to newest cached"
    assert choose_version(cache, None) == "17.1"
    assert choose_version(cache / "empty", "17") is None


def test_declared_version():
    assert declared_version("", "This advisory uses the MITRE ATT&CK Matrix for Enterprise framework, version 17. See") == "17"
    assert declared_version('<a href="https://attack.mitre.org/versions/v15/techniques/T1071/004/">', "no statement") == "15"
    assert declared_version("<p>nothing</p>", "nothing") is None


def test_resolve_follows_revocation_and_flags_deprecation(cache: Path):
    idx = AttackIndex.load(cache, "17")
    assert idx is not None and idx.version == "17.1" and idx.exact_match
    obj, note = idx.resolve("T1999")
    assert obj["name"] == "Phishing" and "revoked" in note and "replaced by T1566" in note
    obj, note = idx.resolve("T1998")
    assert obj["name"] == "Dusty Thing" and "deprecated" in note
    assert idx.resolve("T1566.001")[1] is None
    assert idx.resolve("T4242") == (None, "T4242 not in Enterprise ATT&CK v17.1")
    fb = AttackIndex.load(cache, "20")
    assert not fb.exact_match
    fb.resolve("T1566")
    assert fb.notes == ["advisory declares ATT&CK v20; using cached Enterprise ATT&CK v17.1"]


def _ics_release(version="17.1"):
    rel = mini_release(version)
    rel["objects"][0] = dict(rel["objects"][0], name="ICS ATT&CK", id="x-mitre-collection--2")
    rel["objects"] = [o for o in rel["objects"] if o["type"] in ("x-mitre-collection", "identity", "marking-definition")]
    ap = _ap("T0886", "Remote Services", "aa0d8e4b-6c45-4e3d-9c37-5f4b1d3e2a10")
    ap["external_references"][0]["url"] = "https://attack.mitre.org/techniques/T0886"
    rel["objects"].append(ap)
    rel["objects"].append({
        "type": "x-mitre-tactic", "spec_version": "2.1", "id": "x-mitre-tactic--77542f83-70d5-40c2-8ec7-9b64ef0a5b7f",
        "created": "2020-01-01T00:00:00.000Z", "modified": "2020-01-01T00:00:00.000Z", "name": "Lateral Movement", "x_mitre_shortname": "lateral-movement",
        "created_by_ref": MITRE_ID, "object_marking_refs": [MARK_ID], "x_mitre_attack_spec_version": "3.2.0",
        "external_references": [{"source_name": "mitre-attack", "external_id": "TA0109", "url": "https://attack.mitre.org/tactics/TA0109"}]})
    return rel


def test_ics_id_block():
    from dstix.attack import is_ics_id
    assert all(is_ics_id(i) for i in ("T0886", "T0800", "T0895", "T0800.001", "TA0100", "TA0109", "TA0111"))
    assert not any(is_ics_id(i) for i in ("T1566.001", "TA0010", "T1406", "TA0027", "TA0040", "TA0099", "TA0112", "T0900"))


def _mobile_release(version="17.1"):
    rel = mini_release(version)
    rel["objects"][0] = dict(rel["objects"][0], name="Mobile ATT&CK", id="x-mitre-collection--3")
    rel["objects"] = [o for o in rel["objects"] if o["type"] in ("x-mitre-collection", "identity", "marking-definition")]
    rel["objects"].append(_ap("T1406", "Obfuscated Files or Information", "bb0d8e4b-6c45-4e3d-9c37-5f4b1d3e2a11"))
    return rel


def test_mobile_resolved_by_lookup_after_enterprise(cache: Path):
    idx = AttackIndex.load(cache, "17")
    assert idx.resolve("T1406") == (None, "T1406 not in Enterprise ATT&CK v17.1")
    index_path(cache, "17.1", "mobile").write_text(json.dumps(build_index(_mobile_release())), encoding="utf-8")
    idx = AttackIndex.load(cache, "17")
    assert idx.resolve("T1406")[0]["name"] == "Obfuscated Files or Information"
    assert idx.resolve("T1566")[0]["name"] == "Phishing", "Enterprise wins for ids it knows"


def test_ics_ids_resolve_in_ics_index_or_warn(cache: Path):
    idx = AttackIndex.load(cache, "17")
    obj, note = idx.resolve("T0886")
    assert obj is None and "ICS ATT&CK id" in note and "no ICS release is cached" in note
    index_path(cache, "17.1", "ics").write_text(json.dumps(build_index(_ics_release())), encoding="utf-8")
    idx = AttackIndex.load(cache, "17")
    obj, note = idx.resolve("T0886")
    assert obj["id"] == "attack-pattern--aa0d8e4b-6c45-4e3d-9c37-5f4b1d3e2a10" and note is None
    assert idx.resolve("TA0109")[0]["type"] == "x-mitre-tactic"
    assert idx.resolve("T1566")[0]["name"] == "Phishing", "enterprise still resolves alongside"
    assert len(list(idx.support_objects())) == 2, "shared MITRE identity/marking deduplicated across domains"


def test_attack_bundle_uses_canonical_objects(cache: Path, synthetic_html, synthetic_url):
    html = synthetic_html.replace("<h1>Synthetic Advisory Title</h1>", "<h1>#StopRansomware: Synthetica Ransomware</h1>")
    b, r = extract(html, synthetic_url, attack_cache=cache)
    by_type: dict[str, list] = {}
    for o in b["objects"]:
        by_type.setdefault(o["type"], []).append(o)
    # T1566, T1566.001 resolve to canonical ids; TA0010 becomes a tactic object; MITRE identity+marking ride along.
    assert {o["id"] for o in by_type["attack-pattern"]} == {
        "attack-pattern--a62747e3-dfe2-4cd6-9fef-0d4fd1c0c15b", "attack-pattern--2e34237d-8574-43f6-aace-ae2915de8597"}
    assert [o["name"] for o in by_type["x-mitre-tactic"]] == ["Exfiltration"]
    assert by_type["identity"][0]["id"] == MITRE_ID and by_type["marking-definition"][0]["id"] == MARK_ID
    uses = [x for x in by_type["relationship"] if x["relationship_type"] == "uses"]
    assert {x["target_ref"].split("--")[0] for x in uses} == {"attack-pattern"}, "no uses edge to a tactic"
    assert len(uses) == 2
    report = by_type["report"][0]
    assert set(report["object_refs"]) == {o["id"] for o in b["objects"] if o["type"] != "report"}
    # Without a cache: our own stubs, plus a warning.
    b2, r2 = extract(html, synthetic_url, attack_cache=cache / "nope")
    assert all("x_mitre_version" not in o for o in b2["objects"] if o["type"] == "attack-pattern")
    assert any("no release cached" in w for w in r2.warnings)


def test_attack_bundle_passes_validator_with_401_disabled(cache: Path, synthetic_html, synthetic_url):
    stix2validator = pytest.importorskip("stix2validator")
    b, _ = extract(synthetic_html, synthetic_url, attack_cache=cache)
    res = stix2validator.validate_string(dumps(b), stix2validator.ValidationOptions(strict=True, disabled=VALIDATOR_DISABLED_WITH_ATTACK))
    assert res.is_valid, [str(e) for e in res.errors] + [str(w) for w in res.warnings]
