import uuid

import pytest

from dstix.ids import DEFAULT_NAMESPACE, SCO_NAMESPACE, canonical_json, namespace_from, sco_id, sdo_id


def test_sdo_id_is_stable_and_typed():
    a = sdo_id("indicator", "[domain-name:value = 'example.com']")
    b = sdo_id("indicator", "[domain-name:value = 'example.com']")
    assert a == b
    assert a.startswith("indicator--")
    assert uuid.UUID(a.split("--", 1)[1]).version == 5


def test_same_key_different_type_does_not_collide():
    assert sdo_id("report", "AA25-141B").split("--")[1] != sdo_id("vulnerability", "AA25-141B").split("--")[1]


def test_namespace_override_changes_every_id():
    other = namespace_from("urn:example:stix:v1")
    assert other != DEFAULT_NAMESPACE
    assert sdo_id("indicator", "k") != sdo_id("indicator", "k", other)
    # A literal UUID is used verbatim.
    assert namespace_from(str(SCO_NAMESPACE)) == SCO_NAMESPACE


def test_sco_id_matches_spec_recipe():
    # Spec: uuid5(SCO_NAMESPACE, canonical JSON of id-contributing properties).
    expected = uuid.uuid5(SCO_NAMESPACE, '{"value":"example.com"}')
    assert sco_id("domain-name", {"value": "example.com", "resolves_to_refs": ["x"]}) == f"domain-name--{expected}"


def test_sco_id_file_uses_only_contributing_properties_present():
    props = {"hashes": {"SHA-256": "ab" * 32}, "size": 123}
    expected = uuid.uuid5(SCO_NAMESPACE, canonical_json({"hashes": {"SHA-256": "ab" * 32}}))
    assert sco_id("file", props) == f"file--{expected}"


def test_sco_id_rejects_unknown_type_and_empty_props():
    with pytest.raises(ValueError):
        sco_id("process", {"pid": 1})
    with pytest.raises(ValueError):
        sco_id("file", {"size": 1})


def test_canonical_json_is_compact_sorted_unicode():
    assert canonical_json({"b": 1, "a": "é"}) == '{"a":"é","b":1}'
