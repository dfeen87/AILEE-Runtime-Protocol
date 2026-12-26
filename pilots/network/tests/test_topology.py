"""Synthetic, disabled example with fresh public evidence and dummy TLS pins."""

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pilots.execution_history import operator, profile
from pilots.interchange import contract
from pilots.network.topology import MAX_BYTES, VERSION, validate_topology
from pilots.runtime_execution import catalog_operator


@pytest.fixture
def proposal(tmp_path):
    doc = {"version": VERSION, "recipient_id": "w", "poll_interval_s": 60, "max_retries": 1, "peers": []}
    files, keys = {}, {}
    for i, (name, producer, kind) in enumerate((
        ("a", catalog_operator, contract.CATALOG_PROFILE),
        ("b", operator, contract.SINGLE_PROFILE),
    ), 1):
        pins = producer.provision(tmp_path / name, name * 32)
        files[name] = (tmp_path / name / "trust.cbor").read_bytes()
        keys[name] = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
        doc["peers"].append({
            "peer_id": name, "generation": 1, "enabled": False,
            "endpoint": f"https://10.48.0.{i}:8443",
            "server_ca_sha256": f"{i}1" * 32, "client_ca_sha256": f"{i}2" * 32,
            "server_spki_sha256": f"{i}3" * 32, "client_spki_sha256": f"{i}4" * 32,
            **pins, "history_profile": kind, "epoch": 1,
            "witness_key": keys[name], "require_witness": True,
        })
    return doc, {"trust_files": files, "witness_keys": keys}


def check(proposal):
    doc, pins = proposal
    validate_topology(json.dumps(doc).encode(), **pins)


def test_closed_profile_and_limits(proposal):
    doc, pins = proposal
    check(proposal)
    for interval, retries in ((30, 0), (3600, 3)):
        doc.update(poll_interval_s=interval, max_retries=retries)
        doc["peers"][0]["enabled"] = True
        check(proposal)
    raw = json.dumps(doc).encode()
    validate_topology(raw.ljust(MAX_BYTES), **pins)
    for bad in (
        raw.ljust(MAX_BYTES + 1), b"\xff", raw + b"{}", b"[" * 2000 + b"]" * 2000,
        b'{"version":"other",' + raw[1:],
        raw.replace(b'"enabled": false', b'"enabled": true, "enabled": false'),
    ):
        with pytest.raises(ValueError):
            validate_topology(bad, **pins)


@pytest.mark.parametrize("change", [
    {"recipient_id": "a"}, {"recipient_id": "../w"}, {"version": "ailee-network-topology/2"},
    {"poll_interval_s": 29}, {"poll_interval_s": 3601}, {"max_retries": 4},
    {"max_retries": -1}, {"max_retries": True}, {"max_retries": 1.0}, {"peers": []}, {"discover": True},
])
def test_invalid_topology(proposal, change):
    proposal[0].update(change)
    with pytest.raises(ValueError):
        check(proposal)


@pytest.mark.parametrize("change", [
    {"peer_id": "b"}, {"peer_id": "unknown"}, {"enabled": 1}, {"generation": True},
    {"generation": 0}, {"generation": 2**31}, {"epoch": True}, {"epoch": 2}, {"require_witness": False},
    {"witness_key": "ff" * 32}, {"history_profile": contract.SINGLE_PROFILE}, {"history_id": "b" * 32},
    {"policy_digest": "00" * 32}, {"trust_sha256": "11" * 32}, {"server_ca_sha256": "AB" * 32},
    {"client_spki_sha256": "13" * 32}, {"server_spki_sha256": "24" * 32}, {"client_ca_sha256": "0" * 64},
    {"endpoint": "https://10.48.0.2:443"}, {"endpoint": "https://example.org:443"},
    {"endpoint": "https://8.8.8.8:443"}, {"endpoint": "https://10.1.1.1:65536"},
    {"endpoint": "https://user@10.1.1.1:443"}, {"endpoint": "https://10.1.1.1:443/?x"},
    {"endpoint": "http://10.1.1.1:443"}, {"bearer_token": "forbidden"}, {"local_execution_authorized": True},
])
def test_disabled_peer_still_requires_valid_pins_and_bounds(proposal, change):
    proposal[0]["peers"][0].update(change)
    with pytest.raises(ValueError):
        check(proposal)


def test_missing_pin_and_extra_peer(proposal):
    doc, _ = proposal
    a, b = doc["peers"]
    doc["peers"].append(a)
    with pytest.raises(ValueError):
        check(proposal)
    doc["peers"].pop()
    del b["server_spki_sha256"]
    with pytest.raises(ValueError):
        check(proposal)


def test_different_valid_producer_keys_under_same_history_id(proposal, tmp_path):
    doc, pins = proposal
    a, b = doc["peers"]
    replacement = catalog_operator.provision(tmp_path / "other", a["history_id"])
    assert replacement["trust_sha256"] != a["trust_sha256"]
    pins["trust_files"]["a"] = (tmp_path / "other/trust.cbor").read_bytes()
    with pytest.raises(ValueError, match="public trust"):
        check(proposal)
    # Even two correctly pinned, separately keyed producers need distinct IDs.
    a.update(replacement)
    b.update(operator.provision(tmp_path / "second", a["history_id"]))
    pins["trust_files"]["b"] = (tmp_path / "second/trust.cbor").read_bytes()
    with pytest.raises(ValueError, match="repeated history"):
        check(proposal)


def test_witness_cannot_share_either_producers_keys_or_fixture_keys(proposal):
    doc, pins = proposal
    for key in (
        profile.ROOT.hex(), pins["witness_keys"]["b"],
        *(profile.canonical(raw)["executor"].hex() for raw in pins["trust_files"].values()),
    ):
        doc["peers"][0]["witness_key"] = pins["witness_keys"]["a"] = key
        with pytest.raises(ValueError):
            check(proposal)
