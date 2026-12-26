"""Offline preflight for the two-producer, one-witness qualification profile."""

from __future__ import annotations

import json
import re
from ipaddress import IPv4Address, IPv4Network

from pilots.execution_history import witness
from pilots.interchange import contract, transport

VERSION = "ailee-network-topology/1"
MAX_BYTES = 8192
_FIELDS = {"version", "recipient_id", "poll_interval_s", "max_retries", "peers"}
_TLS_PINS = ("server_ca_sha256", "client_ca_sha256", "server_spki_sha256", "client_spki_sha256")
_PEER_FIELDS = {
    "peer_id", "generation", "enabled", "endpoint", *_TLS_PINS,
    "history_id", "history_profile", "epoch", "trust_sha256", "policy_digest",
    "witness_key", "require_witness",
}
_LAB_RANGES = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def _unique_object(pairs: list[tuple]) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate topology field")
    return obj


def _node(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", value):
        raise ValueError("invalid node identifier")
    return value


def _host(endpoint: object) -> IPv4Address:
    # Restrict this exercise to canonical private literals. Never resolve a name.
    match = isinstance(endpoint, str) and re.fullmatch(r"https://([0-9.]{7,15}):([1-9][0-9]{0,4})", endpoint)
    if not match or int(match[2]) > 65535:
        raise ValueError("invalid lab endpoint")
    host = IPv4Address(match[1])
    if str(host) != match[1] or not any(host in block for block in _LAB_RANGES):
        raise ValueError("expected a private IPv4 literal")
    return host


def validate_topology(raw: bytes, *, trust_files: dict[str, bytes], witness_keys: dict[str, str]) -> None:
    """Check a local proposal against independently supplied public material.

    Raise ValueError on refusal. No filesystem access, enrollment, network,
    credential loading or proof of ownership. Callers must bound reads too.
    """
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_BYTES:
        raise ValueError("invalid topology size")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        raise ValueError("invalid topology JSON") from None
    if type(doc) is not dict or doc.keys() != _FIELDS or doc["version"] != VERSION:
        raise ValueError("invalid topology fields or version")
    if not contract.is_strict_int(doc["poll_interval_s"], 30, 3600):
        raise ValueError("invalid poll interval")
    if not contract.is_strict_int(doc["max_retries"], 0, transport.MAX_RETRIES_LIMIT):
        raise ValueError("invalid retry limit")
    if type(doc["peers"]) is not list or len(doc["peers"]) != 2:
        raise ValueError("expected two producers")
    if type(trust_files) is not dict or type(witness_keys) is not dict or len(trust_files) != 2 or len(witness_keys) != 2:
        raise ValueError("expected two independent pin sets")

    nodes = {_node(doc["recipient_id"])}
    hosts, histories, tls_pins, evidence_keys = set(), set(), set(), set()
    for peer in doc["peers"]:
        if type(peer) is not dict or peer.keys() != _PEER_FIELDS:
            raise ValueError("invalid producer fields")
        name = _node(peer["peer_id"])
        if name in nodes or name not in trust_files or name not in witness_keys:
            raise ValueError("duplicate or unenrolled node")
        nodes.add(name)
        if type(peer["enabled"]) is not bool or not contract.is_strict_int(peer["generation"], 1, 2**31 - 1):
            raise ValueError("invalid enable flag or generation")
        host = _host(peer["endpoint"])
        if host in hosts:
            raise ValueError("producer addresses must differ")
        hosts.add(host)
        for field in _TLS_PINS:
            pin = peer[field]
            if not contract.is_hex(pin, 64) or pin == "0" * 64 or pin in tls_pins:
                raise ValueError("invalid or reused transport pin")
            tls_pins.add(pin)

        key = peer["witness_key"]
        if peer["require_witness"] is not True or not contract.is_hex(key, 64) or key != witness_keys[name]:
            raise ValueError("missing or mismatched independent witness pin")
        try:
            scope, _, profile, _, policy = contract.load_v46_trust_bytes(trust_files[name], peer["trust_sha256"])
            witness.check_key(scope, bytes.fromhex(key))
        except ValueError:
            raise ValueError("invalid public trust or witness role") from None
        if (
            not contract.is_strict_int(peer["epoch"], contract.EXPECTED_EPOCH, contract.EXPECTED_EPOCH)
            or peer["history_profile"] != profile
            or peer["policy_digest"] != policy.hex()
            or peer["history_id"] != scope.history_id
            or scope.history_id in histories
        ):
            raise ValueError("mismatched or repeated history")
        histories.add(scope.history_id)
        roles = {scope.root, scope.issuer, scope.executor, bytes.fromhex(key)}
        if bytes(32) in roles or not roles.isdisjoint(evidence_keys):
            raise ValueError("empty or shared evidence key")
        evidence_keys.update(roles)
