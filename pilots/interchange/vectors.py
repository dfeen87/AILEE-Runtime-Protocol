"""Deterministic Phase 47A positive and adversarial test vectors for interchange v1.

Uses dedicated synthetic seed keys strictly disjoint from v46 public qualification
identities and conveying zero operational authority.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any

from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import sha256_bytes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pilots.execution_history import operator, profile as h, witness as w_mod
from pilots.execution_history.tests.test_checkpoint_bitcoin import synthetic_anchor
from pilots.runtime_execution import auth_profile, catalog_operator, profile as catalog

from .contract import (
    CATALOG_PROFILE,
    FORMAT_VERSION,
    MAX_PACKAGE_BYTES,
    MAX_PACKAGE_BYTES_NO_ANCHOR,
    SINGLE_PROFILE,
    build_package,
    decode_strict_cbor,
    encode_strict_cbor,
    make_checkpoint,
    manifest_digest,
    parse_package,
)

VECTOR_VERSION = "ailee-history-interchange-vectors/1"
HISTORY_ID = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
DESTINATION = Path(__file__).resolve().parent / "fixtures/interchange-v1"
NODE_LABEL = "24.3.0"


def _seed_key(role: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(sha256_bytes(b"ailee-interchange-v1-public-vector-only/" + role.encode("ascii")))


def _build_trust(catalog_mode: bool, *, history_id: str = HISTORY_ID, epoch: int = 1) -> tuple[h.Scope, dict[str, Ed25519PrivateKey], bytes, str, bytes]:
    keys = {role: _seed_key(f"{'cat' if catalog_mode else 'add'}-{role}") for role in ("root", "issuer", "executor", "witness")}
    scope = h.Scope(
        keys["root"].public_key().public_bytes_raw(),
        keys["issuer"].public_key().public_bytes_raw(),
        keys["executor"].public_key().public_bytes_raw(),
        history_id,
    )
    pol = auth_profile.policy(scope) if catalog_mode else h.policy(scope)
    if epoch != 1:
        pol = {**pol, "epoch": epoch}
    pol_sig = keys["root"].sign(h.message("policy", pol))
    pins = {
        "version": catalog_operator.TRUST_VERSION if catalog_mode else operator.TRUST_VERSION,
        "history_id": history_id,
        "root": scope.root,
        "issuer": scope.issuer,
        "executor": scope.executor,
        "policy_digest": h.digest("policy", pol),
        "policy_signature": pol_sig,
    }
    trust_raw = encode_cbor(pins)
    return scope, keys, trust_raw, sha256_bytes(trust_raw).hex(), pol_sig


def _build_bundle(
    scope: h.Scope,
    keys: dict[str, Ed25519PrivateKey],
    pol_sig: bytes,
    calls: list[tuple[str, int, int, int]],
    *,
    catalog_mode: bool,
    false_output_at: int | None = None,
    epoch: int = 1,
) -> tuple[bytes, dict[str, Any]]:
    pol = auth_profile.policy(scope) if catalog_mode else h.policy(scope)
    if epoch != 1:
        pol = {**pol, "epoch": epoch}
    p_digest = h.digest("policy", pol)
    events = []
    head = h.GENESIS
    for idx, (op_name, a, b, nonce_num) in enumerate(calls, 1):
        data = struct.pack("<ii", a, b)
        nonce = f"{nonce_num:032x}"
        if catalog_mode:
            mod = catalog.ADD if op_name == "add" else catalog.MUL
            req = auth_profile.request(scope, nonce, data, mod.digest)
            req["policy_digest"] = p_digest
            result = ((a + b) if op_name == "add" else (a * b)) & 0xFFFFFFFF
            output = b"lie!" if false_output_at == idx else struct.pack("<I", result)
            grant = {"request": req, "signature": keys["issuer"].sign(h.message("request", req))}
            rec = auth_profile.receipt(grant, idx, head, NODE_LABEL, output, scope)
        else:
            req = h.request(scope.history_id, nonce, data, scope)
            req["policy_digest"] = p_digest
            result = (a + b) & 0xFFFFFFFF
            output = b"lie!" if false_output_at == idx else struct.pack("<I", result)
            grant = {"request": req, "signature": keys["issuer"].sign(h.message("request", req))}
            rec = h.receipt(grant, idx, head, NODE_LABEL, output, scope)
        event = {"grant": grant, "receipt": rec, "signature": keys["executor"].sign(h.message("receipt", rec))}
        events.append(event)
        head = h.digest("event", event)
    bundle: dict[str, Any] = {
        "history_id": scope.history_id,
        "policy": pol,
        "policy_signature": pol_sig,
        "events": events,
        "head": head,
    }
    if catalog_mode:
        bundle["artifacts"] = [m.artifact for m in auth_profile.MODULES]
    else:
        bundle["artifact"] = h.ARTIFACT
    return encode_cbor(bundle), bundle


def _witness_bytes(scope: h.Scope, witness_key: Ed25519PrivateKey, bundle: dict[str, Any], *, catalog_mode: bool) -> bytes:
    cp = w_mod.checkpoint(scope, len(bundle["events"]), bundle["head"], catalog=catalog_mode)
    return w_mod.signed(witness_key, cp)


def _repack(env: dict[str, Any], *, recompute_manifest_digest: bool = False) -> bytes:
    out = dict(env)
    if recompute_manifest_digest:
        out["manifest_digest"] = manifest_digest(out["manifest"])
    return encode_strict_cbor(out, max_bytes=400_000, max_array_items=h.MAX_EVENTS, max_map_entries=32)


def generate() -> dict[str, bytes]:
    output: dict[str, bytes] = {}
    cases: list[dict[str, Any]] = []

    add_scope, add_keys, add_trust, add_pin, add_pol_sig = _build_trust(False)
    cat_scope, cat_keys, cat_trust, cat_pin, cat_pol_sig = _build_trust(True)
    alt_scope, alt_keys, alt_trust, alt_pin, alt_pol_sig = _build_trust(True, history_id="f" * 32)
    add_bundle_raw, add_bundle = _build_bundle(add_scope, add_keys, add_pol_sig, [("add", 17, 25, 1)], catalog_mode=False)
    cat_one_raw, cat_one_bundle = _build_bundle(cat_scope, cat_keys, cat_pol_sig, [("add", 17, 25, 1)], catalog_mode=True)
    cat_two_raw, cat_two_bundle = _build_bundle(
        cat_scope, cat_keys, cat_pol_sig, [("add", 17, 25, 1), ("mul", 17, 25, 2)], catalog_mode=True
    )
    cat_wit_raw = _witness_bytes(cat_scope, cat_keys["witness"], cat_two_bundle, catalog_mode=True)
    cat_fork_raw, _ = _build_bundle(cat_scope, cat_keys, cat_pol_sig, [("add", 0, 0, 1)], catalog_mode=True)
    cat_false_raw, cat_false_bundle = _build_bundle(
        cat_scope, cat_keys, cat_pol_sig, [("add", 17, 25, 1), ("mul", 17, 25, 2)], catalog_mode=True, false_output_at=2
    )
    cat_false_wit = _witness_bytes(cat_scope, cat_keys["witness"], cat_false_bundle, catalog_mode=True)

    # Record public vector trust material (test-only public keys, zero authority).
    output["single-add-trust.cbor"] = add_trust
    output["catalog-trust.cbor"] = cat_trust

    def add_case(name: str, raw: bytes, expected_parse: str, expected_import: str | None = None, *, note: str = "") -> None:
        output[name + ".cbor"] = raw
        entry: dict[str, Any] = {
            "case": name,
            "bytes": len(raw),
            "sha256": sha256_bytes(raw).hex(),
            "parse": expected_parse,
            "import": expected_import or expected_parse,
        }
        if note:
            entry["note"] = note
        cases.append(entry)

    # Positive packages
    pos_add, _, _ = build_package(add_bundle_raw, add_trust, add_pin)
    pos_cat_one, _, _ = build_package(cat_one_raw, cat_trust, cat_pin)
    pos_cat_two, _, _ = build_package(cat_two_raw, cat_trust, cat_pin)
    pos_cat_wit, _, _ = build_package(
        cat_two_raw, cat_trust, cat_pin, witness_raw=cat_wit_raw, witness_key_hex=cat_keys["witness"].public_key().public_bytes_raw().hex()
    )
    add_case("single-add-one", pos_add, "ok", note="single-add profile, 1 event")
    add_case("catalog-one-prefix", pos_cat_one, "ok", note="catalog-v1 prefix, 1 add event")
    add_case("catalog-two", pos_cat_two, "ok", note="catalog-v1 full history, add + mul")
    add_case("catalog-two-witnessed", pos_cat_wit, "ok", note="catalog-v1 full history with separate vector witness")

    # Semantic / verifier-enforced negative packages (envelope-valid, refused at import)
    neg_false, _, _ = build_package(cat_false_raw, cat_trust, cat_pin)
    neg_false_wit, _, _ = build_package(cat_false_raw, cat_trust, cat_pin, witness_raw=cat_false_wit)
    neg_fork, _, _ = build_package(cat_fork_raw, cat_trust, cat_pin)
    alt_bundle_raw, _ = _build_bundle(alt_scope, alt_keys, alt_pol_sig, [("add", 1, 2, 1)], catalog_mode=True)
    neg_wrong_trust, _, _ = build_package(alt_bundle_raw, alt_trust, alt_pin)
    add_case("signed-false-output", neg_false, "ok", "ERR_REPLAY_OUTPUT_MISMATCH", note="valid signatures, false mul output")
    add_case("signed-false-witnessed", neg_false_wit, "ok", "ERR_REPLAY_OUTPUT_MISMATCH", note="witnessed false mul output")
    add_case("fork-at-event-1", neg_fork, "ok", "ERR_HISTORY_FORK", note="valid alternate history against retained prefix")
    add_case("wrong-trust-authority", neg_wrong_trust, "ok", "ERR_INTERCHANGE_HISTORY_MISMATCH", note="different pinned operator and history")

    # CBOR / framing negative vectors derived from pos_cat_one
    base_env = decode_strict_cbor(pos_cat_one, max_bytes=MAX_PACKAGE_BYTES_NO_ANCHOR, max_array_items=h.MAX_EVENTS, max_map_entries=32)
    bundle_pair = encode_cbor("bundle") + encode_cbor(base_env["bundle"])
    assert pos_cat_one.startswith(b"\xa7" + bundle_pair)
    add_case("cbor-noncanonical-int", b"\xb8\x07" + pos_cat_one[1:], "ERR_INTERCHANGE_CBOR")
    add_case("cbor-duplicate-key", b"\xa8" + bundle_pair + pos_cat_one[1:], "ERR_INTERCHANGE_DUPLICATE_KEY")
    add_case("cbor-unsorted-keys", b"\xa7" + pos_cat_one[1 + len(bundle_pair) :] + bundle_pair, "ERR_INTERCHANGE_CBOR")
    add_case("cbor-tagged", b"\xd2" + pos_cat_one, "ERR_INTERCHANGE_CBOR")
    add_case("cbor-trailing-bytes", pos_cat_one + b"\x00", "ERR_INTERCHANGE_CBOR")
    add_case("cbor-truncated", pos_cat_one[:-1], "ERR_INTERCHANGE_CBOR")

    # Envelope / manifest / attachment negative vectors
    e = dict(base_env); e["version"] = "ailee-history-interchange/2"
    add_case("unknown-version", _repack(e), "ERR_INTERCHANGE_UNKNOWN_VERSION")

    e = dict(base_env); e["manifest"] = {**base_env["manifest"], "history_profile": "ailee-wasm/arbitrary-v9"}
    add_case("unknown-profile", _repack(e, recompute_manifest_digest=True), "ERR_INTERCHANGE_UNKNOWN_PROFILE")

    e = dict(base_env); e["manifest"] = {**base_env["manifest"], "trust_version": operator.TRUST_VERSION}
    add_case("profile-trust-mismatch", _repack(e, recompute_manifest_digest=True), "ERR_INTERCHANGE_PROFILE_MISMATCH")

    e = dict(base_env); e["manifest"] = {**base_env["manifest"], "epoch": 2}
    add_case("wrong-epoch", _repack(e, recompute_manifest_digest=True), "ERR_INTERCHANGE_EPOCH_MISMATCH")

    e = dict(base_env); e["extra"] = "unexpected"
    add_case("extra-envelope-field", _repack(e), "ERR_INTERCHANGE_FIELDS")

    e = dict(base_env); e["manifest"] = {**base_env["manifest"], "local_path": "/secret/path"}
    add_case("extra-manifest-field", _repack(e, recompute_manifest_digest=True), "ERR_INTERCHANGE_FIELDS")

    e = dict(base_env); e["manifest_digest"] = bytes(32)
    add_case("bad-manifest-digest", _repack(e), "ERR_INTERCHANGE_MANIFEST_DIGEST")

    e = dict(base_env); e["manifest"] = {**base_env["manifest"], "bundle_sha256": bytes(32)}
    add_case("bundle-sha256-mismatch", _repack(e, recompute_manifest_digest=True), "ERR_INTERCHANGE_MANIFEST_MISMATCH")

    e = dict(base_env); e["checkpoint"] = b"\xa0"
    add_case("checkpoint-mismatch", _repack(e), "ERR_INTERCHANGE_CHECKPOINT_MISMATCH")

    e = dict(base_env); e["manifest"] = {**base_env["manifest"], "witness_bytes": 10}
    add_case("empty-witness-mismatch", _repack(e, recompute_manifest_digest=True), "ERR_INTERCHANGE_WITNESS_INVALID")

    bad_wit = b"\xa0"
    e = dict(base_env)
    e["witness"] = bad_wit
    e["manifest"] = {**base_env["manifest"], "witness_sha256": sha256_bytes(bad_wit), "witness_bytes": len(bad_wit)}
    add_case("witness-malformed", _repack(e, recompute_manifest_digest=True), "ERR_INTERCHANGE_WITNESS_INVALID")

    _, _, cp_digest = make_checkpoint(
        HISTORY_ID, base_env["manifest"]["policy_digest"], 1, cat_one_bundle["head"]
    )
    anchor_obj, _ = synthetic_anchor(cp_digest.hex())
    dup_anchor = ('{"tx_index":0,' + json.dumps(anchor_obj)[1:]).encode("utf-8")
    e = dict(base_env)
    e["bitcoin_anchor"] = dup_anchor
    e["manifest"] = {
        **base_env["manifest"],
        "bitcoin_anchor_sha256": sha256_bytes(dup_anchor),
        "bitcoin_anchor_bytes": len(dup_anchor),
    }
    add_case("anchor-duplicate-json-key", _repack(e, recompute_manifest_digest=True), "ERR_INTERCHANGE_ANCHOR_INVALID")

    bad_anchor = json.dumps({**anchor_obj, "commitment_hex": "0" * 64}).encode("utf-8")
    e = dict(base_env)
    e["bitcoin_anchor"] = bad_anchor
    e["manifest"] = {
        **base_env["manifest"],
        "bitcoin_anchor_sha256": sha256_bytes(bad_anchor),
        "bitcoin_anchor_bytes": len(bad_anchor),
    }
    add_case("anchor-wrong-commitment", _repack(e, recompute_manifest_digest=True), "ERR_INTERCHANGE_ANCHOR_INVALID")

    e = dict(base_env); e["manifest"] = {**base_env["manifest"], "artifact_refs": [base_env["manifest"]["artifact_refs"][0]]}
    add_case("artifact-ref-mismatch", _repack(e, recompute_manifest_digest=True), "ERR_INTERCHANGE_ARTIFACT_MISMATCH")

    e = dict(base_env); e["manifest"] = {**base_env["manifest"], "complete_history": False}
    add_case("complete-history-false", _repack(e, recompute_manifest_digest=True), "ERR_INTERCHANGE_MANIFEST_MISMATCH")

    empty_raw, _ = _build_bundle(cat_scope, cat_keys, cat_pol_sig, [], catalog_mode=True)
    e = dict(base_env)
    e["bundle"] = empty_raw
    e["manifest"] = {
        **base_env["manifest"],
        "bundle_sha256": sha256_bytes(empty_raw),
        "bundle_bytes": len(empty_raw),
        "event_count": 0,
        "head": h.GENESIS,
    }
    add_case("empty-bundle", _repack(e, recompute_manifest_digest=True), "ERR_INTERCHANGE_EMPTY_HISTORY")

    add_case("oversized-package", b"\x00" * (MAX_PACKAGE_BYTES + 1), "ERR_INTERCHANGE_SIZE")

    # Sanity-check manifest fields count matches spec (24 keys)
    assert len(base_env["manifest"]) == 24
    # Sanity-check positive vectors parse cleanly
    for ok_name in ("single-add-one", "catalog-one-prefix", "catalog-two", "catalog-two-witnessed"):
        parse_package(output[ok_name + ".cbor"])

    manifest = {
        "version": VECTOR_VERSION,
        "interchange_format": FORMAT_VERSION,
        "history_id": HISTORY_ID,
        "synthetic_interchange_vector_only": True,
        "operational_authority": False,
        "single_add_profile": SINGLE_PROFILE,
        "catalog_profile": CATALOG_PROFILE,
        "single_add_trust_sha256": add_pin,
        "catalog_trust_sha256": cat_pin,
        "catalog_witness_key_hex": cat_keys["witness"].public_key().public_bytes_raw().hex(),
        "cases": cases,
    }
    output["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--write", action="store_true", help="write generated vectors into fixtures/interchange-v1")
    args = parser.parse_args()
    generated = generate()
    if args.write:
        DESTINATION.mkdir(parents=True, exist_ok=True)
        for name, data in generated.items():
            (DESTINATION / name).write_bytes(data)
    else:
        if not DESTINATION.is_dir() or set(generated) != {p.name for p in DESTINATION.iterdir()}:
            raise SystemExit("interchange vector inventory mismatch")
        for name, data in generated.items():
            if (DESTINATION / name).read_bytes() != data:
                raise SystemExit(f"interchange vector mismatch: {name}")
    print(
        json.dumps(
            {
                "vectors": len(generated) - 3,
                "manifest_sha256": sha256_bytes(generated["manifest.json"]).hex(),
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
