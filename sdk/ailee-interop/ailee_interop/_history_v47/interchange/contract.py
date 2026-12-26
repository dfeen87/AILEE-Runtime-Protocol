"""Normative contract for ailee-history-interchange/1 (Phase 47A/47B).

Single strict RFC 8949 Section 4.2 deterministic CBOR envelope wrapping an
existing signed v46 canonical execution-history bundle, its deterministic
checkpoint, and optional witness / Bitcoin anchor evidence. No secrets,
runtime credentials, pending reservations, local paths, or trust roots.
"""

from __future__ import annotations

import errno
import json
import os
import re
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ailee_interop.cbor import WireParseError, decode_cbor, encode_cbor
from ailee_interop.crypto import ED_ALG, cose_key_thumbprint, sha256_bytes

from ailee_interop._history_v47.execution_history import operator, profile as h
from ailee_interop._history_v47.runtime_execution import auth_profile, catalog_operator, profile as catalog

FORMAT_VERSION = "ailee-history-interchange/1"
MANIFEST_DOMAIN = b"ailee-interchange-1/manifest\x00"
EXPECTED_EPOCH = 1
EXPECTED_NETWORK = "synthetic-offline"

SINGLE_PROFILE = "ailee-execution-history/operator-v1"
SINGLE_TRUST_VERSION = operator.TRUST_VERSION
CATALOG_PROFILE = auth_profile.PROFILE
CATALOG_TRUST_VERSION = catalog_operator.TRUST_VERSION

MAX_BUNDLE_BYTES = h.MAX_BYTES  # 32,768
MAX_TRUST_BYTES = 1024
MAX_CHECKPOINT_BYTES = 512
MAX_WITNESS_BYTES = 512
MAX_BITCOIN_ANCHOR_BYTES = 256 * 1024  # 262,144
MAX_PACKAGE_BYTES_NO_ANCHOR = 36_864
MAX_PACKAGE_BYTES = 307_200
MAX_ENVELOPE_MAP_ENTRIES = 32
MAX_ANCHOR_HEADERS = 256
MAX_ANCHOR_MERKLE_BRANCH = 32
MAX_ANCHOR_TX_HEX = 2 * 65536
MAX_PEER_LABEL_LEN = 64
MAX_ENROLLED_PEERS = 256
MAX_PEER_STORE_BYTES = 16 * 1024 * 1024
VERIFIER_TIMEOUT_S = 15
MAX_VERIFIER_STDOUT_BYTES = 131_072
MAX_VERIFIER_STDERR_BYTES = 16_384
MAX_CAS_RETRIES = 1

ENVELOPE_FIELDS = frozenset(
    ("version", "manifest", "manifest_digest", "bundle", "checkpoint", "witness", "bitcoin_anchor")
)
MANIFEST_FIELDS = frozenset(
    (
        "format",
        "history_profile",
        "trust_version",
        "history_id",
        "epoch",
        "network",
        "operator_key_id",
        "issuer_key_id",
        "executor_key_id",
        "policy_digest",
        "declared_trust_sha256",
        "bundle_sha256",
        "bundle_bytes",
        "event_count",
        "head",
        "complete_history",
        "checkpoint_digest",
        "checkpoint_sha256",
        "checkpoint_bytes",
        "artifact_refs",
        "witness_sha256",
        "witness_bytes",
        "bitcoin_anchor_sha256",
        "bitcoin_anchor_bytes",
    )
)
ARTIFACT_REF_FIELDS = frozenset(("sha256", "export", "bytes"))
ANCHOR_FIELDS = frozenset(
    (
        "commitment_hex",
        "anchor_tx_hex",
        "merkle_branch_hex",
        "tx_index",
        "headers_hex",
        "anchor_header_index",
        "required_confirmations",
    )
)

ADD_REF = {"sha256": catalog.ADD.digest, "export": catalog.ADD.export, "bytes": len(catalog.ADD.artifact)}
MUL_REF = {"sha256": catalog.MUL.digest, "export": catalog.MUL.export, "bytes": len(catalog.MUL.artifact)}

PROFILE_SPECS: dict[str, tuple[str, bool, list[dict[str, Any]], str]] = {
    SINGLE_PROFILE: (SINGLE_TRUST_VERSION, False, [ADD_REF], "ailee-wasm-i32/1"),
    CATALOG_PROFILE: (CATALOG_TRUST_VERSION, True, [ADD_REF, MUL_REF], "ailee-catalog-i32/1"),
}

_HEX_LOWER_RE: dict[int, re.Pattern[str]] = {
    8: re.compile(r"[0-9a-f]{8}"),
    16: re.compile(r"[0-9a-f]{16}"),
    32: re.compile(r"[0-9a-f]{32}"),
    64: re.compile(r"[0-9a-f]{64}"),
    160: re.compile(r"[0-9a-f]{160}"),
}
_EVEN_LOWER_HEX_RE = re.compile(r"[0-9a-f]*")
_U64_MAX = (1 << 64) - 1
_U32_MAX = (1 << 32) - 1


class InterchangeError(ValueError):
    """Stable fail-closed error code for portable history interchange."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail


def require(condition: bool, code: str, detail: str = "") -> None:
    if not condition:
        raise InterchangeError(code, detail)


def is_hex(value: Any, length: int) -> bool:
    pat = _HEX_LOWER_RE[length]
    return type(value) is str and pat.fullmatch(value) is not None


def is_even_lower_hex(value: Any) -> bool:
    return type(value) is str and len(value) % 2 == 0 and _EVEN_LOWER_HEX_RE.fullmatch(value) is not None


def is_strict_int(value: Any, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def is_bytes_len(value: Any, low: int, high: int) -> bool:
    return type(value) is bytes and low <= len(value) <= high


def is_bstr32(value: Any) -> bool:
    return type(value) is bytes and len(value) == 32


def validate_peer_label(value: Any) -> str | None:
    if value is None:
        return None
    require(
        type(value) is str and 1 <= len(value) <= MAX_PEER_LABEL_LEN,
        "ERR_INTERCHANGE_FIELDS",
        "peer label must be 1..64 characters",
    )
    require(
        all(ord(ch) >= 0x20 and ord(ch) != 0x7F for ch in value),
        "ERR_INTERCHANGE_FIELDS",
        "peer label contains control characters",
    )
    return value


def decode_strict_cbor(
    raw: bytes,
    *,
    max_bytes: int,
    max_array_items: int = h.MAX_EVENTS,
    max_map_entries: int = MAX_ENVELOPE_MAP_ENTRIES,
) -> Any:
    require(type(raw) is bytes and len(raw) > 0, "ERR_INTERCHANGE_CBOR", "empty or non-bytes CBOR")
    require(len(raw) <= max_bytes, "ERR_INTERCHANGE_SIZE", f"payload exceeds {max_bytes} bytes")
    try:
        obj = decode_cbor(
            raw,
            allow_tag18=False,
            max_bytes=max_bytes,
            max_array_items=max_array_items,
            max_map_entries=max_map_entries,
        )
        reencoded = encode_cbor(
            obj,
            max_bytes=max_bytes,
            max_array_items=max_array_items,
            max_map_entries=max_map_entries,
        )
    except WireParseError as exc:
        if exc.code == "ERR_CBOR_DUPLICATE_KEY":
            raise InterchangeError("ERR_INTERCHANGE_DUPLICATE_KEY", exc.detail) from exc
        if exc.code == "ERR_FRAME_TOO_LARGE":
            raise InterchangeError("ERR_INTERCHANGE_SIZE", exc.detail) from exc
        raise InterchangeError("ERR_INTERCHANGE_CBOR", f"{exc.code}: {exc.detail}") from exc
    require(reencoded == raw, "ERR_INTERCHANGE_CBOR", "noncanonical CBOR encoding")
    return obj


def encode_strict_cbor(
    obj: Any,
    *,
    max_bytes: int,
    max_array_items: int = h.MAX_EVENTS,
    max_map_entries: int = MAX_ENVELOPE_MAP_ENTRIES,
) -> bytes:
    try:
        raw = encode_cbor(
            obj,
            max_bytes=max_bytes,
            max_array_items=max_array_items,
            max_map_entries=max_map_entries,
        )
    except WireParseError as exc:
        if exc.code == "ERR_FRAME_TOO_LARGE":
            raise InterchangeError("ERR_INTERCHANGE_SIZE", exc.detail) from exc
        raise InterchangeError("ERR_INTERCHANGE_CBOR", f"{exc.code}: {exc.detail}") from exc
    require(len(raw) <= max_bytes, "ERR_INTERCHANGE_SIZE", f"encoded size exceeds {max_bytes} bytes")
    return raw


def manifest_digest(manifest: dict[str, Any]) -> bytes:
    encoded = encode_strict_cbor(manifest, max_bytes=MAX_PACKAGE_BYTES_NO_ANCHOR, max_array_items=2)
    return sha256_bytes(MANIFEST_DOMAIN + encoded)


def make_checkpoint(history_id: str, policy_digest: bytes, count: int, head: bytes) -> tuple[dict[str, Any], bytes, bytes]:
    require(is_hex(history_id, 32), "ERR_INTERCHANGE_HISTORY_MISMATCH", "invalid history_id")
    require(is_bstr32(policy_digest) and is_bstr32(head), "ERR_INTERCHANGE_CHECKPOINT_MISMATCH", "bad digest")
    require(is_strict_int(count, 1, h.MAX_EVENTS), "ERR_INTERCHANGE_CHECKPOINT_MISMATCH", "bad count")
    body = {
        "version": "ailee-history-checkpoint/1",
        "history_id": history_id,
        "policy_digest": policy_digest,
        "count": count,
        "head": head,
    }
    raw = encode_strict_cbor(body, max_bytes=MAX_CHECKPOINT_BYTES, max_array_items=0, max_map_entries=16)
    digest = h.digest("checkpoint", body)
    return body, raw, digest


def _reject_duplicate_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise InterchangeError("ERR_INTERCHANGE_ANCHOR_INVALID", f"duplicate JSON key: {key}")
        out[key] = value
    return out


def _reject_json_float(_: str) -> Any:
    raise InterchangeError("ERR_INTERCHANGE_ANCHOR_INVALID", "floats forbidden in bitcoin anchor")


def _reject_json_constant(_: str) -> Any:
    raise InterchangeError("ERR_INTERCHANGE_ANCHOR_INVALID", "non-finite constant forbidden in bitcoin anchor")


def parse_bitcoin_anchor(raw: bytes, expected_checkpoint_digest: bytes) -> dict[str, Any]:
    require(is_bytes_len(raw, 1, MAX_BITCOIN_ANCHOR_BYTES), "ERR_INTERCHANGE_ANCHOR_INVALID", "anchor size invalid")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise InterchangeError("ERR_INTERCHANGE_ANCHOR_INVALID", "anchor is not strict UTF-8") from exc
    stripped = text.lstrip()
    require(stripped.startswith("{"), "ERR_INTERCHANGE_ANCHOR_INVALID", "anchor must be JSON object")
    try:
        doc = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_pairs,
            parse_float=_reject_json_float,
            parse_constant=_reject_json_constant,
        )
    except InterchangeError:
        raise
    except (ValueError, RecursionError) as exc:
        raise InterchangeError("ERR_INTERCHANGE_ANCHOR_INVALID", f"invalid anchor JSON: {exc}") from exc
    require(type(doc) is dict and set(doc.keys()) == ANCHOR_FIELDS, "ERR_INTERCHANGE_ANCHOR_INVALID", "bad anchor fields")
    require(
        is_hex(doc["commitment_hex"], 64) and doc["commitment_hex"] == expected_checkpoint_digest.hex(),
        "ERR_INTERCHANGE_ANCHOR_INVALID",
        "anchor commitment does not match checkpoint digest",
    )
    tx_hex = doc["anchor_tx_hex"]
    require(
        is_even_lower_hex(tx_hex) and 2 <= len(tx_hex) <= MAX_ANCHOR_TX_HEX,
        "ERR_INTERCHANGE_ANCHOR_INVALID",
        "invalid anchor_tx_hex",
    )
    branch = doc["merkle_branch_hex"]
    require(
        type(branch) is list and len(branch) <= MAX_ANCHOR_MERKLE_BRANCH and all(is_hex(x, 64) for x in branch),
        "ERR_INTERCHANGE_ANCHOR_INVALID",
        "invalid merkle_branch_hex",
    )
    headers = doc["headers_hex"]
    require(
        type(headers) is list and 1 <= len(headers) <= MAX_ANCHOR_HEADERS and all(is_hex(x, 160) for x in headers),
        "ERR_INTERCHANGE_ANCHOR_INVALID",
        "invalid headers_hex",
    )
    require(is_strict_int(doc["tx_index"], 0, _U32_MAX), "ERR_INTERCHANGE_ANCHOR_INVALID", "invalid tx_index")
    require(
        is_strict_int(doc["anchor_header_index"], 0, len(headers) - 1),
        "ERR_INTERCHANGE_ANCHOR_INVALID",
        "invalid anchor_header_index",
    )
    require(
        is_strict_int(doc["required_confirmations"], 1, _U64_MAX),
        "ERR_INTERCHANGE_ANCHOR_INVALID",
        "invalid required_confirmations",
    )
    return doc


def parse_witness_envelope(raw: bytes, expected_checkpoint: dict[str, Any]) -> dict[str, Any]:
    require(is_bytes_len(raw, 1, MAX_WITNESS_BYTES), "ERR_INTERCHANGE_WITNESS_INVALID", "witness size invalid")
    try:
        doc = decode_strict_cbor(raw, max_bytes=MAX_WITNESS_BYTES, max_array_items=0, max_map_entries=16)
    except InterchangeError as exc:
        raise InterchangeError("ERR_INTERCHANGE_WITNESS_INVALID", exc.detail) from exc
    require(
        type(doc) is dict and set(doc.keys()) == {"checkpoint", "signature"},
        "ERR_INTERCHANGE_WITNESS_INVALID",
        "witness must contain exact checkpoint and signature fields",
    )
    require(
        type(doc["signature"]) is bytes and len(doc["signature"]) == 64,
        "ERR_INTERCHANGE_WITNESS_INVALID",
        "witness signature must be 64 bytes",
    )
    require(
        type(doc["checkpoint"]) is dict
        and encode_strict_cbor(doc["checkpoint"], max_bytes=MAX_CHECKPOINT_BYTES, max_array_items=0, max_map_entries=16)
        == encode_strict_cbor(expected_checkpoint, max_bytes=MAX_CHECKPOINT_BYTES, max_array_items=0, max_map_entries=16),
        "ERR_INTERCHANGE_WITNESS_INVALID",
        "witness checkpoint does not match current checkpoint",
    )
    return doc


def load_v46_trust_bytes(raw: bytes, expected_sha256: str) -> tuple[h.Scope, bool, str, str, bytes]:
    """Load and validate a v46 single-add or catalog-v1 trust.cbor against an out-of-band pin."""
    require(is_hex(expected_sha256, 64), "ERR_INTERCHANGE_TRUST_MISMATCH", "expected 64 lowercase hex trust pin")
    require(is_bytes_len(raw, 1, MAX_TRUST_BYTES), "ERR_INTERCHANGE_TRUST_MISMATCH", "invalid trust file size")
    require(sha256_bytes(raw).hex() == expected_sha256, "ERR_INTERCHANGE_TRUST_MISMATCH", "trust SHA-256 mismatch")
    pins = decode_strict_cbor(raw, max_bytes=MAX_TRUST_BYTES, max_array_items=0, max_map_entries=16)
    require(
        type(pins) is dict
        and set(pins.keys())
        == {"version", "history_id", "root", "issuer", "executor", "policy_digest", "policy_signature"},
        "ERR_INTERCHANGE_TRUST_MISMATCH",
        "invalid trust fields",
    )
    version = pins["version"]
    if version == SINGLE_TRUST_VERSION:
        catalog_mode = False
        history_profile = SINGLE_PROFILE
        policy_fn = h.policy
    elif version == CATALOG_TRUST_VERSION:
        catalog_mode = True
        history_profile = CATALOG_PROFILE
        policy_fn = auth_profile.policy
    else:
        raise InterchangeError("ERR_INTERCHANGE_UNKNOWN_PROFILE", f"unsupported trust version: {version}")
    try:
        scope, _ = operator.verify_trust_pins(pins, version, policy_fn)
    except h.PilotError as exc:
        code = "ERR_INTERCHANGE_ROLE_OVERLAP" if str(exc) == "INVALID_KEY_ROLES" else "ERR_INTERCHANGE_TRUST_MISMATCH"
        raise InterchangeError(code, str(exc)) from exc
    return scope, catalog_mode, history_profile, version, pins["policy_digest"]


@dataclass(frozen=True)
class ParsedPackage:
    raw: bytes
    package_sha256: str
    manifest: dict[str, Any]
    manifest_digest: bytes
    bundle_raw: bytes
    checkpoint_raw: bytes
    checkpoint_body: dict[str, Any]
    checkpoint_digest: bytes
    witness_raw: bytes | None
    bitcoin_anchor_raw: bytes | None
    history_profile: str
    trust_version: str
    catalog_mode: bool
    history_id: str
    epoch: int
    policy_digest: bytes
    declared_trust_sha256: str
    event_count: int
    head: bytes
    replay_engine: str


def _check_artifact_refs(refs: Any, expected: list[dict[str, Any]]) -> None:
    require(type(refs) is list and len(refs) == len(expected), "ERR_INTERCHANGE_ARTIFACT_MISMATCH", "bad artifact_refs")
    for actual, want in zip(refs, expected, strict=True):
        require(
            type(actual) is dict and set(actual.keys()) == ARTIFACT_REF_FIELDS,
            "ERR_INTERCHANGE_ARTIFACT_MISMATCH",
            "bad artifact_ref fields",
        )
        require(
            actual["sha256"] == want["sha256"]
            and actual["export"] == want["export"]
            and type(actual["bytes"]) is int
            and actual["bytes"] == want["bytes"],
            "ERR_INTERCHANGE_ARTIFACT_MISMATCH",
            "artifact_ref differs from fixed catalog",
        )


def _check_bundle_matches_manifest(
    bundle_raw: bytes, manifest: dict[str, Any], catalog_mode: bool, expected_refs: list[dict[str, Any]]
) -> None:
    bundle = decode_strict_cbor(bundle_raw, max_bytes=MAX_BUNDLE_BYTES, max_array_items=h.MAX_EVENTS, max_map_entries=16)
    artifact_key = "artifacts" if catalog_mode else "artifact"
    expected_keys = {"history_id", "policy", "policy_signature", artifact_key, "events", "head"}
    require(type(bundle) is dict and set(bundle.keys()) == expected_keys, "ERR_INTERCHANGE_MANIFEST_MISMATCH", "bundle shape mismatch")
    events = bundle["events"]
    require(type(events) is list, "ERR_INTERCHANGE_MANIFEST_MISMATCH", "bundle events must be list")
    require(len(events) > 0, "ERR_INTERCHANGE_EMPTY_HISTORY", "empty execution histories cannot be interchanged")
    require(len(events) == manifest["event_count"], "ERR_INTERCHANGE_MANIFEST_MISMATCH", "event_count mismatch")
    require(bundle["history_id"] == manifest["history_id"], "ERR_INTERCHANGE_HISTORY_MISMATCH", "bundle history_id mismatch")
    require(bundle["head"] == manifest["head"], "ERR_INTERCHANGE_MANIFEST_MISMATCH", "bundle head mismatch")
    policy = bundle["policy"]
    require(type(policy) is dict, "ERR_INTERCHANGE_MANIFEST_MISMATCH", "bundle policy must be map")
    require(policy.get("profile") == manifest["history_profile"], "ERR_INTERCHANGE_PROFILE_MISMATCH", "policy profile mismatch")
    require(
        is_strict_int(policy.get("epoch"), 1, _U64_MAX) and policy["epoch"] == manifest["epoch"],
        "ERR_INTERCHANGE_EPOCH_MISMATCH",
        "policy epoch mismatch",
    )
    require(policy.get("network") == EXPECTED_NETWORK, "ERR_INTERCHANGE_MANIFEST_MISMATCH", "policy network mismatch")
    require(h.digest("policy", policy) == manifest["policy_digest"], "ERR_INTERCHANGE_POLICY_MISMATCH", "policy digest mismatch")
    for role_field, kid_field in (
        ("root", "operator_key_id"),
        ("issuer", "issuer_key_id"),
        ("executor", "executor_key_id"),
    ):
        pub = policy.get(role_field)
        require(is_bstr32(pub), "ERR_INTERCHANGE_MANIFEST_MISMATCH", f"invalid policy {role_field}")
        require(cose_key_thumbprint(ED_ALG, pub) == manifest[kid_field], "ERR_INTERCHANGE_MANIFEST_MISMATCH", f"{kid_field} mismatch")
    if catalog_mode:
        items = bundle["artifacts"]
        require(type(items) is list and len(items) == len(expected_refs), "ERR_INTERCHANGE_ARTIFACT_MISMATCH", "catalog artifacts mismatch")
        for raw_mod, ref in zip(items, expected_refs, strict=True):
            require(
                type(raw_mod) is bytes and len(raw_mod) == ref["bytes"] and sha256_bytes(raw_mod) == ref["sha256"],
                "ERR_INTERCHANGE_ARTIFACT_MISMATCH",
                "catalog artifact bytes mismatch",
            )
    else:
        raw_mod = bundle["artifact"]
        ref = expected_refs[0]
        require(
            type(raw_mod) is bytes and len(raw_mod) == ref["bytes"] and sha256_bytes(raw_mod) == ref["sha256"],
            "ERR_INTERCHANGE_ARTIFACT_MISMATCH",
            "artifact bytes mismatch",
        )


def parse_package(raw: bytes) -> ParsedPackage:
    """Strictly parse and cross-check an untrusted interchange package prior to Rust verification."""
    require(type(raw) is bytes and len(raw) > 0, "ERR_INTERCHANGE_CBOR", "empty package")
    require(len(raw) <= MAX_PACKAGE_BYTES, "ERR_INTERCHANGE_SIZE", "package exceeds maximum bound")
    env = decode_strict_cbor(
        raw,
        max_bytes=MAX_PACKAGE_BYTES,
        max_array_items=h.MAX_EVENTS,
        max_map_entries=MAX_ENVELOPE_MAP_ENTRIES,
    )
    require(type(env) is dict and set(env.keys()) == ENVELOPE_FIELDS, "ERR_INTERCHANGE_FIELDS", "bad envelope fields")
    require(env["version"] == FORMAT_VERSION, "ERR_INTERCHANGE_UNKNOWN_VERSION", "unsupported interchange version")
    if env["bitcoin_anchor"] is None:
        require(
            len(raw) <= MAX_PACKAGE_BYTES_NO_ANCHOR,
            "ERR_INTERCHANGE_SIZE",
            "package without bitcoin anchor exceeds 36 KiB bound",
        )
    manifest = env["manifest"]
    require(
        type(manifest) is dict and set(manifest.keys()) == MANIFEST_FIELDS,
        "ERR_INTERCHANGE_FIELDS",
        "bad manifest fields",
    )
    require(manifest["format"] == FORMAT_VERSION, "ERR_INTERCHANGE_UNKNOWN_VERSION", "manifest format mismatch")
    computed_manifest_digest = manifest_digest(manifest)
    require(
        is_bstr32(env["manifest_digest"]) and env["manifest_digest"] == computed_manifest_digest,
        "ERR_INTERCHANGE_MANIFEST_DIGEST",
        "manifest digest mismatch",
    )

    history_profile = manifest["history_profile"]
    require(
        type(history_profile) is str and history_profile in PROFILE_SPECS,
        "ERR_INTERCHANGE_UNKNOWN_PROFILE",
        "unsupported history profile",
    )
    expected_trust_version, catalog_mode, expected_refs, replay_engine = PROFILE_SPECS[history_profile]
    require(
        manifest["trust_version"] == expected_trust_version,
        "ERR_INTERCHANGE_PROFILE_MISMATCH",
        "trust_version does not match history_profile",
    )
    require(is_hex(manifest["history_id"], 32), "ERR_INTERCHANGE_HISTORY_MISMATCH", "invalid manifest history_id")
    require(
        is_strict_int(manifest["epoch"], EXPECTED_EPOCH, EXPECTED_EPOCH),
        "ERR_INTERCHANGE_EPOCH_MISMATCH",
        "unsupported epoch",
    )
    require(manifest["network"] == EXPECTED_NETWORK, "ERR_INTERCHANGE_MANIFEST_MISMATCH", "unsupported network")
    require(manifest["complete_history"] is True, "ERR_INTERCHANGE_MANIFEST_MISMATCH", "partial histories unsupported")
    for field_name in (
        "operator_key_id",
        "issuer_key_id",
        "executor_key_id",
        "policy_digest",
        "declared_trust_sha256",
        "bundle_sha256",
        "head",
        "checkpoint_digest",
        "checkpoint_sha256",
    ):
        require(is_bstr32(manifest[field_name]), "ERR_INTERCHANGE_MANIFEST_MISMATCH", f"invalid {field_name}")
    require(
        is_strict_int(manifest["bundle_bytes"], 1, MAX_BUNDLE_BYTES),
        "ERR_INTERCHANGE_SIZE",
        "invalid bundle_bytes",
    )
    event_count = manifest["event_count"]
    require(
        is_strict_int(event_count, 0, h.MAX_EVENTS),
        "ERR_INTERCHANGE_MANIFEST_MISMATCH",
        "invalid event_count",
    )
    require(event_count >= 1, "ERR_INTERCHANGE_EMPTY_HISTORY", "empty history not permitted")
    require(
        is_strict_int(manifest["checkpoint_bytes"], 1, MAX_CHECKPOINT_BYTES),
        "ERR_INTERCHANGE_CHECKPOINT_MISMATCH",
        "invalid checkpoint_bytes",
    )
    _check_artifact_refs(manifest["artifact_refs"], expected_refs)

    bundle_raw = env["bundle"]
    require(
        is_bytes_len(bundle_raw, 1, MAX_BUNDLE_BYTES)
        and len(bundle_raw) == manifest["bundle_bytes"]
        and sha256_bytes(bundle_raw) == manifest["bundle_sha256"],
        "ERR_INTERCHANGE_MANIFEST_MISMATCH",
        "bundle bytes do not match manifest",
    )
    _check_bundle_matches_manifest(bundle_raw, manifest, catalog_mode, expected_refs)

    checkpoint_raw = env["checkpoint"]
    checkpoint_body, expected_checkpoint_raw, expected_checkpoint_digest = make_checkpoint(
        manifest["history_id"], manifest["policy_digest"], event_count, manifest["head"]
    )
    require(
        is_bytes_len(checkpoint_raw, 1, MAX_CHECKPOINT_BYTES)
        and len(checkpoint_raw) == manifest["checkpoint_bytes"]
        and sha256_bytes(checkpoint_raw) == manifest["checkpoint_sha256"]
        and checkpoint_raw == expected_checkpoint_raw
        and manifest["checkpoint_digest"] == expected_checkpoint_digest,
        "ERR_INTERCHANGE_CHECKPOINT_MISMATCH",
        "checkpoint bytes or digest do not match manifest and bundle",
    )

    witness_raw = env["witness"]
    w_sha = manifest["witness_sha256"]
    w_len = manifest["witness_bytes"]
    if witness_raw is None:
        require(w_sha is None and w_len is None, "ERR_INTERCHANGE_WITNESS_INVALID", "witness metadata mismatch")
    else:
        require(
            is_bytes_len(witness_raw, 1, MAX_WITNESS_BYTES)
            and is_bstr32(w_sha)
            and is_strict_int(w_len, 1, MAX_WITNESS_BYTES)
            and len(witness_raw) == w_len
            and sha256_bytes(witness_raw) == w_sha,
            "ERR_INTERCHANGE_WITNESS_INVALID",
            "witness bytes do not match manifest",
        )
        parse_witness_envelope(witness_raw, checkpoint_body)

    anchor_raw = env["bitcoin_anchor"]
    a_sha = manifest["bitcoin_anchor_sha256"]
    a_len = manifest["bitcoin_anchor_bytes"]
    if anchor_raw is None:
        require(a_sha is None and a_len is None, "ERR_INTERCHANGE_ANCHOR_INVALID", "anchor metadata mismatch")
    else:
        require(
            is_bytes_len(anchor_raw, 1, MAX_BITCOIN_ANCHOR_BYTES)
            and is_bstr32(a_sha)
            and is_strict_int(a_len, 1, MAX_BITCOIN_ANCHOR_BYTES)
            and len(anchor_raw) == a_len
            and sha256_bytes(anchor_raw) == a_sha,
            "ERR_INTERCHANGE_ANCHOR_INVALID",
            "anchor bytes do not match manifest",
        )
        parse_bitcoin_anchor(anchor_raw, expected_checkpoint_digest)

    return ParsedPackage(
        raw=raw,
        package_sha256=sha256_bytes(raw).hex(),
        manifest=manifest,
        manifest_digest=computed_manifest_digest,
        bundle_raw=bundle_raw,
        checkpoint_raw=checkpoint_raw,
        checkpoint_body=checkpoint_body,
        checkpoint_digest=expected_checkpoint_digest,
        witness_raw=witness_raw,
        bitcoin_anchor_raw=anchor_raw,
        history_profile=history_profile,
        trust_version=expected_trust_version,
        catalog_mode=catalog_mode,
        history_id=manifest["history_id"],
        epoch=manifest["epoch"],
        policy_digest=manifest["policy_digest"],
        declared_trust_sha256=manifest["declared_trust_sha256"].hex(),
        event_count=event_count,
        head=manifest["head"],
        replay_engine=replay_engine,
    )


def build_package(
    bundle_raw: bytes,
    trust_raw: bytes,
    trust_sha256: str,
    *,
    witness_raw: bytes | None = None,
    witness_key_hex: str | None = None,
    bitcoin_anchor_raw: bytes | None = None,
) -> tuple[bytes, dict[str, Any], bytes]:
    """Build a deterministic ailee-history-interchange/1 package from verified v46 artifacts."""
    scope, catalog_mode, history_profile, trust_version, policy_digest = load_v46_trust_bytes(trust_raw, trust_sha256)
    require(is_bytes_len(bundle_raw, 1, MAX_BUNDLE_BYTES), "ERR_INTERCHANGE_SIZE", "invalid bundle size")
    bundle = decode_strict_cbor(bundle_raw, max_bytes=MAX_BUNDLE_BYTES, max_array_items=h.MAX_EVENTS, max_map_entries=16)
    events = bundle.get("events") if type(bundle) is dict else None
    require(type(events) is list and len(events) > 0, "ERR_INTERCHANGE_EMPTY_HISTORY", "cannot export empty history")
    try:
        if catalog_mode:
            auth_profile.check_history(bundle, scope.history_id, scope)
        else:
            h.check_history(bundle, scope.history_id, scope=scope)
    except h.PilotError as exc:
        raise InterchangeError("ERR_INTERCHANGE_MANIFEST_MISMATCH", f"bundle failed validation: {exc}") from exc

    _, _, expected_refs, _ = PROFILE_SPECS[history_profile]
    checkpoint_body, checkpoint_raw, checkpoint_digest = make_checkpoint(
        scope.history_id, policy_digest, len(events), bundle["head"]
    )
    if witness_raw is not None:
        witness_doc = parse_witness_envelope(witness_raw, checkpoint_body)
        if witness_key_hex is not None:
            require(is_hex(witness_key_hex, 64), "ERR_INTERCHANGE_ROLE_OVERLAP", "invalid witness_key hex")
            w_pub = bytes.fromhex(witness_key_hex)
            try:
                from ailee_interop._history_v47.execution_history import witness as w_mod

                w_mod.check_key(scope, w_pub)
                h.verify(w_pub, "witness", checkpoint_body, witness_doc["signature"])
            except h.PilotError as exc:
                raise InterchangeError("ERR_INTERCHANGE_WITNESS_INVALID", str(exc)) from exc
    if bitcoin_anchor_raw is not None:
        parse_bitcoin_anchor(bitcoin_anchor_raw, checkpoint_digest)

    manifest = {
        "format": FORMAT_VERSION,
        "history_profile": history_profile,
        "trust_version": trust_version,
        "history_id": scope.history_id,
        "epoch": EXPECTED_EPOCH,
        "network": EXPECTED_NETWORK,
        "operator_key_id": cose_key_thumbprint(ED_ALG, scope.root),
        "issuer_key_id": cose_key_thumbprint(ED_ALG, scope.issuer),
        "executor_key_id": cose_key_thumbprint(ED_ALG, scope.executor),
        "policy_digest": policy_digest,
        "declared_trust_sha256": bytes.fromhex(trust_sha256),
        "bundle_sha256": sha256_bytes(bundle_raw),
        "bundle_bytes": len(bundle_raw),
        "event_count": len(events),
        "head": bundle["head"],
        "complete_history": True,
        "checkpoint_digest": checkpoint_digest,
        "checkpoint_sha256": sha256_bytes(checkpoint_raw),
        "checkpoint_bytes": len(checkpoint_raw),
        "artifact_refs": expected_refs,
        "witness_sha256": sha256_bytes(witness_raw) if witness_raw is not None else None,
        "witness_bytes": len(witness_raw) if witness_raw is not None else None,
        "bitcoin_anchor_sha256": sha256_bytes(bitcoin_anchor_raw) if bitcoin_anchor_raw is not None else None,
        "bitcoin_anchor_bytes": len(bitcoin_anchor_raw) if bitcoin_anchor_raw is not None else None,
    }
    m_digest = manifest_digest(manifest)
    envelope = {
        "version": FORMAT_VERSION,
        "manifest": manifest,
        "manifest_digest": m_digest,
        "bundle": bundle_raw,
        "checkpoint": checkpoint_raw,
        "witness": witness_raw,
        "bitcoin_anchor": bitcoin_anchor_raw,
    }
    limit = MAX_PACKAGE_BYTES if bitcoin_anchor_raw is not None else MAX_PACKAGE_BYTES_NO_ANCHOR
    raw_package = encode_strict_cbor(
        envelope, max_bytes=limit, max_array_items=h.MAX_EVENTS, max_map_entries=MAX_ENVELOPE_MAP_ENTRIES
    )
    return raw_package, manifest, m_digest


def read_regular_file(path: Path, limit: int, *, secret: bool = False) -> bytes:
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except FileNotFoundError as exc:
        raise InterchangeError("ERR_INTERCHANGE_FILE", f"missing file: {path.name}") from exc
    except OSError as exc:
        raise InterchangeError("ERR_INTERCHANGE_FILE", f"cannot open file: {exc}") from exc
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode), "ERR_INTERCHANGE_FILE", "expected regular file")
        require(info.st_size <= limit, "ERR_INTERCHANGE_SIZE", f"file exceeds {limit} bytes")
        if secret:
            require(
                info.st_uid == os.geteuid() and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600,
                "ERR_INTERCHANGE_FILE",
                "unsafe key file ownership or permissions",
            )
        raw = stream.read(limit + 1)
        require(len(raw) == info.st_size, "ERR_INTERCHANGE_FILE", "file changed while reading")
        return raw


class OutputExistsError(InterchangeError):
    """Destination conflicts only, including a concurrent publication."""

    def __init__(self) -> None:
        super().__init__("ERR_INTERCHANGE_FILE", "output path already exists")


def sync_directory(directory: Path) -> None:
    """Only a filesystem explicitly lacking directory fsync may skip this step."""
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            try:
                os.fsync(fd)
            except OSError as exc:
                if exc.errno not in (errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP):
                    raise
        finally:
            os.close(fd)
    except OSError as exc:
        raise InterchangeError(
            "ERR_INTERCHANGE_FILE", "directory sync failed, persistence uncertain"
        ) from exc


def atomic_write_new(path: Path, raw: bytes) -> None:
    """Publish exclusively. After link, a sync failure leaves a complete file."""
    if path.exists() or path.is_symlink():
        raise OutputExistsError()
    parent = path.parent
    tmp_path = parent / f".{path.name}.tmp-{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    try:
        fd = os.open(tmp_path, flags, 0o600)
        # A failed exclusive open gives us no right to unlink that name.
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(tmp_path, path)
            except FileExistsError as exc:
                raise OutputExistsError() from exc
        finally:
            tmp_path.unlink(missing_ok=True)
    except OSError as exc:
        raise InterchangeError("ERR_INTERCHANGE_FILE", "write failed") from exc
    sync_directory(parent)


def local_policy_sha256(
    *,
    trust_sha256: str,
    history_id: str,
    policy_digest: bytes,
    witness_key_hex: str | None,
    trusted_mainnet_tip: str | None,
    minimum_confirmations: int | None,
    require_witness: bool,
    require_bitcoin: bool,
) -> bytes:
    obj = {
        "trust_sha256": trust_sha256,
        "history_id": history_id,
        "policy_digest": policy_digest,
        "witness_key_hex": witness_key_hex,
        "trusted_mainnet_tip": trusted_mainnet_tip,
        "minimum_confirmations": minimum_confirmations,
        "require_witness": require_witness,
        "require_bitcoin": require_bitcoin,
    }
    return sha256_bytes(b"ailee-interchange-1/local-policy\x00" + encode_strict_cbor(obj, max_bytes=4096, max_array_items=0, max_map_entries=16))


def decision_digest(verdict: dict[str, Any]) -> str:
    canonical_json = json.dumps(verdict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256_bytes(b"ailee-interchange-1/verdict\x00" + canonical_json).hex()
