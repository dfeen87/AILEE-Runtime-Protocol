"""Offline provisioning for the versioned catalog pilot."""
from pathlib import Path
from pilots.execution_history import operator, profile as h
from . import auth_profile as auth

TRUST_VERSION = "ailee-runtime-operator-trust/1"


def provision(directory: Path, history_id: str) -> dict:
    h.identifier(history_id)
    directory.mkdir(mode=0o700)
    root, issuer, executor = (operator.generate_key(directory, name) for name in ("root", "issuer", "executor"))
    scope = h.Scope(root.public_key().public_bytes_raw(), issuer.public_key().public_bytes_raw(),
                    executor.public_key().public_bytes_raw(), history_id)
    policy = auth.policy(scope)
    pins = {"version": TRUST_VERSION, "history_id": history_id, "root": scope.root,
            "issuer": scope.issuer, "executor": scope.executor,
            "policy_digest": h.digest("policy", policy),
            "policy_signature": root.sign(h.message("policy", policy))}
    raw = h.encode_cbor(pins)
    operator.write_new(directory / "trust.cbor", raw)
    return {"history_id": history_id, "trust_sha256": h.sha256_bytes(raw).hex(),
            "policy_digest": pins["policy_digest"].hex()}


def load_trust(path: Path, expected_hash: str) -> tuple[h.Scope, bytes]:
    raw = operator.read_file(path, 1024)
    h.require(h.sha256_bytes(raw).hex() == expected_hash, "TRUST_PIN_MISMATCH")
    pins = h.canonical(raw)
    h.fields(pins, "version", "history_id", "root", "issuer", "executor", "policy_digest", "policy_signature")
    h.require(pins["version"] == TRUST_VERSION, "UNTRUSTED_POLICY")
    scope = h.Scope(pins["root"], pins["issuer"], pins["executor"], h.identifier(pins["history_id"]))
    policy = auth.policy(scope)
    h.require(pins["policy_digest"] == h.digest("policy", policy), "UNTRUSTED_POLICY")
    h.verify(scope.root, "policy", policy, pins["policy_signature"])
    return scope, pins["policy_signature"]


def issue(scope: h.Scope, issuer_path: Path, nonce: str, data: bytes, module_digest: bytes) -> bytes:
    issuer = operator.load_key(issuer_path, scope.issuer)
    req = auth.request(scope, nonce, data, module_digest)
    return h.encode_cbor({"request": req, "signature": issuer.sign(h.message("request", req))})
