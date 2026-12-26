import pytest
from pilots.execution_history import operator, profile as h
from pilots.runtime_execution import auth_profile as auth, catalog_operator as op, profile as catalog


def test_versioned_pins_and_signing(tmp_path):
    tmp_path.chmod(0o700)
    keys = tmp_path / "roles"
    info = op.provision(keys, "a" * 32)
    trust = keys / "trust.cbor"
    scope, signature = op.load_trust(trust, info["trust_sha256"])
    assert h.digest("policy", auth.policy(scope)).hex() == info["policy_digest"]
    h.verify(scope.root, "policy", auth.policy(scope), signature)
    signed = op.issue(scope, keys / "issuer.key", "b" * 32, bytes(8), catalog.MUL.digest)
    auth.check_grant(h.canonical(signed), scope.history_id, scope)
    with pytest.raises(h.PilotError):
        operator.load_trust(trust, info["trust_sha256"])
    with pytest.raises(h.PilotError, match="TRUST_PIN_MISMATCH"):
        op.load_trust(trust, "0" * 64)
    pins = h.canonical(trust.read_bytes())
    pins["policy_digest"] = bytes(32)
    raw = h.encode_cbor(pins)
    trust.write_bytes(raw)
    with pytest.raises(h.PilotError, match="UNTRUSTED_POLICY"):
        op.load_trust(trust, h.sha256_bytes(raw).hex())
