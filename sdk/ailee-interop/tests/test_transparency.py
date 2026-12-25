"""Unit and negative tests for transparency, C2SP extension rejection, CORC D02+D14, and 5-axis gating."""
from __future__ import annotations

import base64
import pytest

from ailee_interop.crypto import cose_pair_digest_hex, generate_role_keys, raw_json, sha256_hex, sign_ailee_cose_pair
from ailee_interop.transparency import (
    LOGNAME,
    ORIGIN,
    c2sp_key_id,
    cosign_c2sp_checkpoint,
    evaluate_five_axes,
    make_scrapi_receipt,
    merkle_consistency_proof,
    merkle_root,
    parse_c2sp_checkpoint_note,
    signed_c2sp_checkpoint_note,
    verify_bare_continuity_chain,
    verify_c2sp_cosignature,
    verify_merkle_consistency,
    verify_rfc9942_sidecar,
    wrap_header_394,
)


def test_rfc9162_rfc9942_and_c2sp_extension_rejection() -> None:
    iss = generate_role_keys("issuer")
    ts = generate_role_keys("ts")
    log_kp = generate_role_keys("log")
    w0 = generate_role_keys("w0")

    b1 = raw_json({"seq": 1, "epoch": 1})
    b2 = raw_json({"seq": 2, "epoch": 1})
    p1 = sign_ailee_cose_pair(iss, b1, 1, "ailee-42c-bare-continuity-v1", content_type="application/json")
    p2 = sign_ailee_cose_pair(iss, b2, 1, "ailee-42c-bare-continuity-v1", content_type="application/json")
    entries = [p1[0], p1[1], p2[0], p2[1]]
    rc = make_scrapi_receipt(ts, entries, 0)
    wrapped = wrap_header_394(p1[0], rc["ed_receipt"])
    sidecar = {
        "entry_id": sha256_hex(p1[0]),
        "ed_receipt_hex": rc["ed_receipt"].hex(),
        "pq_receipt_hex": rc["pq_receipt"].hex(),
        "wrapped_394_hex": wrapped.hex(),
        "tree_size": rc["tree_size"],
        "index": rc["index"],
        "root_hash": rc["root_hash"],
    }
    verify_rfc9942_sidecar(sidecar, p1[0], ts.ed_pub_raw, ts.pq_pub_raw)

    # Consistency check 2 -> 4
    r2 = merkle_root(entries[:2])
    r4 = merkle_root(entries)
    cons = merkle_consistency_proof(entries, 2)
    assert verify_merkle_consistency(2, 4, r2, r4, cons)

    # C2SP 3-line checkpoint + cosignature + validly signed 4-line extension MUST REJECT
    note = signed_c2sp_checkpoint_note(4, r4, log_kp.ed_private)
    parsed = parse_c2sp_checkpoint_note(note, log_kp.ed_pub_raw)
    cosig = cosign_c2sp_checkpoint(parsed["body"], "w0", w0.ed_private, timestamp_s=1767225600)
    assert verify_c2sp_cosignature(cosig, parsed["body"], w0.ed_pub_raw, "w0") == 1767225600

    ext_body = f"{ORIGIN}\n4\n{base64.b64encode(r4).decode('ascii')}\nextension=1\n".encode("utf-8")
    kid = c2sp_key_id(LOGNAME, 1, log_kp.ed_pub_raw)
    sig = log_kp.ed_private.sign(ext_body)
    ext_note = ext_body + f"\n— {LOGNAME} {base64.b64encode(kid + sig).decode('ascii')}\n".encode("utf-8")
    with pytest.raises(ValueError, match="ERR_C2SP_EXTENSION_REJECTED"):
        parse_c2sp_checkpoint_note(ext_note, log_kp.ed_pub_raw)

    # Chain walk completeness: omitting p2 must fail with INCOMPLETE_HISTORY_HOLD
    bare_records = [
        {"seq": 1, "prev_event": "0" * 64, "bare_ed_hex": p1[0].hex(), "bare_pq_hex": p1[1].hex(), "pair_digest": cose_pair_digest_hex(p1), "payload": {"seq": 1, "epoch": 1}},
        {"seq": 2, "prev_event": cose_pair_digest_hex(p1), "bare_ed_hex": p2[0].hex(), "bare_pq_hex": p2[1].hex(), "pair_digest": cose_pair_digest_hex(p2), "payload": {"seq": 2, "epoch": 1}},
    ]
    retained_head = {"expected_count": 2, "head_digest": cose_pair_digest_hex(p2)}
    assert verify_bare_continuity_chain(bare_records, retained_head, iss.ed_pub_raw, iss.pq_pub_raw, ts_entries=entries)["count"] == 2
    with pytest.raises(ValueError, match="INCOMPLETE_HISTORY_HOLD"):
        verify_bare_continuity_chain(bare_records, retained_head, iss.ed_pub_raw, iss.pq_pub_raw, ts_entries=entries[:2])

    # 5-axis gating: Axis 5 pass cannot override Axis 4 failure
    ev = evaluate_five_axes(
        ailee_native_cose_valid=True,
        vcp_native_bundle_valid=True,
        raw_key_roles_distinct=True,
        shared_context_binding_valid=False,
        transparency_and_witness_valid=True,
    )
    assert ev["admitted"] is False and ev["verdict"] == "REJECT"
