use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
use fips204::ml_dsa_65;
use fips204::pre_hash;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use serde_json::{json, Value};

use ailee_verify::cbor::{decode_cbor, encode_cbor, frame_decode_length, frame_encode, CborValue};
use ailee_verify::crypto::{
    assert_raw_keys_distinct, build_ailee_cose_protected_header, compute_field_commitment,
    compute_public_event_id, cose_pair_digest_hex, sha256_bytes, sha256_hex,
    vcp_signature_preimage, verify_ed25519, verify_mldsa65, verify_vcp_hybrid_bundle_json,
    ED_ALG, PQ_ALG, PROFILE_AILEE_COSE, PROFILE_VCP_NATIVE, VCP_ALG_ID, VCP_CTX,
};
use ailee_verify::graph::{
    analyze_manifests, validate_dependency_report_epistemics, verify_manifest_payload_binding,
    verify_opening, verify_public_bundle, FORBIDDEN_PUBLIC_VERTEX_KEYS,
};
use ailee_verify::transparency::{
    c2sp_key_id, evaluate_corc_round, evaluate_five_axes, merkle_root, parse_c2sp_checkpoint_note,
    verify_merkle_consistency, verify_merkle_inclusion, ORIGIN, WITNESS_IDS,
};
use ailee_verify::wire::{
    canonical_request_digest_hex, evaluate_four_axes, idempotency_key_hex, slot_key_hex,
    validate_allowlist, validate_canonical_request_bytes, validate_idempotency_conflict_reject,
    validate_terminal_transition, verify_wire_frame_message_with_metrics, PreAuthMetrics,
    PROTOCOL_VERSION_42B,
};

fn build_inclusion_proof(entries: &[Vec<u8>], idx: usize) -> Vec<Vec<u8>> {
    fn rec(slice: &[Vec<u8>], i: usize, out: &mut Vec<Vec<u8>>) {
        let n = slice.len();
        if n <= 1 {
            return;
        }
        let highest = 1usize << (usize::BITS - 1 - n.leading_zeros());
        let k = if highest < n { highest } else { highest >> 1 };
        if i < k {
            rec(&slice[..k], i, out);
            out.push(merkle_root(&slice[k..]).to_vec());
        } else {
            rec(&slice[k..], i - k, out);
            out.push(merkle_root(&slice[..k]).to_vec());
        }
    }
    let mut out = Vec::new();
    rec(entries, idx, &mut out);
    out
}

#[test]
fn t01_cbor_deterministic_roundtrip_and_map_sorting() {
    let val = CborValue::Map(vec![
        (CborValue::Text("zebra".into()), CborValue::Int(1)),
        (CborValue::Text("a".into()), CborValue::Int(24)),
        (CborValue::Int(1), CborValue::Bool(true)),
        (CborValue::Int(-1), CborValue::Bytes(vec![0xaa, 0xbb])),
    ]);
    let enc = encode_cbor(&val).expect("encode_cbor");
    let dec = decode_cbor(&enc, false).expect("decode_cbor");
    assert_eq!(enc, encode_cbor(&dec).expect("re-encode"));
}

#[test]
fn t02_cbor_pre_auth_depth_and_collection_bounds_rejected() {
    let mut over_deep = vec![0x81u8; 17];
    over_deep.push(0xf6);
    assert!(decode_cbor(&over_deep, false)
        .unwrap_err()
        .to_string()
        .contains("ERR_CBOR_DEPTH_EXCEEDED"));

    let mut big_arr = vec![0x98, 65];
    big_arr.extend(std::iter::repeat_n(0x01u8, 65));
    assert!(decode_cbor(&big_arr, false)
        .unwrap_err()
        .to_string()
        .contains("ERR_CBOR_ARRAY_LIMIT"));

    assert!(frame_encode(&vec![0u8; 65_537])
        .unwrap_err()
        .to_string()
        .contains("ERR_FRAME_TOO_LARGE"));
    assert!(frame_decode_length(&(65_537u32).to_be_bytes())
        .unwrap_err()
        .to_string()
        .contains("ERR_FRAME_TOO_LARGE"));
}

#[test]
fn t03_cbor_noncanonical_unsorted_duplicate_indefinite_trailing_rejected() {
    assert!(decode_cbor(&[0x5f, 0xff], false)
        .unwrap_err()
        .to_string()
        .contains("ERR_CBOR_INDEFINITE_LENGTH"));
    assert!(decode_cbor(&[0xbf, 0xff], false)
        .unwrap_err()
        .to_string()
        .contains("ERR_CBOR_INDEFINITE_LENGTH"));
    assert!(decode_cbor(&[0x18, 0x05], false)
        .unwrap_err()
        .to_string()
        .contains("ERR_CBOR_NONCANONICAL_INT"));
    assert!(decode_cbor(&[0xa2, 0x61, b'b', 0x01, 0x61, b'a', 0x02], false)
        .unwrap_err()
        .to_string()
        .contains("ERR_CBOR_UNSORTED_KEYS"));
    assert!(decode_cbor(&[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02], false)
        .unwrap_err()
        .to_string()
        .contains("ERR_CBOR_DUPLICATE_KEY"));
    assert!(decode_cbor(&[0xf5, 0x00], false)
        .unwrap_err()
        .to_string()
        .contains("ERR_CBOR_TRAILING_BYTES"));
}

#[test]
fn t04_wire_pre_auth_rejects_bad_allowlist_and_truncated_frame() {
    let fake_allowlist = json!({"schema": "ailee-42a-allowlist-v1", "peers": {}});
    assert!(validate_allowlist(&fake_allowlist)
        .unwrap_err()
        .to_string()
        .contains("ERR_ALLOWLIST_PEERS"));

    let ed1 = EdSigningKey::from_bytes(&[10u8; 32]).verifying_key().to_bytes();
    let ed2 = EdSigningKey::from_bytes(&[11u8; 32]).verifying_key().to_bytes();
    let (pq1, _) = ml_dsa_65::KG::keygen_from_seed(&[12u8; 32]);
    let (pq2, _) = ml_dsa_65::KG::keygen_from_seed(&[13u8; 32]);
    let good_allowlist = json!({
        "schema": "ailee-42a-allowlist-v1",
        "peers": {
            "issuer": {
                "protocol_version": PROTOCOL_VERSION_42B,
                "ed25519_pub_hex": hex::encode(ed1),
                "mldsa65_pub_hex": hex::encode(pq1.into_bytes()),
                "tls_spki_sha256": sha256_hex(b"spki-1"),
                "tls_cert_sha256": sha256_hex(b"cert-1"),
            },
            "executor": {
                "protocol_version": PROTOCOL_VERSION_42B,
                "ed25519_pub_hex": hex::encode(ed2),
                "mldsa65_pub_hex": hex::encode(pq2.into_bytes()),
                "tls_spki_sha256": sha256_hex(b"spki-2"),
                "tls_cert_sha256": sha256_hex(b"cert-2"),
            }
        }
    });
    let mut metrics = PreAuthMetrics::default();
    assert!(verify_wire_frame_message_with_metrics(
        b"bad",
        &good_allowlist,
        Some(PROTOCOL_VERSION_42B),
        None,
        None,
        None,
        1,
        None,
        &mut metrics,
    )
    .unwrap_err()
    .to_string()
    .contains("ERR_FRAME_HEADER_TRUNCATED"));
    assert_eq!(metrics.crypto_verifications, 0);
}

#[test]
fn t05_mldsa65_context_separation_and_hash_mldsa_rejected() {
    let seed = [0x42u8; 32];
    let rand = [0x24u8; 32];
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
    let pk_bytes = pk.into_bytes();
    let msg = b"ailee-protocol-context-test";

    let sig_vcp = sk.try_sign_with_seed(&rand, msg, VCP_CTX).expect("sign");
    verify_mldsa65(&pk_bytes, msg, &sig_vcp, VCP_CTX).expect("valid vcp ctx");
    assert!(verify_mldsa65(&pk_bytes, msg, &sig_vcp, b"").is_err());

    let digest = [0x11u8; 64];
    let hash_sig = sk
        .try_hash_sign_with_seed(&rand, &digest, b"", &pre_hash::SHA2_512)
        .expect("hash_sign");
    assert!(verify_mldsa65(&pk_bytes, &digest, &hash_sig, b"").is_err());
    assert!(verify_mldsa65(&pk_bytes, &digest, &hash_sig, VCP_CTX).is_err());
}

#[test]
fn t06_vcp_hybrid_bundle_valid_and_expired_rejected() {
    let ed_sk = EdSigningKey::from_bytes(&[0x19u8; 32]);
    let ed_pk = ed_sk.verifying_key().to_bytes();
    let (pq_pk, pq_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x29u8; 32]);
    let pq_pk_b = pq_pk.into_bytes();
    let payload_cbor = encode_cbor(&CborValue::Map(vec![(
        CborValue::Text("ok".into()),
        CborValue::Bool(true),
    )]))
    .unwrap();
    let pre = vcp_signature_preimage("vcp-executor", 3, "n-1", 1000, &payload_cbor);
    let ed_sig = ed_sk.sign(&pre).to_bytes();
    let pq_sig = pq_sk.try_sign_with_seed(&[0x33u8; 32], &pre, VCP_CTX).unwrap();
    let bundle = json!({
        "algorithm": VCP_ALG_ID,
        "signer_key_id": "vcp-executor",
        "epoch": 3,
        "nonce": "n-1",
        "expires_at": 1000,
        "ed25519_sig_hex": hex::encode(ed_sig),
        "mldsa65_sig_hex": hex::encode(pq_sig),
    });
    verify_vcp_hybrid_bundle_json(&bundle, &payload_cbor, &ed_pk, &pq_pk_b, 3, Some("vcp-executor"), Some(500), VCP_CTX)
        .expect("valid vcp bundle");
    assert!(verify_vcp_hybrid_bundle_json(&bundle, &payload_cbor, &ed_pk, &pq_pk_b, 3, Some("vcp-executor"), Some(1000), VCP_CTX)
        .unwrap_err()
        .to_string()
        .contains("ERR_VCP_EXPIRED"));
}

#[test]
fn t07_raw_key_distinctness_rejects_ed25519_and_mldsa65_collisions() {
    let ed1 = EdSigningKey::from_bytes(&[1u8; 32]).verifying_key().to_bytes();
    let ed2 = EdSigningKey::from_bytes(&[2u8; 32]).verifying_key().to_bytes();
    let (pq1, _) = ml_dsa_65::KG::keygen_from_seed(&[3u8; 32]);
    let (pq2, _) = ml_dsa_65::KG::keygen_from_seed(&[4u8; 32]);
    let pq1_b = pq1.into_bytes();
    let pq2_b = pq2.into_bytes();

    assert_raw_keys_distinct(&[
        json!({"ed25519_pub_hex": hex::encode(ed1), "mldsa65_pub_hex": hex::encode(pq1_b)}),
        json!({"ed25519_pub_hex": hex::encode(ed2), "mldsa65_pub_hex": hex::encode(pq2_b)}),
    ])
    .expect("distinct");

    assert!(assert_raw_keys_distinct(&[
        json!({"ed25519_pub_hex": hex::encode(ed1), "mldsa65_pub_hex": hex::encode(pq1_b)}),
        json!({"ed25519_pub_hex": hex::encode(ed1), "mldsa65_pub_hex": hex::encode(pq2_b)}),
    ])
    .unwrap_err()
    .to_string()
    .contains("ERR_RAW_KEY_ROLE_COLLISION"));

    assert!(assert_raw_keys_distinct(&[
        json!({"ed25519_pub_hex": hex::encode(ed1), "mldsa65_pub_hex": hex::encode(pq1_b)}),
        json!({"ed25519_pub_hex": hex::encode(ed2), "mldsa65_pub_hex": hex::encode(pq1_b)}),
    ])
    .unwrap_err()
    .to_string()
    .contains("ERR_RAW_KEY_ROLE_COLLISION"));
}

#[test]
fn t08_idempotency_conflict_exact_schema_and_leakage_rejection() {
    let dig = sha256_hex(b"req-payload");
    let sk1 = slot_key_hex("iss-a", "exe-b", 1, "nonce-1").expect("slot_key");
    let ik1 = idempotency_key_hex("iss-a", "exe-b", &dig, 1, "nonce-1").expect("idem_key");
    let ik2 = idempotency_key_hex("iss-a", "exe-b", &sha256_hex(b"other"), 1, "nonce-1").expect("ik2");
    assert_ne!(ik1, ik2);

    let mut reject = json!({
        "authority_granted": false,
        "detail": "slot conflict",
        "epoch": 1,
        "error_code": "IDEMPOTENCY_CONFLICT",
        "idempotency_key": ik1,
        "msg_type": "WireReject",
        "nonce": "nonce-1",
        "pre_auth": false,
        "profile_id": "ailee-hybrid-ed25519-mldsa65-v1",
        "protocol_version": "ailee-vcp-wire/42b-v1",
        "receiver_node_id": "exe-b",
        "sender_node_id": "iss-a",
        "sender_tls_spki_sha256": sha256_hex(b"spki"),
        "slot_key": sk1,
    });
    validate_idempotency_conflict_reject(&reject).expect("valid 14-key reject");

    reject["existing_receipt"] = json!({"leaked": true});
    assert!(validate_idempotency_conflict_reject(&reject)
        .unwrap_err()
        .to_string()
        .contains("ERR_IDEMPOTENCY_CONFLICT_LEAKAGE"));
}

#[test]
fn t09_terminal_hold_immutability_and_receipt_digest_guard() {
    assert!(validate_terminal_transition("TERMINAL_HOLD", "VERIFIED_SUCCESS", None, None)
        .unwrap_err()
        .to_string()
        .contains("ERR_TERMINAL_STATE_IMMUTABLE"));
    let rsha = sha256_hex(b"receipt-bytes-v1");
    validate_terminal_transition("VERIFIED_SUCCESS", "VERIFIED_SUCCESS", Some(&rsha), Some(&rsha))
        .expect("verbatim receipt passes");
    assert!(validate_terminal_transition(
        "VERIFIED_SUCCESS",
        "VERIFIED_SUCCESS",
        Some(&rsha),
        Some(&sha256_hex(b"tampered")),
    )
    .unwrap_err()
    .to_string()
    .contains("ERR_TERMINAL_RECEIPT_MUTATED"));
}

#[test]
fn t10_merkle_inclusion_consistency_and_domain_separation() {
    let entries = vec![b"e0".to_vec(), b"e1".to_vec(), b"e2".to_vec()];
    assert_eq!(merkle_root(&[]), sha256_bytes(b""));
    let r2 = merkle_root(&entries[..2]);
    let r3 = merkle_root(&entries);
    let path_e1 = build_inclusion_proof(&entries, 1);
    let path_refs: Vec<&[u8]> = path_e1.iter().map(|v| v.as_slice()).collect();
    assert_eq!(verify_merkle_inclusion(&entries[1], 3, 1, &path_refs).unwrap(), r3);

    let mut bad_leaf = entries[1].clone();
    bad_leaf[0] ^= 0xff;
    assert_ne!(verify_merkle_inclusion(&bad_leaf, 3, 1, &path_refs).unwrap(), r3);

    let cons_proof = vec![merkle_root(&entries[2..3]).to_vec()];
    verify_merkle_consistency(2, 3, &r2, &r3, &cons_proof).expect("valid consistency");

    let mut wrong_root = r3;
    wrong_root[0] ^= 1;
    assert!(verify_merkle_consistency(2, 3, &r2, &wrong_root, &cons_proof).is_err());
}

#[test]
fn t11_c2sp_note_rejects_extension_lines_and_equivocation() {
    let log_sk = EdSigningKey::from_bytes(&[0x55u8; 32]);
    let log_pk = log_sk.verifying_key().to_bytes();
    let root = merkle_root(&[b"a".to_vec()]);
    let body4 = format!("{ORIGIN}\n1\n{}\nextension-line-forbidden\n", B64.encode(root));
    let sig4 = log_sk.sign(body4.as_bytes()).to_bytes();
    let mut wire = Vec::new();
    wire.extend_from_slice(&c2sp_key_id(ORIGIN, 1, &log_pk));
    wire.extend_from_slice(&sig4);
    let note4 = format!("{body4}\n— {ORIGIN} {}\n", B64.encode(wire));
    assert!(parse_c2sp_checkpoint_note(note4.as_bytes(), &log_pk)
        .unwrap_err()
        .to_string()
        .contains("ERR_C2SP_EXTENSION_REJECTED"));
}

#[test]
fn t12_corc_threshold_collapse_and_late_vote_isolation() {
    let mut witness_pubs: BTreeMap<String, (Vec<u8>, Vec<u8>)> = BTreeMap::new();
    for (idx, wid) in WITNESS_IDS.iter().enumerate() {
        let ed = EdSigningKey::from_bytes(&[(idx as u8) + 10; 32]).verifying_key().to_bytes().to_vec();
        let (pq, _) = ml_dsa_65::KG::keygen_from_seed(&[(idx as u8) + 20; 32]);
        witness_pubs.insert((*wid).to_string(), (ed, pq.into_bytes().to_vec()));
    }
    let config_collapse = json!({
        "schema": "ailee-40k-config-v1",
        "budget": 1,
        "q": 5,
        "min_independent_votes": 5,
        "prior_roots": [],
        "roots": [
            {"id": "R0", "eligible": true},
            {"id": "R1", "eligible": true}
        ],
        "roster": WITNESS_IDS.iter().map(|w| json!({"id": w, "roots": ["R0"], "available": true})).collect::<Vec<_>>(),
    });
    let req = json!({"epoch": 1, "expected_root_hex": sha256_hex(b"r"), "round_id": "r1"});
    assert_eq!(
        evaluate_corc_round(&config_collapse, &req, &[], &witness_pubs, Some(&[json!({})])).unwrap(),
        (false, "HOLD_STRUCTURAL_THRESHOLD".to_string())
    );

    // Distinct roots survive D02+D14, then empty timely votes + non-empty late_votes -> HOLD_INSUFFICIENT_DISTINCT_VOTES
    let config_diverse = json!({
        "schema": "ailee-40k-config-v1",
        "budget": 1,
        "q": 5,
        "min_independent_votes": 4,
        "prior_roots": [],
        "roots": (0..7).map(|i| json!({"id": format!("R{i}"), "eligible": true})).collect::<Vec<_>>(),
        "roster": (0..7).map(|i| json!({"id": WITNESS_IDS[i], "roots": [format!("R{i}")], "available": true, "unknown_dependencies": false})).collect::<Vec<_>>(),
    });
    assert_eq!(
        evaluate_corc_round(&config_diverse, &req, &[], &witness_pubs, Some(&[json!({})])).unwrap(),
        (false, "HOLD_INSUFFICIENT_DISTINCT_VOTES".to_string())
    );
}

#[test]
fn t13_salted_commitments_distinct_and_dependency_epistemic_guard() {
    let salt1 = [0x01u8; 32];
    let salt2 = [0x02u8; 32];
    let val = json!(["wasm_hash", 1000, 65536]);
    let c1 = compute_field_commitment("workload_spec", &salt1, &val).unwrap();
    let c2 = compute_field_commitment("workload_spec", &salt2, &val).unwrap();
    assert_ne!(c1, c2);
    assert_ne!(
        compute_public_event_id(&salt1, &c1, &c1, &c1).unwrap(),
        compute_public_event_id(&salt2, &c1, &c1, &c1).unwrap(),
    );

    assert!(validate_dependency_report_epistemics(&json!({
        "independence_proven": true,
        "overlap_status": "NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED",
    }))
    .unwrap_err()
    .to_string()
    .contains("ERR_EPISTEMIC_VIOLATION"));

    // Unsigned / empty manifest still keeps independence_proven = false
    let mut exp = BTreeMap::new();
    exp.insert("issuer".to_string(), json!({"ed_raw_hex": hex::encode([0u8; 32]), "pq_raw_hex": hex::encode([0u8; 1952])}));
    let rep = analyze_manifests(&exp, &[], 1, None, None).unwrap();
    assert_eq!(rep["independence_proven"], Value::Bool(false));
    assert_eq!(rep["overlap_status"], "OVERLAP_WARNINGS_PRESENT");
}

#[test]
fn t14_verify_public_bundle_rejects_private_leakage_and_missing_files() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(tmp.path().join("private_audit_bundle")).unwrap();
    assert!(verify_public_bundle(tmp.path(), None)
        .unwrap_err()
        .to_string()
        .contains("ERR_PUBLIC_LEAKAGE_DETECTED"));
    assert!(FORBIDDEN_PUBLIC_VERTEX_KEYS.contains(&"advisory_utc_s"));
    let ed_sk = EdSigningKey::from_bytes(&[7u8; 32]);
    verify_ed25519(&ed_sk.verifying_key().to_bytes(), b"m", &ed_sk.sign(b"m").to_bytes()).unwrap();
}

#[test]
fn t15_monorepo_conformance_suite_if_present() {
    let cdir = Path::new("../../conformance/v1");
    if cdir.join("FIXTURES_MANIFEST.json").exists() {
        let rep = ailee_verify::conformance::run_conformance_suite(cdir).expect("conformance suite");
        assert_eq!(rep["passed"], 43);
        assert_eq!(rep["failed"], 0);
        assert_eq!(rep["all_passed"], true);
    }
}

#[test]
fn t16_multi_operator_bundle_rejects_traversal_and_symlinks() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let escape_dir = tmp.path().join("escape");
    std::fs::create_dir(&escape_dir).unwrap();
    std::fs::write(escape_dir.join("public_graph.json"), b"{}").unwrap();
    std::fs::write(escape_dir.join("public_context.json"), b"{}").unwrap();

    for bad_subdir in ["../escape", "/tmp/outside", ".", ""] {
        let bdir = tempfile::tempdir().expect("bundle tempdir");
        std::fs::create_dir(bdir.path().join("op2")).unwrap();
        let multi = json!({
            "schema": "ailee-43-multi-operator-public-bundle-v1",
            "private_workload_verified": false,
            "independence_proven": false,
            "operators": {
                "op1": {"bundle_subdir": bad_subdir},
                "op2": {"bundle_subdir": "op2"},
            },
            "cross_operator_links": [],
        });
        std::fs::write(
            bdir.path().join("multi_operator_bundle.json"),
            serde_json::to_vec(&multi).unwrap(),
        )
        .unwrap();
        let err = verify_public_bundle(bdir.path(), None).unwrap_err().to_string();
        assert!(
            err.contains("ERR_PUBLIC_BUNDLE_PATH"),
            "expected ERR_PUBLIC_BUNDLE_PATH for {bad_subdir:?}, got: {err}"
        );
    }

    #[cfg(unix)]
    {
        let bdir = tempfile::tempdir().expect("symlink multi tempdir");
        std::fs::create_dir(bdir.path().join("op2")).unwrap();
        std::os::unix::fs::symlink(&escape_dir, bdir.path().join("op_link")).unwrap();
        let multi = json!({
            "schema": "ailee-43-multi-operator-public-bundle-v1",
            "private_workload_verified": false,
            "independence_proven": false,
            "operators": {
                "op1": {"bundle_subdir": "op_link"},
                "op2": {"bundle_subdir": "op2"},
            },
            "cross_operator_links": [],
        });
        std::fs::write(
            bdir.path().join("multi_operator_bundle.json"),
            serde_json::to_vec(&multi).unwrap(),
        )
        .unwrap();
        let err = verify_public_bundle(bdir.path(), None).unwrap_err().to_string();
        assert!(
            err.contains("ERR_PUBLIC_BUNDLE_PATH"),
            "expected ERR_PUBLIC_BUNDLE_PATH for symlink subdir, got: {err}"
        );

        let sdir = tempfile::tempdir().expect("symlink single tempdir");
        std::os::unix::fs::symlink(
            escape_dir.join("public_graph.json"),
            sdir.path().join("public_graph.json"),
        )
        .unwrap();
        std::fs::write(sdir.path().join("public_context.json"), b"{}").unwrap();
        let err2 = verify_public_bundle(sdir.path(), None).unwrap_err().to_string();
        assert!(
            err2.contains("ERR_PUBLIC_BUNDLE_PATH"),
            "expected ERR_PUBLIC_BUNDLE_PATH for symlink public_graph.json, got: {err2}"
        );
    }
}

#[test]
fn t17_manifest_payload_binding_rejects_spoofed_payload_obj() {
    let ed_sk = EdSigningKey::from_bytes(&[0x51u8; 32]);
    let ed_pk_hex = hex::encode(ed_sk.verifying_key().to_bytes());
    let (pq_pk, pq_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x52u8; 32]);
    let pq_pk_hex = hex::encode(pq_pk.into_bytes());

    let payload_obj = serde_json::json!({
        "declared_operator_id": "op_shared",
        "ed25519_pub_hex": ed_pk_hex,
        "epoch": 1,
        "mldsa65_pub_hex": pq_pk_hex,
        "role_id": "node_issuer",
    });
    let cbor_map = CborValue::from_json(&payload_obj).unwrap();
    let payload_cbor = encode_cbor(&cbor_map).unwrap();

    let pre = vcp_signature_preimage("vcp-issuer", 1, "m-nonce-1", 10_000, &payload_cbor);
    let ed_sig = ed_sk.sign(&pre).to_bytes();
    let pq_sig = pq_sk.try_sign_with_seed(&[0x53u8; 32], &pre, VCP_CTX).unwrap();
    let vcp_bundle = json!({
        "algorithm": VCP_ALG_ID,
        "signer_key_id": "vcp-issuer",
        "epoch": 1,
        "nonce": "m-nonce-1",
        "expires_at": 10_000,
        "ed25519_sig_hex": hex::encode(ed_sig),
        "mldsa65_sig_hex": hex::encode(pq_sig),
    });

    let valid_manifest = json!({
        "role_id": "node_issuer",
        "sig_format": "vcp_hybrid_bundle",
        "payload_obj": payload_obj,
        "payload_cbor_hex": hex::encode(&payload_cbor),
        "vcp_bundle": vcp_bundle,
    });
    assert!(verify_manifest_payload_binding(&valid_manifest).is_ok());

    let mut exp_roles = BTreeMap::new();
    exp_roles.insert(
        "node_issuer".to_string(),
        json!({
            "ed_raw_hex": ed_pk_hex,
            "pq_raw_hex": pq_pk_hex,
            "sig_format": "vcp_hybrid_bundle",
            "signer_key_id": "vcp-issuer",
        }),
    );
    let ok_rep = analyze_manifests(&exp_roles, &[valid_manifest.clone()], 1, None, None).unwrap();
    assert_eq!(ok_rep["overlap_status"], "NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED");

    let mut spoofed_manifest = valid_manifest;
    spoofed_manifest["payload_obj"]["declared_operator_id"] = Value::String("op_spoofed".into());

    let bind_err = verify_manifest_payload_binding(&spoofed_manifest)
        .unwrap_err()
        .to_string();
    assert!(bind_err.contains("ERR_MANIFEST_BINDING"), "got: {bind_err}");

    let lib_err = analyze_manifests(&exp_roles, &[spoofed_manifest.clone()], 1, None, None)
        .unwrap_err()
        .to_string();
    assert!(lib_err.contains("ERR_MANIFEST_BINDING"), "got: {lib_err}");

    let tmp = tempfile::tempdir().expect("cli spoof tempdir");
    let spoof_path = tmp.path().join("spoofed_manifest.json");
    std::fs::write(&spoof_path, serde_json::to_vec(&spoofed_manifest).unwrap()).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .args(["analyze-manifests", spoof_path.to_str().unwrap()])
        .output()
        .expect("run ailee-verify CLI");
    assert!(!out.status.success(), "CLI unexpectedly succeeded on spoofed manifest");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("ERR_MANIFEST_BINDING"), "CLI stderr: {stderr}");
}

#[test]
fn t18_non_regular_files_missing_canaries_file_and_nested_multi_op_rejected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let not_a_dir = tmp.path().join("plain.txt");
    std::fs::write(&not_a_dir, b"hi").unwrap();
    let err_nd = verify_public_bundle(&not_a_dir, None).unwrap_err().to_string();
    assert!(err_nd.contains("ERR_PUBLIC_BUNDLE_PATH"), "got: {err_nd}");

    #[cfg(unix)]
    {
        let fifo_dir = tempfile::tempdir().expect("fifo tempdir");
        let fifo_path = fifo_dir.path().join("public_graph.json");
        let st = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("mkfifo");
        assert!(st.success(), "mkfifo failed");
        std::fs::write(fifo_dir.path().join("public_context.json"), b"{}").unwrap();
        let err_fifo = verify_public_bundle(fifo_dir.path(), None).unwrap_err().to_string();
        assert!(err_fifo.contains("ERR_PUBLIC_BUNDLE_PATH"), "got: {err_fifo}");
    }

    // Missing --canaries-file must fail closed instead of silently skipping canary checks
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .args([
            "verify-public-bundle",
            "--bundle-dir",
            tmp.path().to_str().unwrap(),
            "--canaries-file",
            tmp.path().join("does-not-exist.txt").to_str().unwrap(),
        ])
        .output()
        .expect("run verify-public-bundle");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("ERR_SCHEMA"), "CLI stderr: {stderr}");

    // Nested multi_operator_bundle.json inside operator subdir must never recurse
    let mdir = tempfile::tempdir().expect("nested multi tempdir");
    let op1 = mdir.path().join("op1");
    let op2 = mdir.path().join("op2");
    std::fs::create_dir_all(&op1).unwrap();
    std::fs::create_dir_all(&op2).unwrap();
    std::fs::write(
        op1.join("multi_operator_bundle.json"),
        serde_json::to_vec(&json!({
            "schema": "ailee-43-multi-operator-public-bundle-v1",
            "private_workload_verified": false,
            "independence_proven": false,
            "operators": {},
            "cross_operator_links": [],
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        mdir.path().join("multi_operator_bundle.json"),
        serde_json::to_vec(&json!({
            "schema": "ailee-43-multi-operator-public-bundle-v1",
            "private_workload_verified": false,
            "independence_proven": false,
            "operators": {
                "op1": {"bundle_subdir": "op1"},
                "op2": {"bundle_subdir": "op2"},
            },
            "cross_operator_links": [],
        }))
        .unwrap(),
    )
    .unwrap();
    let err_nested = verify_public_bundle(mdir.path(), None).unwrap_err().to_string();
    assert!(err_nested.contains("ERR_SCHEMA"), "got: {err_nested}");
}

#[test]
fn t19_analyze_manifests_epoch_flag_role_binding_and_corc_bounds() {
    let ed_sk = EdSigningKey::from_bytes(&[0x61u8; 32]);
    let ed_pk_hex = hex::encode(ed_sk.verifying_key().to_bytes());
    let (pq_pk, pq_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x62u8; 32]);
    let pq_pk_hex = hex::encode(pq_pk.into_bytes());

    let payload_obj = json!({
        "declared_operator_id": "op-epoch-test",
        "ed25519_pub_hex": ed_pk_hex,
        "epoch": 3,
        "mldsa65_pub_hex": pq_pk_hex,
        "role_id": "node_issuer",
    });
    let payload_cbor = encode_cbor(&CborValue::from_json(&payload_obj).unwrap()).unwrap();
    let pre = vcp_signature_preimage("vcp-issuer", 3, "n-ep3", 50_000, &payload_cbor);
    let manifest = json!({
        "role_id": "node_issuer",
        "sig_format": "vcp_hybrid_bundle",
        "payload_obj": payload_obj,
        "payload_cbor_hex": hex::encode(&payload_cbor),
        "vcp_bundle": {
            "algorithm": VCP_ALG_ID,
            "signer_key_id": "vcp-issuer",
            "epoch": 3,
            "nonce": "n-ep3",
            "expires_at": 50_000,
            "ed25519_sig_hex": hex::encode(ed_sk.sign(&pre).to_bytes()),
            "mldsa65_sig_hex": hex::encode(pq_sk.try_sign_with_seed(&[0x63u8; 32], &pre, VCP_CTX).unwrap()),
        },
    });
    let tmp = tempfile::tempdir().expect("epoch tempdir");
    let mpath = tmp.path().join("manifest.json");
    std::fs::write(&mpath, serde_json::to_vec(&manifest).unwrap()).unwrap();

    // Exact --epoch 3 verifies cleanly
    let ok = std::process::Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .args(["analyze-manifests", "--epoch", "3", mpath.to_str().unwrap()])
        .output()
        .expect("run --epoch 3");
    assert!(ok.status.success(), "stderr: {}", String::from_utf8_lossy(&ok.stderr));
    let ok_json: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(ok_json["verified_manifest_count"], 1);

    // Mismatched --epoch 99 must be honored (producing MISSING_OR_INVALID_MANIFEST)
    let mismatch = std::process::Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .args(["analyze-manifests", "--epoch", "99", mpath.to_str().unwrap()])
        .output()
        .expect("run --epoch 99");
    assert!(mismatch.status.success());
    let mis_json: Value = serde_json::from_slice(&mismatch.stdout).unwrap();
    assert_eq!(mis_json["verified_manifest_count"], 0);
    assert_eq!(mis_json["warning_codes"], json!(["MISSING_OR_INVALID_MANIFEST"]));

    // Outer role_id != CBOR role_id must fail closed with ERR_MANIFEST_BINDING
    let mut role_spoof = manifest;
    role_spoof["role_id"] = Value::String("spoofed_role".into());
    let spath = tmp.path().join("role_spoof.json");
    std::fs::write(&spath, serde_json::to_vec(&role_spoof).unwrap()).unwrap();
    let bad = std::process::Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .args(["analyze-manifests", spath.to_str().unwrap()])
        .output()
        .expect("run role spoof");
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("ERR_MANIFEST_BINDING"));

    // CORC round with > 24 voters rejects via ERR_CORC_BOUNDS instead of bitshift overflow
    let wids: Vec<String> = (0..25).map(|i| format!("w{i:02}")).collect();
    let mut wp = BTreeMap::new();
    let mut roster = Vec::new();
    let mut votes = Vec::new();
    for wid in &wids {
        wp.insert(wid.clone(), (vec![0u8; 32], vec![0u8; 1952]));
        roster.push(json!({"id": wid, "available": true, "roots": []}));
        votes.push(json!({"witness_id": wid, "pair": []}));
    }
    let cfg = json!({
        "schema": "ailee-40k-config-v1",
        "epoch": 1,
        "expires_ms": 1000,
        "budget": 0,
        "q": 1,
        "min_independent_votes": 1,
        "prior_roots": [],
        "roots": [],
        "roster": roster,
    });
    let req = json!({
        "boundary": "b",
        "checkpoint": "cp",
        "origin": ORIGIN,
        "root_hash": "00",
        "budget_ms": 100,
        "round_id": 1,
        "scenario": "s",
        "tree_size": 1,
    });
    let err = evaluate_corc_round(&cfg, &req, &votes, &wp, None).unwrap_err().to_string();
    assert!(err.contains("ERR_CORC_BOUNDS"), "got: {err}");
    let mut hostile = cfg.clone();
    hostile["roster"] = json!([{"id":"w0", "available":true, "roots":[]}]);
    hostile["budget"] = json!(u64::MAX);
    let error = evaluate_corc_round(&hostile, &req, &[], &wp, None).unwrap_err();
    assert!(error.to_string().contains("ERR_CORC_BOUNDS"));

    hostile["budget"] = json!(1);
    hostile["roots"] = json!((0..129).map(|i| json!({"id": format!("r{i}"), "eligible": true})).collect::<Vec<_>>());
    let error = evaluate_corc_round(&hostile, &req, &[], &wp, None).unwrap_err();
    assert!(error.to_string().contains("ERR_CORC_BOUNDS"));

    hostile["roots"] = json!([{"id":"r0", "eligible": true}, {"id":"r0", "eligible": false}]);
    let error = evaluate_corc_round(&hostile, &req, &[], &wp, None).unwrap_err();
    assert!(error.to_string().contains("ERR_CORC_SCHEMA"));

}

#[cfg(unix)]
#[test]
fn bounded_file_reader_rejects_symlinks_and_limit_violations() {
    use ailee_verify::files::read_bounded;
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    let directory = base.join("dir");
    std::fs::create_dir(&directory).unwrap();
    let file = directory.join("record");
    std::fs::write(&file, b"1234").unwrap();
    assert_eq!(read_bounded(&file, 4, true).unwrap(), b"1234");
    assert!(read_bounded(&file, 3, true).is_err());
    symlink(&file, base.join("link")).unwrap();
    assert!(read_bounded(&base.join("link"), 4, false).is_err());
    symlink(&directory, base.join("link-dir")).unwrap();
    assert!(read_bounded(&base.join("link-dir/record"), 4, true).is_err());
}

#[test]
fn t20_canonical_request_bounds_and_four_five_axis_gates() {
    let input_bytes = b"abc";
    let wasm_sha = sha256_hex(b"wasm-v1");
    let creq = json!({
        "execution_timeout_ms": 5000,
        "fuel_limit": 500_000,
        "input_digest": sha256_hex(input_bytes),
        "max_output_bytes": 256,
        "memory_limit_bytes": 65_536,
        "profile_id": PROFILE_AILEE_COSE,
        "protocol_version": PROTOCOL_VERSION_42B,
        "wasm_module_sha256": wasm_sha,
    });
    let creq_bytes = encode_cbor(&CborValue::from_json(&creq).unwrap()).unwrap();
    let catalog = BTreeSet::from([wasm_sha.clone()]);
    let (dec, dig) = validate_canonical_request_bytes(
        &creq_bytes,
        input_bytes,
        Some(&catalog),
        Some(PROTOCOL_VERSION_42B),
    )
    .expect("valid canonical request");
    assert_eq!(dig, canonical_request_digest_hex(&creq_bytes));
    assert_eq!(dec["fuel_limit"], 500_000);

    // Bounds & mismatch checks
    assert!(validate_canonical_request_bytes(&creq_bytes, &[0u8; 9], Some(&catalog), None)
        .unwrap_err()
        .to_string()
        .contains("ERR_INPUT_TOO_LARGE"));
    assert!(validate_canonical_request_bytes(&creq_bytes, b"xyz", Some(&catalog), None)
        .unwrap_err()
        .to_string()
        .contains("ERR_INPUT_DIGEST_MISMATCH"));
    let empty_cat: BTreeSet<String> = BTreeSet::new();
    assert!(validate_canonical_request_bytes(&creq_bytes, input_bytes, Some(&empty_cat), None)
        .unwrap_err()
        .to_string()
        .contains("ERR_UNKNOWN_WASM_MODULE"));

    let mut bad_timeout = creq.clone();
    bad_timeout["execution_timeout_ms"] = json!(30_001);
    let bt_bytes = encode_cbor(&CborValue::from_json(&bad_timeout).unwrap()).unwrap();
    assert!(validate_canonical_request_bytes(&bt_bytes, input_bytes, None, None)
        .unwrap_err()
        .to_string()
        .contains("ERR_REQUEST_TIMEOUT_BOUNDS"));

    // Five-axis gate
    let five_ok = evaluate_five_axes(true, true, true, true, true);
    assert_eq!(five_ok["admitted"], true);
    assert_eq!(five_ok["verdict"], "ADMIT_QUALIFIED");
    let five_bad = evaluate_five_axes(true, true, true, false, true);
    assert_eq!(five_bad["admitted"], false);
    assert_eq!(five_bad["verdict"], "REJECT");

    // Four-axis gate
    let iss_ed = EdSigningKey::from_bytes(&[0x71u8; 32]);
    let iss_ed_pk = iss_ed.verifying_key().to_bytes();
    let (iss_pq_pk_obj, iss_pq_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x72u8; 32]);
    let iss_pq_pk = iss_pq_pk_obj.into_bytes();

    let exe_ed = EdSigningKey::from_bytes(&[0x73u8; 32]);
    let exe_ed_pk = exe_ed.verifying_key().to_bytes();
    let (exe_pq_pk_obj, exe_pq_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x74u8; 32]);
    let exe_pq_pk = exe_pq_pk_obj.into_bytes();

    let sk = slot_key_hex("issuer-1", "exec-1", 1, "n-1").unwrap();
    let ik = idempotency_key_hex("issuer-1", "exec-1", &dig, 1, "n-1").unwrap();
    let exe_spki = sha256_hex(b"exec-spki");
    let iss_spki = sha256_hex(b"iss-spki");
    let mut grant = CborValue::from_json(&json!({
        "canonical_request_digest": dig,
        "epoch": 1,
        "idempotency_key": ik,
        "msg_type": "DispatchGrant",
        "nonce": "n-1",
        "profile_id": PROFILE_AILEE_COSE,
        "protocol_version": PROTOCOL_VERSION_42B,
        "receiver_node_id": "exec-1",
        "sender_node_id": "issuer-1",
        "sender_tls_spki_sha256": iss_spki,
        "slot_key": sk,
    })).unwrap();
    let CborValue::Map(ref mut fields) = grant else { unreachable!() };
    fields.push((CborValue::Text("canonical_request_bytes".into()), CborValue::Bytes(creq_bytes)));
    fields.push((CborValue::Text("input_bytes".into()), CborValue::Bytes(input_bytes.to_vec())));
    let g_payload = encode_cbor(&grant).unwrap();

    let build_cose = |alg: i128| -> Vec<u8> {
        let ph = build_ailee_cose_protected_header(
            alg,
            &iss_ed_pk,
            &iss_pq_pk,
            "issuer",
            1,
            "ailee-42b-dispatch-v1",
            &g_payload,
            Some("application/cbor"),
            &[],
        )
        .unwrap();
        let to_sign = encode_cbor(&CborValue::Array(vec![
            CborValue::Text("Signature1".into()),
            CborValue::Bytes(ph.clone()),
            CborValue::Bytes(vec![]),
            CborValue::Bytes(g_payload.clone()),
        ]))
        .unwrap();
        let sig = if alg == ED_ALG {
            iss_ed.sign(&to_sign).to_bytes().to_vec()
        } else {
            iss_pq_sk
                .try_sign_with_seed(&[0x75u8; 32], &to_sign, b"")
                .unwrap()
                .to_vec()
        };
        encode_cbor(&CborValue::Tag18(Box::new(CborValue::Array(vec![
            CborValue::Bytes(ph),
            CborValue::Map(vec![]),
            CborValue::Bytes(g_payload.clone()),
            CborValue::Bytes(sig),
        ]))))
        .unwrap()
    };
    let ed_cose = build_cose(ED_ALG);
    let pq_cose = build_cose(PQ_ALG);
    let g_dig = cose_pair_digest_hex(&ed_cose, &pq_cose);

    let receipt_obj = json!({
        "ailee_grant_pair_digest": g_dig,
        "canonical_request_digest": dig,
        "epoch": 1,
        "idempotency_key": ik,
        "msg_type": "ExecutionReceipt",
        "nonce": "n-1",
        "outcome": "VERIFIED_SUCCESS",
        "gas_used": 42,
        "output_hex": "00",
        "reason": "completed",
        "profile_id": PROFILE_VCP_NATIVE,
        "protocol_version": PROTOCOL_VERSION_42B,
        "receiver_node_id": "issuer-1",
        "sender_ed25519_pub_hex": hex::encode(exe_ed_pk),
        "sender_node_id": "exec-1",
        "sender_tls_spki_sha256": exe_spki,
        "slot_key": sk,
    });
    let r_cbor = encode_cbor(&CborValue::from_json(&receipt_obj).unwrap()).unwrap();
    let r_pre = vcp_signature_preimage("vcp-executor", 1, "r-nonce-1", 50_000, &r_cbor);
    let r_bundle = json!({
        "algorithm": VCP_ALG_ID,
        "signer_key_id": "vcp-executor",
        "epoch": 1,
        "nonce": "r-nonce-1",
        "expires_at": 50_000,
        "ed25519_sig_hex": hex::encode(exe_ed.sign(&r_pre).to_bytes()),
        "mldsa65_sig_hex": hex::encode(exe_pq_sk.try_sign_with_seed(&[0x76u8; 32], &r_pre, VCP_CTX).unwrap()),
    });
    let iss_entry = json!({
        "node_id": "issuer-1",
        "tls_spki_sha256": iss_spki,
        "ed25519_pub_hex": hex::encode(iss_ed_pk),
        "mldsa65_pub_hex": hex::encode(iss_pq_pk),
    });
    let exe_entry = json!({
        "node_id": "exec-1",
        "tls_spki_sha256": exe_spki,
        "ed25519_pub_hex": hex::encode(exe_ed_pk),
        "mldsa65_pub_hex": hex::encode(exe_pq_pk),
    });
    let binding = json!({
        "slot_key": sk,
        "idempotency_key": ik,
        "canonical_request_digest": dig,
        "ailee_grant_pair_digest": g_dig,
        "epoch": 1,
        "nonce": "n-1",
    });
    let pair_refs = [ed_cose.as_slice(), pq_cose.as_slice()];
    let res4 = evaluate_four_axes(
        &pair_refs,
        &g_payload,
        1,
        &r_bundle,
        &r_cbor,
        1,
        &iss_entry,
        &exe_entry,
        &binding,
        "ailee-42b-dispatch-v1",
        PROTOCOL_VERSION_42B,
        Some(100),
    )
    .unwrap();
    assert_eq!(res4["admitted"], true);

    for invalid_pin in [Value::Null, exe_entry["tls_spki_sha256"].clone()] {
        let mut bad_issuer = iss_entry.clone();
        bad_issuer["tls_spki_sha256"] = invalid_pin;
        let report = evaluate_four_axes(
            &pair_refs, &g_payload, 1, &r_bundle, &r_cbor, 1,
            &bad_issuer, &exe_entry, &binding, "ailee-42b-dispatch-v1",
            PROTOCOL_VERSION_42B, Some(100),
        ).unwrap();
        assert_eq!(report["shared_context_binding_valid"], false);
    }

    let mut forged_binding = binding.clone();
    let mut forged_receipt = receipt_obj.clone();
    let wrong_digest = sha256_hex(b"another grant");
    forged_binding["ailee_grant_pair_digest"] = json!(wrong_digest);
    forged_receipt["ailee_grant_pair_digest"] = json!(wrong_digest);
    let forged_cbor = encode_cbor(&CborValue::from_json(&forged_receipt).unwrap()).unwrap();
    let forged_preimage = vcp_signature_preimage("vcp-executor", 1, "r-nonce-1", 50_000, &forged_cbor);
    let mut forged_bundle = r_bundle.clone();
    forged_bundle["ed25519_sig_hex"] = json!(hex::encode(exe_ed.sign(&forged_preimage).to_bytes()));
    forged_bundle["mldsa65_sig_hex"] = json!(hex::encode(
        exe_pq_sk.try_sign_with_seed(&[0x7fu8; 32], &forged_preimage, VCP_CTX).unwrap()
    ));
    let report = evaluate_four_axes(
        &pair_refs, &g_payload, 1, &forged_bundle, &forged_cbor, 1,
        &iss_entry, &exe_entry, &forged_binding, "ailee-42b-dispatch-v1",
        PROTOCOL_VERSION_42B, Some(100),
    ).unwrap();
    assert_eq!(report["vcp_native_bundle_valid"], true);
    assert_eq!(report["shared_context_binding_valid"], false);

    let mut bad_binding = binding;
    bad_binding["slot_key"] = json!(sha256_hex(b"wrong-slot"));
    let res4_bad = evaluate_four_axes(
        &pair_refs,
        &g_payload,
        1,
        &r_bundle,
        &r_cbor,
        1,
        &iss_entry,
        &exe_entry,
        &bad_binding,
        "ailee-42b-dispatch-v1",
        PROTOCOL_VERSION_42B,
        Some(100),
    )
    .unwrap();
    assert_eq!(res4_bad["admitted"], false);
    assert_eq!(res4_bad["shared_context_binding_valid"], false);
}

#[test]
fn t21_cli_verify_opening_and_verify_wire_parity() {
    let vec_dir = Path::new("../../conformance/v1/vectors");
    if !vec_dir.exists() {
        return;
    }
    let tmp = tempfile::tempdir().expect("cli parity tempdir");

    // 1. verify-wire pass (w01)
    let w01: Value = serde_json::from_slice(
        &std::fs::read(vec_dir.join("w01_valid_node_hello.json")).unwrap(),
    )
    .unwrap();
    let f_hex_p = tmp.path().join("w01.hex");
    let al_p = tmp.path().join("w01_allow.json");
    std::fs::write(&f_hex_p, w01["frame_hex"].as_str().unwrap()).unwrap();
    std::fs::write(&al_p, serde_json::to_vec(&w01["allowlist"]).unwrap()).unwrap();
    let out_w01 = std::process::Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .args([
            "verify-wire",
            "--frame-hex-file",
            f_hex_p.to_str().unwrap(),
            "--allowlist",
            al_p.to_str().unwrap(),
            "--protocol-version",
            w01["expected_protocol_version"].as_str().unwrap(),
            "--peer-node-id",
            w01["peer_node_id"].as_str().unwrap(),
            "--expected-receiver-id",
            w01["expected_receiver_id"].as_str().unwrap(),
            "--min-epoch",
            &w01["min_epoch"].as_u64().unwrap().to_string(),
        ])
        .output()
        .expect("run verify-wire w01");
    assert!(out_w01.status.success(), "stderr: {}", String::from_utf8_lossy(&out_w01.stderr));
    let w01_rep: Value = serde_json::from_slice(&out_w01.stdout).unwrap();
    assert_eq!(w01_rep["verified"], true);
    assert_eq!(w01_rep["crypto_verifications"], 1);

    // 2. verify-wire SPKI rejection (w11)
    let w11: Value = serde_json::from_slice(
        &std::fs::read(vec_dir.join("w11_spki_pin_mismatch.json")).unwrap(),
    )
    .unwrap();
    let w11_hex_p = tmp.path().join("w11.hex");
    let w11_al_p = tmp.path().join("w11_allow.json");
    std::fs::write(&w11_hex_p, w11["frame_hex"].as_str().unwrap()).unwrap();
    std::fs::write(&w11_al_p, serde_json::to_vec(&w11["allowlist"]).unwrap()).unwrap();
    let out_w11 = std::process::Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .args([
            "verify-wire",
            "--frame-hex-file",
            w11_hex_p.to_str().unwrap(),
            "--allowlist",
            w11_al_p.to_str().unwrap(),
            "--peer-node-id",
            w11["peer_node_id"].as_str().unwrap(),
            "--peer-spki-sha256",
            w11["peer_spki_sha256"].as_str().unwrap(),
        ])
        .output()
        .expect("run verify-wire w11");
    assert!(!out_w11.status.success());
    assert!(String::from_utf8_lossy(&out_w11.stderr).contains("ERR_TLS_SPKI_BINDING_MISMATCH"));

    // 3. verify-opening pass (g02)
    let g02: Value = serde_json::from_slice(
        &std::fs::read(vec_dir.join("g02_valid_full_authorized_opening.json")).unwrap(),
    )
    .unwrap();
    let pg_p = tmp.path().join("pg.json");
    let pc_p = tmp.path().join("pc.json");
    let op_p = tmp.path().join("op.json");
    let pk_p = tmp.path().join("pctx.json");
    std::fs::write(&pg_p, serde_json::to_vec(&g02["public_bundle"]).unwrap()).unwrap();
    std::fs::write(&pc_p, serde_json::to_vec(&g02["public_context"]).unwrap()).unwrap();
    std::fs::write(&op_p, serde_json::to_vec(&g02["opening"]).unwrap()).unwrap();
    std::fs::write(&pk_p, serde_json::to_vec(&g02["private_keys_ctx"]).unwrap()).unwrap();
    let out_g02 = std::process::Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .args([
            "verify-opening",
            "--public-graph",
            pg_p.to_str().unwrap(),
            "--public-context",
            pc_p.to_str().unwrap(),
            "--opening",
            op_p.to_str().unwrap(),
            "--private-keys-context",
            pk_p.to_str().unwrap(),
        ])
        .output()
        .expect("run verify-opening g02");
    assert!(out_g02.status.success(), "stderr: {}", String::from_utf8_lossy(&out_g02.stderr));
    let g02_rep: Value = serde_json::from_slice(&out_g02.stdout).unwrap();
    assert_eq!(g02_rep["opening_verdict"], "COMMITMENTS_AND_SIGNED_CONSENT_VERIFIED");
    assert_eq!(g02_rep["signed_consent_verified"], true);
    assert_eq!(g02_rep["private_workload_verified"], false);
    assert_eq!(g02_rep["private_five_axes_qualified"], false);
    let mut unchecked_opening = g02["opening"].clone();
    unchecked_opening["opt_in_decision"]["pair_hex"] = json!(["00", "00"]);
    let report = verify_opening(&g02["public_bundle"], &g02["public_context"], &unchecked_opening, None).unwrap();
    assert_eq!(report["opening_verdict"], "DISCLOSURE_COMMITMENTS_VERIFIED");
    assert_eq!(report["signed_consent_verified"], false);
    assert_eq!(report["private_workload_verified"], false);
    let err = verify_opening(&g02["public_bundle"], &g02["public_context"], &unchecked_opening, Some(&g02["private_keys_ctx"])).unwrap_err();
    assert!(err.to_string().contains("ERR_OPT_IN_SIGNATURE_INVALID"));
    assert_eq!(g02_rep["independence_proven"], false);
}

#[test]
fn t22_canonical_request_rejects_cbor_bytes_and_uppercase_hex() {
    let input_bytes = b"xyz";
    let in_dig_bytes = sha256_bytes(input_bytes).to_vec();
    let wasm_raw = vec![0xabu8; 32];
    let wasm_upper = hex::encode_upper(&wasm_raw);

    // 1. CBOR byte string masquerading as text for wasm_module_sha256 must fail
    let bytes_for_text = CborValue::Map(vec![
        (CborValue::Text("execution_timeout_ms".into()), CborValue::Int(5000)),
        (CborValue::Text("fuel_limit".into()), CborValue::Int(500_000)),
        (CborValue::Text("input_digest".into()), CborValue::Text(hex::encode(&in_dig_bytes))),
        (CborValue::Text("max_output_bytes".into()), CborValue::Int(256)),
        (CborValue::Text("memory_limit_bytes".into()), CborValue::Int(65_536)),
        (CborValue::Text("profile_id".into()), CborValue::Text(PROFILE_AILEE_COSE.into())),
        (CborValue::Text("protocol_version".into()), CborValue::Text(PROTOCOL_VERSION_42B.into())),
        (CborValue::Text("wasm_module_sha256".into()), CborValue::Bytes(wasm_raw.clone())),
    ]);
    let enc_b = encode_cbor(&bytes_for_text).unwrap();
    assert!(validate_canonical_request_bytes(&enc_b, input_bytes, None, None)
        .unwrap_err()
        .to_string()
        .contains("ERR_CANONICAL_REQUEST_SHAPE"));

    // 2. CBOR byte string masquerading as text for input_digest must fail
    let bytes_for_indig = CborValue::Map(vec![
        (CborValue::Text("execution_timeout_ms".into()), CborValue::Int(5000)),
        (CborValue::Text("fuel_limit".into()), CborValue::Int(500_000)),
        (CborValue::Text("input_digest".into()), CborValue::Bytes(in_dig_bytes)),
        (CborValue::Text("max_output_bytes".into()), CborValue::Int(256)),
        (CborValue::Text("memory_limit_bytes".into()), CborValue::Int(65_536)),
        (CborValue::Text("profile_id".into()), CborValue::Text(PROFILE_AILEE_COSE.into())),
        (CborValue::Text("protocol_version".into()), CborValue::Text(PROTOCOL_VERSION_42B.into())),
        (CborValue::Text("wasm_module_sha256".into()), CborValue::Text(hex::encode(&wasm_raw))),
    ]);
    let enc_ib = encode_cbor(&bytes_for_indig).unwrap();
    assert!(validate_canonical_request_bytes(&enc_ib, input_bytes, None, None)
        .unwrap_err()
        .to_string()
        .contains("ERR_CANONICAL_REQUEST_SHAPE"));

    // 3. Uppercase wasm_module_sha256 rejected
    let upper_cbor = encode_cbor(&CborValue::from_json(&json!({
        "execution_timeout_ms": 5000,
        "fuel_limit": 500_000,
        "input_digest": sha256_hex(input_bytes),
        "max_output_bytes": 256,
        "memory_limit_bytes": 65_536,
        "profile_id": PROFILE_AILEE_COSE,
        "protocol_version": PROTOCOL_VERSION_42B,
        "wasm_module_sha256": wasm_upper,
    })).unwrap()).unwrap();
    assert!(validate_canonical_request_bytes(&upper_cbor, input_bytes, None, None)
        .unwrap_err()
        .to_string()
        .contains("ERR_UNKNOWN_WASM_MODULE"));
}

#[test]
fn t23_four_axis_opening_and_cli_edge_cases_hardened() {
    let iss_ed = EdSigningKey::from_bytes(&[0x81u8; 32]);
    let iss_ed_pk = iss_ed.verifying_key().to_bytes();
    let (iss_pq_pk_obj, iss_pq_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x82u8; 32]);
    let iss_pq_pk = iss_pq_pk_obj.into_bytes();

    let exe_ed = EdSigningKey::from_bytes(&[0x83u8; 32]);
    let exe_ed_pk = exe_ed.verifying_key().to_bytes();
    let (exe_pq_pk_obj, exe_pq_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x84u8; 32]);
    let exe_pq_pk = exe_pq_pk_obj.into_bytes();

    let req_dig = sha256_hex(b"req");
    let sk_a = slot_key_hex("issuer-1", "exec-1", 1, "n-1").unwrap();
    let ik_a = idempotency_key_hex("issuer-1", "exec-1", &req_dig, 1, "n-1").unwrap();
    let g_payload = encode_cbor(&CborValue::from_json(&json!({
        "canonical_request_digest": req_dig,
        "epoch": 1,
        "idempotency_key": ik_a,
        "nonce": "n-1",
        "slot_key": sk_a,
    }))
    .unwrap())
    .unwrap();

    let build_cose = |alg: i128| -> Vec<u8> {
        let ph = build_ailee_cose_protected_header(
            alg,
            &iss_ed_pk,
            &iss_pq_pk,
            "issuer",
            1,
            "ailee-42b-dispatch-v1",
            &g_payload,
            Some("application/cbor"),
            &[],
        )
        .unwrap();
        let to_sign = encode_cbor(&CborValue::Array(vec![
            CborValue::Text("Signature1".into()),
            CborValue::Bytes(ph.clone()),
            CborValue::Bytes(vec![]),
            CborValue::Bytes(g_payload.clone()),
        ]))
        .unwrap();
        let sig = if alg == ED_ALG {
            iss_ed.sign(&to_sign).to_bytes().to_vec()
        } else {
            iss_pq_sk
                .try_sign_with_seed(&[0x85u8; 32], &to_sign, b"")
                .unwrap()
                .to_vec()
        };
        encode_cbor(&CborValue::Tag18(Box::new(CborValue::Array(vec![
            CborValue::Bytes(ph),
            CborValue::Map(vec![]),
            CborValue::Bytes(g_payload.clone()),
            CborValue::Bytes(sig),
        ]))))
        .unwrap()
    };
    let ed_cose = build_cose(ED_ALG);
    let pq_cose = build_cose(PQ_ALG);
    let g_dig = cose_pair_digest_hex(&ed_cose, &pq_cose);
    let exe_spki = sha256_hex(b"exec-spki");
    let iss_spki = sha256_hex(b"iss-spki");
    let iss_entry = json!({
        "node_id": "issuer-1",
        "tls_spki_sha256": iss_spki,
        "ed25519_pub_hex": hex::encode(iss_ed_pk),
        "mldsa65_pub_hex": hex::encode(iss_pq_pk),
    });
    let exe_entry = json!({
        "node_id": "exec-1",
        "tls_spki_sha256": exe_spki,
        "ed25519_pub_hex": hex::encode(exe_ed_pk),
        "mldsa65_pub_hex": hex::encode(exe_pq_pk),
    });

    // Receipt with non-string sender_ed25519_pub_hex (integer) must NOT fall back and pass vcp_valid
    let bad_sender_receipt = encode_cbor(&CborValue::from_json(&json!({
        "ailee_grant_pair_digest": g_dig,
        "canonical_request_digest": req_dig,
        "epoch": 1,
        "idempotency_key": ik_a,
        "msg_type": "ExecutionReceipt",
        "nonce": "n-1",
        "outcome": "VERIFIED_SUCCESS",
        "profile_id": PROFILE_VCP_NATIVE,
        "protocol_version": PROTOCOL_VERSION_42B,
        "receiver_node_id": "issuer-1",
        "sender_ed25519_pub_hex": 12345,
        "sender_node_id": "exec-1",
        "sender_tls_spki_sha256": exe_spki,
        "slot_key": sk_a,
    }))
    .unwrap())
    .unwrap();
    let r_pre = vcp_signature_preimage("vcp-executor", 1, "r-n1", 50_000, &bad_sender_receipt);
    let r_bundle = json!({
        "algorithm": VCP_ALG_ID,
        "signer_key_id": "vcp-executor",
        "epoch": 1,
        "nonce": "r-n1",
        "expires_at": 50_000,
        "ed25519_sig_hex": hex::encode(exe_ed.sign(&r_pre).to_bytes()),
        "mldsa65_sig_hex": hex::encode(exe_pq_sk.try_sign_with_seed(&[0x86u8; 32], &r_pre, VCP_CTX).unwrap()),
    });
    let binding_a = json!({
        "slot_key": sk_a,
        "idempotency_key": ik_a,
        "canonical_request_digest": req_dig,
        "ailee_grant_pair_digest": g_dig,
        "epoch": 1,
        "nonce": "n-1",
    });
    let pair_refs = [ed_cose.as_slice(), pq_cose.as_slice()];
    let res_bad_sender = evaluate_four_axes(
        &pair_refs,
        &g_payload,
        1,
        &r_bundle,
        &bad_sender_receipt,
        1,
        &iss_entry,
        &exe_entry,
        &binding_a,
        "ailee-42b-dispatch-v1",
        PROTOCOL_VERSION_42B,
        Some(100),
    )
    .unwrap();
    assert_eq!(res_bad_sender["vcp_native_bundle_valid"], false);
    assert_eq!(res_bad_sender["admitted"], false);

    // Grant/Receipt slot_key splicing (grant signed for sk_a, receipt + binding use sk_b) rejected!
    let sk_b = slot_key_hex("issuer-1", "exec-1", 1, "n-2").unwrap();
    let ik_b = idempotency_key_hex("issuer-1", "exec-1", &req_dig, 1, "n-2").unwrap();
    let spliced_receipt = encode_cbor(&CborValue::from_json(&json!({
        "ailee_grant_pair_digest": g_dig,
        "canonical_request_digest": req_dig,
        "epoch": 1,
        "idempotency_key": ik_b,
        "msg_type": "ExecutionReceipt",
        "nonce": "n-2",
        "outcome": "VERIFIED_SUCCESS",
        "profile_id": PROFILE_VCP_NATIVE,
        "protocol_version": PROTOCOL_VERSION_42B,
        "receiver_node_id": "issuer-1",
        "sender_ed25519_pub_hex": hex::encode(exe_ed_pk),
        "sender_node_id": "exec-1",
        "sender_tls_spki_sha256": exe_spki,
        "slot_key": sk_b,
    }))
    .unwrap())
    .unwrap();
    let sp_pre = vcp_signature_preimage("vcp-executor", 1, "r-n2", 50_000, &spliced_receipt);
    let sp_bundle = json!({
        "algorithm": VCP_ALG_ID,
        "signer_key_id": "vcp-executor",
        "epoch": 1,
        "nonce": "r-n2",
        "expires_at": 50_000,
        "ed25519_sig_hex": hex::encode(exe_ed.sign(&sp_pre).to_bytes()),
        "mldsa65_sig_hex": hex::encode(exe_pq_sk.try_sign_with_seed(&[0x87u8; 32], &sp_pre, VCP_CTX).unwrap()),
    });
    let binding_b = json!({
        "slot_key": sk_b,
        "idempotency_key": ik_b,
        "canonical_request_digest": req_dig,
        "epoch": 1,
        "nonce": "n-2",
    });
    let res_splice = evaluate_four_axes(
        &pair_refs,
        &g_payload,
        1,
        &sp_bundle,
        &spliced_receipt,
        1,
        &iss_entry,
        &exe_entry,
        &binding_b,
        "ailee-42b-dispatch-v1",
        PROTOCOL_VERSION_42B,
        Some(100),
    )
    .unwrap();
    assert_eq!(res_splice["shared_context_binding_valid"], false);
    assert_eq!(res_splice["admitted"], false);

    // Partial/missing private 5-axis artifact in verify_opening rejects fail-closed
    let vec_dir = Path::new("../../conformance/v1/vectors");
    if vec_dir.exists() {
        let mut g02: Value = serde_json::from_slice(
            &std::fs::read(vec_dir.join("g02_valid_full_authorized_opening.json")).unwrap(),
        )
        .unwrap();
        g02["opening"]["private_record"]["grant_payload_cbor_hex"] = json!("a0");
        let err = verify_opening(
            &g02["public_bundle"],
            &g02["public_context"],
            &g02["opening"],
            Some(&g02["private_keys_ctx"]),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("ERR_SHARED_CONTEXT_BINDING"), "got: {err}");

        // CLI empty flag & duplicate role_id guard checks
        let tmp = tempfile::tempdir().expect("cli guards");
        let w01: Value = serde_json::from_slice(
            &std::fs::read(vec_dir.join("w01_valid_node_hello.json")).unwrap(),
        )
        .unwrap();
        let f_hex_p = tmp.path().join("w01.hex");
        let al_p = tmp.path().join("w01_allow.json");
        std::fs::write(&f_hex_p, w01["frame_hex"].as_str().unwrap()).unwrap();
        std::fs::write(&al_p, serde_json::to_vec(&w01["allowlist"]).unwrap()).unwrap();
        let bad_flag = std::process::Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
            .args([
                "verify-wire",
                "--frame-hex-file",
                f_hex_p.to_str().unwrap(),
                "--allowlist",
                al_p.to_str().unwrap(),
                "--peer-node-id",
                "",
            ])
            .output()
            .expect("verify-wire empty flag");
        assert!(!bad_flag.status.success());
        assert!(String::from_utf8_lossy(&bad_flag.stderr).contains("ERR_SCHEMA"));

        let ref_man = Path::new("../../operators/reference-ailee-node/dependency_manifest.json");
        if ref_man.exists() {
            let dup = std::process::Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
                .args([
                    "analyze-manifests",
                    ref_man.to_str().unwrap(),
                    ref_man.to_str().unwrap(),
                ])
                .output()
                .expect("analyze-manifests dup");
            assert!(!dup.status.success());
            assert!(String::from_utf8_lossy(&dup.stderr).contains("duplicate role_id"));
        }
    }

    // Empty allowlist node_id rejected cleanly
    assert!(validate_allowlist(&json!({
        "schema": "ailee-42a-allowlist-v1",
        "peers": {
            "p1": {
                "node_id": "",
                "ed25519_pub_hex": hex::encode(iss_ed_pk),
                "mldsa65_pub_hex": hex::encode(iss_pq_pk),
                "tls_spki_sha256": iss_spki,
                "tls_cert_sha256": iss_spki,
            },
            "p2": {
                "node_id": "exec-1",
                "ed25519_pub_hex": hex::encode(exe_ed_pk),
                "mldsa65_pub_hex": hex::encode(exe_pq_pk),
                "tls_spki_sha256": exe_spki,
                "tls_cert_sha256": exe_spki,
            }
        }
    }))
    .unwrap_err()
    .to_string()
    .contains("ERR_ALLOWLIST_SCHEMA"));
}

#[test]
fn t24_bitcoin_anchor_pow_segwit_txid_and_merkle_inclusion_and_forgeries() {
    use ailee_verify::bitcoin::{double_sha256, verify_bitcoin_anchor_bundle, verify_bitcoin_anchor_with_trusted_tip, verify_btc_merkle_inclusion, compact_bits_to_target};

    let comm = [0x42u8; 32];
    // Build a SegWit transaction with 1 dummy input, 1 OP_RETURN PUSH32 output, and witness data
    let mut raw_tx = Vec::new();
    raw_tx.extend_from_slice(&2u32.to_le_bytes()); // version
    raw_tx.extend_from_slice(&[0x00, 0x01]); // SegWit marker+flag
    raw_tx.push(1); // vin count
    raw_tx.extend_from_slice(&[0x11u8; 32]); // prev txid
    raw_tx.extend_from_slice(&0u32.to_le_bytes()); // vout
    raw_tx.push(0); // scriptSig len
    raw_tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // sequence
    raw_tx.push(1); // vout count
    raw_tx.extend_from_slice(&0u64.to_le_bytes()); // value
    raw_tx.push(34); // scriptPubKey len
    raw_tx.push(0x6a); // OP_RETURN
    raw_tx.push(0x20); // PUSH32
    raw_tx.extend_from_slice(&comm);
    raw_tx.push(1); // 1 witness item
    raw_tx.push(2); // len 2
    raw_tx.extend_from_slice(&[0xaa, 0xbb]);
    raw_tx.extend_from_slice(&0u32.to_le_bytes()); // locktime

    // Legacy txid excludes marker/flag/witness
    let mut legacy = Vec::new();
    legacy.extend_from_slice(&2u32.to_le_bytes());
    legacy.push(1);
    legacy.extend_from_slice(&[0x11u8; 32]);
    legacy.extend_from_slice(&0u32.to_le_bytes());
    legacy.push(0);
    legacy.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    legacy.push(1);
    legacy.extend_from_slice(&0u64.to_le_bytes());
    legacy.push(34);
    legacy.push(0x6a);
    legacy.push(0x20);
    legacy.extend_from_slice(&comm);
    legacy.extend_from_slice(&0u32.to_le_bytes());
    let txid_le = double_sha256(&legacy);
    let sib = [0x99u8; 32];
    let mut pair = [0u8; 64];
    pair[..32].copy_from_slice(&txid_le);
    pair[32..].copy_from_slice(&sib);
    let merkle_root_le = double_sha256(&pair);

    // Easy regtest target bits = 0x207fffff
    let bits: u32 = 0x207f_ffff;
    let target = ailee_verify::bitcoin::compact_bits_to_target(bits).unwrap();
    let mine_header = |prev_le: [u8; 32], mroot: [u8; 32], time: u32| -> (Vec<u8>, [u8; 32]) {
        for nonce in 0u32..100_000u32 {
            let mut hdr = Vec::with_capacity(80);
            hdr.extend_from_slice(&1i32.to_le_bytes());
            hdr.extend_from_slice(&prev_le);
            hdr.extend_from_slice(&mroot);
            hdr.extend_from_slice(&time.to_le_bytes());
            hdr.extend_from_slice(&bits.to_le_bytes());
            hdr.extend_from_slice(&nonce.to_le_bytes());
            let h_le = double_sha256(&hdr);
            let mut h_be = h_le;
            h_be.reverse();
            if h_be <= target {
                return (hdr, h_le);
            }
        }
        panic!("failed mining regtest header");
    };

    let (h0, h0_hash) = mine_header([0x01u8; 32], merkle_root_le, 1_700_000_000);
    let (h1, h1_hash) = mine_header(h0_hash, [0x22u8; 32], 1_700_000_600);

    let bundle = json!({
        "headers_hex": [hex::encode(&h0), hex::encode(&h1)],
        "anchor_header_index": 0,
        "required_confirmations": 2,
        "anchor_tx_hex": hex::encode(&raw_tx),
        "tx_index": 0,
        "merkle_branch_hex": [hex::encode(sib)],
        "commitment_hex": hex::encode(comm),
    });
    let ok = verify_bitcoin_anchor_bundle(&bundle).expect("valid bitcoin anchor");
    assert_eq!(ok["verified"], true);
    assert_eq!(ok["confirmations"], 2);
    assert_eq!(ok["commitment_kind"], "OP_RETURN_PUSH32");
    assert_eq!(ok["mainnet_anchored"], false);
    assert_eq!(ok["consensus_or_freshness_independently_verified"], false);
    assert!(verify_bitcoin_anchor_with_trusted_tip(&bundle, None, 3).is_err());
    // Even a matching caller-provided pin cannot convert regtest work into mainnet evidence.
    let mut tip = h1_hash;
    tip.reverse();
    assert!(verify_bitcoin_anchor_with_trusted_tip(&bundle, Some(&hex::encode(tip)), 1)
        .unwrap_err().to_string().contains("ERR_BTC_TRUST"));
    use ailee_verify::dual_clock::{verify_dual_clock_bundle, verify_dual_clock_with_trusted_tip};
    let mut clock = json!({"checkpoints": [{
        "state": "CONFIRMATION_QUALIFIED",
        "on_chain_settled": true,
        "anchor_inclusion_verified": true,
        "settlement_txid": ok["txid"],
        "settlement_block_hash": ok["anchor_block_hash"],
        "observed_confirmations": 2,
        "required_confirmations": 2,
        "local_anchor_commitment": format!("0x{}", hex::encode(comm)),
        "bitcoin_anchor_proof": bundle,
    }]});
    let consistent = verify_dual_clock_bundle(&clock).unwrap();
    assert_eq!(consistent["consistent_bitcoin_inclusion_proofs"], 1);
    assert_eq!(consistent["trusted_mainnet_inclusions"], 0);
    assert_eq!(consistent["verified"], false);
    assert!(verify_dual_clock_with_trusted_tip(&clock, Some(&hex::encode(tip)), 2).is_err());
    clock["checkpoints"][0]["settlement_block_hash"] = json!("42".repeat(32));
    assert!(verify_dual_clock_bundle(&clock).unwrap_err().to_string().contains("ERR_CKPT_INVARIANT"));

    // Out-of-range Merkle index bits must not be silently ignored.
    assert!(verify_btc_merkle_inclusion(txid_le, merkle_root_le, &[sib], 2).is_err());
    assert!(compact_bits_to_target(0x01003456).is_err()); // decodes to zero
    assert!(compact_bits_to_target(0x23010000).is_err()); // overflow

    // 1. Insufficient confirmations fails closed
    let mut short_b = bundle.clone();
    short_b["required_confirmations"] = json!(3);
    assert!(verify_bitcoin_anchor_bundle(&short_b)
        .unwrap_err()
        .to_string()
        .contains("ERR_BTC_CONFIRMATIONS"));

    // The evidence cannot supply its own trust root or select lower confirmation policy.
    let mut self_pinned = bundle.clone();
    self_pinned["trusted_mainnet_tip"] = json!(hex::encode(tip));
    assert_eq!(verify_bitcoin_anchor_bundle(&self_pinned).unwrap()["mainnet_anchored"], false);
    let mut zero_confs = bundle.clone();
    zero_confs["required_confirmations"] = json!(0);
    assert!(verify_bitcoin_anchor_bundle(&zero_confs).is_err());
    let mut wrong_index = bundle.clone();
    wrong_index["tx_index"] = json!(u64::MAX);
    assert!(verify_bitcoin_anchor_bundle(&wrong_index).is_err());

    // Rebuild a self-consistent fixture whose output is not OP_RETURN; proof must
    // reject witness-only and claimed-key-only commitments even with valid txid inclusion.
    let make_bundle = |script: &[u8], witness: &[u8]| {
        // Preserve the fixture through the output value (57 bytes).
        let mut tx = raw_tx[..57].to_vec();
        tx.push(script.len() as u8);
        tx.extend_from_slice(script);
        tx.push(1);
        tx.push(witness.len() as u8);
        tx.extend_from_slice(witness);
        tx.extend_from_slice(&0u32.to_le_bytes());
        let id = ailee_verify::bitcoin::parse_transaction_for_anchor(&tx).unwrap().txid_le;
        let (header, _) = mine_header([0x01u8; 32], id, 1_700_000_000);
        json!({"headers_hex":[hex::encode(header)], "anchor_tx_hex":hex::encode(tx),
            "tx_index":0, "merkle_branch_hex":[], "commitment_hex":hex::encode(comm)})
    };
    let mut fake_witness = vec![0x00, 0x63, 0x20];
    fake_witness.extend_from_slice(&comm);
    fake_witness.push(0x68);
    let witness_only = make_bundle(&[0x51], &fake_witness);
    assert!(verify_bitcoin_anchor_bundle(&witness_only).unwrap_err().to_string().contains("ERR_BTC_COMMITMENT"));
    let mut unrelated_p2tr = vec![0x51, 0x20];
    unrelated_p2tr.extend_from_slice(&[0x99; 32]);
    let mut claimed = make_bundle(&unrelated_p2tr, &[0xaa]);
    claimed["expected_taproot_output_pubkey_hex"] = json!(hex::encode([0x99; 32]));
    assert!(verify_bitcoin_anchor_bundle(&claimed).is_err());

    // Two independently computed fixed output-key vectors using the secp256k1
    // generator's x-coordinate as the public internal key (no signing needed).
    let internal = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    for (key, metadata) in [
        ("f9be374f4ca133d44ac4c21d5212ed74c95e5192d080422bd7ec66dab57e5ede", None),
        ("1894a37e30d88710a2f6cfdd9ffa2bd8d404051957666372bbbc478c4e0b6c90", Some("24".repeat(32))),
    ] {
        let mut script = vec![0x51, 0x20];
        script.extend_from_slice(&hex::decode(key).unwrap());
        let mut valid = make_bundle(&script, &[0xaa]);
        valid["taproot_internal_key_hex"] = json!(internal);
        if let Some(metadata) = metadata {
            valid["taproot_metadata_hash_hex"] = json!(metadata);
        }
        let result = verify_bitcoin_anchor_bundle(&valid).expect("recomputed Taproot output");
        assert_eq!(result["commitment_kind"], "TAPROOT_P2TR_RECOMPUTED");
        assert_eq!(result["mainnet_anchored"], false);
        let mut wrong_tap = valid.clone();
        wrong_tap["commitment_hex"] = json!("43".repeat(32));
        assert!(verify_bitcoin_anchor_bundle(&wrong_tap).is_err());
        let mut wrong_claim = valid.clone();
        wrong_claim["expected_taproot_output_pubkey_hex"] = json!("99".repeat(32));
        assert!(verify_bitcoin_anchor_bundle(&wrong_claim).is_err());
    }

    // 2. Wrong commitment fails closed
    let mut bad_comm = bundle.clone();
    bad_comm["commitment_hex"] = json!(hex::encode([0x43u8; 32]));
    assert!(verify_bitcoin_anchor_bundle(&bad_comm)
        .unwrap_err()
        .to_string()
        .contains("ERR_BTC_COMMITMENT"));
}

#[test]
fn t25_dual_clock_paper1_and_journal_and_checkpoint_invariants() {
    use ailee_verify::dual_clock::verify_dual_clock_bundle;

    let step_root = format!("0x{}", "11".repeat(32));
    let zero_root = format!("0x{}", "0".repeat(64));
    let e: u64 = 1;
    let tick: u64 = 144;
    let mut pre = Vec::new();
    pre.extend_from_slice(&e.to_be_bytes());
    pre.extend_from_slice(&tick.to_be_bytes());
    pre.extend_from_slice(zero_root.as_bytes());
    pre.extend_from_slice(step_root.as_bytes());
    let expected_e = format!("0x{}", sha256_hex(&pre));

    let mut abuf = Vec::new();
    abuf.extend_from_slice(b"AILEE_ANCHOR_COMMIT_V2|");
    abuf.extend_from_slice(&e.to_be_bytes());
    abuf.extend_from_slice(&tick.to_be_bytes());
    abuf.extend_from_slice(expected_e.as_bytes());
    let expected_a = format!("0x{}", sha256_hex(&abuf));

    let prev_genesis = sha256_hex(b"AILEE_DUAL_CLOCK_JOURNAL_GENESIS_V39B");
    let bhash = "aa".repeat(32);
    let phash = "00".repeat(32);
    let cw = format!("{:0>64}", "2");
    let entry_pre = format!(
        "AILEE_OBS_V1|{prev_genesis}|1|RPC_RECONCILE|1|10|1|{bhash}|{phash}|{cw}|1|regtest|1|VALIDATED|FRESH|ok"
    );
    let entry_hash = sha256_hex(entry_pre.as_bytes());

    let doc = json!({
        "journal_entries": [{
            "journal_seq": 1,
            "prev_entry_hash": prev_genesis,
            "entry_hash": entry_hash,
            "source": "RPC_RECONCILE",
            "source_seq": 1,
            "observed_at_fast_tick": 10,
            "validation_status": "VALIDATED",
            "freshness": "FRESH",
            "detail": "ok",
            "block": {
                "height": 1,
                "block_hash": bhash,
                "prev_block_hash": phash,
                "chainwork": cw,
                "confirmations": 1,
                "chain_name": "regtest",
                "connected": true,
            }
        }],
        "checkpoints": [{
            "state": "CONFIRMATION_QUALIFIED",
            "on_chain_settled": true,
            "anchor_inclusion_verified": true,
            "settlement_txid": "bb".repeat(32),
            "settlement_block_hash": bhash,
            "observed_confirmations": 3,
            "required_confirmations": 3,
        }],
        "paper1_empty_model_epochs": [{
            "epoch_index": 1,
            "step_root": step_root,
            "epoch_commitment": expected_e,
            "anchor_commitment": expected_a,
        }],
    });
    let res = verify_dual_clock_bundle(&doc).expect("well-formed dual clock claims");
    assert_eq!(res["verified"], false);
    assert_eq!(res["bundle_consistency_verified"], true);
    assert_eq!(res["unverified_settlement_claims"], 1);
    assert_eq!(res["trusted_mainnet_inclusions"], 0);
    assert_eq!(res["paper1_epochs_checked"], 1);

    let mut malformed = doc.clone();
    malformed["checkpoints"][0]["settlement_txid"] = json!("not-a-txid");
    assert!(verify_dual_clock_bundle(&malformed).is_err());

    // Settled checkpoint without anchor inclusion verification MUST fail
    let mut spoof_ckpt = doc.clone();
    spoof_ckpt["checkpoints"][0]["anchor_inclusion_verified"] = json!(false);
    assert!(verify_dual_clock_bundle(&spoof_ckpt)
        .unwrap_err()
        .to_string()
        .contains("ERR_CKPT_INVARIANT"));
}

#[test]
fn t26_federated_learning_replay_byzantine_and_cli_smoke() {
    use ailee_verify::federated::verify_federated_round_bundle;

    let doc = json!({
        "task": {
            "task_id": "fl-1",
            "current_round": 0,
            "total_rounds": 1,
            "max_participants": 10,
            "remaining_epsilon_fp": 50_000,
            "qualification_only": true,
            "global_model_hash_before": "0x".to_string() + &"aa".repeat(32),
            "clip_norm": 100.0,
            "aggregation_strategy": "KRUM",
            "min_participants": 5,
            "num_byzantine": 1,
            "require_zk_proof": false
        },
        "deltas": [
            {"worker_id": "w1", "num_samples_trained": 10, "weights": [1.0, 1.0]},
            {"worker_id": "w2", "num_samples_trained": 10, "weights": [1.05, 0.95]},
            {"worker_id": "w3", "num_samples_trained": 10, "weights": [0.98, 1.02]},
            {"worker_id": "w4", "num_samples_trained": 10, "weights": [1.06, 0.94]},
            {"worker_id": "w_byz", "num_samples_trained": 10, "weights": [90.0, -90.0]}
        ]
    });
    let ok = verify_federated_round_bundle(&doc).expect("krum FL round verifies");
    assert_eq!(ok["verified"], true);
    assert_eq!(ok["model_hash_after"], "9dde914d79a1969f92c1b8182e5c3aa395337551a64ebf2df891cca2c72dbe32");
    assert_eq!(ok["rounds_complete"], true);
    let mut over_budget = doc.clone();
    over_budget["deltas"][0]["epsilon_spent_fp"] = json!(50_001);
    assert!(verify_federated_round_bundle(&over_budget).unwrap_err().to_string().contains("ERR_FL_BUDGET"));
    let mut exhausted = doc.clone();
    exhausted["task"]["remaining_epsilon_fp"] = json!(0);
    assert!(verify_federated_round_bundle(&exhausted).is_err());
    let mut unsupported = doc.clone();
    unsupported["task"]["aggregation_strategy"] = json!("BULYAN");
    assert!(verify_federated_round_bundle(&unsupported).is_err());
    assert_eq!(ok["excluded_byzantine_workers"][0], "w_byz");
    assert_eq!(ok["zk_proof_verified"], false);
    assert_eq!(ok["worker_identity_authorized"], false);
    let mut zk_required = doc.clone();
    zk_required["task"]["require_zk_proof"] = json!(true);
    assert!(verify_federated_round_bundle(&zk_required).unwrap_err().to_string().contains("ERR_FL_PROOF"));
    let mut wrong_type = doc.clone();
    wrong_type["task"]["require_zk_proof"] = json!("false");
    assert!(verify_federated_round_bundle(&wrong_type).is_err());
    let mut partial_signature = doc.clone();
    partial_signature["deltas"][0]["worker_ed25519_pub_hex"] = json!("00".repeat(32));
    assert!(verify_federated_round_bundle(&partial_signature).is_err());

    // NaN / Inf weight forgery fails closed
    let mut nan_doc = doc.clone();
    nan_doc["deltas"][0]["weights"] = json!(["NaN", 1.0]);
    assert!(verify_federated_round_bundle(&nan_doc)
        .unwrap_err()
        .to_string()
        .contains("ERR_FL_NONFINITE"));

    // Model hash mismatch fails closed
    let mut bad_hash = doc.clone();
    bad_hash["claimed_model_hash_after"] = json!("ff".repeat(32));
    assert!(verify_federated_round_bundle(&bad_hash)
        .unwrap_err()
        .to_string()
        .contains("ERR_FL_REPLAY_MISMATCH"));

    // End-to-end CLI smoke on verify-federated-round & verify-dual-clock
    let tmp = tempfile::tempdir().expect("fl cli tmp");
    let fl_p = tmp.path().join("fl.json");
    std::fs::write(&fl_p, serde_json::to_vec(&doc).unwrap()).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ailee-verify"))
        .args(["verify-federated-round", "--bundle", fl_p.to_str().unwrap()])
        .output()
        .expect("run verify-federated-round CLI");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
}
