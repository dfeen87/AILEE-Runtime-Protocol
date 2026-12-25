use std::collections::BTreeMap;
use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
use fips204::ml_dsa_65;
use fips204::pre_hash;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use serde_json::{json, Value};

use ailee_verify::cbor::{decode_cbor, encode_cbor, frame_decode_length, frame_encode, CborValue};
use ailee_verify::crypto::{
    assert_raw_keys_distinct, compute_field_commitment, compute_public_event_id, sha256_bytes,
    sha256_hex, vcp_signature_preimage, verify_ed25519, verify_mldsa65,
    verify_vcp_hybrid_bundle_json, VCP_ALG_ID, VCP_CTX,
};
use ailee_verify::graph::{
    analyze_manifests, validate_dependency_report_epistemics, verify_manifest_payload_binding,
    verify_public_bundle, FORBIDDEN_PUBLIC_VERTEX_KEYS,
};
use ailee_verify::transparency::{
    c2sp_key_id, evaluate_corc_round, merkle_root, parse_c2sp_checkpoint_note,
    verify_merkle_consistency, verify_merkle_inclusion, ORIGIN, WITNESS_IDS,
};
use ailee_verify::wire::{
    idempotency_key_hex, slot_key_hex, validate_allowlist, validate_idempotency_conflict_reject,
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
