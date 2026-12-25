use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde_json::{json, Value};

use crate::crypto::{
    assert_raw_keys_distinct, decode_hex_exact, sha256_hex, verify_ailee_cose_pair,
    verify_vcp_hybrid_bundle_json, ED25519_PUB_BYTES, MLDSA65_PUB_BYTES, VCP_CTX,
};
use crate::error::{need, Result, VerifyError};
use crate::graph::{
    analyze_manifests, validate_dependency_report_epistemics, verify_opening,
    verify_public_graph_data,
};
use crate::transparency::{
    evaluate_corc_round, evaluate_five_axes, parse_c2sp_checkpoint_note,
    verify_bare_continuity_chain, verify_c2sp_cosignature, verify_merkle_consistency,
};
use crate::wire::{
    idempotency_key_hex, slot_key_hex, validate_allowlist, validate_idempotency_conflict_reject,
    validate_terminal_transition, verify_wire_frame_message_with_metrics, PreAuthMetrics,
};

pub fn evaluate_vector(vec: &Value) -> Result<(bool, String)> {
    let kind = vec["vector_kind"]
        .as_str()
        .ok_or_else(|| VerifyError::new("ERR_UNKNOWN_KIND", "missing vector_kind"))?;

    let res: Result<(bool, String)> = (|| match kind {
        "wire_frame" => {
            let framed = decode_hex_exact(vec["frame_hex"].as_str().unwrap_or(""), None)?;
            let now = vec.get("now").and_then(|v| v.as_u64());
            let mut metrics = PreAuthMetrics::default();
            let check = verify_wire_frame_message_with_metrics(
                &framed,
                &vec["allowlist"],
                vec.get("expected_protocol_version").and_then(|v| v.as_str()),
                vec.get("peer_node_id").and_then(|v| v.as_str()),
                vec.get("peer_spki_sha256").and_then(|v| v.as_str()),
                vec.get("expected_receiver_id").and_then(|v| v.as_str()),
                vec.get("min_epoch").and_then(|v| v.as_u64()).unwrap_or(1),
                now,
                &mut metrics,
            );
            let exp_zero = vec
                .get("expected_pre_auth_zero_crypto")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if exp_zero {
                need(
                    metrics.crypto_verifications == 0,
                    "ERR_PRE_AUTH_CRYPTO_INVOKED",
                    "crypto verification ran on pre-auth reject",
                )?;
            }
            check
        }
        "allowlist_validate" => {
            validate_allowlist(&vec["allowlist"])?;
            Ok((true, "OK".into()))
        }
        "cose_pair_verify" => {
            let ed_pub = decode_hex_exact(vec["ed_pub_hex"].as_str().unwrap_or(""), Some(ED25519_PUB_BYTES))?;
            let pq_pub = decode_hex_exact(vec["pq_pub_hex"].as_str().unwrap_or(""), Some(MLDSA65_PUB_BYTES))?;
            let payload = decode_hex_exact(vec["payload_hex"].as_str().unwrap_or(""), None)?;
            let p_arr = vec["pair_hex"]
                .as_array()
                .ok_or_else(|| VerifyError::new("ERR_SIGNATURE_INVALID", "pair_hex != array"))?;
            need(p_arr.len() == 2, "ERR_SIGNATURE_INVALID", "stripped pair")?;
            let ed_c = decode_hex_exact(p_arr[0].as_str().unwrap_or(""), None)?;
            let pq_c = decode_hex_exact(p_arr[1].as_str().unwrap_or(""), None)?;
            let pq_ctx = decode_hex_exact(
                vec.get("pq_context_hex").and_then(|v| v.as_str()).unwrap_or(""),
                None,
            )?;
            verify_ailee_cose_pair(
                &ed_c,
                &pq_c,
                &ed_pub,
                &pq_pub,
                &payload,
                vec.get("role_name").and_then(|v| v.as_str()).unwrap_or("issuer"),
                vec["epoch"].as_u64().unwrap_or(1),
                vec["kind"].as_str().unwrap_or(""),
                Some(vec.get("content_type").and_then(|v| v.as_str()).unwrap_or("application/cbor")),
                true,
                &pq_ctx,
            )
            .map_err(|e| VerifyError::new("ERR_SIGNATURE_INVALID", e.to_string()))?;
            Ok((true, "OK".into()))
        }
        "vcp_bundle_verify" => {
            let ed_pub = decode_hex_exact(vec["ed_pub_hex"].as_str().unwrap_or(""), Some(ED25519_PUB_BYTES))?;
            let pq_pub = decode_hex_exact(vec["pq_pub_hex"].as_str().unwrap_or(""), Some(MLDSA65_PUB_BYTES))?;
            let payload = decode_hex_exact(vec["payload_hex"].as_str().unwrap_or(""), None)?;
            let pq_ctx = if let Some(h) = vec.get("pq_context_hex").and_then(|v| v.as_str()) {
                decode_hex_exact(h, None)?
            } else {
                VCP_CTX.to_vec()
            };
            verify_vcp_hybrid_bundle_json(
                &vec["bundle"],
                &payload,
                &ed_pub,
                &pq_pub,
                vec["epoch"].as_u64().unwrap_or(1),
                Some("vcp-executor"),
                vec.get("now").and_then(|v| v.as_u64()),
                &pq_ctx,
            )
            .map_err(|e| VerifyError::new("ERR_SIGNATURE_INVALID", e.to_string()))?;
            Ok((true, "OK".into()))
        }
        "raw_keys_distinct" => {
            let roles = vec["roles"]
                .as_array()
                .ok_or_else(|| VerifyError::new("ERR_ALLOWLIST_SCHEMA", "roles != array"))?;
            assert_raw_keys_distinct(roles)?;
            Ok((true, "OK".into()))
        }
        "idempotency_keys" => {
            let iss = vec["issuer_node_id"].as_str().unwrap_or("");
            let exe = vec["executor_node_id"].as_str().unwrap_or("");
            let ep = vec["epoch"].as_i64().unwrap_or(1) as i128;
            let nonce = vec["nonce"].as_str().unwrap_or("");
            let dig = vec["canonical_request_digest"].as_str().unwrap_or("");
            let sk = slot_key_hex(iss, exe, ep, nonce)?;
            let ik = idempotency_key_hex(iss, exe, dig, ep, nonce)?;
            need(
                sk == vec["expected_slot_key"].as_str().unwrap_or("")
                    && ik == vec["expected_idempotency_key"].as_str().unwrap_or(""),
                "ERR_IDEMPOTENCY_TUPLE_MISMATCH",
                "slot/idempotency mismatch",
            )?;
            Ok((true, "OK".into()))
        }
        "verbatim_receipt_match" => {
            let h1 = sha256_hex(&decode_hex_exact(vec["first_receipt_hex"].as_str().unwrap_or(""), None)?);
            let h2 = sha256_hex(&decode_hex_exact(vec["retry_receipt_hex"].as_str().unwrap_or(""), None)?);
            let exp = vec["expected_sha256"].as_str().unwrap_or("");
            need(h1 == h2 && h2 == exp, "ERR_TERMINAL_RECEIPT_MUTATED", "receipt bytes differ")?;
            Ok((true, "OK".into()))
        }
        "idempotency_conflict_reject" => {
            validate_idempotency_conflict_reject(&vec["reject_payload"])?;
            Ok((true, "OK".into()))
        }
        "terminal_transition" => {
            validate_terminal_transition(
                vec["current_state"].as_str().unwrap_or(""),
                vec["proposed_state"].as_str().unwrap_or(""),
                vec.get("current_receipt_sha256").and_then(|v| v.as_str()),
                vec.get("proposed_receipt_sha256").and_then(|v| v.as_str()),
            )?;
            Ok((true, "OK".into()))
        }
        "five_axis_eval" => {
            let axes = vec["axes"]
                .as_array()
                .ok_or_else(|| VerifyError::new("REJECT", "axes != array"))?;
            need(axes.len() == 5, "REJECT", "5-axis gate requires 5 booleans")?;
            need(
                axes.iter().all(|a| a.is_boolean()),
                "REJECT",
                "5-axis gate requires strict booleans",
            )?;
            let eval = evaluate_five_axes(
                axes[0].as_bool() == Some(true),
                axes[1].as_bool() == Some(true),
                axes[2].as_bool() == Some(true),
                axes[3].as_bool() == Some(true),
                axes[4].as_bool() == Some(true),
            );
            let admitted = eval["admitted"].as_bool() == Some(true);
            need(admitted, "REJECT", "5-axis gate rejected")?;
            Ok((true, eval["verdict"].as_str().unwrap_or("ADMIT_QUALIFIED").into()))
        }
        "chain_walk_completeness" => {
            let ts_arr = vec["ts_entries_hex"].as_array().unwrap();
            let mut ts_entries = Vec::with_capacity(ts_arr.len());
            for x in ts_arr {
                ts_entries.push(decode_hex_exact(x.as_str().unwrap_or(""), None)?);
            }
            verify_bare_continuity_chain(
                vec["bare_records"].as_array().unwrap(),
                &vec["retained_head"],
                &decode_hex_exact(vec["issuer_ed_hex"].as_str().unwrap_or(""), Some(ED25519_PUB_BYTES))?,
                &decode_hex_exact(vec["issuer_pq_hex"].as_str().unwrap_or(""), Some(MLDSA65_PUB_BYTES))?,
                vec.get("kind").and_then(|v| v.as_str()).unwrap_or("ailee-42c-bare-continuity-v1"),
                vec.get("content_type").and_then(|v| v.as_str()).unwrap_or("application/json"),
                &ts_entries,
            )?;
            if let Some(cc) = vec.get("consistency_check").filter(|v| !v.is_null()) {
                let old_sz = cc["old_size"].as_u64().unwrap_or(0) as usize;
                let new_sz = cc["new_size"].as_u64().unwrap_or(0) as usize;
                let old_r: [u8; 32] = decode_hex_exact(cc["old_root_hex"].as_str().unwrap_or(""), Some(32))?.try_into().unwrap();
                let new_r: [u8; 32] = decode_hex_exact(cc["new_root_hex"].as_str().unwrap_or(""), Some(32))?.try_into().unwrap();
                let mut p_nodes = Vec::new();
                for s in cc["proof_b64"].as_array().unwrap() {
                    p_nodes.push(
                        B64.decode(s.as_str().unwrap_or("").as_bytes())
                            .map_err(|_| VerifyError::new("ERR_CONS_BOUNDS", "bad b64"))?,
                    );
                }
                verify_merkle_consistency(old_sz, new_sz, &old_r, &new_r, &p_nodes)?;
            }
            Ok((true, "OK".into()))
        }
        "c2sp_note" => {
            parse_c2sp_checkpoint_note(
                &decode_hex_exact(vec["note_hex"].as_str().unwrap_or(""), None)?,
                &decode_hex_exact(vec["log_ed_hex"].as_str().unwrap_or(""), Some(ED25519_PUB_BYTES))?,
            )?;
            Ok((true, "OK".into()))
        }
        "c2sp_cosig" => {
            verify_c2sp_cosignature(
                vec["cosignature"].as_str().unwrap_or(""),
                &decode_hex_exact(vec["checkpoint_body_hex"].as_str().unwrap_or(""), None)?,
                &decode_hex_exact(vec["witness_ed_hex"].as_str().unwrap_or(""), Some(ED25519_PUB_BYTES))?,
                vec["witness_id"].as_str().unwrap_or(""),
            )?;
            Ok((true, "OK".into()))
        }
        "corc_round" => {
            let mut wpubs = BTreeMap::new();
            for (wid, p) in vec["witness_pubs"].as_object().unwrap() {
                let ed = decode_hex_exact(p["ed_raw_hex"].as_str().unwrap_or(""), Some(ED25519_PUB_BYTES))?;
                let pq = decode_hex_exact(p["pq_raw_hex"].as_str().unwrap_or(""), Some(MLDSA65_PUB_BYTES))?;
                wpubs.insert(wid.clone(), (ed, pq));
            }
            let late = vec.get("late_votes").and_then(|v| v.as_array()).map(|v| v.as_slice());
            let (qual, verdict) = evaluate_corc_round(
                &vec["config"],
                &vec["req"],
                vec["timely_votes"].as_array().unwrap(),
                &wpubs,
                late,
            )?;
            Ok((qual, verdict))
        }
        "c2sp_equivocation_fork" => {
            let log_ed = decode_hex_exact(vec["log_ed_hex"].as_str().unwrap_or(""), Some(ED25519_PUB_BYTES))?;
            let n1 = parse_c2sp_checkpoint_note(&decode_hex_exact(vec["note_a_hex"].as_str().unwrap_or(""), None)?, &log_ed)?;
            let n2 = parse_c2sp_checkpoint_note(&decode_hex_exact(vec["note_b_hex"].as_str().unwrap_or(""), None)?, &log_ed)?;
            need(
                !(n1.size == n2.size && n1.root != n2.root),
                "ERR_C2SP_EQUIVOCATION",
                "same-size conflicting roots",
            )?;
            Ok((true, "OK".into()))
        }
        "opening_verify" => {
            verify_opening(
                &vec["public_bundle"],
                &vec["public_context"],
                &vec["opening"],
                vec.get("private_keys_ctx").filter(|v| !v.is_null()),
            )?;
            Ok((true, "OK".into()))
        }
        "public_graph_verify" => {
            let canaries: Option<Vec<String>> = vec
                .get("forbidden_canaries")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect());
            verify_public_graph_data(&vec["public_bundle"], &vec["public_context"], canaries.as_deref())?;
            Ok((true, "OK".into()))
        }
        "dependency_analyze" => {
            let exp_roles: BTreeMap<String, Value> = vec["expected_roles"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let obs_r = vec.get("observed_rounds").and_then(|v| v.as_array()).map(|v| v.as_slice());
            let prefixes: Option<BTreeMap<String, String>> = vec
                .get("observed_endpoint_prefixes")
                .and_then(|v| v.as_object())
                .map(|o| {
                    o.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                });
            let rep = analyze_manifests(
                &exp_roles,
                vec["manifests"].as_array().unwrap(),
                vec["epoch"].as_u64().unwrap_or(1),
                obs_r,
                prefixes.as_ref(),
            )?;
            validate_dependency_report_epistemics(&rep)?;
            if let Some(exp_codes) = vec.get("expected_warning_codes").and_then(|v| v.as_array()) {
                let actual: BTreeSet<&str> = rep["warning_codes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|x| x.as_str())
                    .collect();
                for c in exp_codes {
                    let cs = c.as_str().unwrap_or("");
                    need(actual.contains(cs), "ERR_OVERLAP_STATUS", format!("missing warning {cs}"))?;
                }
            }
            if let Some(exp_st) = vec.get("expected_overlap_status").and_then(|v| v.as_str()) {
                need(
                    rep["overlap_status"].as_str() == Some(exp_st),
                    "ERR_OVERLAP_STATUS",
                    "overlap_status mismatch",
                )?;
            }
            Ok((
                rep["independence_proven"] == Value::Bool(false),
                rep["overlap_status"].as_str().unwrap_or("").to_string(),
            ))
        }
        "dependency_report_guard" => {
            validate_dependency_report_epistemics(&vec["report"])?;
            Ok((true, "OK".into()))
        }
        other => Err(VerifyError::new("ERR_UNKNOWN_KIND", other)),
    })();

    match res {
        Ok(pair) => Ok(pair),
        Err(err) => Ok((false, err.to_string())),
    }
}

pub fn run_conformance_suite(conformance_dir: &Path) -> Result<Value> {
    let cdir = conformance_dir
        .canonicalize()
        .map_err(|e| VerifyError::new("ERR_MANIFEST_SCHEMA", e.to_string()))?;
    let mbytes = std::fs::read(cdir.join("FIXTURES_MANIFEST.json"))
        .map_err(|e| VerifyError::new("ERR_MANIFEST_SCHEMA", e.to_string()))?;
    let manifest: Value = serde_json::from_slice(&mbytes)
        .map_err(|e| VerifyError::new("ERR_MANIFEST_SCHEMA", e.to_string()))?;
    need(
        manifest.get("schema").and_then(|v| v.as_str()) == Some("ailee-conformance-manifest-v1"),
        "ERR_MANIFEST_SCHEMA",
        "invalid manifest schema",
    )?;
    let fixtures = manifest["fixtures"]
        .as_array()
        .ok_or_else(|| VerifyError::new("ERR_MANIFEST_SCHEMA", "missing fixtures"))?;
    need(fixtures.len() >= 42, "ERR_INSUFFICIENT_FIXTURES", "fewer than 42 fixtures")?;

    let mut disk_paths: BTreeSet<String> = BTreeSet::new();
    for ent in std::fs::read_dir(cdir.join("vectors"))
        .map_err(|e| VerifyError::new("ERR_MANIFEST_SCHEMA", e.to_string()))?
        .filter_map(|r| r.ok())
    {
        let p = ent.path();
        if p.extension().and_then(|s| s.to_str()) == Some("json") {
            if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                disk_paths.insert(format!("vectors/{name}"));
            }
        }
    }
    let indexed: BTreeSet<String> = fixtures
        .iter()
        .filter_map(|f| f["path"].as_str().map(|s| s.to_string()))
        .collect();
    need(disk_paths == indexed, "ERR_UNINDEXED_VECTOR_DRIFT", "disk vectors != manifest")?;

    let mut results = Vec::with_capacity(fixtures.len());
    let mut passed = 0usize;
    let mut layers: BTreeSet<String> = BTreeSet::new();

    for entry in fixtures {
        let rel = entry["path"].as_str().unwrap_or("");
        let id = entry["id"].as_str().unwrap_or("");
        let layer = entry["layer"].as_str().unwrap_or("");
        let exp_accept = entry["expected_accept"].as_bool().unwrap_or(false);
        let raw = std::fs::read(cdir.join(rel))
            .map_err(|e| VerifyError::new("ERR_FIXTURE_SHA256", e.to_string()))?;
        need(
            sha256_hex(&raw) == entry["sha256"].as_str().unwrap_or(""),
            "ERR_FIXTURE_SHA256",
            format!("sha256 mismatch on {id}"),
        )?;
        let vec: Value = serde_json::from_slice(&raw)
            .map_err(|e| VerifyError::new("ERR_SCHEMA", e.to_string()))?;
        let (actual_accept, detail) = evaluate_vector(&vec)?;
        need(
            actual_accept == exp_accept,
            "ERR_VERDICT_MISMATCH",
            format!("{id}: expected={exp_accept}, got={actual_accept} ({detail})"),
        )?;
        if !actual_accept {
            if let Some(sub) = entry.get("expected_error_substring").and_then(|v| v.as_str()) {
                need(
                    detail.contains(sub),
                    "ERR_CODE_MISMATCH",
                    format!("{id}: expected '{sub}' in '{detail}'"),
                )?;
            }
        }
        passed += 1;
        layers.insert(layer.to_string());
        results.push(json!({
            "id": id,
            "layer": layer,
            "expected_accept": exp_accept,
            "actual_accept": actual_accept,
            "matched": true,
            "detail": detail,
        }));
    }

    Ok(json!({
        "schema": "ailee-conformance-report-v1",
        "fixture_count": fixtures.len(),
        "passed": passed,
        "failed": fixtures.len() - passed,
        "all_passed": passed == fixtures.len(),
        "layers": layers.into_iter().collect::<Vec<_>>(),
        "results": results,
    }))
}
