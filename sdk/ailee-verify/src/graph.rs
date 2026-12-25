use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde_json::{json, Value};

use crate::cbor::{
    decode_cbor, decode_cbor_with_bounds, encode_cbor, CborValue, MAX_FRAME_BYTES, MAX_MAP_ENTRIES,
};
use crate::crypto::{
    compute_field_commitment, compute_public_event_id, cose_pair_digest_hex, decode_hex_exact,
    raw_json, sha256_bytes, sha256_hex, verify_ailee_cose_pair, verify_vcp_hybrid_bundle_json, ED25519_PUB_BYTES,
    MLDSA65_PUB_BYTES,
};
use crate::error::{need, Result, VerifyError};
use crate::transparency::{
    evaluate_corc_round, merkle_root, parse_c2sp_checkpoint_note, verify_c2sp_cosignature,
    verify_merkle_consistency, verify_rfc9942_sidecar, WITNESS_IDS,
};

use crate::wire::{evaluate_four_axes, validate_canonical_request_bytes, PROTOCOL_VERSION_42D};

pub const PUBLIC_GRAPH_SCOPE: &str = "ailee-42e-public-graph-v1";
pub const EP_NOTICE: &str =
    "Signed dependency manifests are self-declared and observable operational signals are inherently incomplete; absence of warnings NEVER proves physical, administrative, or failure-mode independence.";

pub const FORBIDDEN_PUBLIC_VERTEX_KEYS: [&str; 19] = [
    "slot_key",
    "idempotency_key",
    "nonce",
    "wasm_module_sha256",
    "input_digest",
    "output_digest",
    "input_hex",
    "output_hex",
    "advisory_utc_s",
    "advisory_utc_ns",
    "exec_elapsed_mono_ms",
    "elapsed_ms",
    "stdout",
    "stderr",
    "hostname",
    "host_a_ip",
    "host_b_ip",
    "file_path",
    "gas_used",
];

pub fn validate_dependency_report_epistemics(report: &Value) -> Result<()> {
    let obj = report
        .as_object()
        .ok_or_else(|| VerifyError::new("ERR_EPISTEMIC_VIOLATION", "report must be object"))?;
    need(
        obj.get("independence_proven") == Some(&Value::Bool(false)),
        "ERR_EPISTEMIC_VIOLATION",
        "independence_proven MUST ALWAYS be false",
    )?;
    let status = obj.get("overlap_status").and_then(|v| v.as_str()).unwrap_or("");
    need(
        status == "OVERLAP_WARNINGS_PRESENT" || status == "NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED",
        "ERR_DEPENDENCY_REPORT_STATUS",
        "invalid overlap_status",
    )
}

/// Decode `payload_cbor_hex` from a dependency manifest and enforce binding
/// with `payload_obj` when present (`ERR_MANIFEST_BINDING`).
pub fn verify_manifest_payload_binding(manifest: &Value) -> Result<Value> {
    let cbor_hex = manifest
        .get("payload_cbor_hex")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_MANIFEST_BINDING", "manifest missing payload_cbor_hex"))?;
    let cbor_b = decode_hex_exact(cbor_hex, None)
        .map_err(|e| VerifyError::new("ERR_MANIFEST_BINDING", format!("invalid payload_cbor_hex: {e}")))?;
    let cbor_val = decode_cbor(&cbor_b, false)
        .map_err(|e| VerifyError::new("ERR_MANIFEST_BINDING", format!("invalid manifest CBOR: {e}")))?;
    let cbor_obj = cbor_val
        .to_json()
        .map_err(|e| VerifyError::new("ERR_MANIFEST_BINDING", format!("manifest CBOR not JSON-representable: {e}")))?;
    need(
        cbor_obj.is_object(),
        "ERR_MANIFEST_BINDING",
        "decoded manifest CBOR must be object",
    )?;
    if let Some(pobj) = manifest.get("payload_obj") {
        need(
            raw_json(pobj)? == raw_json(&cbor_obj)?,
            "ERR_MANIFEST_BINDING",
            "payload_obj != decoded payload_cbor_hex",
        )?;
    }
    Ok(cbor_obj)
}

pub fn analyze_manifests(
    expected_roles: &BTreeMap<String, Value>,
    manifests: &[Value],
    expected_epoch: u64,
    observed_rounds: Option<&[Value]>,
    observed_endpoint_prefixes: Option<&BTreeMap<String, String>>,
) -> Result<Value> {
    let mut warnings: Vec<Value> = Vec::new();
    let mut verified: BTreeMap<String, Value> = BTreeMap::new();
    let mut seen_roles: BTreeSet<String> = BTreeSet::new();

    for m in manifests {
        let rid = m.get("role_id").and_then(|v| v.as_str()).unwrap_or("");
        if !expected_roles.contains_key(rid) || seen_roles.contains(rid) {
            warnings.push(json!({"code": "MISSING_OR_INVALID_MANIFEST", "role_id": rid}));
            continue;
        }
        seen_roles.insert(rid.to_string());
        let role_entry = &expected_roles[rid];
        let sig_fmt = m.get("sig_format").and_then(|v| v.as_str()).unwrap_or("ailee_cose");
        let exp_fmt = role_entry
            .get("sig_format")
            .and_then(|v| v.as_str())
            .unwrap_or("ailee_cose");

        let mut verified_obj: Option<Value> = None;
        if let (Ok(ed_raw), Ok(pq_raw), Ok(cbor_b)) = (
            decode_hex_exact(role_entry.get("ed_raw_hex").and_then(|v| v.as_str()).unwrap_or(""), Some(ED25519_PUB_BYTES)),
            decode_hex_exact(role_entry.get("pq_raw_hex").and_then(|v| v.as_str()).unwrap_or(""), Some(MLDSA65_PUB_BYTES)),
            decode_hex_exact(m.get("payload_cbor_hex").and_then(|v| v.as_str()).unwrap_or(""), None),
        ) {
            if let Ok(cbor_val) = decode_cbor(&cbor_b, false) {
                let sig_ok = if sig_fmt == "vcp_hybrid_bundle" && exp_fmt == "vcp_hybrid_bundle" {
                    let skid = role_entry.get("signer_key_id").and_then(|v| v.as_str());
                    m.get("vcp_bundle")
                        .map(|vb| {
                            verify_vcp_hybrid_bundle_json(
                                vb,
                                &cbor_b,
                                &ed_raw,
                                &pq_raw,
                                expected_epoch,
                                skid,
                                None,
                                crate::crypto::VCP_CTX,
                            )
                            .is_ok()
                        })
                        .unwrap_or(false)
                } else if sig_fmt == "ailee_cose" && exp_fmt == "ailee_cose" {
                    if let Some(pair) = m.get("pair_hex").and_then(|v| v.as_array()) {
                        if pair.len() == 2 {
                            match (
                                decode_hex_exact(pair[0].as_str().unwrap_or(""), None),
                                decode_hex_exact(pair[1].as_str().unwrap_or(""), None),
                            ) {
                                (Ok(ed_c), Ok(pq_c)) => verify_ailee_cose_pair(
                                    &ed_c,
                                    &pq_c,
                                    &ed_raw,
                                    &pq_raw,
                                    &cbor_b,
                                    "issuer",
                                    expected_epoch,
                                    "ailee-42e-manifest-v1",
                                    Some("application/cbor"),
                                    true,
                                    b"",
                                )
                                .is_ok(),
                                _ => false,
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                };

                if let Ok(obj) = cbor_val.to_json() {
                    if let Some(pobj) = m.get("payload_obj") {
                        need(
                            raw_json(pobj)? == raw_json(&obj)?,
                            "ERR_MANIFEST_BINDING",
                            "payload_obj != decoded payload_cbor_hex",
                        )?;
                    }
                    if sig_ok
                        && obj.get("role_id").and_then(|v| v.as_str()) == Some(rid)
                            && obj.get("epoch").and_then(|v| v.as_u64()) == Some(expected_epoch)
                            && obj.get("ed25519_pub_hex").and_then(|v| v.as_str())
                                == role_entry.get("ed_raw_hex").and_then(|v| v.as_str())
                            && obj.get("mldsa65_pub_hex").and_then(|v| v.as_str())
                                == role_entry.get("pq_raw_hex").and_then(|v| v.as_str())
                        {
                            verified_obj = Some(obj);
                    }
                }
            }
        }

        if let Some(obj) = verified_obj {
            verified.insert(rid.to_string(), obj);
        } else {
            warnings.push(json!({"code": "MISSING_OR_INVALID_MANIFEST", "role_id": rid}));
        }
    }

    for rid in expected_roles.keys() {
        if !seen_roles.contains(rid) {
            warnings.push(json!({"code": "MISSING_OR_INVALID_MANIFEST", "role_id": rid}));
        }
    }

    let attr_map = [
        ("declared_operator_id", "SHARED_DECLARED_OPERATOR"),
        ("declared_provider", "SHARED_DECLARED_PROVIDER"),
        ("declared_asn", "SHARED_DECLARED_ASN"),
        ("declared_region", "SHARED_DECLARED_REGION"),
        ("declared_pki_ca", "SHARED_DECLARED_PKI_CA"),
        ("declared_trust_root", "SHARED_DECLARED_TRUST_ROOT"),
    ];
    for (field_name, wcode) in attr_map {
        let mut buckets: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (rid, obj) in &verified {
            let val_s = match obj.get(field_name) {
                Some(Value::String(s)) => s.clone(),
                Some(other) => other.to_string(),
                None => String::new(),
            };
            buckets.entry(val_s).or_default().push(rid.clone());
        }
        for (_val, rids) in buckets {
            if rids.len() > 1 {
                warnings.push(json!({"code": wcode, "attribute": field_name, "roles": rids}));
            }
        }
    }

    let wit_rids: Vec<String> = verified
        .iter()
        .filter(|(rid, obj)| {
            rid.starts_with('w') || obj.get("role_kind").and_then(|v| v.as_str()) == Some("witness")
        })
        .map(|(rid, _)| rid.clone())
        .collect();
    for field_name in [
        "declared_provider",
        "declared_asn",
        "declared_operator_id",
        "declared_trust_root",
    ] {
        let mut buckets: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for wid in &wit_rids {
            let val_s = verified[wid]
                .get(field_name)
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .unwrap_or_default();
            buckets.entry(val_s).or_default().push(wid.clone());
        }
        for (_v, grp) in buckets {
            if grp.len() >= 2 {
                warnings.push(json!({
                    "code": "CORC_POTENTIAL_COLLECTIVE_CASCADE_WARNING",
                    "attribute": field_name,
                    "witnesses": grp,
                }));
            }
        }
    }

    if let Some(rounds) = observed_rounds {
        let mut timeout_pairs: BTreeMap<(String, String), usize> = BTreeMap::new();
        for rnd in rounds {
            let mut late_or_err: BTreeSet<String> = BTreeSet::new();
            if let Some(arr) = rnd
                .get("late_archive")
                .and_then(|l| l.get("arrivals_telemetry"))
                .and_then(|a| a.as_array())
            {
                for a in arr {
                    let timely = a.get("timely").and_then(|v| v.as_bool()).unwrap_or(false);
                    let status = a.get("status").and_then(|v| v.as_u64()).unwrap_or(200);
                    if !timely || status != 200 {
                        if let Some(wid) = a.get("witness_id").and_then(|v| v.as_str()) {
                            late_or_err.insert(wid.to_string());
                        }
                    }
                }
            }
            let list: Vec<String> = late_or_err.into_iter().collect();
            for i in 0..list.len() {
                for j in (i + 1)..list.len() {
                    *timeout_pairs.entry((list[i].clone(), list[j].clone())).or_insert(0) += 1;
                }
            }
        }
        for (pair, cnt) in timeout_pairs {
            if cnt >= 2 {
                warnings.push(json!({
                    "code": "OBSERVED_CORRELATED_TIMEOUT_OVERLAP",
                    "witnesses": [pair.0, pair.1],
                    "correlated_timeout_rounds": cnt,
                }));
            }
        }
    }

    if let Some(prefixes) = observed_endpoint_prefixes {
        let mut pfx_buckets: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (rid, pfx) in prefixes {
            pfx_buckets.entry(pfx.clone()).or_default().push(rid.clone());
        }
        for (_pfx, rids) in pfx_buckets {
            if rids.len() > 1 {
                warnings.push(json!({
                    "code": "OBSERVED_SHARED_ENDPOINT_PREFIX",
                    "roles": rids,
                }));
            }
        }
    }

    let warning_codes: Vec<String> = warnings
        .iter()
        .filter_map(|w| w.get("code").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect::<BTreeSet<String>>()
        .into_iter()
        .collect();
    let overlap_status = if warnings.is_empty() {
        "NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED"
    } else {
        "OVERLAP_WARNINGS_PRESENT"
    };

    Ok(json!({
        "schema": "ailee-42e-dependency-report-v1",
        "verified_manifest_count": verified.len(),
        "total_expected_roles": expected_roles.len(),
        "warnings": warnings,
        "warning_codes": warning_codes,
        "overlap_status": overlap_status,
        "independence_proven": false,
        "epistemic_notice": EP_NOTICE,
    }))
}

pub fn verify_public_graph_data(
    public_bundle: &Value,
    public_ctx: &Value,
    forbidden_canaries: Option<&[String]>,
) -> Result<Value> {
    need(
        public_bundle.get("schema").and_then(|v| v.as_str()) == Some("ailee-42e-public-graph-v1"),
        "ERR_SCHEMA",
        "invalid public graph schema",
    )?;
    need(
        public_ctx.get("schema").and_then(|v| v.as_str()) == Some("ailee-42e-public-context-v1"),
        "ERR_SCHEMA",
        "invalid public context schema",
    )?;

    let pub_role = &public_ctx["graph_publisher"];
    let pub_ed = decode_hex_exact(pub_role["ed_raw_hex"].as_str().unwrap_or(""), Some(ED25519_PUB_BYTES))?;
    let pub_pq = decode_hex_exact(pub_role["pq_raw_hex"].as_str().unwrap_or(""), Some(MLDSA65_PUB_BYTES))?;
    let tb = &public_ctx["public_trust_bundle"];
    let ts_ed = decode_hex_exact(tb["ts_role"]["ed_raw_hex"].as_str().unwrap_or(""), Some(ED25519_PUB_BYTES))?;
    let ts_pq = decode_hex_exact(tb["ts_role"]["pq_raw_hex"].as_str().unwrap_or(""), Some(MLDSA65_PUB_BYTES))?;
    let log_ed = decode_hex_exact(tb["log_key"]["ed_raw_hex"].as_str().unwrap_or(""), Some(ED25519_PUB_BYTES))?;

    let mut witness_pubs: BTreeMap<String, (Vec<u8>, Vec<u8>)> = BTreeMap::new();
    let mut ed_set: BTreeSet<Vec<u8>> = BTreeSet::from([pub_ed.clone(), ts_ed.clone(), log_ed.clone()]);
    let mut pq_set: BTreeSet<Vec<u8>> = BTreeSet::from([pub_pq.clone(), ts_pq.clone()]);
    need(ed_set.len() == 3 && pq_set.len() == 2, "ERR_RAW_KEY_ROLE_COLLISION", "duplicate core keys")?;

    for wid in WITNESS_IDS {
        let wed = decode_hex_exact(tb["witnesses"][wid]["ed_raw_hex"].as_str().unwrap_or(""), Some(ED25519_PUB_BYTES))?;
        let wpq = decode_hex_exact(tb["witnesses"][wid]["pq_raw_hex"].as_str().unwrap_or(""), Some(MLDSA65_PUB_BYTES))?;
        need(
            ed_set.insert(wed.clone()) && pq_set.insert(wpq.clone()),
            "ERR_RAW_KEY_ROLE_COLLISION",
            "witness key reuse",
        )?;
        witness_pubs.insert(wid.to_string(), (wed, wpq));
    }

    if let Some(rv) = public_bundle.get("reported_public_verdict") {
        need(
            rv.get("private_workload_verified") == Some(&Value::Bool(false)),
            "ERR_EPISTEMIC_VIOLATION",
            "private_workload_verified must be false",
        )?;
        need(
            rv.get("independence_proven") == Some(&Value::Bool(false)),
            "ERR_EPISTEMIC_VIOLATION",
            "independence_proven must be false",
        )?;
    }

    if let Some(canaries) = forbidden_canaries {
        let mut ser = raw_json(public_bundle)?;
        ser.extend_from_slice(&raw_json(public_ctx)?);
        let lower = String::from_utf8_lossy(&ser).to_ascii_lowercase();
        for tok in canaries {
            need(
                !lower.contains(&tok.to_ascii_lowercase()),
                "ERR_PUBLIC_LEAKAGE_DETECTED",
                "canary token leaked",
            )?;
        }
    }

    let coarse_ws = public_bundle["coarse_window_seconds"]
        .as_u64()
        .ok_or_else(|| VerifyError::new("ERR_WINDOW_SECONDS", "missing coarse_window_seconds"))?;

    let vertices = public_bundle["vertices"]
        .as_array()
        .ok_or_else(|| VerifyError::new("ERR_VERTEX_SCHEMA", "vertices must be array"))?;
    let mut vertex_by_id: BTreeMap<String, Value> = BTreeMap::new();

    for v in vertices {
        let cbor_b = decode_hex_exact(v["payload_cbor_hex"].as_str().unwrap_or(""), None)?;
        let obj = decode_cbor(&cbor_b, false)?.to_json()?;
        let obj_map = obj
            .as_object()
            .ok_or_else(|| VerifyError::new("ERR_VERTEX_SCHEMA", "vertex payload must be map"))?;
        for fk in FORBIDDEN_PUBLIC_VERTEX_KEYS {
            need(!obj_map.contains_key(fk), "ERR_PUBLIC_LEAKAGE_DETECTED", format!("forbidden key {fk}"))?;
        }
        need(raw_json(&v["payload_obj"])? == raw_json(&obj)?, "ERR_VERTEX_MISMATCH", "payload_obj != CBOR")?;
        need(obj.get("schema").and_then(|s| s.as_str()) == Some("ailee-42e-public-vertex-v1"), "ERR_VERTEX_SCHEMA", "bad vertex schema")?;
        need(obj.get("coarse_window_seconds").and_then(|s| s.as_u64()) == Some(coarse_ws), "ERR_WINDOW_SECONDS", "coarse_window_seconds mismatch")?;
        let ep = obj["epoch"].as_u64().ok_or_else(|| VerifyError::new("ERR_VERTEX_SCHEMA", "missing epoch"))?;
        let bare_ed = decode_hex_exact(v["bare_ed_hex"].as_str().unwrap_or(""), None)?;
        let bare_pq = decode_hex_exact(v["bare_pq_hex"].as_str().unwrap_or(""), None)?;
        verify_ailee_cose_pair(
            &bare_ed,
            &bare_pq,
            &pub_ed,
            &pub_pq,
            &cbor_b,
            "issuer",
            ep,
            "ailee-42e-public-vertex-v1",
            Some("application/cbor"),
            true,
            b"",
        )?;
        let cm = obj["commitments"]
            .as_object()
            .ok_or_else(|| VerifyError::new("ERR_COMMITMENT_SHAPE", "missing commitments"))?;
        let cm_keys: BTreeSet<&str> = cm.keys().map(|k| k.as_str()).collect();
        need(
            cm_keys
                == BTreeSet::from([
                    "commit_grant_ref",
                    "commit_io_pair",
                    "commit_private_continuity_ref",
                    "commit_workload_spec",
                ]),
            "ERR_COMMITMENT_SHAPE",
            "invalid commitment keys",
        )?;
        for hval in cm.values() {
            decode_hex_exact(hval.as_str().unwrap_or(""), Some(32))?;
        }
        let pvid = obj["public_event_id"].as_str().unwrap_or("").to_string();
        need(
            v["public_event_id"].as_str() == Some(pvid.as_str()) && !vertex_by_id.contains_key(&pvid),
            "ERR_VERTEX_ID_DUP",
            "vertex ID mismatch or duplicate",
        )?;
        vertex_by_id.insert(pvid, obj);
    }

    let batches = public_bundle["window_batches"]
        .as_array()
        .ok_or_else(|| VerifyError::new("ERR_BATCH_SCHEMA", "window_batches must be array"))?;
    let mut prev_batch_dig = "0".repeat(64);
    let mut seen_vertices_in_batches: Vec<String> = Vec::new();

    for b in batches {
        let bcbor = decode_hex_exact(b["payload_cbor_hex"].as_str().unwrap_or(""), None)?;
        let bobj = decode_cbor(&bcbor, false)?.to_json()?;
        let b_map = bobj
            .as_object()
            .ok_or_else(|| VerifyError::new("ERR_BATCH_SCHEMA", "batch must be map"))?;
        for fk in FORBIDDEN_PUBLIC_VERTEX_KEYS {
            need(!b_map.contains_key(fk), "ERR_PUBLIC_LEAKAGE_DETECTED", format!("forbidden key in batch: {fk}"))?;
        }
        need(bobj.get("schema").and_then(|s| s.as_str()) == Some("ailee-42e-window-batch-v1"), "ERR_BATCH_SCHEMA", "bad batch schema")?;
        need(raw_json(&b["payload_obj"])? == raw_json(&bobj)?, "ERR_BATCH_MISMATCH", "batch payload_obj != CBOR")?;
        let ep = bobj["epoch"]
            .as_u64()
            .filter(|&e| e >= 1)
            .ok_or_else(|| VerifyError::new("ERR_EPOCH_SHAPE", "batch missing valid epoch"))?;
        verify_ailee_cose_pair(
            &decode_hex_exact(b["bare_ed_hex"].as_str().unwrap_or(""), None)?,
            &decode_hex_exact(b["bare_pq_hex"].as_str().unwrap_or(""), None)?,
            &pub_ed,
            &pub_pq,
            &bcbor,
            "issuer",
            ep,
            "ailee-42e-window-batch-v1",
            Some("application/cbor"),
            true,
            b"",
        )?;
        need(
            bobj["prev_window_batch_digest"].as_str() == Some(prev_batch_dig.as_str()),
            "ERR_BATCH_CHAIN_BROKEN",
            "prev_window_batch_digest mismatch",
        )?;
        let bdig = sha256_hex(&bcbor);
        need(b["batch_digest"].as_str() == Some(bdig.as_str()), "ERR_BATCH_DIGEST_MISMATCH", "batch_digest mismatch")?;

        let vids_arr = bobj["vertex_ids"]
            .as_array()
            .ok_or_else(|| VerifyError::new("ERR_BATCH_SCHEMA", "missing vertex_ids"))?;
        let mut vid_bytes: Vec<Vec<u8>> = Vec::with_capacity(vids_arr.len());
        let mut prev_raw: Option<Vec<u8>> = None;
        for vid_v in vids_arr {
            let s = vid_v.as_str().unwrap_or("");
            let raw = decode_hex_exact(s, Some(32))?;
            if let Some(pr) = &prev_raw {
                need(raw > *pr, "ERR_NON_LEXICOGRAPHIC_BATCH", "vertex_ids not strictly lexicographically sorted")?;
            }
            prev_raw = Some(raw.clone());
            vid_bytes.push(raw);
        }
        need(
            hex::encode(merkle_root(&vid_bytes)) == bobj["window_batch_root"].as_str().unwrap_or(""),
            "ERR_BATCH_ROOT_MISMATCH",
            "window_batch_root mismatch",
        )?;

        let mut exp_counts = json!({"TERMINAL_HOLD": 0u64, "VERIFIED_EXECUTION_FAILURE": 0u64, "VERIFIED_SUCCESS": 0u64});
        let win_id = bobj["coarse_window_id"].as_u64();
        for vid_v in vids_arr {
            let vid_s = vid_v.as_str().unwrap_or("");
            let vo = vertex_by_id
                .get(vid_s)
                .ok_or_else(|| VerifyError::new("ERR_BATCH_VERTEX_WINDOW", "unknown vertex"))?;
            need(vo["coarse_window_id"].as_u64() == win_id, "ERR_BATCH_VERTEX_WINDOW", "vertex window mismatch")?;
            let oc = vo["outcome_class"].as_str().unwrap_or("");
            if let Some(slot) = exp_counts.get_mut(oc).and_then(|x| x.as_u64()) {
                exp_counts[oc] = json!(slot + 1);
            }
            seen_vertices_in_batches.push(vid_s.to_string());
        }
        need(raw_json(&bobj["outcome_counts"])? == raw_json(&exp_counts)?, "ERR_BATCH_OUTCOME_COUNTS", "outcome counts mismatch")?;

        let ecbor = decode_hex_exact(b["edges_cbor_hex"].as_str().unwrap_or(""), None)?;
        let eobj = decode_cbor_with_bounds(&ecbor, false, MAX_FRAME_BYTES, 256, MAX_MAP_ENTRIES)?.to_json()?;
        let e_map = eobj.as_object().ok_or_else(|| VerifyError::new("ERR_EDGES_BATCH_DIGEST", "bad edges"))?;
        for fk in FORBIDDEN_PUBLIC_VERTEX_KEYS {
            need(!e_map.contains_key(fk), "ERR_PUBLIC_LEAKAGE_DETECTED", format!("forbidden key in edges: {fk}"))?;
        }
        need(eobj["batch_digest"].as_str() == Some(bdig.as_str()), "ERR_EDGES_BATCH_DIGEST", "edges batch_digest mismatch")?;
        let ep_arr = b["edges_pair_hex"]
            .as_array()
            .ok_or_else(|| VerifyError::new("ERR_COSE_SHAPE", "missing edges_pair_hex"))?;
        need(ep_arr.len() == 2, "ERR_PAIR", "edges pair != 2")?;
        verify_ailee_cose_pair(
            &decode_hex_exact(ep_arr[0].as_str().unwrap_or(""), None)?,
            &decode_hex_exact(ep_arr[1].as_str().unwrap_or(""), None)?,
            &pub_ed,
            &pub_pq,
            &ecbor,
            "issuer",
            ep,
            "ailee-42e-graph-edges-v1",
            Some("application/cbor"),
            true,
            b"",
        )?;
        prev_batch_dig = bdig;
    }

    let seen_set: BTreeSet<String> = seen_vertices_in_batches.iter().cloned().collect();
    need(
        seen_vertices_in_batches.len() == vertex_by_id.len() && seen_set.len() == vertex_by_id.len(),
        "ERR_ORPHAN_VERTEX",
        "orphan or duplicate vertex across batches",
    )?;

    let ts_arr = public_bundle["public_ts_entries_hex"]
        .as_array()
        .ok_or_else(|| VerifyError::new("ERR_TS_LEAF_COUNT", "missing public_ts_entries_hex"))?;
    let mut ts_entries = Vec::with_capacity(ts_arr.len());
    for x in ts_arr {
        ts_entries.push(decode_hex_exact(x.as_str().unwrap_or(""), None)?);
    }
    let sidecar = &public_bundle["public_receipts_sidecar"]["entries"];
    let mut expected_leaves: Vec<Vec<u8>> = Vec::new();
    for v in vertices {
        expected_leaves.push(decode_hex_exact(v["bare_ed_hex"].as_str().unwrap_or(""), None)?);
        expected_leaves.push(decode_hex_exact(v["bare_pq_hex"].as_str().unwrap_or(""), None)?);
    }
    for b in batches {
        expected_leaves.push(decode_hex_exact(b["bare_ed_hex"].as_str().unwrap_or(""), None)?);
        expected_leaves.push(decode_hex_exact(b["bare_pq_hex"].as_str().unwrap_or(""), None)?);
    }
    need(ts_entries.len() == expected_leaves.len(), "ERR_TS_LEAF_COUNT", "TS leaf count mismatch")?;
    let pub_root_bytes = merkle_root(&ts_entries);
    let pub_root_hex = hex::encode(pub_root_bytes);
    let mut ts_index_by_id: BTreeMap<String, usize> = BTreeMap::new();
    for (i, entry) in ts_entries.iter().enumerate() {
        ts_index_by_id.insert(sha256_hex(entry), i);
    }
    for leaf_b in &expected_leaves {
        let eid = sha256_hex(leaf_b);
        let idx = *ts_index_by_id
            .get(&eid)
            .ok_or_else(|| VerifyError::new("ERR_MISSING_PUBLIC_RECEIPT", "leaf missing in TS"))?;
        let sc = sidecar
            .get(&eid)
            .ok_or_else(|| VerifyError::new("ERR_MISSING_PUBLIC_RECEIPT", "sidecar missing leaf"))?;
        verify_rfc9942_sidecar(
            sc,
            leaf_b,
            &ts_ed,
            &ts_pq,
            &pub_root_bytes,
            ts_entries.len(),
            idx,
        )?;
        need(
            sc.get("root_hash").and_then(|v| v.as_str()) == Some(pub_root_hex.as_str()),
            "ERR_STALE_RECEIPT_ROOT",
            "stale receipt root",
        )?;
    }

    let rounds = public_bundle["public_witness_rounds"]
        .as_array()
        .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "missing public_witness_rounds"))?;
    let mut old_cp_sz = 0usize;
    let mut old_cp_root = sha256_bytes(b"");
    for rnd in rounds {
        let cp_info = &rnd["checkpoint_info"];
        let note_b = decode_hex_exact(cp_info["note_hex"].as_str().unwrap_or(""), None)?;
        let note = parse_c2sp_checkpoint_note(&note_b, &log_ed)?;
        if old_cp_sz > 0 && note.size > old_cp_sz {
            let p_arr = cp_info["consistency_proof_b64"]
                .as_array()
                .ok_or_else(|| VerifyError::new("ERR_CONS_BOUNDS", "missing consistency_proof_b64"))?;
            let mut proof_nodes = Vec::with_capacity(p_arr.len());
            for s in p_arr {
                proof_nodes.push(
                    B64.decode(s.as_str().unwrap_or("").as_bytes())
                        .map_err(|_| VerifyError::new("ERR_CONS_BOUNDS", "bad consistency b64"))?,
                );
            }
            verify_merkle_consistency(old_cp_sz, note.size, &old_cp_root, &note.root, &proof_nodes)?;
        }
        old_cp_sz = note.size;
        old_cp_root = note.root;
        let cosigs = rnd["cosignatures"]
            .as_object()
            .ok_or_else(|| VerifyError::new("ERR_C2SP_COSIG", "cosignatures must be map"))?;
        for (wid, line_v) in cosigs {
            let w_ed = &witness_pubs
                .get(wid)
                .ok_or_else(|| VerifyError::new("ERR_C2SP_COSIG_SIGNER", "unknown witness"))?
                .0;
            verify_c2sp_cosignature(line_v.as_str().unwrap_or(""), &note.body, w_ed, wid)?;
        }
        let topo = rnd["topology"].as_str().unwrap_or("");
        let fr = &rnd["frozen_record"];
        let timely_votes = fr["timely_votes"]
            .as_array()
            .ok_or_else(|| VerifyError::new("ERR_CORC_SCHEMA", "missing timely_votes"))?;
        let late_votes = rnd
            .get("late_archive")
            .and_then(|l| l.get("late_votes"))
            .and_then(|v| v.as_array())
            .map(|v| v.as_slice());
        let (_qual, verdict) = evaluate_corc_round(
            &tb["configs"][topo],
            &rnd["wire_req"],
            timely_votes,
            &witness_pubs,
            late_votes,
        )?;
        need(
            verdict.as_str() == fr["evaluation"]["verdict"].as_str().unwrap_or(""),
            "ERR_WITNESS_VERDICT_MISMATCH",
            "witness round verdict mismatch",
        )?;
    }

    let mut expected_role_pubs: BTreeMap<String, Value> = BTreeMap::new();
    for wid in WITNESS_IDS {
        expected_role_pubs.insert(
            wid.to_string(),
            json!({
                "ed_raw_hex": tb["witnesses"][wid]["ed_raw_hex"],
                "pq_raw_hex": tb["witnesses"][wid]["pq_raw_hex"],
                "sig_format": "ailee_cose",
            }),
        );
    }
    expected_role_pubs.insert(
        "receipt_service".into(),
        json!({
            "ed_raw_hex": tb["ts_role"]["ed_raw_hex"],
            "pq_raw_hex": tb["ts_role"]["pq_raw_hex"],
            "sig_format": "ailee_cose",
        }),
    );
    expected_role_pubs.insert(
        "node_issuer".into(),
        json!({
            "ed_raw_hex": public_ctx["issuer_pub"]["ed_raw_hex"],
            "pq_raw_hex": public_ctx["issuer_pub"]["pq_raw_hex"],
            "sig_format": "ailee_cose",
        }),
    );
    expected_role_pubs.insert(
        "node_executor".into(),
        json!({
            "ed_raw_hex": public_ctx["executor_pub"]["ed_raw_hex"],
            "pq_raw_hex": public_ctx["executor_pub"]["pq_raw_hex"],
            "sig_format": "vcp_hybrid_bundle",
            "signer_key_id": public_ctx["executor_pub"].get("signer_key_id"),
        }),
    );

    let dep_cases = public_bundle
        .get("dependency_analyses")
        .and_then(|v| v.as_array())
        .map(|v| v.as_slice())
        .unwrap_or(&[]);
    let mut dep_reports_verified = 0usize;
    for dep_case in dep_cases {
        let rep = &dep_case["report"];
        validate_dependency_report_epistemics(rep)?;
        let ep = dep_case["epoch"].as_u64().unwrap_or(1);
        let mans = dep_case["manifests"]
            .as_array()
            .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "missing manifests"))?;
        let obs_r = dep_case.get("observed_rounds").and_then(|v| v.as_array()).map(|v| v.as_slice());
        let prefixes: Option<BTreeMap<String, String>> = dep_case
            .get("observed_endpoint_prefixes")
            .and_then(|v| v.as_object())
            .map(|o| {
                o.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            });
        let derived = analyze_manifests(&expected_role_pubs, mans, ep, obs_r, prefixes.as_ref())?;
        need(
            derived["warning_codes"] == rep["warning_codes"],
            "ERR_OVERLAP_STATUS",
            "warning_codes mismatch",
        )?;
        need(
            derived["overlap_status"] == rep["overlap_status"],
            "ERR_OVERLAP_STATUS",
            "overlap_status mismatch",
        )?;
        dep_reports_verified += 1;
    }

    Ok(json!({
        "mode": "public-only",
        "public_relationships_valid": true,
        "private_workload_verified": false,
        "independence_proven": false,
        "public_vertex_count": vertices.len(),
        "window_batch_count": batches.len(),
        "public_ts_leaf_count": ts_entries.len(),
        "dependency_reports_verified": dep_reports_verified,
        "canary_leaks": 0,
    }))
}

const MAX_PUBLIC_BUNDLE_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MULTI_OP_JSON_BYTES: u64 = 64 * 1024 * 1024;
const MAX_BUNDLE_SCAN_DEPTH: usize = 16;

fn read_bounded_regular_file(path: &Path, err_code: &str, max_bytes: u64) -> Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| VerifyError::new(err_code, format!("stat {}: {e}", path.display())))?;
    need(
        !meta.file_type().is_symlink(),
        "ERR_PUBLIC_BUNDLE_PATH",
        format!("symlink disallowed in public bundle: {}", path.display()),
    )?;
    need(
        meta.file_type().is_file(),
        "ERR_PUBLIC_BUNDLE_PATH",
        format!("not a regular file in public bundle: {}", path.display()),
    )?;
    need(
        meta.len() <= max_bytes,
        "ERR_SCHEMA",
        format!("public bundle file exceeds {max_bytes}B limit: {}", path.display()),
    )?;
    std::fs::read(path).map_err(|e| VerifyError::new(err_code, format!("read {}: {e}", path.display())))
}

fn reject_symlink_rel_components(root: &Path, rel: &Path) -> Result<()> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => need(
                        !meta.file_type().is_symlink(),
                        "ERR_PUBLIC_BUNDLE_PATH",
                        format!("symlink disallowed in public bundle: {}", rel.display()),
                    )?,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(VerifyError::new("ERR_PUBLIC_BUNDLE_PATH", e.to_string()));
                    }
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(VerifyError::new(
                    "ERR_PUBLIC_BUNDLE_PATH",
                    format!("disallowed bundle path component: {}", rel.display()),
                ));
            }
        }
    }
    Ok(())
}

fn safe_bundle_path(root: &Path, rel: &str, expect_dir: bool) -> Result<PathBuf> {
    need(
        !rel.is_empty() && !rel.contains('\0') && !rel.contains('\\') && !rel.starts_with('/'),
        "ERR_PUBLIC_BUNDLE_PATH",
        format!("invalid bundle path: {rel:?}"),
    )?;
    let rel_path = Path::new(rel);
    need(
        rel_path.components().any(|c| matches!(c, Component::Normal(_))),
        "ERR_PUBLIC_BUNDLE_PATH",
        format!("empty bundle path: {rel:?}"),
    )?;
    reject_symlink_rel_components(root, rel_path)?;
    let resolved = root
        .join(rel_path)
        .canonicalize()
        .map_err(|e| VerifyError::new("ERR_PUBLIC_BUNDLE_PATH", format!("resolve {rel:?}: {e}")))?;
    need(
        resolved.starts_with(root) && resolved != root,
        "ERR_PUBLIC_BUNDLE_PATH",
        format!("bundle path escapes root: {rel:?}"),
    )?;
    if expect_dir {
        need(resolved.is_dir(), "ERR_PUBLIC_BUNDLE_PATH", format!("not a directory: {rel:?}"))?;
    } else {
        need(resolved.is_file(), "ERR_PUBLIC_BUNDLE_PATH", format!("not a file: {rel:?}"))?;
    }
    Ok(resolved)
}

fn resolve_single_operator_paths(root: &Path) -> Result<(PathBuf, PathBuf, Option<PathBuf>, bool)> {
    reject_symlink_rel_components(root, Path::new("public_evidence_bundle/public_graph.json"))?;
    reject_symlink_rel_components(root, Path::new("public_evidence_bundle/public_context.json"))?;
    let nested_graph = root.join("public_evidence_bundle").join("public_graph.json");
    let (graph_path, ctx_path, is_nested) = if std::fs::symlink_metadata(&nested_graph).is_ok() {
        (
            safe_bundle_path(root, "public_evidence_bundle/public_graph.json", false)?,
            safe_bundle_path(root, "public_evidence_bundle/public_context.json", false)?,
            true,
        )
    } else {
        (
            safe_bundle_path(root, "public_graph.json", false)?,
            safe_bundle_path(root, "public_context.json", false)?,
            false,
        )
    };
    let mut manifest_path: Option<PathBuf> = None;
    for manifest_name in ["PILOT_MANIFEST.json", "public_manifest.json"] {
        reject_symlink_rel_components(root, Path::new(manifest_name))?;
        let candidate = root.join(manifest_name);
        if std::fs::symlink_metadata(&candidate).is_ok() {
            manifest_path = Some(safe_bundle_path(root, manifest_name, false)?);
            break;
        }
    }
    Ok((graph_path, ctx_path, manifest_path, is_nested))
}

fn verify_single_operator_bundle(
    root: &Path,
    forbidden_canaries: Option<&[String]>,
) -> Result<(Value, Value, Value)> {
    if std::fs::symlink_metadata(root.join("private_audit_bundle")).is_ok()
        || std::fs::symlink_metadata(root.join("private_openings.json")).is_ok()
    {
        return Err(VerifyError::new(
            "ERR_PUBLIC_LEAKAGE_DETECTED",
            "private files present inside public bundle dir",
        ));
    }
    need(
        std::fs::symlink_metadata(root.join("multi_operator_bundle.json")).is_err(),
        "ERR_SCHEMA",
        "unexpected nested multi_operator_bundle.json inside operator subdir",
    )?;

    let (graph_path, ctx_path, _manifest_path, is_nested) = resolve_single_operator_paths(root)?;
    let graph_bytes = read_bounded_regular_file(&graph_path, "ERR_SCHEMA", MAX_PUBLIC_BUNDLE_FILE_BYTES)?;
    let ctx_bytes = read_bounded_regular_file(&ctx_path, "ERR_SCHEMA", MAX_PUBLIC_BUNDLE_FILE_BYTES)?;

    for manifest_name in ["PILOT_MANIFEST.json", "public_manifest.json"] {
        reject_symlink_rel_components(root, Path::new(manifest_name))?;
        let mp = root.join(manifest_name);
        if std::fs::symlink_metadata(&mp).is_ok() {
            let safe_mp = safe_bundle_path(root, manifest_name, false)?;
            let mbytes = read_bounded_regular_file(&safe_mp, "ERR_SCHEMA", MAX_PUBLIC_BUNDLE_FILE_BYTES)?;
            let mobj: Value = serde_json::from_slice(&mbytes)
                .map_err(|e| VerifyError::new("ERR_SCHEMA", e.to_string()))?;
            if let Some(fsha) = mobj.get("file_sha256").and_then(|v| v.as_object()) {
                let g_exp = fsha
                    .get("public_evidence_bundle/public_graph.json")
                    .or_else(|| if !is_nested { fsha.get("public_graph.json") } else { None })
                    .and_then(|v| v.as_str());
                if let Some(expected) = g_exp {
                    need(sha256_hex(&graph_bytes) == expected, "ERR_FIXTURE_SHA256", "public_graph sha256 mismatch")?;
                }
                let c_exp = fsha
                    .get("public_evidence_bundle/public_context.json")
                    .or_else(|| if !is_nested { fsha.get("public_context.json") } else { None })
                    .and_then(|v| v.as_str());
                if let Some(expected) = c_exp {
                    need(sha256_hex(&ctx_bytes) == expected, "ERR_FIXTURE_SHA256", "public_context sha256 mismatch")?;
                }
            }
        }
    }

    let pg: Value = serde_json::from_slice(&graph_bytes)
        .map_err(|e| VerifyError::new("ERR_SCHEMA", e.to_string()))?;
    let pc: Value = serde_json::from_slice(&ctx_bytes)
        .map_err(|e| VerifyError::new("ERR_SCHEMA", e.to_string()))?;
    let verdict = verify_public_graph_data(&pg, &pc, forbidden_canaries)?;
    Ok((verdict, pg, pc))
}

pub fn verify_public_bundle(
    bundle_dir: &Path,
    forbidden_canaries: Option<&[String]>,
) -> Result<Value> {
    let root = bundle_dir
        .canonicalize()
        .map_err(|e| VerifyError::new("ERR_SCHEMA", format!("bad bundle_dir: {e}")))?;
    need(root.is_dir(), "ERR_PUBLIC_BUNDLE_PATH", "bundle_dir is not a directory")?;
    if std::fs::symlink_metadata(root.join("private_audit_bundle")).is_ok()
        || std::fs::symlink_metadata(root.join("private_openings.json")).is_ok()
    {
        return Err(VerifyError::new(
            "ERR_PUBLIC_LEAKAGE_DETECTED",
            "private files present inside public bundle dir",
        ));
    }
    let multi_cand = root.join("multi_operator_bundle.json");
    reject_symlink_rel_components(&root, Path::new("multi_operator_bundle.json"))?;
    if std::fs::symlink_metadata(&multi_cand).is_ok() {
        let multi_path = safe_bundle_path(&root, "multi_operator_bundle.json", false)?;
        return verify_multi_operator_bundle(&root, &multi_path, forbidden_canaries);
    }
    let (verdict, _pg, _pc) = verify_single_operator_bundle(&root, forbidden_canaries)?;
    Ok(verdict)
}

fn verify_multi_operator_bundle(
    root: &Path,
    multi_path: &Path,
    forbidden_canaries: Option<&[String]>,
) -> Result<Value> {
    let mbytes = read_bounded_regular_file(multi_path, "ERR_SCHEMA", MAX_PUBLIC_BUNDLE_FILE_BYTES)?;
    let multi: Value = serde_json::from_slice(&mbytes)
        .map_err(|e| VerifyError::new("ERR_SCHEMA", e.to_string()))?;
    need(
        multi.get("schema").and_then(|v| v.as_str()) == Some("ailee-43-multi-operator-public-bundle-v1"),
        "ERR_SCHEMA",
        "invalid multi-operator schema",
    )?;
    need(
        multi.get("private_workload_verified") == Some(&Value::Bool(false))
            && multi.get("independence_proven") == Some(&Value::Bool(false)),
        "ERR_EPISTEMIC_VIOLATION",
        "multi-operator bundle epistemic violation",
    )?;

    if let Some(canaries) = forbidden_canaries {
        let mut combined_lower = String::new();
        let mut total_bytes: u64 = 0;
        fn collect_json_bytes(
            dir: &Path,
            depth: usize,
            total_bytes: &mut u64,
            out: &mut String,
        ) -> Result<()> {
            need(
                depth <= MAX_BUNDLE_SCAN_DEPTH,
                "ERR_PUBLIC_BUNDLE_PATH",
                "multi-operator bundle directory nesting limit exceeded",
            )?;
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .map_err(|e| VerifyError::new("ERR_SCHEMA", e.to_string()))?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| VerifyError::new("ERR_SCHEMA", e.to_string()))?;
            entries.sort_by_key(|e| e.file_name());
            for ent in entries {
                let ft = ent
                    .file_type()
                    .map_err(|e| VerifyError::new("ERR_PUBLIC_BUNDLE_PATH", e.to_string()))?;
                need(
                    !ft.is_symlink(),
                    "ERR_PUBLIC_BUNDLE_PATH",
                    format!("symlink disallowed in public bundle: {}", ent.path().display()),
                )?;
                let p = ent.path();
                if ft.is_dir() {
                    collect_json_bytes(&p, depth + 1, total_bytes, out)?;
                } else if ft.is_file() && p.extension().and_then(|s| s.to_str()) == Some("json") {
                    let b = read_bounded_regular_file(&p, "ERR_SCHEMA", MAX_PUBLIC_BUNDLE_FILE_BYTES)?;
                    *total_bytes = total_bytes.saturating_add(b.len() as u64);
                    need(
                        *total_bytes <= MAX_MULTI_OP_JSON_BYTES,
                        "ERR_SCHEMA",
                        "multi-operator bundle total JSON scan budget exceeded",
                    )?;
                    out.push_str(&String::from_utf8_lossy(&b).to_ascii_lowercase());
                }
            }
            Ok(())
        }
        collect_json_bytes(root, 0, &mut total_bytes, &mut combined_lower)?;
        for tok in canaries {
            need(
                !combined_lower.contains(&tok.to_ascii_lowercase()),
                "ERR_PUBLIC_LEAKAGE_DETECTED",
                "canary token leaked in multi-operator bundle",
            )?;
        }
    }

    let operators = multi["operators"]
        .as_object()
        .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "missing operators"))?;
    need(operators.len() >= 2, "ERR_SCHEMA", "multi-operator requires >= 2 operators")?;

    let mut all_ed: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut all_pq: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut vertex_owners: BTreeMap<String, String> = BTreeMap::new();
    let mut op_pub_keys: BTreeMap<String, (Vec<u8>, Vec<u8>)> = BTreeMap::new();
    let mut total_vertices = 0u64;
    let mut total_batches = 0u64;
    let mut total_ts_leaves = 0u64;

    for (op_id, op_entry) in operators {
        let sub_rel = op_entry
            .get("bundle_subdir")
            .and_then(|v| v.as_str())
            .ok_or_else(|| VerifyError::new("ERR_PUBLIC_BUNDLE_PATH", format!("operator {op_id} missing bundle_subdir")))?;
        let sub = safe_bundle_path(root, sub_rel, true)?;
        let (res, pg, pc) = verify_single_operator_bundle(&sub, forbidden_canaries)?;
        need(
            res["public_relationships_valid"] == Value::Bool(true),
            "ERR_SCHEMA",
            format!("operator {op_id} failed"),
        )?;

        let pub_ed = decode_hex_exact(pc["graph_publisher"]["ed_raw_hex"].as_str().unwrap_or(""), Some(ED25519_PUB_BYTES))?;
        let pub_pq = decode_hex_exact(pc["graph_publisher"]["pq_raw_hex"].as_str().unwrap_or(""), Some(MLDSA65_PUB_BYTES))?;
        op_pub_keys.insert(op_id.clone(), (pub_ed.clone(), pub_pq.clone()));
        for role_k in ["graph_publisher", "issuer_pub", "executor_pub"] {
            let ek = decode_hex_exact(pc[role_k]["ed_raw_hex"].as_str().unwrap_or(""), Some(ED25519_PUB_BYTES))?;
            let pk = decode_hex_exact(pc[role_k]["pq_raw_hex"].as_str().unwrap_or(""), Some(MLDSA65_PUB_BYTES))?;
            need(
                all_ed.insert(ek) && all_pq.insert(pk),
                "ERR_RAW_KEY_ROLE_COLLISION",
                "operators share raw keys",
            )?;
        }
        let verts = pg["vertices"]
            .as_array()
            .ok_or_else(|| VerifyError::new("ERR_VERTEX_SCHEMA", format!("operator {op_id} missing vertices array")))?;
        for v in verts {
            let vid = v["public_event_id"]
                .as_str()
                .ok_or_else(|| VerifyError::new("ERR_VERTEX_SCHEMA", "vertex missing public_event_id"))?;
            need(
                vertex_owners.insert(vid.to_string(), op_id.clone()).is_none(),
                "ERR_VERTEX_ID_DUP",
                format!("duplicate public_event_id {vid} across operators"),
            )?;
        }
        total_vertices += res["public_vertex_count"].as_u64().unwrap_or(0);
        total_batches += res["window_batch_count"].as_u64().unwrap_or(0);
        total_ts_leaves += res["public_ts_leaf_count"].as_u64().unwrap_or(0);
    }

    let links = multi["cross_operator_links"]
        .as_array()
        .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "missing cross_operator_links"))?;
    need(!links.is_empty(), "ERR_SCHEMA", "need >= 1 cross link")?;
    for link in links {
        let src_op = link["source_operator"].as_str().unwrap_or("");
        let dst_op = link["target_operator"].as_str().unwrap_or("");
        need(
            src_op != dst_op && op_pub_keys.contains_key(src_op) && op_pub_keys.contains_key(dst_op),
            "ERR_SCHEMA",
            "invalid cross-link endpoints",
        )?;
        let from_v = link["from_vertex_id"].as_str().unwrap_or("");
        let to_v = link["to_vertex_id"].as_str().unwrap_or("");
        need(
            vertex_owners.get(from_v).map(|s| s.as_str()) == Some(src_op)
                && vertex_owners.get(to_v).map(|s| s.as_str()) == Some(dst_op),
            "ERR_SCHEMA",
            "vertex owner mismatch",
        )?;
        let cb = decode_hex_exact(link["payload_cbor_hex"].as_str().unwrap_or(""), None)?;
        let obj = decode_cbor(&cb, false)?.to_json()?;
        if let Some(pobj) = link.get("payload_obj") {
            need(
                raw_json(pobj)? == raw_json(&obj)?,
                "ERR_MANIFEST_BINDING",
                "cross-link payload_obj != decoded payload_cbor_hex",
            )?;
        }
        need(
            obj["from_vertex_id"].as_str() == Some(from_v) && obj["to_vertex_id"].as_str() == Some(to_v),
            "ERR_SCHEMA",
            "cross link CBOR mismatch",
        )?;
        let (src_ed, src_pq) = &op_pub_keys[src_op];
        let ep = obj["epoch"]
            .as_u64()
            .filter(|&e| e >= 1)
            .ok_or_else(|| VerifyError::new("ERR_EPOCH_SHAPE", "missing or invalid cross-link epoch"))?;
        let p_arr = link["pair_hex"]
            .as_array()
            .ok_or_else(|| VerifyError::new("ERR_PAIR", "cross-link pair_hex must be array"))?;
        need(p_arr.len() == 2, "ERR_PAIR", "cross-link pair_hex != 2")?;
        verify_ailee_cose_pair(
            &decode_hex_exact(p_arr[0].as_str().unwrap_or(""), None)?,
            &decode_hex_exact(p_arr[1].as_str().unwrap_or(""), None)?,
            src_ed,
            src_pq,
            &cb,
            "issuer",
            ep,
            "ailee-43-cross-operator-link-v1",
            Some("application/cbor"),
            true,
            b"",
        )?;
    }

    let dep_reports = multi
        .get("combined_dependency_analyses")
        .and_then(|v| v.as_array())
        .map(|v| v.as_slice())
        .unwrap_or(&[]);
    for d in dep_reports {
        validate_dependency_report_epistemics(&d["report"])?;
        let exp_roles_obj = d["expected_roles"]
            .as_object()
            .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "combined expected_roles must be object"))?;
        let exp_roles: BTreeMap<String, Value> = exp_roles_obj
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mans = d["manifests"]
            .as_array()
            .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "combined manifests must be array"))?;
        let ep = d["epoch"].as_u64().unwrap_or(1);
        let obs_r = d.get("observed_rounds").and_then(|v| v.as_array()).map(|v| v.as_slice());
        let prefixes: Option<BTreeMap<String, String>> = d
            .get("observed_endpoint_prefixes")
            .and_then(|v| v.as_object())
            .map(|o| {
                o.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            });
        let derived = analyze_manifests(&exp_roles, mans, ep, obs_r, prefixes.as_ref())?;
        need(
            derived["warning_codes"] == d["report"]["warning_codes"]
                && derived["overlap_status"] == d["report"]["overlap_status"],
            "ERR_OVERLAP_STATUS",
            "combined manifest report mismatch",
        )?;
    }

    let op_names: Vec<String> = operators.keys().cloned().collect();
    Ok(json!({
        "mode": "public-only-multi-operator",
        "operators_verified": op_names,
        "public_relationships_valid": true,
        "cross_operator_links_verified": links.len(),
        "combined_dependency_reports_verified": dep_reports.len(),
        "private_workload_verified": false,
        "independence_proven": false,
        "public_vertex_count": total_vertices,
        "window_batch_count": total_batches,
        "public_ts_leaf_count": total_ts_leaves,
        "canary_leaks": 0,
    }))
}

pub fn verify_opening(
    public_bundle: &Value,
    public_ctx: &Value,
    opening: &Value,
    private_keys_ctx: Option<&Value>,
) -> Result<Value> {
    let _pub_res = verify_public_graph_data(public_bundle, public_ctx, None)?;
    let vertices = public_bundle["vertices"]
        .as_array()
        .ok_or_else(|| VerifyError::new("ERR_VERTEX_SCHEMA", "missing vertices"))?;
    let vid = opening["public_event_id"]
        .as_str()
        .ok_or_else(|| VerifyError::new("ERR_UNKNOWN_VERTEX", "missing public_event_id"))?;
    let vobj = vertices
        .iter()
        .find(|v| v["public_event_id"].as_str() == Some(vid))
        .map(|v| &v["payload_obj"])
        .ok_or_else(|| VerifyError::new("ERR_UNKNOWN_VERTEX", format!("unknown vertex {vid}")))?;
    let cm = &vobj["commitments"];

    let field_tags = [
        ("grant_ref", "commit_grant_ref", "grant_ref"),
        ("workload_spec", "commit_workload_spec", "workload_spec"),
        ("io_pair", "commit_io_pair", "io_pair"),
        ("continuity_ref", "commit_private_continuity_ref", "continuity_ref"),
    ];

    let schema = opening.get("schema").and_then(|v| v.as_str()).unwrap_or("");
    if schema == "ailee-42e-selective-opening-v1" {
        need(
            raw_json(&opening["all_commitments"])? == raw_json(cm)?,
            "ERR_OPENING_COMMITMENT_MISMATCH",
            "all_commitments mismatch",
        )?;
        let vsalt = decode_hex_exact(opening["vertex_salt_hex"].as_str().unwrap_or(""), Some(32))?;
        let calc_vid = compute_public_event_id(
            &vsalt,
            cm["commit_grant_ref"].as_str().unwrap_or(""),
            cm["commit_workload_spec"].as_str().unwrap_or(""),
            cm["commit_io_pair"].as_str().unwrap_or(""),
        )?;
        need(calc_vid == vid, "ERR_OPENING_COMMITMENT_MISMATCH", "selective vertex_id mismatch")?;
        let revealed = opening["revealed_fields"]
            .as_object()
            .ok_or_else(|| VerifyError::new("ERR_EMPTY_OPENING", "missing revealed_fields"))?;
        need(!revealed.is_empty(), "ERR_EMPTY_OPENING", "empty revealed_fields")?;
        for (fkey, rec) in revealed {
            let (c_key, f_tag) = field_tags
                .iter()
                .find(|(fk, _, _)| *fk == fkey.as_str())
                .map(|(_, ck, ft)| (*ck, *ft))
                .ok_or_else(|| VerifyError::new("ERR_UNKNOWN_OPENING_FIELD", fkey.clone()))?;
            let salt = decode_hex_exact(rec["salt_hex"].as_str().unwrap_or(""), Some(32))?;
            let recomputed = compute_field_commitment(f_tag, &salt, &rec["value"])?;
            need(
                recomputed == cm[c_key].as_str().unwrap_or(""),
                "ERR_OPENING_COMMITMENT_MISMATCH",
                format!("commitment mismatch on {fkey}"),
            )?;
        }
        return Ok(json!({
            "mode": "verify-opening",
            "opening_kind": "selective",
            "public_event_id": vid,
            "public_relationships_valid": true,
            "opening_verdict": "SELECTIVE_COMMITMENTS_VERIFIED",
            "commitments_verified": true,
            "signed_consent_verified": false,
            "private_signatures_and_binding_verified": false,
            "private_sidecar_inclusion_verified": false,
            "private_five_axes_qualified": false,
            "private_workload_verified": false,
            "independence_proven": false,
        }));
    }

    need(schema == "ailee-42e-authorized-opening-v1", "ERR_OPENING_SCHEMA", format!("bad schema {schema}"))?;
    let fields = &opening["fields"];
    for (fkey, c_key, f_tag) in field_tags {
        let rec = &fields[fkey];
        let salt = decode_hex_exact(rec["salt_hex"].as_str().unwrap_or(""), Some(32))?;
        let recomputed = compute_field_commitment(f_tag, &salt, &rec["value"])?;
        need(
            recomputed == cm[c_key].as_str().unwrap_or(""),
            "ERR_OPENING_COMMITMENT_MISMATCH",
            format!("full commitment mismatch on {fkey}"),
        )?;
    }
    let vsalt = decode_hex_exact(opening["vertex_salt_hex"].as_str().unwrap_or(""), Some(32))?;
    let calc_vid = compute_public_event_id(
        &vsalt,
        cm["commit_grant_ref"].as_str().unwrap_or(""),
        cm["commit_workload_spec"].as_str().unwrap_or(""),
        cm["commit_io_pair"].as_str().unwrap_or(""),
    )?;
    need(calc_vid == vid, "ERR_OPENING_COMMITMENT_MISMATCH", "full vertex_id mismatch")?;

    let prec = &opening["private_record"];
    need(
        prec["outcome"].as_str().is_some()
            && prec["outcome"] == vobj["outcome_class"]
            && opening["outcome_class"] == prec["outcome"],
        "ERR_OUTCOME_CLASS_MISMATCH",
        "outcome_class mismatch",
    )?;
    need(
        fields["grant_ref"]["value"] == json!([prec["idempotency_key"], prec["ailee_grant_pair_digest"]]),
        "ERR_OPENING_COMMITMENT_MISMATCH",
        "grant_ref value mismatch",
    )?;
    need(
        fields["workload_spec"]["value"]
            == json!([prec["wasm_module_sha256"], prec["fuel_limit"], prec["memory_limit_bytes"]]),
        "ERR_OPENING_COMMITMENT_MISMATCH",
        "workload_spec value mismatch",
    )?;
    let exp_out = if prec["outcome"].as_str() == Some("VERIFIED_SUCCESS") {
        prec["output_digest"].clone()
    } else {
        prec["reason"].clone()
    };
    need(
        fields["io_pair"]["value"] == json!([prec["input_digest"], exp_out]),
        "ERR_OPENING_COMMITMENT_MISMATCH",
        "io_pair value mismatch",
    )?;
    need(
        fields["continuity_ref"]["value"] == prec["private_bare_pair_digest"],
        "ERR_OPENING_COMMITMENT_MISMATCH",
        "continuity_ref value mismatch",
    )?;

    let ep = prec["epoch"]
        .as_u64()
        .filter(|&e| e >= 1)
        .ok_or_else(|| VerifyError::new("ERR_EPOCH_SHAPE", "missing or invalid opening epoch"))?;
    let dec = &opening["opt_in_decision"];
    let dec_cbor = decode_hex_exact(dec["payload_cbor_hex"].as_str().unwrap_or(""), None)?;
    let decision = decode_cbor(&dec_cbor, false)?;
    let dec_obj = decision.to_json()?;
    need(
        encode_cbor(&decision)? == dec_cbor
            && raw_json(&dec["payload_obj"])? == raw_json(&dec_obj)?,
        "ERR_MANIFEST_BINDING",
        "opt_in_decision payload does not match canonical CBOR",
    )?;
    let idem = prec["idempotency_key"].as_str().unwrap_or("");
    let coarse_window = decision.map_get_str("coarse_window_seconds")
        .and_then(CborValue::as_int).and_then(|n| u64::try_from(n).ok()).filter(|n| *n > 0);
    need(
        decision.as_map().is_some_and(|map| map.len() == 6)
            && decision.map_get_str("publish_opt_in") == Some(&CborValue::Bool(true))
            && decision.map_get_str("schema").and_then(CborValue::as_str) == Some("ailee-42e-opt-in-decision-v1")
            && decision.map_get_str("public_graph_scope").and_then(CborValue::as_str) == Some(PUBLIC_GRAPH_SCOPE)
            && decision.map_get_str("epoch").and_then(CborValue::as_int) == Some(i128::from(ep))
            && decision.map_get_str("idempotency_key").and_then(CborValue::as_str) == Some(idem)
            && is_lower_hex_digest(idem)
            && coarse_window.is_some_and(|window| vobj["coarse_window_seconds"].as_u64() == Some(window)),
        "ERR_OPT_IN_CONSENT_MISMATCH",
        "opt_in consent mismatch",
    )?;

    let mut signed_consent = false;
    let mut private_record_verified = false;
    if let Some(pctx) = private_keys_ctx {
        let iss_ed = decode_hex_exact(pctx["issuer"]["ed_raw_hex"].as_str().unwrap_or(""), Some(ED25519_PUB_BYTES))?;
        let iss_pq = decode_hex_exact(pctx["issuer"]["pq_raw_hex"].as_str().unwrap_or(""), Some(MLDSA65_PUB_BYTES))?;
        let exe_ed = decode_hex_exact(pctx["executor"]["ed_raw_hex"].as_str().unwrap_or(""), Some(ED25519_PUB_BYTES))?;
        let exe_pq = decode_hex_exact(pctx["executor"]["pq_raw_hex"].as_str().unwrap_or(""), Some(MLDSA65_PUB_BYTES))?;
        need(iss_ed != exe_ed && iss_pq != exe_pq, "ERR_RAW_KEY_ROLE_COLLISION", "private keys collided")?;
        let d_pair = dec["pair_hex"]
            .as_array()
            .ok_or_else(|| VerifyError::new("ERR_PAIR", "opt_in_decision pair_hex must be array"))?;
        need(d_pair.len() == 2, "ERR_PAIR", "opt_in_decision pair_hex != 2")?;
        verify_ailee_cose_pair(
            &decode_hex_exact(d_pair[0].as_str().unwrap_or(""), None)?,
            &decode_hex_exact(d_pair[1].as_str().unwrap_or(""), None)?,
            &iss_ed,
            &iss_pq,
            &dec_cbor,
            "issuer",
            ep,
            "ailee-42e-optin-v1",
            Some("application/cbor"),
            true,
            b"",
        )
        .map_err(|_| VerifyError::new("ERR_OPT_IN_SIGNATURE_INVALID", "opt-in signature invalid"))?;
        need(prec["spawn_count"].as_u64() == Some(1), "ERR_SPAWN_COUNT", "spawn_count != 1")?;

        signed_consent = true;
        let required_artifacts = [
            "grant_payload_cbor_hex", "grant_pair_ed_hex", "grant_pair_pq_hex",
            "receipt_payload_cbor_hex", "private_bare_payload_cbor_hex", "private_bare_ed_hex",
            "private_bare_pq_hex", "private_rfc9942_sidecar",
        ];
        let has_bundle = prec.get("receipt_bundle_json").is_some() || prec.get("receipt_bundle").is_some();
        if has_bundle || required_artifacts.iter().any(|key| prec.get(key).is_some()) {
            need(
                has_bundle && required_artifacts.iter().all(|key| prec.get(key).is_some_and(|v| !v.is_null())),
                "ERR_SHARED_CONTEXT_BINDING",
                "incomplete private record artifacts in opening",
            )?;
            let g_cbor = decode_hex_exact(prec["grant_payload_cbor_hex"].as_str().unwrap_or(""), None)?;
            let r_cbor = decode_hex_exact(prec["receipt_payload_cbor_hex"].as_str().unwrap_or(""), None)?;
            let b_cbor = decode_hex_exact(prec["private_bare_payload_cbor_hex"].as_str().unwrap_or(""), None)?;
            let g = decode_cbor(&g_cbor, false)?;
            let r = decode_cbor(&r_cbor, false)?;
            let b = decode_cbor(&b_cbor, false)?;
            let g_ed = decode_hex_exact(prec["grant_pair_ed_hex"].as_str().unwrap_or(""), None)?;
            let g_pq = decode_hex_exact(prec["grant_pair_pq_hex"].as_str().unwrap_or(""), None)?;
            let rbundle: Value = match (prec.get("receipt_bundle_json"), prec.get("receipt_bundle")) {
                (Some(Value::String(s)), None) => serde_json::from_str(s)
                    .map_err(|e| VerifyError::new("ERR_VCP", e.to_string()))?,
                (None, Some(bundle)) if bundle.is_object() => bundle.clone(),
                _ => return Err(VerifyError::new("ERR_VCP", "expected exactly one receipt bundle")),
            };
            let context_entry = |role: &str, ed: &[u8], pq: &[u8]| json!({
                "node_id": pctx[role]["node_id"],
                "tls_spki_sha256": pctx[role]["tls_spki_sha256"],
                "ed25519_pub_hex": hex::encode(ed),
                "mldsa65_pub_hex": hex::encode(pq),
            });
            let req_digest = g.map_get_str("canonical_request_digest").and_then(CborValue::as_str);
            let binding = json!({
                "slot_key": prec["slot_key"],
                "idempotency_key": idem,
                "ailee_grant_pair_digest": prec["ailee_grant_pair_digest"],
                "canonical_request_digest": req_digest,
                "epoch": ep,
                "nonce": prec["nonce"],
            });
            let four = evaluate_four_axes(
                &[&g_ed, &g_pq], &g_cbor, ep, &rbundle, &r_cbor, ep,
                &context_entry("issuer", &iss_ed, &iss_pq),
                &context_entry("executor", &exe_ed, &exe_pq),
                &binding, "ailee-42d-dispatch-v1", PROTOCOL_VERSION_42D, None,
            )?;
            need(four["admitted"] == true, "ERR_SHARED_CONTEXT_BINDING", "unverified grant or receipt context")?;
            let request_bytes = g.map_get_str("canonical_request_bytes").and_then(CborValue::as_bytes)
                .ok_or_else(|| VerifyError::new("ERR_SHARED_CONTEXT_BINDING", "missing canonical request"))?;
            let input = g.map_get_str("input_bytes").and_then(CborValue::as_bytes)
                .ok_or_else(|| VerifyError::new("ERR_SHARED_CONTEXT_BINDING", "missing input bytes"))?;
            let (request, _) = validate_canonical_request_bytes(request_bytes, input, None, Some(PROTOCOL_VERSION_42D))?;
            let b_ed = decode_hex_exact(prec["private_bare_ed_hex"].as_str().unwrap_or(""), None)?;
            let b_pq = decode_hex_exact(prec["private_bare_pq_hex"].as_str().unwrap_or(""), None)?;
            verify_ailee_cose_pair(
                &b_ed,
                &b_pq,
                &iss_ed,
                &iss_pq,
                &b_cbor,
                "issuer",
                ep,
                "ailee-42d-bare-continuity-v1",
                Some("application/json"),
                true,
                b"",
            )?;
            let outcome = prec["outcome"].as_str();
            let output_matches = if outcome == Some("VERIFIED_SUCCESS") {
                r.map_get_str("output_hex").and_then(CborValue::as_str).is_some_and(|hex| {
                    decode_hex_exact(hex, None).is_ok_and(|output| {
                        let digest = sha256_hex(&output);
                        request["max_output_bytes"].as_u64().is_some_and(|limit| output.len() as u64 <= limit)
                            && prec["output_digest"].as_str() == Some(digest.as_str())
                            && r.map_get_str("output_digest").is_none_or(|v| v.as_str() == Some(digest.as_str()))
                    })
                })
            } else {
                prec["reason"].as_str().is_some()
                    && r.map_get_str("reason").and_then(CborValue::as_str) == prec["reason"].as_str()
            };
            need(
                b.as_map().is_some() && encode_cbor(&b)? == b_cbor
                    && b.map_get_str("slot_key").and_then(CborValue::as_str) == prec["slot_key"].as_str()
                    && b.map_get_str("idempotency_key").and_then(CborValue::as_str) == Some(idem)
                    && b.map_get_str("canonical_request_digest").and_then(CborValue::as_str) == req_digest
                    && b.map_get_str("ailee_grant_pair_digest").and_then(CborValue::as_str) == prec["ailee_grant_pair_digest"].as_str()
                    && b.map_get_str("epoch").and_then(CborValue::as_int) == Some(i128::from(ep))
                    && b.map_get_str("outcome").and_then(CborValue::as_str) == outcome
                    && r.map_get_str("outcome").and_then(CborValue::as_str) == outcome
                    && r.map_get_str("spawn_count").is_none_or(|v| v.as_int() == Some(1))
                    && prec["private_bare_pair_digest"] == cose_pair_digest_hex(&b_ed, &b_pq)
                    && ["wasm_module_sha256", "fuel_limit", "memory_limit_bytes", "input_digest"]
                        .iter().all(|key| request[*key] == prec[*key])
                    && output_matches,
                "ERR_SHARED_CONTEXT_BINDING",
                "private grant, receipt, bare continuity, or disclosure binding mismatch",
            )?;
            {
                let ts_pub = pctx
                    .get("private_ts_pub")
                    .filter(|v| !v.is_null())
                    .ok_or_else(|| VerifyError::new("ERR_MISSING_PUBLIC_RECEIPT", "missing private_ts_pub for private_rfc9942_sidecar"))?;
                let pt_ed = decode_hex_exact(ts_pub["ed_raw_hex"].as_str().unwrap_or(""), Some(ED25519_PUB_BYTES))?;
                let pt_pq = decode_hex_exact(ts_pub["pq_raw_hex"].as_str().unwrap_or(""), Some(MLDSA65_PUB_BYTES))?;
                need(
                    pt_ed != iss_ed && pt_ed != exe_ed && pt_pq != iss_pq && pt_pq != exe_pq,
                    "ERR_RAW_KEY_ROLE_COLLISION",
                    "private_ts_pub shares raw keys with issuer/executor",
                )?;
                let sc = &prec["private_rfc9942_sidecar"];
                let root_arr: [u8; 32] = decode_hex_exact(sc["root_hash"].as_str().unwrap_or(""), Some(32))?
                    .try_into()
                    .map_err(|_| VerifyError::new("ERR_MISSING_PUBLIC_RECEIPT", "invalid sidecar root_hash"))?;
                let tree_size = usize::try_from(
                    sc["tree_size"]
                        .as_u64()
                        .ok_or_else(|| VerifyError::new("ERR_INCLUSION_PATH", "sidecar missing tree_size"))?,
                )
                .map_err(|_| VerifyError::new("ERR_INCLUSION_PATH", "sidecar tree_size overflow"))?;
                let leaf_idx = usize::try_from(
                    sc.get("index")
                        .or_else(|| sc.get("leaf_index"))
                        .and_then(|v| v.as_u64())
                        .ok_or_else(|| VerifyError::new("ERR_INCLUSION_PATH", "sidecar missing index"))?,
                )
                .map_err(|_| VerifyError::new("ERR_INCLUSION_PATH", "sidecar index overflow"))?;
                verify_rfc9942_sidecar(sc, &b_ed, &pt_ed, &pt_pq, &root_arr, tree_size, leaf_idx)?;
            }
            private_record_verified = true;
        }
    }

    // A single opening proves disclosure, signatures and its signed inclusion
    // receipt at most. It carries no retained chain walk or witness quorum.
    let opening_verdict = match (signed_consent, private_record_verified) {
        (true, true) => "PRIVATE_RECORD_AND_SIDECAR_VERIFIED",
        (true, false) => "COMMITMENTS_AND_SIGNED_CONSENT_VERIFIED",
        _ => "DISCLOSURE_COMMITMENTS_VERIFIED",
    };
    Ok(json!({
        "mode": "verify-opening",
        "opening_kind": "full",
        "public_event_id": vid,
        "outcome_class": vobj["outcome_class"],
        "public_relationships_valid": true,
        "opening_verdict": opening_verdict,
        "commitments_verified": true,
        "signed_consent_verified": signed_consent,
        "private_signatures_and_binding_verified": private_record_verified,
        "private_sidecar_inclusion_verified": private_record_verified,
        "private_five_axes_qualified": false,
        "private_workload_verified": false,
        "independence_proven": false,
    }))
}

fn is_lower_hex_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
