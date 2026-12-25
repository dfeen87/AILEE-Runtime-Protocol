use std::collections::BTreeSet;

use serde_json::{json, Value};

use crate::cbor::{decode_cbor, encode_cbor, frame_decode_length, CborValue};
use crate::crypto::{
    assert_raw_keys_distinct, cose_pair_digest_hex, decode_hex_exact, sha256_hex,
    verify_ailee_cose_pair, verify_vcp_hybrid_bundle_cbor, verify_vcp_hybrid_bundle_json,
    ED25519_PUB_BYTES, MLDSA65_PUB_BYTES, PROFILE_AILEE_COSE, PROFILE_VCP_NATIVE,
};
use crate::error::{need, Result, VerifyError};

pub const WIRE_SCHEMA: &str = "ailee-42a-wire-frame-v1";
pub const PROTOCOL_VERSION_42A: &str = "ailee-vcp-wire/42a-v1";
pub const PROTOCOL_VERSION_42B: &str = "ailee-vcp-wire/42b-v1";
pub const PROTOCOL_VERSION_42D: &str = "ailee-vcp-wire/42d-v1";

pub const CANONICAL_REQUEST_KEYS: [&str; 8] = [
    "execution_timeout_ms",
    "fuel_limit",
    "input_digest",
    "max_output_bytes",
    "memory_limit_bytes",
    "profile_id",
    "protocol_version",
    "wasm_module_sha256",
];

pub fn supported_wire_version(v: &str) -> bool {
    matches!(v, PROTOCOL_VERSION_42A | PROTOCOL_VERSION_42B | PROTOCOL_VERSION_42D)
}

fn kind_by_msg_and_ver(ver: &str, msg_type: &str) -> String {
    match (ver, msg_type) {
        (PROTOCOL_VERSION_42A, "NodeHello") => "ailee-42a-hello-v1".into(),
        (PROTOCOL_VERSION_42A, "GrantEnvelopePreview") => "ailee-42a-preview-v1".into(),
        (PROTOCOL_VERSION_42B, "NodeHello") => "ailee-42b-hello-v1".into(),
        (PROTOCOL_VERSION_42B, "DispatchGrant") => "ailee-42b-dispatch-v1".into(),
        (PROTOCOL_VERSION_42B, "StatusQuery") => "ailee-42b-status-query-v1".into(),
        (PROTOCOL_VERSION_42D, "NodeHello") => "ailee-42d-hello-v1".into(),
        (PROTOCOL_VERSION_42D, "DispatchGrant") => "ailee-42d-dispatch-v1".into(),
        (PROTOCOL_VERSION_42D, "StatusQuery") => "ailee-42d-status-query-v1".into(),
        _ => format!("ailee-wire-{}-v1", msg_type.to_ascii_lowercase()),
    }
}

pub fn collect_allowlist_entries(allowlist: &Value) -> Result<Vec<Value>> {
    let obj = allowlist
        .as_object()
        .ok_or_else(|| VerifyError::new("ERR_ALLOWLIST_SCHEMA", "allowlist must be object"))?;
    let schema = obj.get("schema").and_then(|v| v.as_str()).unwrap_or("");
    if schema == "ailee-42a-allowlist-v1" {
        let peers = obj
            .get("peers")
            .and_then(|v| v.as_object())
            .ok_or_else(|| VerifyError::new("ERR_ALLOWLIST_PEERS", "missing peers"))?;
        need(peers.len() >= 2, "ERR_ALLOWLIST_PEERS", "allowlist needs >= 2 peers")?;
        let mut entries: Vec<Value> = peers.values().cloned().collect();
        if let Some(sec) = obj.get("secondary_peers").and_then(|v| v.as_object()) {
            entries.extend(sec.values().cloned());
        }
        return Ok(entries);
    }
    if schema == "ailee-42d-allowlist-v1" {
        let ek = obj
            .get("epoch_keys")
            .and_then(|v| v.as_object())
            .ok_or_else(|| VerifyError::new("ERR_ALLOWLIST_PEERS", "missing epoch_keys"))?;
        need(!ek.is_empty(), "ERR_ALLOWLIST_PEERS", "empty epoch_keys")?;
        let mut entries: Vec<Value> = ek.values().cloned().collect();
        for k in ["executor", "fenced_standby"] {
            if let Some(extra) = obj.get(k) {
                if extra.is_object() {
                    entries.push(extra.clone());
                }
            }
        }
        return Ok(entries);
    }
    Err(VerifyError::new("ERR_ALLOWLIST_SCHEMA", "unsupported allowlist schema"))
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn cbor_req_str<'a>(map: &'a CborValue, key: &str, err_code: &str, msg: &str) -> Result<&'a str> {
    map.map_get_str(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new(err_code, msg))
}

fn cbor_req_int(map: &CborValue, key: &str, err_code: &str, msg: &str) -> Result<i128> {
    map.map_get_str(key)
        .and_then(|v| v.as_int())
        .ok_or_else(|| VerifyError::new(err_code, msg))
}

fn json_req_nonempty_str<'a>(obj: &'a Value, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(|v| v.as_str()).filter(|s| !s.is_empty())
}

fn json_req_lower_hex_64<'a>(obj: &'a Value, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .filter(|s| is_lower_hex_64(s))
}

pub fn validate_allowlist(allowlist: &Value) -> Result<Vec<Value>> {
    let entries = collect_allowlist_entries(allowlist)?;
    for e in &entries {
        let obj = e
            .as_object()
            .ok_or_else(|| VerifyError::new("ERR_ALLOWLIST_SCHEMA", "entry must be object"))?;
        if let Some(nid_val) = obj.get("node_id") {
            need(
                nid_val.as_str().is_some_and(|s| !s.is_empty()),
                "ERR_ALLOWLIST_SCHEMA",
                "allowlist entry node_id must be non-empty string",
            )?;
        }
        if let Some(ver) = obj.get("protocol_version").and_then(|v| v.as_str()) {
            need(supported_wire_version(ver), "ERR_ALLOWLIST_VERSION", "unsupported allowlist version")?;
        }
        decode_hex_exact(
            obj.get("ed25519_pub_hex").and_then(|v| v.as_str()).unwrap_or(""),
            Some(ED25519_PUB_BYTES),
        )
        .map_err(|_| VerifyError::new("ERR_ALLOWLIST_KEY_LEN", "Ed25519 key != 32B"))?;
        decode_hex_exact(
            obj.get("mldsa65_pub_hex").and_then(|v| v.as_str()).unwrap_or(""),
            Some(MLDSA65_PUB_BYTES),
        )
        .map_err(|_| VerifyError::new("ERR_ALLOWLIST_KEY_LEN", "ML-DSA-65 key != 1952B"))?;
        decode_hex_exact(
            obj.get("tls_spki_sha256").and_then(|v| v.as_str()).unwrap_or(""),
            Some(32),
        )?;
        decode_hex_exact(
            obj.get("tls_cert_sha256").and_then(|v| v.as_str()).unwrap_or(""),
            Some(32),
        )?;
    }
    assert_raw_keys_distinct(&entries)?;
    Ok(entries)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PreAuthMetrics {
    pub crypto_verifications: usize,
}

#[allow(clippy::too_many_arguments)]
pub fn verify_wire_frame_message(
    framed: &[u8],
    allowlist: &Value,
    expected_protocol_version: Option<&str>,
    peer_node_id: Option<&str>,
    peer_spki_sha256: Option<&str>,
    expected_receiver_id: Option<&str>,
    min_epoch: u64,
    now: Option<u64>,
) -> Result<(bool, String)> {
    let mut metrics = PreAuthMetrics::default();
    verify_wire_frame_message_with_metrics(
        framed,
        allowlist,
        expected_protocol_version,
        peer_node_id,
        peer_spki_sha256,
        expected_receiver_id,
        min_epoch,
        now,
        &mut metrics,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn verify_wire_frame_message_with_metrics(
    framed: &[u8],
    allowlist: &Value,
    expected_protocol_version: Option<&str>,
    peer_node_id: Option<&str>,
    peer_spki_sha256: Option<&str>,
    expected_receiver_id: Option<&str>,
    min_epoch: u64,
    now: Option<u64>,
    metrics: &mut PreAuthMetrics,
) -> Result<(bool, String)> {
    let entries = validate_allowlist(allowlist)?;
    need(framed.len() >= 4, "ERR_FRAME_HEADER_TRUNCATED", "shorter than 4B header")?;
    let expected_len = frame_decode_length(&framed[..4])?;
    let body = &framed[4..];
    need(body.len() == expected_len, "ERR_FRAME_TOO_LARGE", "body len != header len")?;

    let outer = decode_cbor(body, true)?;
    let outer_map = outer
        .as_map()
        .ok_or_else(|| VerifyError::new("ERR_ENVELOPE_SHAPE", "outer frame must be CBOR map"))?;

    let outer_keys: BTreeSet<&str> = outer_map.iter().filter_map(|(k, _)| k.as_str()).collect();
    if outer.map_get_str("msg_type").and_then(|v| v.as_str()) == Some("WireReject")
        && outer.map_get_str("pre_auth") == Some(&CborValue::Bool(true))
        && outer_keys.len() == 7
        && outer_keys == BTreeSet::from([
            "authority_granted",
            "detail",
            "error_code",
            "msg_type",
            "pre_auth",
            "protocol_version",
            "wire_schema",
        ])
    {
        need(
            outer.map_get_str("authority_granted") == Some(&CborValue::Bool(false)),
            "ERR_AUTHORITY_BOUNDARY",
            "WireReject authority_granted must be false",
        )?;
        let code = outer
            .map_get_str("error_code")
            .and_then(|v| v.as_str())
            .unwrap_or("PRE_AUTH_REJECT");
        return Ok((false, code.to_string()));
    }

    let expected_outer = BTreeSet::from([
        "auth",
        "msg_type",
        "payload_cbor",
        "profile_id",
        "protocol_version",
        "wire_schema",
    ]);
    need(
        outer_map.len() == 6 && outer_keys == expected_outer,
        "ERR_ENVELOPE_SHAPE",
        "invalid outer envelope keys",
    )?;
    let ws = outer
        .map_get_str("wire_schema")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_WIRE_SCHEMA", "missing wire_schema"))?;
    need(ws == WIRE_SCHEMA, "ERR_WIRE_SCHEMA", format!("unexpected wire_schema {ws}"))?;

    let ver = outer
        .map_get_str("protocol_version")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_VERSION_MISMATCH", "missing protocol_version"))?;
    need(supported_wire_version(ver), "ERR_VERSION_MISMATCH", "unsupported protocol_version")?;
    if let Some(exp_v) = expected_protocol_version {
        need(ver == exp_v, "ERR_VERSION_MISMATCH", "protocol_version mismatch")?;
    }

    let prof = outer
        .map_get_str("profile_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_PROFILE_MISMATCH", "missing profile_id"))?;
    need(
        prof == PROFILE_AILEE_COSE || prof == PROFILE_VCP_NATIVE,
        "ERR_PROFILE_MISMATCH",
        "unsupported profile_id",
    )?;

    let outer_msg_type = outer
        .map_get_str("msg_type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_MSG_TYPE", "missing msg_type"))?;

    let payload_cbor = outer
        .map_get_str("payload_cbor")
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| VerifyError::new("ERR_PAYLOAD_TYPE", "payload_cbor must be bytes"))?;

    let payload = decode_cbor(payload_cbor, false)?;
    need(payload.as_map().is_some(), "ERR_PAYLOAD_SHAPE", "payload_cbor must be map")?;
    need(encode_cbor(&payload)? == payload_cbor, "ERR_PAYLOAD_SHAPE", "payload not canonical CBOR")?;

    need(
        payload.map_get_str("protocol_version").and_then(|v| v.as_str()) == Some(ver)
            && payload.map_get_str("profile_id").and_then(|v| v.as_str()) == Some(prof),
        "ERR_DOWNGRADE_OR_PROFILE_MISMATCH",
        "signed payload version/profile mismatch",
    )?;
    need(
        payload.map_get_str("msg_type").and_then(|v| v.as_str()) == Some(outer_msg_type),
        "ERR_MSG_TYPE_SPLICE",
        "signed msg_type != outer msg_type",
    )?;

    let sender_id = payload
        .map_get_str("sender_node_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_SENDER_NODE_ID_MISMATCH", "missing sender_node_id"))?;
    let sender_spki = payload
        .map_get_str("sender_tls_spki_sha256")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_TLS_SPKI_BINDING_MISMATCH", "missing spki"))?;

    if let Some(exp_peer) = peer_node_id {
        need(sender_id == exp_peer, "ERR_SENDER_NODE_ID_MISMATCH", "sender_node_id != peer")?;
    }
    if let Some(exp_recv) = expected_receiver_id {
        need(
            payload.map_get_str("receiver_node_id").and_then(|v| v.as_str()) == Some(exp_recv),
            "ERR_RECEIVER_NODE_ID_MISMATCH",
            "receiver_node_id mismatch",
        )?;
    }
    if let Some(exp_spki) = peer_spki_sha256 {
        need(sender_spki == exp_spki, "ERR_TLS_SPKI_BINDING_MISMATCH", "sender spki mismatch")?;
    }

    let epoch_i = payload
        .map_get_str("epoch")
        .and_then(|v| v.as_int())
        .ok_or_else(|| VerifyError::new("ERR_EPOCH_SHAPE", "epoch must be integer"))?;
    let epoch = u64::try_from(epoch_i)
        .ok()
        .filter(|&e| e >= 1)
        .ok_or_else(|| VerifyError::new("ERR_EPOCH_SHAPE", "epoch < 1"))?;
    need(epoch >= min_epoch, "ERR_STALE_EPOCH", format!("epoch {epoch} < {min_epoch}"))?;

    let nonce = payload
        .map_get_str("nonce")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_NONCE_SHAPE", "nonce missing"))?;
    need(!nonce.is_empty(), "ERR_NONCE_SHAPE", "empty nonce")?;

    let auth = outer
        .map_get_str("auth")
        .ok_or_else(|| VerifyError::new("ERR_AUTH_SHAPE", "missing auth"))?;
    need(auth.as_map().is_some(), "ERR_AUTH_SHAPE", "auth must be map")?;

    if prof == PROFILE_AILEE_COSE {
        let a_keys: BTreeSet<&str> = auth.as_map().unwrap().iter().filter_map(|(k, _)| k.as_str()).collect();
        need(
            a_keys == BTreeSet::from(["kind", "pair"])
                && auth.map_get_str("kind").and_then(|v| v.as_str()) == Some("cose_pair_v1"),
            "ERR_AUTH_SHAPE",
            "invalid cose_pair_v1 container",
        )?;
        let pair = auth
            .map_get_str("pair")
            .and_then(|v| v.as_array())
            .ok_or_else(|| VerifyError::new("ERR_HYBRID_PAIR_INCOMPLETE", "pair must be array"))?;
        need(
            pair.len() == 2
                && pair[0].as_bytes().map(|b| !b.is_empty()).unwrap_or(false)
                && pair[1].as_bytes().map(|b| !b.is_empty()).unwrap_or(false),
            "ERR_HYBRID_PAIR_INCOMPLETE",
            "both Ed25519 and ML-DSA-65 envelopes required",
        )?;
    } else {
        let a_keys: BTreeSet<&str> = auth.as_map().unwrap().iter().filter_map(|(k, _)| k.as_str()).collect();
        need(
            a_keys == BTreeSet::from(["bundle", "kind"])
                && auth.map_get_str("kind").and_then(|v| v.as_str()) == Some("vcp_hybrid_v1")
                && auth.map_get_str("bundle").and_then(|v| v.as_map()).is_some(),
            "ERR_AUTH_SHAPE",
            "invalid vcp_hybrid_v1 container",
        )?;
    }

    let signer_entry = entries
        .iter()
        .find(|e| {
            e.get("node_id").and_then(|v| v.as_str()) == Some(sender_id)
                && e.get("tls_spki_sha256").and_then(|v| v.as_str()) == Some(sender_spki)
        })
        .ok_or_else(|| VerifyError::new("ERR_PEER_NOT_ALLOWLISTED", "sender not allowlisted"))?;

    let ed_pub = decode_hex_exact(
        signer_entry.get("ed25519_pub_hex").and_then(|v| v.as_str()).unwrap_or(""),
        Some(ED25519_PUB_BYTES),
    )?;
    let pq_pub = decode_hex_exact(
        signer_entry.get("mldsa65_pub_hex").and_then(|v| v.as_str()).unwrap_or(""),
        Some(MLDSA65_PUB_BYTES),
    )?;

    if prof == PROFILE_AILEE_COSE {
        let pair = auth.map_get_str("pair").and_then(|v| v.as_array()).unwrap();
        let kind = kind_by_msg_and_ver(ver, outer_msg_type);
        metrics.crypto_verifications += 1;
        verify_ailee_cose_pair(
            pair[0].as_bytes().unwrap(),
            pair[1].as_bytes().unwrap(),
            &ed_pub,
            &pq_pub,
            payload_cbor,
            "issuer",
            epoch,
            &kind,
            Some("application/cbor"),
            true,
            b"",
        )?;
    } else {
        let bundle = auth.map_get_str("bundle").unwrap();
        metrics.crypto_verifications += 1;
        verify_vcp_hybrid_bundle_cbor(
            bundle,
            payload_cbor,
            &ed_pub,
            &pq_pub,
            epoch,
            Some("vcp-executor"),
            now,
            crate::crypto::VCP_CTX,
        )?;
    }

    Ok((true, "OK".to_string()))
}

pub fn canonical_request_digest_hex(canonical_request_bytes: &[u8]) -> String {
    let mut pre = Vec::with_capacity(17 + canonical_request_bytes.len());
    pre.extend_from_slice(b"ailee-42b-req-v1\0");
    pre.extend_from_slice(canonical_request_bytes);
    sha256_hex(&pre)
}

pub fn slot_key_hex(issuer: &str, executor: &str, epoch: i128, nonce: &str) -> Result<String> {
    let cbor = encode_cbor(&CborValue::Array(vec![
        CborValue::Text(issuer.to_string()),
        CborValue::Text(executor.to_string()),
        CborValue::Int(epoch),
        CborValue::Text(nonce.to_string()),
    ]))?;
    let mut pre = Vec::with_capacity(18 + cbor.len());
    pre.extend_from_slice(b"ailee-42b-slot-v1\0");
    pre.extend_from_slice(&cbor);
    Ok(sha256_hex(&pre))
}

pub fn idempotency_key_hex(
    issuer: &str,
    executor: &str,
    req_digest: &str,
    epoch: i128,
    nonce: &str,
) -> Result<String> {
    let cbor = encode_cbor(&CborValue::Array(vec![
        CborValue::Text(issuer.to_string()),
        CborValue::Text(executor.to_string()),
        CborValue::Text(req_digest.to_string()),
        CborValue::Int(epoch),
        CborValue::Text(nonce.to_string()),
    ]))?;
    let mut pre = Vec::with_capacity(18 + cbor.len());
    pre.extend_from_slice(b"ailee-42b-idem-v1\0");
    pre.extend_from_slice(&cbor);
    Ok(sha256_hex(&pre))
}

pub fn validate_idempotency_conflict_reject(payload_obj: &Value) -> Result<()> {
    let obj = payload_obj
        .as_object()
        .ok_or_else(|| VerifyError::new("ERR_REJECT_PAYLOAD_TYPE", "reject payload must be object"))?;
    let allowed = BTreeSet::from([
        "authority_granted",
        "detail",
        "epoch",
        "error_code",
        "idempotency_key",
        "msg_type",
        "nonce",
        "pre_auth",
        "profile_id",
        "protocol_version",
        "receiver_node_id",
        "sender_node_id",
        "sender_tls_spki_sha256",
        "slot_key",
    ]);
    let actual: BTreeSet<&str> = obj.keys().map(|s| s.as_str()).collect();
    let extra: Vec<&str> = actual.difference(&allowed).copied().collect();
    need(
        extra.is_empty(),
        "ERR_IDEMPOTENCY_CONFLICT_LEAKAGE",
        format!("forbidden extra keys: {extra:?}"),
    )?;
    let missing: Vec<&str> = allowed.difference(&actual).copied().collect();
    need(
        missing.is_empty(),
        "ERR_IDEMPOTENCY_CONFLICT_SHAPE",
        format!("missing keys: {missing:?}"),
    )?;
    need(
        obj.get("msg_type").and_then(|v| v.as_str()) == Some("WireReject"),
        "ERR_IDEMPOTENCY_CONFLICT_SHAPE",
        "msg_type must be WireReject",
    )?;
    need(
        obj.get("error_code").and_then(|v| v.as_str()) == Some("IDEMPOTENCY_CONFLICT"),
        "ERR_IDEMPOTENCY_CONFLICT_SHAPE",
        "error_code must be IDEMPOTENCY_CONFLICT",
    )?;
    need(
        obj.get("authority_granted") == Some(&Value::Bool(false)),
        "ERR_AUTHORITY_BOUNDARY",
        "authority_granted must be false",
    )?;
    need(
        obj.get("pre_auth") == Some(&Value::Bool(false)),
        "ERR_IDEMPOTENCY_CONFLICT_SHAPE",
        "pre_auth must be false",
    )?;
    decode_hex_exact(obj.get("slot_key").and_then(|v| v.as_str()).unwrap_or(""), Some(32))?;
    decode_hex_exact(obj.get("idempotency_key").and_then(|v| v.as_str()).unwrap_or(""), Some(32))?;
    decode_hex_exact(
        obj.get("sender_tls_spki_sha256").and_then(|v| v.as_str()).unwrap_or(""),
        Some(32),
    )?;
    Ok(())
}

pub fn validate_terminal_transition(
    current_state: &str,
    proposed_state: &str,
    current_receipt_sha256: Option<&str>,
    proposed_receipt_sha256: Option<&str>,
) -> Result<()> {
    let terminal = ["VERIFIED_SUCCESS", "VERIFIED_EXECUTION_FAILURE", "TERMINAL_HOLD"];
    let active = ["ADMITTED_PRE_SPAWN", "WORKER_ARMED", "EXECUTING"];
    if terminal.contains(&current_state) {
        need(
            proposed_state == current_state,
            "ERR_TERMINAL_STATE_IMMUTABLE",
            format!("cannot transition {current_state} -> {proposed_state}"),
        )?;
        if let (Some(c_sha), Some(p_sha)) = (current_receipt_sha256, proposed_receipt_sha256) {
            need(
                c_sha == p_sha,
                "ERR_TERMINAL_RECEIPT_MUTATED",
                "verbatim persisted receipt bytes differ",
            )?;
        }
        return Ok(());
    }
    need(
        active.contains(&proposed_state) || terminal.contains(&proposed_state),
        "ERR_INVALID_STATE",
        format!("invalid state {proposed_state}"),
    )
}

/// Strictly validate canonical request CBOR, bounds, input digest, and optional module allowlist.
pub fn validate_canonical_request_bytes(
    canonical_request_bytes: &[u8],
    input_bytes: &[u8],
    allowed_wasm_sha256: Option<&BTreeSet<String>>,
    expected_protocol_version: Option<&str>,
) -> Result<(Value, String)> {
    need(
        input_bytes.len() <= 8,
        "ERR_INPUT_TOO_LARGE",
        "input_bytes exceeds 8 bytes",
    )?;
    let decoded = decode_cbor(canonical_request_bytes, false)?;
    let cbor_map = decoded
        .as_map()
        .ok_or_else(|| VerifyError::new("ERR_CANONICAL_REQUEST_SHAPE", "canonical_request must be map"))?;
    let mut actual_keys: BTreeSet<&str> = BTreeSet::new();
    for (k, _) in cbor_map {
        let ks = k
            .as_str()
            .ok_or_else(|| VerifyError::new("ERR_CANONICAL_REQUEST_SHAPE", "canonical_request keys must be text"))?;
        actual_keys.insert(ks);
    }
    let expected_keys: BTreeSet<&str> = CANONICAL_REQUEST_KEYS.iter().copied().collect();
    need(
        actual_keys == expected_keys && cbor_map.len() == expected_keys.len(),
        "ERR_CANONICAL_REQUEST_SHAPE",
        "canonical_request keys mismatch",
    )?;
    need(
        encode_cbor(&decoded)? == canonical_request_bytes,
        "ERR_CANONICAL_REQUEST_NONCANONICAL",
        "canonical_request not deterministic CBOR",
    )?;

    let ver = cbor_req_str(&decoded, "protocol_version", "ERR_VERSION_MISMATCH", "protocol_version must be text")?;
    need(
        ver == PROTOCOL_VERSION_42B || ver == PROTOCOL_VERSION_42D,
        "ERR_VERSION_MISMATCH",
        format!("unsupported canonical_request protocol_version {ver}"),
    )?;
    if let Some(exp) = expected_protocol_version {
        need(ver == exp, "ERR_VERSION_MISMATCH", format!("expected {exp}, got {ver}"))?;
    }
    need(
        cbor_req_str(&decoded, "profile_id", "ERR_PROFILE_MISMATCH", "profile_id must be text")? == PROFILE_AILEE_COSE,
        "ERR_PROFILE_MISMATCH",
        "canonical_request profile_id mismatch",
    )?;

    let timeout_ms = cbor_req_int(
        &decoded,
        "execution_timeout_ms",
        "ERR_REQUEST_TIMEOUT_BOUNDS",
        "execution_timeout_ms must be integer",
    )?;
    need(
        (1..=30_000).contains(&timeout_ms),
        "ERR_REQUEST_TIMEOUT_BOUNDS",
        "execution_timeout_ms out of bounds",
    )?;
    let fuel = cbor_req_int(&decoded, "fuel_limit", "ERR_REQUEST_FUEL_BOUNDS", "fuel_limit must be integer")?;
    need(
        (1..=1_000_000_000).contains(&fuel),
        "ERR_REQUEST_FUEL_BOUNDS",
        "fuel_limit out of bounds",
    )?;
    let mem = cbor_req_int(
        &decoded,
        "memory_limit_bytes",
        "ERR_REQUEST_MEMORY_BOUNDS",
        "memory_limit_bytes must be integer",
    )?;
    need(
        (4096..=16_777_216).contains(&mem),
        "ERR_REQUEST_MEMORY_BOUNDS",
        "memory_limit_bytes out of bounds",
    )?;
    let max_out = cbor_req_int(
        &decoded,
        "max_output_bytes",
        "ERR_REQUEST_OUTPUT_BOUNDS",
        "max_output_bytes must be integer",
    )?;
    need(
        (1..=4096).contains(&max_out),
        "ERR_REQUEST_OUTPUT_BOUNDS",
        "max_output_bytes out of bounds",
    )?;

    let mod_sha = decoded
        .map_get_str("wasm_module_sha256")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_CANONICAL_REQUEST_SHAPE", "wasm_module_sha256 must be text"))?;
    need(
        is_lower_hex_64(mod_sha),
        "ERR_UNKNOWN_WASM_MODULE",
        "wasm_module_sha256 must be 64 lowercase hex chars",
    )?;
    if let Some(catalog) = allowed_wasm_sha256 {
        need(
            catalog.contains(mod_sha),
            "ERR_UNKNOWN_WASM_MODULE",
            "wasm_module_sha256 not in pinned catalog",
        )?;
    }

    let in_dig = decoded
        .map_get_str("input_digest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_CANONICAL_REQUEST_SHAPE", "input_digest must be text"))?;
    need(
        is_lower_hex_64(in_dig) && in_dig == sha256_hex(input_bytes),
        "ERR_INPUT_DIGEST_MISMATCH",
        "input_bytes SHA-256 != input_digest",
    )?;

    let obj = decoded.to_json()?;
    Ok((obj, canonical_request_digest_hex(canonical_request_bytes)))
}

fn cbor_str_eq(map: &CborValue, key: &str, expected: &str) -> bool {
    map.map_get_str(key).and_then(|v| v.as_str()) == Some(expected)
}

fn fields_allowed(map: &CborValue, required: &[&str], optional: &[&str]) -> bool {
    map.as_map().is_some_and(|pairs| {
        required.iter().all(|key| map.map_get_str(key).is_some())
            && pairs.iter().all(|(key, _)| {
                key.as_str().is_some_and(|key| required.contains(&key) || optional.contains(&key))
            })
    })
}

fn cbor_uint(value: &CborValue) -> Option<u64> {
    u64::try_from(value.as_int()?).ok()
}

fn optional_uints(map: &CborValue, keys: &[&str]) -> bool {
    keys.iter().all(|key| map.map_get_str(key).is_none_or(|v| cbor_uint(v).is_some()))
}

fn dispatch_grant_shape(g: &CborValue) -> bool {
    fields_allowed(g, &[
        "canonical_request_bytes", "canonical_request_digest", "epoch", "idempotency_key",
        "input_bytes", "msg_type", "nonce", "profile_id", "protocol_version",
        "receiver_node_id", "sender_node_id", "sender_tls_spki_sha256", "slot_key",
    ], &["advisory_utc_ns", "sequence_no"])
        && optional_uints(g, &["advisory_utc_ns"])
        && g.map_get_str("sequence_no").is_none_or(|v| cbor_uint(v).is_some_and(|n| n > 0))
}

fn execution_receipt_shape(r: &CborValue, executor_pq_hex: &str) -> bool {
    fields_allowed(r, &[
        "ailee_grant_pair_digest", "canonical_request_digest", "epoch", "gas_used",
        "idempotency_key", "msg_type", "nonce", "outcome", "output_hex", "profile_id",
        "protocol_version", "reason", "receiver_node_id", "sender_ed25519_pub_hex",
        "sender_node_id", "sender_tls_spki_sha256", "slot_key",
    ], &[
        "advisory_utc_ns", "exec_deadline_mono_ms", "exec_elapsed_mono_ms", "execution_time_ms",
        "output_digest", "promotion_allowed", "sender_mldsa65_pub_hex", "sequence_no", "spawn_count",
    ]) && optional_uints(r, &[
        "advisory_utc_ns", "exec_deadline_mono_ms", "exec_elapsed_mono_ms", "execution_time_ms",
    ])
        && r.map_get_str("sequence_no").is_none_or(|v| cbor_uint(v).is_some_and(|n| n > 0))
        && r.map_get_str("spawn_count").is_none_or(|v| cbor_uint(v).is_some_and(|n| n <= 1))
        && r.map_get_str("gas_used").is_some_and(|v| *v == CborValue::Null || cbor_uint(v).is_some())
        && r.map_get_str("output_hex").is_some_and(|v| *v == CborValue::Null || v.as_str().is_some())
        && r.map_get_str("reason").and_then(CborValue::as_str).is_some()
        && r.map_get_str("output_digest").is_none_or(|v| v.as_str().is_some_and(is_lower_hex_64))
        && r.map_get_str("sender_mldsa65_pub_hex").is_none_or(|v| v.as_str() == Some(executor_pq_hex))
}

/// Evaluate all 4 independent trust axes for a DispatchGrant / ExecutionReceipt pair.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_four_axes(
    grant_pair_bytes: &[&[u8]],
    grant_payload_cbor: &[u8],
    grant_epoch: u64,
    receipt_bundle: &Value,
    receipt_payload_cbor: &[u8],
    receipt_epoch: u64,
    issuer_entry: &Value,
    executor_entry: &Value,
    expected_binding: &Value,
    dispatch_kind: &str,
    expected_protocol_version: &str,
    now: Option<u64>,
) -> Result<Value> {
    let iss_ed_hex = issuer_entry["ed25519_pub_hex"].as_str().unwrap_or("");
    let iss_pq_hex = issuer_entry["mldsa65_pub_hex"].as_str().unwrap_or("");
    let exe_ed_hex = executor_entry["ed25519_pub_hex"].as_str().unwrap_or("");
    let exe_pq_hex = executor_entry["mldsa65_pub_hex"].as_str().unwrap_or("");

    let iss_ed = decode_hex_exact(iss_ed_hex, Some(ED25519_PUB_BYTES))?;
    let iss_pq = decode_hex_exact(iss_pq_hex, Some(MLDSA65_PUB_BYTES))?;
    let exe_ed = decode_hex_exact(exe_ed_hex, Some(ED25519_PUB_BYTES))?;
    let exe_pq = decode_hex_exact(exe_pq_hex, Some(MLDSA65_PUB_BYTES))?;

    let grant_cbor = decode_cbor(grant_payload_cbor, false).ok().filter(|cv| {
        cv.as_map().is_some()
            && encode_cbor(cv).is_ok_and(|re| re.as_slice() == grant_payload_cbor)
    });

    let ailee_valid = grant_cbor.is_some()
        && grant_pair_bytes.len() == 2
        && verify_ailee_cose_pair(
            grant_pair_bytes[0],
            grant_pair_bytes[1],
            &iss_ed,
            &iss_pq,
            grant_payload_cbor,
            "issuer",
            grant_epoch,
            dispatch_kind,
            Some("application/cbor"),
            true,
            b"",
        )
        .is_ok();

    let receipt_cbor = decode_cbor(receipt_payload_cbor, false).ok().filter(|cv| {
        cv.as_map().is_some()
            && encode_cbor(cv).is_ok_and(|re| re.as_slice() == receipt_payload_cbor)
    });

    let vcp_valid = receipt_cbor.as_ref().is_some_and(|rc| {
        cbor_str_eq(rc, "sender_ed25519_pub_hex", exe_ed_hex)
            && verify_vcp_hybrid_bundle_json(
                receipt_bundle,
                receipt_payload_cbor,
                &exe_ed,
                &exe_pq,
                receipt_epoch,
                Some("vcp-executor"),
                now,
                crate::crypto::VCP_CTX,
            )
            .is_ok()
    });

    let keys_distinct = assert_raw_keys_distinct(&[issuer_entry.clone(), executor_entry.clone()]).is_ok();

    let pair_dig = if grant_pair_bytes.len() == 2 {
        cose_pair_digest_hex(grant_pair_bytes[0], grant_pair_bytes[1])
    } else {
        String::new()
    };

    let shared_binding = (|| -> Option<bool> {
        let rc = receipt_cbor.as_ref()?;
        let gc = grant_cbor.as_ref()?;
        let iss_node = json_req_nonempty_str(issuer_entry, "node_id")?;
        let exe_node = json_req_nonempty_str(executor_entry, "node_id")?;
        if iss_node == exe_node {
            return Some(false);
        }
        let iss_spki = json_req_lower_hex_64(issuer_entry, "tls_spki_sha256")?;
        let exe_spki = json_req_lower_hex_64(executor_entry, "tls_spki_sha256")?;
        if iss_spki == exe_spki || !matches!(expected_protocol_version, PROTOCOL_VERSION_42B | PROTOCOL_VERSION_42D)
            || dispatch_kind != kind_by_msg_and_ver(expected_protocol_version, "DispatchGrant")
        {
            return Some(false);
        }
        let exp_slot = json_req_lower_hex_64(expected_binding, "slot_key")?;
        let exp_idem = json_req_lower_hex_64(expected_binding, "idempotency_key")?;
        let exp_req = json_req_lower_hex_64(expected_binding, "canonical_request_digest")?;
        let exp_nonce = json_req_nonempty_str(expected_binding, "nonce")?;
        let exp_epoch = expected_binding.get("epoch").and_then(Value::as_u64).filter(|&e| e >= 1)?;
        let expected_grant_digest = json_req_lower_hex_64(expected_binding, "ailee_grant_pair_digest")?;
        let req_bytes = gc.map_get_str("canonical_request_bytes")?.as_bytes()?;
        let input = gc.map_get_str("input_bytes")?.as_bytes()?;
        let (_, request_digest) =
            validate_canonical_request_bytes(req_bytes, input, None, Some(expected_protocol_version)).ok()?;
        if expected_grant_digest != pair_dig || request_digest != exp_req || exp_nonce.len() > 128
            || slot_key_hex(iss_node, exe_node, i128::from(exp_epoch), exp_nonce).ok()?.as_str() != exp_slot
            || idempotency_key_hex(iss_node, exe_node, exp_req, i128::from(exp_epoch), exp_nonce).ok()?.as_str() != exp_idem
        {
            return Some(false);
        }

        let grant_matches = dispatch_grant_shape(gc)
            && cbor_str_eq(gc, "slot_key", exp_slot)
            && cbor_str_eq(gc, "idempotency_key", exp_idem)
            && cbor_str_eq(gc, "canonical_request_digest", exp_req)
            && gc.map_get_str("epoch").and_then(cbor_uint) == Some(exp_epoch)
            && cbor_str_eq(gc, "nonce", exp_nonce)
            && cbor_str_eq(gc, "msg_type", "DispatchGrant")
            && cbor_str_eq(gc, "protocol_version", expected_protocol_version)
            && cbor_str_eq(gc, "profile_id", PROFILE_AILEE_COSE)
            && cbor_str_eq(gc, "sender_node_id", iss_node)
            && cbor_str_eq(gc, "receiver_node_id", exe_node)
            && cbor_str_eq(gc, "sender_tls_spki_sha256", iss_spki);

        let outcome = rc.map_get_str("outcome").and_then(CborValue::as_str)?;
        let terminal = ["VERIFIED_SUCCESS", "VERIFIED_EXECUTION_FAILURE", "TERMINAL_HOLD"];
        let promo_ok = rc.map_get_str("promotion_allowed").is_none_or(|v| match v {
            CborValue::Bool(allowed) => !allowed || outcome == "VERIFIED_SUCCESS",
            _ => false,
        });

        let receipt_matches = execution_receipt_shape(rc, exe_pq_hex)
            && cbor_str_eq(rc, "protocol_version", expected_protocol_version)
            && cbor_str_eq(rc, "profile_id", PROFILE_VCP_NATIVE)
            && cbor_str_eq(rc, "msg_type", "ExecutionReceipt")
            && cbor_str_eq(rc, "sender_node_id", exe_node)
            && cbor_str_eq(rc, "receiver_node_id", iss_node)
            && cbor_str_eq(rc, "sender_tls_spki_sha256", exe_spki)
            && cbor_str_eq(rc, "slot_key", exp_slot)
            && cbor_str_eq(rc, "idempotency_key", exp_idem)
            && cbor_str_eq(rc, "canonical_request_digest", exp_req)
            && cbor_str_eq(rc, "ailee_grant_pair_digest", expected_grant_digest)
            && rc.map_get_str("epoch").and_then(|v| v.as_int()) == Some(i128::from(exp_epoch))
            && cbor_str_eq(rc, "nonce", exp_nonce)
            && terminal.contains(&outcome)
            && promo_ok;

        Some(
            grant_epoch == exp_epoch
                && receipt_epoch == exp_epoch
                && grant_matches
                && receipt_matches,
        )
    })()
    .unwrap_or(false);

    let vector = [ailee_valid, vcp_valid, keys_distinct, shared_binding];
    let admitted = vector.iter().all(|&b| b);
    Ok(json!({
        "ailee_native_cose_valid": ailee_valid,
        "vcp_native_bundle_valid": vcp_valid,
        "raw_key_roles_distinct": keys_distinct,
        "shared_context_binding_valid": shared_binding,
        "verdict_vector": vector,
        "admitted": admitted,
    }))
}
