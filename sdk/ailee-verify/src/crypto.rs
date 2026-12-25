use std::collections::BTreeMap;
use std::collections::BTreeSet;

use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier as _};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::cbor::{decode_cbor, encode_cbor, CborValue};
use crate::error::{need, Result, VerifyError};

pub const ED_ALG: i128 = -19;
pub const PQ_ALG: i128 = -49;
pub const ED25519_PUB_BYTES: usize = 32;
pub const ED25519_SIG_BYTES: usize = 64;
pub const MLDSA65_PUB_BYTES: usize = 1952;
pub const MLDSA65_SIG_BYTES: usize = 3309;

pub const AILEE_HYBRID_PROFILE: &str = "AILEE_ED25519_AND_MLDSA65_V1";
pub const PROFILE_AILEE_COSE: &str = "ailee-hybrid-ed25519-mldsa65-v1";
pub const PROFILE_VCP_NATIVE: &str = "ambient-vcp-v4-hybrid-auth";
pub const VCP_SIG_DOMAIN: &[u8] = b"AMBIENT-VCP-V4-SIG-ENVELOPE-V1";
pub const VCP_ALG_ID: &str = "hybrid_ed25519_ml_dsa65";
pub const VCP_ALG_TAG: &[u8] = b"hybrid_ed25519_mldsa65";
pub const VCP_CTX: &[u8] = b"ambient-vcp-v4-hybrid-auth";

pub const COMMIT_DOMAIN: &[u8] = b"ailee-42e-commit-v1\0";
pub const VERTEX_DOMAIN: &[u8] = b"ailee-42e-vertex-v1\0";

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

fn sort_json(v: &Value) -> Value {
    match v {
        Value::Object(obj) => {
            let sorted: BTreeMap<String, Value> =
                obj.iter().map(|(k, val)| (k.clone(), sort_json(val))).collect();
            let mut out = Map::new();
            for (k, val) in sorted {
                out.insert(k, val);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sort_json).collect()),
        _ => v.clone(),
    }
}

pub fn raw_json(v: &Value) -> Result<Vec<u8>> {
    let sorted = sort_json(v);
    let mut bytes = serde_json::to_vec(&sorted)
        .map_err(|e| VerifyError::new("ERR_SCHEMA", format!("json encode: {e}")))?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn decode_hex_exact(s: &str, expected_len: Option<usize>) -> Result<Vec<u8>> {
    need(
        s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "ERR_HEX",
        "invalid hex encoding",
    )?;
    let out = hex::decode(s).map_err(|e| VerifyError::new("ERR_HEX", e.to_string()))?;
    if let Some(exp) = expected_len {
        need(out.len() == exp, "ERR_HEX_LEN", format!("{} != {exp}", out.len()))?;
    }
    Ok(out)
}

pub fn cose_key_thumbprint(alg: i128, pub_raw: &[u8]) -> Result<[u8; 32]> {
    let cbor = if alg == ED_ALG {
        need(pub_raw.len() == ED25519_PUB_BYTES, "ERR_ALLOWLIST_KEY_LEN", "Ed25519 pub != 32B")?;
        encode_cbor(&CborValue::Map(vec![
            (CborValue::Int(1), CborValue::Int(1)),
            (CborValue::Int(-1), CborValue::Int(6)),
            (CborValue::Int(-2), CborValue::Bytes(pub_raw.to_vec())),
        ]))?
    } else if alg == PQ_ALG {
        need(pub_raw.len() == MLDSA65_PUB_BYTES, "ERR_ALLOWLIST_KEY_LEN", "ML-DSA-65 pub != 1952B")?;
        encode_cbor(&CborValue::Map(vec![
            (CborValue::Int(1), CborValue::Int(7)),
            (CborValue::Int(3), CborValue::Int(PQ_ALG)),
            (CborValue::Int(-1), CborValue::Bytes(pub_raw.to_vec())),
        ]))?
    } else {
        return Err(VerifyError::new("ERR_COSE_ALG", format!("unsupported alg {alg}")));
    };
    Ok(sha256_bytes(&cbor))
}

pub fn cose_pair_digest_hex(ed_cose: &[u8], pq_cose: &[u8]) -> String {
    let mut pre = Vec::with_capacity(32 + ed_cose.len() + pq_cose.len());
    pre.extend_from_slice(b"ailee-vcp-cose-pair-v1\0");
    pre.extend_from_slice(&(ed_cose.len() as u32).to_be_bytes());
    pre.extend_from_slice(ed_cose);
    pre.extend_from_slice(&(pq_cose.len() as u32).to_be_bytes());
    pre.extend_from_slice(pq_cose);
    sha256_hex(&pre)
}

pub fn ailee_pair_id(
    ed_pub: &[u8],
    pq_pub: &[u8],
    epoch: u64,
    kind: &str,
    payload_bytes: &[u8],
) -> Result<String> {
    let ed_kid = hex::encode(cose_key_thumbprint(ED_ALG, ed_pub)?);
    let pq_kid = hex::encode(cose_key_thumbprint(PQ_ALG, pq_pub)?);
    let obj = serde_json::json!({
        "epoch": epoch,
        "ed_kid": ed_kid,
        "kind": kind,
        "payload_sha256": sha256_hex(payload_bytes),
        "pq_kid": pq_kid,
        "profile": AILEE_HYBRID_PROFILE,
    });
    Ok(sha256_hex(&raw_json(&obj)?))
}

#[allow(clippy::too_many_arguments)]
pub fn build_ailee_cose_protected_header(
    alg: i128,
    ed_pub: &[u8],
    pq_pub: &[u8],
    role_name: &str,
    epoch: u64,
    kind: &str,
    payload_bytes: &[u8],
    content_type: Option<&str>,
    extra_headers: &[(CborValue, CborValue)],
) -> Result<Vec<u8>> {
    let kid = if alg == ED_ALG {
        cose_key_thumbprint(ED_ALG, ed_pub)?
    } else {
        cose_key_thumbprint(PQ_ALG, pq_pub)?
    };
    let comp_kid = if alg == ED_ALG {
        cose_key_thumbprint(PQ_ALG, pq_pub)?
    } else {
        cose_key_thumbprint(ED_ALG, ed_pub)?
    };
    let mut crit = vec![
        CborValue::Text("ailee-hybrid-profile".into()),
        CborValue::Text("ailee-pair-id".into()),
        CborValue::Text("ailee-companion-kid".into()),
        CborValue::Text("ailee-epoch".into()),
    ];
    for (k, _) in extra_headers {
        if let CborValue::Text(s) = k {
            crit.push(CborValue::Text(s.clone()));
        }
    }
    let mut entries: Vec<(CborValue, CborValue)> = vec![
        (CborValue::Int(1), CborValue::Int(alg)),
        (CborValue::Int(2), CborValue::Array(crit)),
        (CborValue::Int(4), CborValue::Bytes(kid.to_vec())),
        (
            CborValue::Int(15),
            CborValue::Map(vec![
                (CborValue::Int(1), CborValue::Text(format!("urn:ailee:40j:{role_name}"))),
                (CborValue::Int(2), CborValue::Text(format!("urn:ailee:40j:{kind}"))),
            ]),
        ),
        (
            CborValue::Text("ailee-hybrid-profile".into()),
            CborValue::Text(AILEE_HYBRID_PROFILE.into()),
        ),
        (
            CborValue::Text("ailee-pair-id".into()),
            CborValue::Text(ailee_pair_id(ed_pub, pq_pub, epoch, kind, payload_bytes)?),
        ),
        (
            CborValue::Text("ailee-companion-kid".into()),
            CborValue::Bytes(comp_kid.to_vec()),
        ),
        (CborValue::Text("ailee-epoch".into()), CborValue::Int(i128::from(epoch))),
    ];
    if let Some(ct) = content_type {
        entries.push((CborValue::Int(3), CborValue::Text(ct.into())));
    }
    for (k, v) in extra_headers {
        entries.retain(|(ek, _)| ek != k);
        entries.push((k.clone(), v.clone()));
    }
    encode_cbor(&CborValue::Map(entries))
}

pub fn verify_ed25519(pub_raw: &[u8], msg: &[u8], sig_raw: &[u8]) -> Result<()> {
    let pk_arr: [u8; 32] = pub_raw
        .try_into()
        .map_err(|_| VerifyError::new("ERR_ALLOWLIST_KEY_LEN", "Ed25519 pub != 32B"))?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| VerifyError::new("ERR_SIGNATURE_INVALID", "Ed25519 sig != 64B"))?;
    let vk = EdVerifyingKey::from_bytes(&pk_arr)
        .map_err(|_| VerifyError::new("ERR_SIGNATURE_INVALID", "invalid Ed25519 public key"))?;
    let sig = EdSignature::from_bytes(&sig_arr);
    vk.verify_strict(msg, &sig)
        .map_err(|_| VerifyError::new("ERR_SIGNATURE_INVALID", "Ed25519 verification failed"))
}

pub fn verify_mldsa65(pub_raw: &[u8], msg: &[u8], sig_raw: &[u8], ctx: &[u8]) -> Result<()> {
    let pk_arr: [u8; MLDSA65_PUB_BYTES] = pub_raw
        .try_into()
        .map_err(|_| VerifyError::new("ERR_ALLOWLIST_KEY_LEN", "ML-DSA-65 pub != 1952B"))?;
    let sig_arr: [u8; MLDSA65_SIG_BYTES] = sig_raw
        .try_into()
        .map_err(|_| VerifyError::new("ERR_SIGNATURE_INVALID", "ML-DSA-65 sig != 3309B"))?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .map_err(|_| VerifyError::new("ERR_SIGNATURE_INVALID", "invalid ML-DSA-65 public key"))?;
    need(
        pk.verify(msg, &sig_arr, ctx),
        "ERR_SIGNATURE_INVALID",
        "ML-DSA-65 verification failed",
    )
}

pub struct CoseSingleVerified {
    pub alg: i128,
    pub uh: Vec<(CborValue, CborValue)>,
    pub payload: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
pub fn verify_ailee_cose_single(
    raw_cose: &[u8],
    ed_pub: &[u8],
    pq_pub: &[u8],
    role_name: &str,
    epoch: u64,
    kind: &str,
    content_type: Option<&str>,
    extra_headers: &[(CborValue, CborValue)],
    detached_payload: Option<&[u8]>,
    detached_context_payload: Option<&[u8]>,
    pq_context: &[u8],
) -> Result<CoseSingleVerified> {
    need(
        ed_pub.len() == ED25519_PUB_BYTES && pq_pub.len() == MLDSA65_PUB_BYTES,
        "ERR_ALLOWLIST_KEY_LEN",
        "invalid raw public key length",
    )?;
    let tagged = decode_cbor(raw_cose, true)?;
    let arr = match tagged {
        CborValue::Tag18(inner) => match *inner {
            CborValue::Array(a) if a.len() == 4 => a,
            _ => return Err(VerifyError::new("ERR_COSE_SHAPE", "COSE_Sign1 must have 4 elements")),
        },
        _ => return Err(VerifyError::new("ERR_COSE_SHAPE", "COSE_Sign1 must have tag 18")),
    };
    let ph = arr[0]
        .as_bytes()
        .ok_or_else(|| VerifyError::new("ERR_COSE_SHAPE", "ph must be bstr"))?;
    let uh = arr[1]
        .as_map()
        .ok_or_else(|| VerifyError::new("ERR_COSE_SHAPE", "uh must be map"))?
        .to_vec();
    let sig = arr[3]
        .as_bytes()
        .ok_or_else(|| VerifyError::new("ERR_COSE_SHAPE", "sig must be bstr"))?;

    let signed_payload = match detached_payload {
        Some(dp) => {
            need(arr[2] == CborValue::Null, "ERR_COSE_PAYLOAD", "detached COSE requires null payload")?;
            dp.to_vec()
        }
        None => arr[2]
            .as_bytes()
            .ok_or_else(|| VerifyError::new("ERR_COSE_PAYLOAD", "payload must be bstr"))?
            .to_vec(),
    };

    let ph_map = decode_cbor(ph, false)?;
    let alg = ph_map
        .map_get_int(1)
        .and_then(|v| v.as_int())
        .ok_or_else(|| VerifyError::new("ERR_COSE_ALG", "missing COSE alg"))?;
    need(alg == ED_ALG || alg == PQ_ALG, "ERR_COSE_ALG", format!("unsupported alg {alg}"))?;

    let ctx_pay = detached_context_payload.unwrap_or(&signed_payload);
    let exp_ph = build_ailee_cose_protected_header(
        alg,
        ed_pub,
        pq_pub,
        role_name,
        epoch,
        kind,
        ctx_pay,
        content_type,
        extra_headers,
    )?;
    need(ph == exp_ph.as_slice(), "ERR_SIGNATURE_INVALID", "COSE protected header mismatch")?;

    let preimage = encode_cbor(&CborValue::Array(vec![
        CborValue::Text("Signature1".into()),
        CborValue::Bytes(ph.to_vec()),
        CborValue::Bytes(Vec::new()),
        CborValue::Bytes(signed_payload.clone()),
    ]))?;

    if alg == ED_ALG {
        verify_ed25519(ed_pub, &preimage, sig)?;
    } else {
        verify_mldsa65(pq_pub, &preimage, sig, pq_context)?;
    }
    Ok(CoseSingleVerified {
        alg,
        uh,
        payload: signed_payload,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn verify_ailee_cose_pair(
    ed_cose: &[u8],
    pq_cose: &[u8],
    ed_pub: &[u8],
    pq_pub: &[u8],
    payload_bytes: &[u8],
    role_name: &str,
    epoch: u64,
    kind: &str,
    content_type: Option<&str>,
    require_empty_uh: bool,
    pq_context: &[u8],
) -> Result<()> {
    need(!ed_cose.is_empty() && !pq_cose.is_empty(), "ERR_HYBRID_PAIR_INCOMPLETE", "empty COSE item")?;
    let r0 = verify_ailee_cose_single(
        ed_cose,
        ed_pub,
        pq_pub,
        role_name,
        epoch,
        kind,
        content_type,
        &[],
        None,
        None,
        pq_context,
    )?;
    let r1 = verify_ailee_cose_single(
        pq_cose,
        ed_pub,
        pq_pub,
        role_name,
        epoch,
        kind,
        content_type,
        &[],
        None,
        None,
        pq_context,
    )?;
    need(r0.alg == ED_ALG && r1.alg == PQ_ALG, "ERR_COSE_ALG", "expected [Ed25519, ML-DSA-65]")?;
    need(
        r0.payload == payload_bytes && r1.payload == payload_bytes,
        "ERR_COSE_PAYLOAD",
        "signed payload mismatch",
    )?;
    if require_empty_uh {
        need(r0.uh.is_empty() && r1.uh.is_empty(), "ERR_COSE_SHAPE", "non-empty unprotected headers")?;
    }
    Ok(())
}

fn lp_le(buf: &mut Vec<u8>, b: &[u8]) {
    buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
    buf.extend_from_slice(b);
}

pub fn vcp_signature_preimage(
    signer_key_id: &str,
    epoch: u64,
    nonce: &str,
    expires_at: u64,
    payload_cbor: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + payload_cbor.len());
    lp_le(&mut out, VCP_SIG_DOMAIN);
    lp_le(&mut out, VCP_ALG_TAG);
    lp_le(&mut out, signer_key_id.as_bytes());
    out.extend_from_slice(&epoch.to_le_bytes());
    lp_le(&mut out, nonce.as_bytes());
    out.extend_from_slice(&expires_at.to_le_bytes());
    lp_le(&mut out, payload_cbor);
    out
}

pub fn verify_vcp_hybrid_bundle_cbor(
    bundle: &CborValue,
    payload_cbor: &[u8],
    ed_pub: &[u8],
    pq_pub: &[u8],
    expected_epoch: u64,
    signer_key_id: Option<&str>,
    now: Option<u64>,
    pq_context: &[u8],
) -> Result<()> {
    need(
        ed_pub.len() == ED25519_PUB_BYTES && pq_pub.len() == MLDSA65_PUB_BYTES,
        "ERR_ALLOWLIST_KEY_LEN",
        "invalid raw key length",
    )?;
    let alg = bundle
        .map_get_str("algorithm")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_VCP", "missing algorithm"))?;
    need(alg == VCP_ALG_ID, "ERR_VCP", "algorithm must be hybrid_ed25519_ml_dsa65")?;
    let skid = bundle
        .map_get_str("signer_key_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_VCP", "missing signer_key_id"))?;
    need(!skid.is_empty(), "ERR_VCP", "empty signer_key_id")?;
    if let Some(exp_skid) = signer_key_id {
        need(skid == exp_skid, "ERR_VCP", "signer_key_id mismatch")?;
    }
    let nonce = bundle
        .map_get_str("nonce")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_VCP", "missing nonce"))?;
    need(!nonce.is_empty(), "ERR_VCP", "empty nonce")?;
    let ep = bundle
        .map_get_str("epoch")
        .and_then(|v| v.as_int())
        .ok_or_else(|| VerifyError::new("ERR_VCP", "missing epoch"))?;
    need(ep == i128::from(expected_epoch), "ERR_VCP", "VCP epoch mismatch")?;
    let expires_at_i = bundle
        .map_get_str("expires_at")
        .and_then(|v| v.as_int())
        .ok_or_else(|| VerifyError::new("ERR_VCP_EXPIRED", "missing expires_at"))?;
    let expires_at = u64::try_from(expires_at_i)
        .map_err(|_| VerifyError::new("ERR_VCP_EXPIRED", "invalid expires_at"))?;
    need(expires_at > 0, "ERR_VCP_EXPIRED", "expires_at <= 0")?;
    if let Some(now_s) = now {
        need(now_s < expires_at, "ERR_VCP_EXPIRED", "VCP bundle expired")?;
    }
    let ed_sig = bundle
        .map_get_str("ed25519_sig")
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| VerifyError::new("ERR_VCP", "missing ed25519_sig"))?;
    let pq_sig = bundle
        .map_get_str("mldsa65_sig")
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| VerifyError::new("ERR_VCP", "missing mldsa65_sig"))?;
    let pre = vcp_signature_preimage(skid, expected_epoch, nonce, expires_at, payload_cbor);
    verify_ed25519(ed_pub, &pre, ed_sig)?;
    verify_mldsa65(pq_pub, &pre, pq_sig, pq_context)
}

pub fn verify_vcp_hybrid_bundle_json(
    bundle: &Value,
    payload_cbor: &[u8],
    ed_pub: &[u8],
    pq_pub: &[u8],
    expected_epoch: u64,
    signer_key_id: Option<&str>,
    now: Option<u64>,
    pq_context: &[u8],
) -> Result<()> {
    let obj = bundle
        .as_object()
        .ok_or_else(|| VerifyError::new("ERR_VCP", "bundle must be object"))?;
    let alg = obj.get("algorithm").and_then(|v| v.as_str()).unwrap_or("");
    need(alg == VCP_ALG_ID, "ERR_VCP", "algorithm mismatch")?;
    let skid = obj.get("signer_key_id").and_then(|v| v.as_str()).unwrap_or("");
    need(!skid.is_empty(), "ERR_VCP", "empty signer_key_id")?;
    if let Some(exp_skid) = signer_key_id {
        need(skid == exp_skid, "ERR_VCP", "signer_key_id mismatch")?;
    }
    let nonce = obj.get("nonce").and_then(|v| v.as_str()).unwrap_or("");
    need(!nonce.is_empty(), "ERR_VCP", "empty nonce")?;
    let ep = obj
        .get("epoch")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| VerifyError::new("ERR_VCP", "missing epoch"))?;
    need(ep == expected_epoch, "ERR_VCP", "epoch mismatch")?;
    let expires_at = obj
        .get("expires_at")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| VerifyError::new("ERR_VCP_EXPIRED", "missing expires_at"))?;
    need(expires_at > 0, "ERR_VCP_EXPIRED", "expires_at <= 0")?;
    if let Some(now_s) = now {
        need(now_s < expires_at, "ERR_VCP_EXPIRED", "VCP bundle expired")?;
    }
    let ed_sig = extract_sig_json(obj, "ed25519_sig", "ed25519_sig_hex", ED25519_SIG_BYTES)?;
    let pq_sig = extract_sig_json(obj, "mldsa65_sig", "mldsa65_sig_hex", MLDSA65_SIG_BYTES)?;
    let pre = vcp_signature_preimage(skid, ep, nonce, expires_at, payload_cbor);
    verify_ed25519(ed_pub, &pre, &ed_sig)?;
    verify_mldsa65(pq_pub, &pre, &pq_sig, pq_context)
}

fn extract_sig_json(obj: &Map<String, Value>, raw_k: &str, hex_k: &str, exp_len: usize) -> Result<Vec<u8>> {
    if let Some(s) = obj.get(hex_k).and_then(|v| v.as_str()) {
        return decode_hex_exact(s, Some(exp_len));
    }
    if let Some(arr) = obj.get(raw_k).and_then(|v| v.as_array()) {
        need(arr.len() == exp_len, "ERR_VCP", "sig array len mismatch")?;
        let mut out = Vec::with_capacity(exp_len);
        for b in arr {
            let u = b
                .as_u64()
                .filter(|&v| v <= 255)
                .ok_or_else(|| VerifyError::new("ERR_VCP", "invalid byte in sig array"))?;
            out.push(u as u8);
        }
        return Ok(out);
    }
    Err(VerifyError::new("ERR_VCP", format!("missing {raw_k}/{hex_k}")))
}

pub fn assert_raw_keys_distinct(roles: &[Value]) -> Result<()> {
    let mut seen_ed: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut seen_pq: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut seen_spki: BTreeSet<String> = BTreeSet::new();
    for role in roles {
        let obj = role
            .as_object()
            .ok_or_else(|| VerifyError::new("ERR_ALLOWLIST_SCHEMA", "role entry must be object"))?;
        if let Some(ed_hex) = obj
            .get("ed25519_pub_hex")
            .or_else(|| obj.get("ed_raw_hex"))
            .and_then(|v| v.as_str())
        {
            let ed_raw = decode_hex_exact(ed_hex, Some(ED25519_PUB_BYTES))?;
            need(seen_ed.insert(ed_raw), "ERR_RAW_KEY_ROLE_COLLISION", "duplicate Ed25519 public key")?;
        }
        if let Some(pq_hex) = obj
            .get("mldsa65_pub_hex")
            .or_else(|| obj.get("pq_raw_hex"))
            .and_then(|v| v.as_str())
        {
            let pq_raw = decode_hex_exact(pq_hex, Some(MLDSA65_PUB_BYTES))?;
            need(seen_pq.insert(pq_raw), "ERR_RAW_KEY_ROLE_COLLISION", "duplicate ML-DSA-65 public key")?;
        }
        if let Some(spki_hex) = obj.get("tls_spki_sha256").and_then(|v| v.as_str()) {
            decode_hex_exact(spki_hex, Some(32))?;
            need(seen_spki.insert(spki_hex.to_string()), "ERR_TLS_SPKI_COLLISION", "duplicate TLS SPKI")?;
        }
    }
    Ok(())
}

pub fn compute_field_commitment(field_tag: &str, salt_32b: &[u8], value: &Value) -> Result<String> {
    need(salt_32b.len() == 32, "ERR_OPENING_COMMITMENT_MISMATCH", "salt must be 32B")?;
    let cbor_val = CborValue::from_json(value)?;
    let val_cbor = encode_cbor(&cbor_val)?;
    let mut pre = Vec::with_capacity(COMMIT_DOMAIN.len() + field_tag.len() + 32 + val_cbor.len());
    pre.extend_from_slice(COMMIT_DOMAIN);
    pre.extend_from_slice(field_tag.as_bytes());
    pre.extend_from_slice(salt_32b);
    pre.extend_from_slice(&val_cbor);
    Ok(sha256_hex(&pre))
}

pub fn compute_public_event_id(
    salt_vertex_32b: &[u8],
    commit_grant_ref: &str,
    commit_workload_spec: &str,
    commit_io_pair: &str,
) -> Result<String> {
    need(salt_vertex_32b.len() == 32, "ERR_OPENING_COMMITMENT_MISMATCH", "vertex salt must be 32B")?;
    let tuple_cbor = encode_cbor(&CborValue::Array(vec![
        CborValue::Text(commit_grant_ref.to_string()),
        CborValue::Text(commit_workload_spec.to_string()),
        CborValue::Text(commit_io_pair.to_string()),
    ]))?;
    let mut pre = Vec::with_capacity(VERTEX_DOMAIN.len() + 32 + tuple_cbor.len());
    pre.extend_from_slice(VERTEX_DOMAIN);
    pre.extend_from_slice(salt_vertex_32b);
    pre.extend_from_slice(&tuple_cbor);
    Ok(sha256_hex(&pre))
}
