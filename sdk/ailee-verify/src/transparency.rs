use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde_json::{json, Value};

use crate::cbor::{decode_cbor, CborValue};
use crate::crypto::{
    cose_pair_digest_hex, decode_hex_exact, raw_json, sha256_bytes, sha256_hex,
    verify_ailee_cose_pair, verify_ailee_cose_single, verify_ed25519, ED_ALG, PQ_ALG,
};
use crate::error::{need, Result, VerifyError};

pub const ORIGIN: &str = "ailee.invalid/42c-log";
pub const WITNESS_IDS: [&str; 7] = ["w0", "w1", "w2", "w3", "w4", "w5", "w6"];

fn split_pow2(n: usize) -> usize {
    let highest = 1usize << (usize::BITS - 1 - n.leading_zeros());
    if highest < n {
        highest
    } else {
        highest >> 1
    }
}

pub fn merkle_leaf(entry: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + entry.len());
    buf.push(0x00);
    buf.extend_from_slice(entry);
    sha256_bytes(&buf)
}

pub fn merkle_parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    sha256_bytes(&buf)
}

pub fn merkle_root(entries: &[Vec<u8>]) -> [u8; 32] {
    if entries.is_empty() {
        return sha256_bytes(b"");
    }
    if entries.len() == 1 {
        return merkle_leaf(&entries[0]);
    }
    let k = split_pow2(entries.len());
    let left = merkle_root(&entries[..k]);
    let right = merkle_root(&entries[k..]);
    merkle_parent(&left, &right)
}

pub fn verify_merkle_inclusion(
    entry: &[u8],
    n: usize,
    idx: usize,
    path: &[&[u8]],
) -> Result<[u8; 32]> {
    need((1..=128).contains(&n) && idx < n, "ERR_INCLUSION_PATH", "invalid inclusion bounds")?;
    need(n == 1 || !path.is_empty(), "ERR_INCLUSION_PATH", "empty path for n >= 2")?;
    for p in path {
        need(p.len() == 32, "ERR_INCLUSION_PATH", "path element != 32B")?;
    }

    fn rec(entry: &[u8], path: &[&[u8]], sz: usize, i: usize, j: &mut usize) -> Result<[u8; 32]> {
        if sz == 1 {
            return Ok(merkle_leaf(entry));
        }
        let k = split_pow2(sz);
        if i < k {
            let left = rec(entry, path, k, i, j)?;
            need(*j < path.len(), "ERR_INCLUSION_PATH", "short inclusion path")?;
            let right: [u8; 32] = path[*j].try_into().unwrap();
            *j += 1;
            Ok(merkle_parent(&left, &right))
        } else {
            let right = rec(entry, path, sz - k, i - k, j)?;
            need(*j < path.len(), "ERR_INCLUSION_PATH", "short inclusion path")?;
            let left: [u8; 32] = path[*j].try_into().unwrap();
            *j += 1;
            Ok(merkle_parent(&left, &right))
        }
    }

    let mut j = 0;
    let root = rec(entry, path, n, idx, &mut j)?;
    need(j == path.len(), "ERR_INCLUSION_PATH", "extra inclusion path hash")?;
    Ok(root)
}

pub fn verify_merkle_consistency(
    m: usize,
    n: usize,
    old_root: &[u8; 32],
    new_root: &[u8; 32],
    path: &[Vec<u8>],
) -> Result<()> {
    need(
        1 <= m && m < n && n <= 128 && !path.is_empty() && path.iter().all(|p| p.len() == 32),
        "ERR_CONS_BOUNDS",
        "invalid RFC 9162 consistency shape",
    )?;
    let mut fn_idx = m - 1;
    let mut sn_idx = n - 1;
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn_idx >>= 1;
    }
    let mut j = 0usize;
    let (mut fr, mut sr) = if fn_idx == 0 {
        (*old_root, *old_root)
    } else {
        let first: [u8; 32] = path[0].as_slice().try_into().unwrap();
        j = 1;
        (first, first)
    };
    while j < path.len() {
        need(sn_idx != 0, "ERR_CONSISTENCY_MISMATCH", "extra consistency hash")?;
        let c: [u8; 32] = path[j].as_slice().try_into().unwrap();
        j += 1;
        if (fn_idx & 1) == 1 || fn_idx == sn_idx {
            fr = merkle_parent(&c, &fr);
            sr = merkle_parent(&c, &sr);
            while fn_idx != 0 && (fn_idx & 1) == 0 {
                fn_idx >>= 1;
                sn_idx >>= 1;
            }
        } else {
            sr = merkle_parent(&sr, &c);
        }
        fn_idx >>= 1;
        sn_idx >>= 1;
    }
    need(
        sn_idx == 0 && &fr == old_root && &sr == new_root,
        "ERR_CONSISTENCY_MISMATCH",
        "RFC 9162 consistency root mismatch",
    )
}

pub fn verify_rfc9942_inclusion_receipt(
    receipt_bytes: &[u8],
    bare_entry: &[u8],
    ts_ed_pub: &[u8],
    ts_pq_pub: &[u8],
    expected_root: &[u8; 32],
    expected_size: usize,
    expected_index: usize,
    expected_alg: i128,
) -> Result<()> {
    let tagged = decode_cbor(receipt_bytes, true)?;
    let arr = match tagged {
        CborValue::Tag18(inner) => match *inner {
            CborValue::Array(a) if a.len() == 4 => a,
            _ => return Err(VerifyError::new("ERR_COSE_SHAPE", "receipt COSE_Sign1 != 4")),
        },
        _ => return Err(VerifyError::new("ERR_COSE_SHAPE", "receipt must be tag 18")),
    };
    need(arr[2] == CborValue::Null, "ERR_COSE_PAYLOAD", "detached receipt payload != null")?;
    let uh = arr[1]
        .as_map()
        .ok_or_else(|| VerifyError::new("ERR_COSE_SHAPE", "uh must be map"))?;
    need(
        uh.len() == 1 && uh[0].0 == CborValue::Int(396),
        "ERR_COSE_SHAPE",
        "missing RFC 9942 VDP header 396",
    )?;
    let vdp = uh[0]
        .1
        .as_map()
        .ok_or_else(|| VerifyError::new("ERR_COSE_SHAPE", "header 396 must be map"))?;
    need(vdp.len() == 1 && vdp[0].0 == CborValue::Int(-1), "ERR_COSE_SHAPE", "missing VDP -1")?;
    let vdp_list = vdp[0]
        .1
        .as_array()
        .ok_or_else(|| VerifyError::new("ERR_COSE_SHAPE", "VDP -1 must be array"))?;
    need(vdp_list.len() == 1, "ERR_COSE_SHAPE", "VDP list len != 1")?;
    let proof_cbor = vdp_list[0]
        .as_bytes()
        .ok_or_else(|| VerifyError::new("ERR_COSE_SHAPE", "VDP proof must be bstr"))?;

    let proof_val = decode_cbor(proof_cbor, false)?;
    let p_arr = proof_val
        .as_array()
        .ok_or_else(|| VerifyError::new("ERR_INCLUSION_PATH", "proof must be array"))?;
    need(p_arr.len() == 3, "ERR_INCLUSION_PATH", "proof array != 3")?;
    let pn = usize::try_from(p_arr[0].as_int().unwrap_or(-1))
        .map_err(|_| VerifyError::new("ERR_INCLUSION_PATH", "bad tree_size"))?;
    let pidx = usize::try_from(p_arr[1].as_int().unwrap_or(-1))
        .map_err(|_| VerifyError::new("ERR_INCLUSION_PATH", "bad leaf_index"))?;
    let path_vals = p_arr[2]
        .as_array()
        .ok_or_else(|| VerifyError::new("ERR_INCLUSION_PATH", "bad path array"))?;
    need(
        pn == expected_size && pidx == expected_index,
        "ERR_INCLUSION_PATH",
        "tree_size or leaf_index mismatch",
    )?;
    let mut path_refs = Vec::with_capacity(path_vals.len());
    for v in path_vals {
        path_refs.push(
            v.as_bytes()
                .ok_or_else(|| VerifyError::new("ERR_INCLUSION_PATH", "path item != bytes"))?,
        );
    }
    let reconstructed = verify_merkle_inclusion(bare_entry, pn, pidx, &path_refs)?;
    need(&reconstructed == expected_root, "ERR_INCLUSION_PATH", "Merkle root mismatch")?;

    let ctx_json = raw_json(&json!({
        "kind": "RFC9162_INCLUSION",
        "entry_sha256": sha256_hex(bare_entry),
        "root": hex::encode(expected_root),
        "size": pn,
        "index": pidx,
    }))?;
    let extra = [
        (CborValue::Int(395), CborValue::Int(1)),
        (CborValue::Text("ailee-tree-size".into()), CborValue::Int(pn as i128)),
        (CborValue::Text("ailee-leaf-index".into()), CborValue::Int(pidx as i128)),
    ];
    let verified = verify_ailee_cose_single(
        receipt_bytes,
        ts_ed_pub,
        ts_pq_pub,
        "transparency",
        1,
        "inclusion",
        None,
        &extra,
        Some(expected_root),
        Some(&ctx_json),
        b"",
    )?;
    need(verified.alg == expected_alg, "ERR_COSE_ALG", "receipt alg mismatch")
}

pub fn verify_rfc9942_sidecar(
    sidecar_entry: &Value,
    bare_entry: &[u8],
    ts_ed_pub: &[u8],
    ts_pq_pub: &[u8],
    expected_root: &[u8; 32],
    expected_size: usize,
    expected_index: usize,
) -> Result<()> {
    let eid = sha256_hex(bare_entry);
    need(
        sidecar_entry.get("entry_id").and_then(|v| v.as_str()) == Some(eid.as_str()),
        "ERR_MISSING_PUBLIC_RECEIPT",
        "sidecar entry_id mismatch",
    )?;
    let ed_hex = sidecar_entry
        .get("ed_receipt_hex")
        .or_else(|| sidecar_entry.get("receipt_hex"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_MISSING_PUBLIC_RECEIPT", "missing ed_receipt_hex"))?;
    let pq_hex = sidecar_entry
        .get("pq_receipt_hex")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_MISSING_PUBLIC_RECEIPT", "missing pq_receipt_hex"))?;
    let wrapped_hex = sidecar_entry
        .get("wrapped_394_hex")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_MISSING_PUBLIC_RECEIPT", "missing wrapped_394_hex"))?;
    let ed_rc = decode_hex_exact(ed_hex, None)?;
    let pq_rc = decode_hex_exact(pq_hex, None)?;
    let wrapped = decode_hex_exact(wrapped_hex, None)?;

    let tb = decode_cbor(bare_entry, true)?;
    let tw = decode_cbor(&wrapped, true)?;
    let (tb_arr, tw_arr) = match (tb, tw) {
        (CborValue::Tag18(bi), CborValue::Tag18(wi)) => match (*bi, *wi) {
            (CborValue::Array(ba), CborValue::Array(wa)) if ba.len() == 4 && wa.len() == 4 => (ba, wa),
            _ => return Err(VerifyError::new("ERR_COSE_SHAPE", "invalid COSE array len")),
        },
        _ => return Err(VerifyError::new("ERR_COSE_SHAPE", "expected COSE tag 18")),
    };
    need(tb_arr[1] == CborValue::Map(vec![]), "ERR_COSE_SHAPE", "bare COSE uh != {}")?;
    need(
        tw_arr[0] == tb_arr[0] && tw_arr[2] == tb_arr[2] && tw_arr[3] == tb_arr[3],
        "ERR_COSE_SHAPE",
        "header 394 mutated bare COSE fields",
    )?;
    need(
        tw_arr[1]
            == CborValue::Map(vec![(
                CborValue::Int(394),
                CborValue::Array(vec![CborValue::Bytes(ed_rc.clone())]),
            )]),
        "ERR_COSE_SHAPE",
        "header 394 attachment mismatch",
    )?;

    verify_rfc9942_inclusion_receipt(
        &ed_rc,
        bare_entry,
        ts_ed_pub,
        ts_pq_pub,
        expected_root,
        expected_size,
        expected_index,
        ED_ALG,
    )?;
    verify_rfc9942_inclusion_receipt(
        &pq_rc,
        bare_entry,
        ts_ed_pub,
        ts_pq_pub,
        expected_root,
        expected_size,
        expected_index,
        PQ_ALG,
    )
}

fn decode_b64_strict(s: &str, exp_len: Option<usize>) -> Result<Vec<u8>> {
    let b = B64
        .decode(s.as_bytes())
        .map_err(|e| VerifyError::new("ERR_C2SP_FRAMING", e.to_string()))?;
    need(B64.encode(&b) == s, "ERR_C2SP_FRAMING", "noncanonical base64")?;
    if let Some(exp) = exp_len {
        need(b.len() == exp, "ERR_HEX_LEN", format!("{} != {exp}", b.len()))?;
    }
    Ok(b)
}

pub fn c2sp_key_id(name: &str, key_type: u8, raw_pub: &[u8]) -> [u8; 4] {
    let mut pre = Vec::with_capacity(name.len() + 2 + raw_pub.len());
    pre.extend_from_slice(name.as_bytes());
    pre.push(b'\n');
    pre.push(key_type);
    pre.extend_from_slice(raw_pub);
    let h = sha256_bytes(&pre);
    [h[0], h[1], h[2], h[3]]
}

#[derive(Debug)]
pub struct ParsedCheckpoint {
    pub size: usize,
    pub root: [u8; 32],
    pub body: Vec<u8>,
    pub body_sha256: String,
}

pub fn parse_c2sp_checkpoint_note(note_bytes: &[u8], log_ed_pub: &[u8]) -> Result<ParsedCheckpoint> {
    let s = std::str::from_utf8(note_bytes)
        .map_err(|e| VerifyError::new("ERR_C2SP_FRAMING", e.to_string()))?;
    need(
        !s.chars().any(|c| matches!(c as u32, 0x00..=0x09 | 0x0b..=0x1f | 0x7f)) && s.ends_with('\n'),
        "ERR_C2SP_FRAMING",
        "restricted LF encoding violated",
    )?;
    let pivot = s
        .rfind("\n\n")
        .ok_or_else(|| VerifyError::new("ERR_C2SP_FRAMING", "missing blank separator line"))?;
    let body_str = &s[..pivot + 1];
    let lines: Vec<&str> = body_str[..body_str.len() - 1].split('\n').collect();
    need(
        lines.len() == 3,
        "ERR_C2SP_EXTENSION_REJECTED",
        format!("expected 3-line checkpoint body, got {}", lines.len()),
    )?;
    need(lines[0] == ORIGIN, "ERR_C2SP_ORIGIN", "unexpected origin")?;
    let size_ok = lines[1] == "0"
        || (!lines[1].starts_with('0') && !lines[1].is_empty() && lines[1].bytes().all(|b| b.is_ascii_digit()));
    need(size_ok, "ERR_C2SP_SIZE", "noncanonical size")?;
    let sz: usize = lines[1]
        .parse()
        .map_err(|_| VerifyError::new("ERR_C2SP_SIZE", "invalid size"))?;
    need(sz <= 128, "ERR_C2SP_SIZE", "size exceeds 128")?;
    let root_vec = decode_b64_strict(lines[2], Some(32))?;
    let root: [u8; 32] = root_vec.try_into().unwrap();
    let body_bytes = body_str.as_bytes().to_vec();
    need(
        body_bytes == format!("{ORIGIN}\n{sz}\n{}\n", lines[2]).as_bytes(),
        "ERR_C2SP_FRAMING",
        "noncanonical body",
    )?;

    let sig_part = &s[pivot + 2..];
    let sig_lines: Vec<&str> = sig_part[..sig_part.len() - 1].split('\n').collect();
    need(!sig_lines.is_empty(), "ERR_C2SP_NO_SIG", "missing log signature")?;
    let exp_kid = c2sp_key_id(ORIGIN, 1, log_ed_pub);
    let mut verified = false;
    for sl in sig_lines {
        let rest = sl
            .strip_prefix("— ")
            .ok_or_else(|| VerifyError::new("ERR_C2SP_SIG_LINE", "bad sig prefix"))?;
        let mut parts = rest.splitn(2, ' ');
        let signer = parts.next().unwrap_or("");
        let b64_part = parts
            .next()
            .ok_or_else(|| VerifyError::new("ERR_C2SP_SIG_LINE", "missing sig payload"))?;
        need(!signer.contains('+') && !signer.is_empty(), "ERR_C2SP_SIG_LINE", "bad signer")?;
        let wire = decode_b64_strict(b64_part, None)?;
        if signer == ORIGIN && wire.len() >= 4 && wire[..4] == exp_kid {
            need(wire.len() == 68, "ERR_C2SP_SIG_LEN", "C2SP sig len != 68")?;
            verify_ed25519(log_ed_pub, &body_bytes, &wire[4..])?;
            verified = true;
        }
    }
    need(verified, "ERR_C2SP_SIG_MISSING", "no valid log signature found")?;
    Ok(ParsedCheckpoint {
        size: sz,
        root,
        body_sha256: sha256_hex(&body_bytes),
        body: body_bytes,
    })
}

pub fn verify_c2sp_cosignature(
    cosig_line: &str,
    checkpoint_body: &[u8],
    w_ed_pub: &[u8],
    wid: &str,
) -> Result<u64> {
    need(
        !cosig_line
            .chars()
            .any(|c| matches!(c as u32, 0x00..=0x09 | 0x0b..=0x1f | 0x7f))
            && cosig_line.ends_with('\n'),
        "ERR_C2SP_COSIG_LF",
        "cosig LF violation",
    )?;
    let trimmed = &cosig_line[..cosig_line.len() - 1];
    let rest = trimmed
        .strip_prefix("— ")
        .ok_or_else(|| VerifyError::new("ERR_C2SP_COSIG_SIGNER", "bad prefix"))?;
    let mut parts = rest.splitn(2, ' ');
    let signer = parts.next().unwrap_or("");
    let b64_part = parts
        .next()
        .ok_or_else(|| VerifyError::new("ERR_C2SP_COSIG", "missing b64"))?;
    let wname = format!("ailee.invalid/witness/{wid}");
    need(signer == wname, "ERR_C2SP_COSIG_SIGNER", "witness signer mismatch")?;
    let wire = decode_b64_strict(b64_part, Some(76))?;
    need(
        wire[..4] == c2sp_key_id(&wname, 4, w_ed_pub),
        "ERR_C2SP_COSIG_KID",
        "witness key_id mismatch",
    )?;
    let ts = u64::from_be_bytes(wire[4..12].try_into().unwrap());
    need(ts <= i64::MAX as u64, "ERR_C2SP_COSIG_TS", "ts overflow")?;
    let mut pre = format!("cosignature/v1\ntime {ts}\n").into_bytes();
    pre.extend_from_slice(checkpoint_body);
    verify_ed25519(w_ed_pub, &pre, &wire[12..])?;
    Ok(ts)
}

pub fn verify_bare_continuity_chain(
    bare_records: &[Value],
    retained_head: &Value,
    issuer_ed_pub: &[u8],
    issuer_pq_pub: &[u8],
    kind: &str,
    content_type: &str,
    ts_entries: &[Vec<u8>],
) -> Result<()> {
    let exp_count = retained_head
        .get("expected_count")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| VerifyError::new("INCOMPLETE_HISTORY_HOLD", "missing expected_count"))?
        as usize;
    need(
        exp_count > 0 && bare_records.len() == exp_count,
        "INCOMPLETE_HISTORY_HOLD",
        "bare count != expected_count",
    )?;
    let ts_set: BTreeSet<&[u8]> = ts_entries.iter().map(|v| v.as_slice()).collect();
    let mut prev = "0".repeat(64);
    let mut walked = Vec::with_capacity(bare_records.len());

    for (idx_0, brec) in bare_records.iter().enumerate() {
        let seq = (idx_0 + 1) as u64;
        need(
            brec.get("seq").and_then(|v| v.as_u64()) == Some(seq)
                && brec.get("prev_event").and_then(|v| v.as_str()) == Some(prev.as_str()),
            "INCOMPLETE_HISTORY_HOLD",
            format!("prev_event chain broken at seq={seq}"),
        )?;
        let ed_b = decode_hex_exact(brec.get("bare_ed_hex").and_then(|v| v.as_str()).unwrap_or(""), None)?;
        let pq_b = decode_hex_exact(brec.get("bare_pq_hex").and_then(|v| v.as_str()).unwrap_or(""), None)?;
        let p_dig = cose_pair_digest_hex(&ed_b, &pq_b);
        need(
            brec.get("pair_digest").and_then(|v| v.as_str()) == Some(p_dig.as_str()),
            "ERR_PAIR_DIGEST_MISMATCH",
            "pair_digest mismatch",
        )?;
        let pay_b = if let Some(ph) = brec.get("payload_hex").and_then(|v| v.as_str()) {
            decode_hex_exact(ph, None)?
        } else {
            let p_val = brec
                .get("payload")
                .ok_or_else(|| VerifyError::new("INCOMPLETE_HISTORY_HOLD", "missing payload"))?;
            raw_json(p_val)?
        };
        let ep = brec
            .get("payload")
            .and_then(|p| p.get("epoch"))
            .and_then(|v| v.as_u64())
            .ok_or_else(|| VerifyError::new("ERR_EPOCH_SHAPE", "missing record epoch"))?;
        verify_ailee_cose_pair(
            &ed_b,
            &pq_b,
            issuer_ed_pub,
            issuer_pq_pub,
            &pay_b,
            "issuer",
            ep,
            kind,
            Some(content_type),
            true,
            b"",
        )?;
        need(
            ts_set.contains(ed_b.as_slice()) && ts_set.contains(pq_b.as_slice()),
            "INCOMPLETE_HISTORY_HOLD",
            format!("persisted bare seq={seq} omitted from TS log"),
        )?;
        walked.push(p_dig.clone());
        prev = p_dig;
    }

    need(
        retained_head.get("head_digest").and_then(|v| v.as_str()) == Some(prev.as_str()),
        "INCOMPLETE_HISTORY_HOLD",
        "walked chain head != retained head_digest",
    )?;
    if let Some(ed_arr) = retained_head.get("entry_digests").and_then(|v| v.as_array()) {
        let exp: Vec<String> = ed_arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect();
        need(
            exp.len() == ed_arr.len() && exp == walked,
            "INCOMPLETE_HISTORY_HOLD",
            "entry_digests mismatch",
        )?;
    }
    Ok(())
}

const MAX_CORC_ROSTER: usize = 24;
const MAX_CORC_ROOTS: usize = 128;
const MAX_CORC_BUDGET: u64 = 4;
const MAX_CORC_SEARCH_STEPS: usize = 100_000;

fn corc_id(value: &Value) -> Option<&str> {
    value.as_str().filter(|s| !s.is_empty() && s.len() <= 128)
}

fn corc_work(work: &mut usize) -> Result<()> {
    *work += 1;
    need(*work <= MAX_CORC_SEARCH_STEPS, "ERR_CORC_BOUNDS", "CORC search limit exceeded")
}

fn worst_fault_set(
    remaining_roots: &[u32], budget: usize, hit: u32, unavailable: u32,
    worst: &mut (u32, u32), work: &mut usize,
) -> Result<()> {
    corc_work(work)?;
    worst.0 = worst.0.max(hit.count_ones());
    worst.1 = worst.1.max((hit | unavailable).count_ones());
    if budget > 0 {
        for (i, root) in remaining_roots.iter().enumerate() {
            let next = hit | root;
            if next != hit {
                worst_fault_set(&remaining_roots[i + 1..], budget - 1, next, unavailable, worst, work)?;
            }
        }
    }
    Ok(())
}

// Decide the exact independence threshold with deterministic branch order.
fn has_independent_votes(conflicts: &[u32], candidates: u32, need_count: u32, work: &mut usize) -> Result<bool> {
    corc_work(work)?;
    if need_count == 0 {
        return Ok(true);
    }
    if candidates.count_ones() < need_count {
        return Ok(false);
    }
    let index = candidates.trailing_zeros() as usize;
    let others = candidates & !(1 << index);
    Ok(has_independent_votes(conflicts, others & !conflicts[index], need_count - 1, work)?
        || has_independent_votes(conflicts, others, need_count, work)?)
}

pub fn evaluate_corc_round(
    cfg: &Value,
    req_obj: &Value,
    timely_votes: &[Value],
    witness_pubs: &std::collections::BTreeMap<String, (Vec<u8>, Vec<u8>)>,
    late_votes: Option<&[Value]>,
) -> Result<(bool, String)> {
    need(
        cfg.get("schema").and_then(|v| v.as_str()) == Some("ailee-40k-config-v1"),
        "ERR_CORC_SCHEMA",
        "invalid CORC config schema",
    )?;
    let roster = cfg["roster"]
        .as_array()
        .ok_or_else(|| VerifyError::new("ERR_CORC_SCHEMA", "missing roster"))?;
    let roots = cfg["roots"]
        .as_array()
        .ok_or_else(|| VerifyError::new("ERR_CORC_SCHEMA", "missing roots"))?;
    let n = roster.len();
    let budget = cfg["budget"].as_u64()
        .ok_or_else(|| VerifyError::new("ERR_CORC_SCHEMA", "budget must be an unsigned integer"))?;
    need(
        (1..=MAX_CORC_ROSTER).contains(&n) && roots.len() <= MAX_CORC_ROOTS
            && timely_votes.len() <= MAX_CORC_ROSTER
            && late_votes.is_none_or(|votes| votes.len() <= MAX_CORC_ROSTER)
            && budget <= MAX_CORC_BUDGET,
        "ERR_CORC_BOUNDS", "CORC roster, roots, votes or budget out of bounds",
    )?;
    let q = cfg["q"].as_u64().filter(|q| (1..=n as u64).contains(q))
        .ok_or_else(|| VerifyError::new("ERR_CORC_SCHEMA", "q out of bounds"))? as usize;
    let min_ind = cfg["min_independent_votes"].as_u64().filter(|m| (1..=n as u64).contains(m))
        .ok_or_else(|| VerifyError::new("ERR_CORC_SCHEMA", "min_independent_votes out of bounds"))? as u32;
    let prior = cfg["prior_roots"].as_array()
        .ok_or_else(|| VerifyError::new("ERR_CORC_SCHEMA", "prior_roots must be an array"))?;
    need(prior.len() <= MAX_CORC_ROOTS, "ERR_CORC_BOUNDS", "prior_roots out of bounds")?;

    let mut root_masks = BTreeMap::new();
    for root in roots {
        let id = corc_id(&root["id"]).ok_or_else(|| VerifyError::new("ERR_CORC_SCHEMA", "invalid root id"))?;
        let eligible = root["eligible"].as_bool()
            .ok_or_else(|| VerifyError::new("ERR_CORC_SCHEMA", "root eligibility must be boolean"))?;
        need(root_masks.insert(id, (eligible, 0u32)).is_none(), "ERR_CORC_SCHEMA", "duplicate root ID")?;
    }
    let mut prior_roots = BTreeSet::new();
    for root in prior {
        let id = corc_id(root).ok_or_else(|| VerifyError::new("ERR_CORC_SCHEMA", "invalid prior root ID"))?;
        need(root_masks.contains_key(id) && prior_roots.insert(id), "ERR_CORC_SCHEMA", "unknown or duplicate prior root")?;
    }

    let mut witness_bits = BTreeMap::new();
    let mut unavailable = 0u32;
    let mut unknown_clean = true;
    for (i, witness) in roster.iter().enumerate() {
        let bit = 1u32 << i;
        let id = corc_id(&witness["id"]).ok_or_else(|| VerifyError::new("ERR_CORC_SCHEMA", "invalid witness root ID"))?;
        need(witness_bits.insert(id, bit).is_none(), "ERR_CORC_SCHEMA", "duplicate witness ID")?;
        let available = witness["available"].as_bool()
            .ok_or_else(|| VerifyError::new("ERR_CORC_SCHEMA", "availability must be boolean"))?;
        if !available {
            unavailable |= bit;
        }
        unknown_clean &= witness["unknown_dependencies"].as_bool() == Some(false);
        let dependencies = witness["roots"].as_array()
            .ok_or_else(|| VerifyError::new("ERR_CORC_SCHEMA", "witness roots must be an array"))?;
        need(dependencies.len() <= MAX_CORC_ROOTS, "ERR_CORC_BOUNDS", "witness root count out of bounds")?;
        let mut seen = BTreeSet::new();
        for dep in dependencies {
            let rid = corc_id(dep).ok_or_else(|| VerifyError::new("ERR_CORC_SCHEMA", "invalid dependency root ID"))?;
            let (_, mask) = root_masks.get_mut(rid)
                .ok_or_else(|| VerifyError::new("ERR_CORC_SCHEMA", "unknown dependency root ID"))?;
            need(seen.insert(rid), "ERR_CORC_SCHEMA", "duplicate dependency root")?;
            *mask |= bit;
        }
    }
    let prior_mask = prior_roots.iter().fold(0, |mask, id| mask | root_masks[id].1);
    let distinct_eligible: BTreeSet<u32> = root_masks.iter()
        .filter(|(id, (eligible, mask))| *eligible && *mask != 0 && !prior_roots.contains(*id))
        .map(|(_, (_, mask))| *mask).collect();
    let mut work = 0;
    let mut worst = (0, 0);
    worst_fault_set(
        &distinct_eligible.into_iter().collect::<Vec<_>>(), budget as usize, prior_mask,
        unavailable, &mut worst, &mut work,
    )?;
    let max_c = worst.0 as usize;
    let max_loss = worst.1 as usize;
    let min_q = (max_c + 1).max((n + max_c) / 2 + 1);
    let struct_ok = (min_q..=(n - max_loss)).contains(&q) && unknown_clean;

    let cfg_sha = sha256_hex(&raw_json(cfg)?);
    let boundary = json!({
        "bitcoin_settlement": false,
        "external_execution_authorized": false,
        "physical_execution_attested": false,
        "production_witness_independence_verified": false,
        "vcp_authorized": false,
    });
    let mut seen_wids = BTreeSet::new();
    let mut voter_mask = 0u32;
    for v in timely_votes {
        let wid = corc_id(&v["witness_id"])
            .ok_or_else(|| VerifyError::new("ERR_CORC_VOTER", "invalid witness_id"))?;
        let bit = witness_bits.get(wid).copied()
            .ok_or_else(|| VerifyError::new("ERR_CORC_VOTER", "unknown witness_id"))?;
        need(bit & unavailable == 0 && seen_wids.insert(wid),
            "ERR_CORC_VOTER", format!("ineligible or duplicate voter {wid}"))?;
        voter_mask |= bit;
        let (ed_pub, pq_pub) = witness_pubs
            .get(wid)
            .ok_or_else(|| VerifyError::new("ERR_CORC_VOTER", format!("missing pub {wid}")))?;
        let vote_body = raw_json(&json!({
            "boundary": boundary,
            "checkpoint_sha256": req_obj["checkpoint"],
            "config_sha256": cfg_sha,
            "epoch": cfg["epoch"],
            "expires_ms": cfg["expires_ms"],
            "operation": "QUALIFY_LOCAL_CHECKPOINT_EVIDENCE_ONLY",
            "origin": req_obj.get("origin").and_then(|o| o.as_str()).unwrap_or(ORIGIN),
            "root_hash": req_obj["root_hash"],
            "round_budget_ms": req_obj["budget_ms"],
            "round_id": req_obj["round_id"],
            "scenario": req_obj["scenario"],
            "schema": "ailee-42c-round-hybrid-vote-v1",
            "tree_size": req_obj["tree_size"],
            "witness_id": wid,
        }))?;
        let p_arr = v["pair"]
            .as_array()
            .ok_or_else(|| VerifyError::new("ERR_PAIR", "vote pair missing"))?;
        need(p_arr.len() == 2, "ERR_PAIR", "vote pair != 2")?;
        let ed_cose = decode_hex_exact(p_arr[0].as_str().unwrap_or(""), None)?;
        let pq_cose = decode_hex_exact(p_arr[1].as_str().unwrap_or(""), None)?;
        let ep = cfg["epoch"].as_u64().unwrap_or(1);
        verify_ailee_cose_pair(
            &ed_cose,
            &pq_cose,
            ed_pub,
            pq_pub,
            &vote_body,
            "witness",
            ep,
            "wire-round-vote-42c-v1",
            Some("application/json"),
            true,
            b"",
        )?;
    }

    if let Some(lvs) = late_votes {
        let late_ids: BTreeSet<&str> = lvs.iter().filter_map(|v| v["witness_id"].as_str()).collect();
        need(
            seen_wids.iter().all(|w| !late_ids.contains(w)),
            "ERR_LATE_VOTE_FOLDED",
            "late vote leaked into timely admission",
        )?;
    }

    let mut conflicts = [0u32; MAX_CORC_ROSTER];
    for (id, (eligible, mask)) in root_masks {
        if eligible || prior_roots.contains(id) {
            for (i, adjacent) in conflicts.iter_mut().enumerate().take(n) {
                if (mask & (1 << i)) != 0 {
                    *adjacent |= mask;
                }
            }
        }
    }

    let verdict = if !struct_ok {
        "HOLD_STRUCTURAL_THRESHOLD"
    } else if seen_wids.len() < q {
        "HOLD_INSUFFICIENT_DISTINCT_VOTES"
    } else if !has_independent_votes(&conflicts, voter_mask, min_ind, &mut work)? {
        "HOLD_INSUFFICIENT_DIVERSE_VOTES"
    } else {
        "QUALIFIED_TRANSPARENT_EVIDENCE"
    };
    Ok((verdict == "QUALIFIED_TRANSPARENT_EVIDENCE", verdict.to_string()))
}

/// Fail-closed 5-axis admission gate (inclusion never overrides authorization/binding failures).
pub fn evaluate_five_axes(
    ailee_native_cose_valid: bool,
    vcp_native_bundle_valid: bool,
    raw_key_roles_distinct: bool,
    shared_context_binding_valid: bool,
    transparency_and_witness_valid: bool,
) -> Value {
    let vector = [
        ailee_native_cose_valid,
        vcp_native_bundle_valid,
        raw_key_roles_distinct,
        shared_context_binding_valid,
        transparency_and_witness_valid,
    ];
    let admitted = vector.iter().all(|&b| b);
    json!({
        "ailee_native_cose_valid": vector[0],
        "vcp_native_bundle_valid": vector[1],
        "raw_key_roles_distinct": vector[2],
        "shared_context_binding_valid": vector[3],
        "transparency_and_witness_valid": vector[4],
        "verdict_vector": vector,
        "admitted": admitted,
        "verdict": if admitted { "ADMIT_QUALIFIED" } else { "REJECT" },
    })
}
