use secp256k1::{Scalar, Secp256k1, XOnlyPublicKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::crypto::decode_hex_exact;
use crate::error::{need, Result, VerifyError};

pub fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

pub fn compact_bits_to_target(bits: u32) -> Result<[u8; 32]> {
    let exp = (bits >> 24) as usize;
    let mantissa = bits & 0x007f_ffff;
    let negative = (bits & 0x0080_0000) != 0;
    need(
        mantissa != 0 && !negative,
        "ERR_BTC_POW",
        "compact target cannot be zero or negative",
    )?;
    // Match Bitcoin Core SetCompact overflow semantics, including exponents 33/34.
    need(exp <= 34 && !(exp > 33 && mantissa > 0xff)
        && !(exp > 32 && mantissa > 0xffff),
        "ERR_BTC_POW", "compact target overflow")?;
    let mut target = [0u8; 32];
    if exp <= 3 {
        let shifted = mantissa >> (8 * (3 - exp));
        target[28..32].copy_from_slice(&shifted.to_be_bytes());
    } else {
        // Populate each nonzero mantissa byte at its mathematical position.
        for i in 0..3 {
            let byte = ((mantissa >> (8 * (2 - i))) & 0xff) as u8;
            let position = 32isize - exp as isize + i as isize;
            if position >= 0 {
                target[position as usize] = byte;
            } else {
                need(byte == 0, "ERR_BTC_POW", "compact target overflow")?;
            }
        }
    }
    need(target.iter().any(|&b| b != 0), "ERR_BTC_POW", "decoded target is zero")?;
    Ok(target)
}

/// Computes floor(2^256 / (target + 1)) in big-endian 32-byte form using exact long division.
pub fn block_work_from_bits(bits: u32) -> Result<[u8; 32]> {
    let target = compact_bits_to_target(bits)?;
    let mut denom = [0u8; 33];
    denom[1..].copy_from_slice(&target);
    let mut carry = 1u16;
    for b in denom.iter_mut().rev() {
        let sum = u16::from(*b) + carry;
        *b = (sum & 0xff) as u8;
        carry = sum >> 8;
    }

    // Numerator = 2^256 = 1 followed by 32 zero bytes (257 bits).
    let mut rem = [0u8; 33];
    let mut quot = [0u8; 32];
    for bit_idx in 0..257usize {
        // Shift rem left by 1, bringing down next bit of 2^256 (bit 0 is 1, rest 0).
        let incoming = if bit_idx == 0 { 1u8 } else { 0u8 };
        let mut c = incoming;
        for b in rem.iter_mut().rev() {
            let nxt = (*b >> 7) & 1;
            *b = (*b << 1) | c;
            c = nxt;
        }
        if ge_be33(&rem, &denom) {
            sub_be33(&mut rem, &denom);
            if bit_idx >= 1 {
                let qbit = bit_idx - 1;
                quot[qbit / 8] |= 1u8 << (7 - (qbit % 8));
            } else {
                // Target == 0 is unreachable due to mantissa != 0 check.
                return Err(VerifyError::new("ERR_BTC_POW", "work division overflow"));
            }
        }
    }
    Ok(quot)
}

fn ge_be33(a: &[u8; 33], b: &[u8; 33]) -> bool {
    for i in 0..33 {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn sub_be33(a: &mut [u8; 33], b: &[u8; 33]) {
    let mut borrow = 0i16;
    for i in (0..33).rev() {
        let diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
        if diff < 0 {
            a[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            a[i] = diff as u8;
            borrow = 0;
        }
    }
}

pub fn add_be32(a: &mut [u8; 32], b: &[u8; 32]) -> Result<()> {
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let s = u16::from(a[i]) + u16::from(b[i]) + carry;
        a[i] = (s & 0xff) as u8;
        carry = s >> 8;
    }
    need(carry == 0, "ERR_BTC_POW", "cumulative chainwork overflow")?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct ParsedHeader {
    pub version: i32,
    pub prev_block_le: [u8; 32],
    pub merkle_root_le: [u8; 32],
    pub time: u32,
    pub bits: u32,
    pub nonce: u32,
    pub hash_le: [u8; 32],
}

pub fn parse_header(raw: &[u8]) -> Result<ParsedHeader> {
    need(raw.len() == 80, "ERR_BTC_HEADER", "Bitcoin header must be 80 bytes")?;
    let version = i32::from_le_bytes(raw[0..4].try_into().unwrap());
    let mut prev_block_le = [0u8; 32];
    prev_block_le.copy_from_slice(&raw[4..36]);
    let mut merkle_root_le = [0u8; 32];
    merkle_root_le.copy_from_slice(&raw[36..68]);
    let time = u32::from_le_bytes(raw[68..72].try_into().unwrap());
    let bits = u32::from_le_bytes(raw[72..76].try_into().unwrap());
    let nonce = u32::from_le_bytes(raw[76..80].try_into().unwrap());
    let hash_le = double_sha256(raw);

    let target = compact_bits_to_target(bits)?;
    let mut hash_be = hash_le;
    hash_be.reverse();
    need(
        hash_be <= target,
        "ERR_BTC_POW",
        "block header hash exceeds target bits",
    )?;

    Ok(ParsedHeader {
        version,
        prev_block_le,
        merkle_root_le,
        time,
        bits,
        nonce,
        hash_le,
    })
}

pub fn verify_header_chain(headers: &[Vec<u8>], enforce_retarget_bits: bool, start_height: Option<u64>) -> Result<([u8; 32], Vec<ParsedHeader>)> {
    need((1..=10_000).contains(&headers.len()), "ERR_BTC_HEADER", "header chain must contain 1..=10000 headers")?;
    need(!enforce_retarget_bits || start_height.is_some(), "ERR_BTC_RETARGET",
        "start_height is required when enforcing retarget boundaries")?;
    if let Some(height) = start_height {
        need(height.checked_add(headers.len() as u64 - 1).is_some(), "ERR_BTC_HEADER", "header height overflow")?;
    }
    let mut parsed: Vec<ParsedHeader> = Vec::with_capacity(headers.len());
    let mut work = [0u8; 32];
    for (idx, raw) in headers.iter().enumerate() {
        let hdr = parse_header(raw)?;
        if idx > 0 {
            let prev = &parsed[idx - 1];
            need(
                hdr.prev_block_le == prev.hash_le,
                "ERR_BTC_LINKAGE",
                format!("header {idx} prev_block does not match header {}", idx - 1),
            )?;
            // A partial segment lacks the preceding history for early MTP checks.
            if idx >= 11 || start_height == Some(0) {
                let window_start = idx.saturating_sub(11);
                let mut times: Vec<u32> = parsed[window_start..idx].iter().map(|h| h.time).collect();
                times.sort_unstable();
                let mtp = times[times.len() / 2];
                need(hdr.time > mtp, "ERR_BTC_MTP",
                    format!("header {idx} timestamp {} <= median-time-past {}", hdr.time, mtp))?;
            }
            if enforce_retarget_bits {
                if let Some(sh) = start_height {
                    let abs_h = sh + idx as u64;
                    if abs_h % 2016 != 0 {
                        need(
                            hdr.bits == prev.bits,
                            "ERR_BTC_RETARGET",
                            format!("header at non-retarget height {abs_h} altered difficulty bits"),
                        )?;
                    }
                }
            }
        }
        let blk_work = block_work_from_bits(hdr.bits)?;
        add_be32(&mut work, &blk_work)?;
        parsed.push(hdr);
    }
    Ok((work, parsed))
}

fn read_compact_size(data: &[u8], off: &mut usize) -> Result<u64> {
    need(*off < data.len(), "ERR_BTC_TX", "unexpected EOF in CompactSize")?;
    let first = data[*off];
    *off += 1;
    match first {
        0..=252 => Ok(u64::from(first)),
        253 => {
            need(*off + 2 <= data.len(), "ERR_BTC_TX", "EOF reading CompactSize u16")?;
            let v = u16::from_le_bytes(data[*off..*off + 2].try_into().unwrap());
            *off += 2;
            need(v >= 253, "ERR_BTC_TX", "non-canonical CompactSize u16")?;
            Ok(u64::from(v))
        }
        254 => {
            need(*off + 4 <= data.len(), "ERR_BTC_TX", "EOF reading CompactSize u32")?;
            let v = u32::from_le_bytes(data[*off..*off + 4].try_into().unwrap());
            *off += 4;
            need(v >= 0x10000, "ERR_BTC_TX", "non-canonical CompactSize u32")?;
            Ok(u64::from(v))
        }
        255 => {
            need(*off + 8 <= data.len(), "ERR_BTC_TX", "EOF reading CompactSize u64")?;
            let v = u64::from_le_bytes(data[*off..*off + 8].try_into().unwrap());
            *off += 8;
            need(v > 0xffff_ffff, "ERR_BTC_TX", "non-canonical CompactSize u64")?;
            Ok(v)
        }
    }
}

pub struct ParsedAnchorTx {
    pub txid_le: [u8; 32],
    pub output_scripts: Vec<Vec<u8>>,
    pub witness_items: Vec<Vec<u8>>,
}

pub fn parse_transaction_for_anchor(raw: &[u8]) -> Result<ParsedAnchorTx> {
    need(raw.len() >= 10, "ERR_BTC_TX", "Bitcoin tx too short")?;
    let mut off = 0usize;
    let version = &raw[0..4];
    off += 4;

    let mut is_segwit = false;
    if off + 2 <= raw.len() && raw[off] == 0x00 && raw[off + 1] == 0x01 {
        is_segwit = true;
        off += 2;
    }

    let io_start = off;
    let vin_cnt = read_compact_size(raw, &mut off)?;
    need((1..=4096).contains(&vin_cnt), "ERR_BTC_TX", "invalid vin count")?;
    for _ in 0..vin_cnt {
        need(off + 36 <= raw.len(), "ERR_BTC_TX", "truncated txin outpoint")?;
        off += 36;
        let ssig_len = usize::try_from(read_compact_size(raw, &mut off)?)
            .map_err(|_| VerifyError::new("ERR_BTC_TX", "scriptSig length overflow"))?;
        need(ssig_len <= raw.len().saturating_sub(off).saturating_sub(4)
            && raw.len() - off >= 4, "ERR_BTC_TX", "truncated txin scriptSig")?;
        off += ssig_len + 4;
    }

    let vout_cnt = read_compact_size(raw, &mut off)?;
    need((1..=4096).contains(&vout_cnt), "ERR_BTC_TX", "invalid vout count")?;
    let mut output_scripts = Vec::with_capacity(vout_cnt as usize);
    for _ in 0..vout_cnt {
        need(off + 8 <= raw.len(), "ERR_BTC_TX", "truncated txout value")?;
        off += 8;
        let spk_len = usize::try_from(read_compact_size(raw, &mut off)?)
            .map_err(|_| VerifyError::new("ERR_BTC_TX", "scriptPubKey length overflow"))?;
        need(spk_len <= raw.len() - off, "ERR_BTC_TX", "truncated txout scriptPubKey")?;
        output_scripts.push(raw[off..off + spk_len].to_vec());
        off += spk_len;
    }
    let io_end = off;

    let mut witness_items = Vec::new();
    if is_segwit {
        for _ in 0..vin_cnt {
            let w_cnt = read_compact_size(raw, &mut off)?;
            need(w_cnt <= 1024, "ERR_BTC_TX", "excessive witness items")?;
            for _ in 0..w_cnt {
                let w_len = usize::try_from(read_compact_size(raw, &mut off)?)
                    .map_err(|_| VerifyError::new("ERR_BTC_TX", "witness length overflow"))?;
                need(w_len <= raw.len() - off, "ERR_BTC_TX", "truncated witness item")?;
                witness_items.push(raw[off..off + w_len].to_vec());
                off += w_len;
            }
        }
    }

    need(off + 4 == raw.len(), "ERR_BTC_TX", "trailing or missing locktime bytes")?;
    let locktime = &raw[off..off + 4];

    let mut legacy_ser = Vec::with_capacity(4 + (io_end - io_start) + 4);
    legacy_ser.extend_from_slice(version);
    legacy_ser.extend_from_slice(&raw[io_start..io_end]);
    legacy_ser.extend_from_slice(locktime);
    let txid_le = double_sha256(&legacy_ser);

    Ok(ParsedAnchorTx {
        txid_le,
        output_scripts,
        witness_items,
    })
}

pub fn verify_btc_merkle_inclusion(
    txid_le: [u8; 32],
    merkle_root_le: [u8; 32],
    branch_le: &[[u8; 32]],
    tx_index: u32,
) -> Result<()> {
    need(branch_le.len() <= 32, "ERR_BTC_MERKLE", "Merkle branch exceeds 32 levels")?;
    let mut current = txid_le;
    let mut idx = tx_index;
    for sib in branch_le {
        let mut combined = [0u8; 64];
        if (idx & 1) == 0 {
            combined[..32].copy_from_slice(&current);
            combined[32..].copy_from_slice(sib);
        } else {
            combined[..32].copy_from_slice(sib);
            combined[32..].copy_from_slice(&current);
        }
        current = double_sha256(&combined);
        idx >>= 1;
    }
    need(
        current == merkle_root_le && idx == 0,
        "ERR_BTC_MERKLE",
        "computed Bitcoin txid Merkle root mismatches header merkle_root",
    )?;
    Ok(())
}

fn tagged_hash(tag: &str, payload: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag.as_bytes());
    let mut h = Sha256::new();
    h.update(tag_hash);
    h.update(tag_hash);
    h.update(payload);
    h.finalize().into()
}

/// Recompute the output key for ARP's two supported canonical single-leaf forms.
/// Merely finding a witness item in a SegWit-stripped txid proof does not bind it.
fn taproot_commitment_key(internal: &[u8], commitment: &[u8], metadata: Option<&[u8]>) -> Result<[u8; 32]> {
    let internal: [u8; 32] = internal.try_into()
        .map_err(|_| VerifyError::new("ERR_BTC_COMMITMENT", "invalid internal key length"))?;
    let key = XOnlyPublicKey::from_byte_array(internal)
        .map_err(|_| VerifyError::new("ERR_BTC_COMMITMENT", "invalid x-only internal key"))?;
    let mut script = Vec::new();
    if let Some(meta) = metadata {
        // ARP AnchorCommitTxBuilder: PUSH32 root DROP PUSH32 metadata DROP TRUE.
        script.push(0x20);
        script.extend_from_slice(commitment);
        script.extend_from_slice(&[0x75, 0x20]);
        script.extend_from_slice(meta);
        script.extend_from_slice(&[0x75, 0x51]);
    } else {
        // AmbientAI epoch: FALSE IF PUSH32 commitment ENDIF.
        script.extend_from_slice(&[0x00, 0x63, 0x20]);
        script.extend_from_slice(commitment);
        script.push(0x68);
    }
    let mut leaf = vec![0xc0, script.len() as u8];
    leaf.extend_from_slice(&script);
    let leaf_hash = tagged_hash("TapLeaf", &leaf);
    let mut tweak_msg = Vec::with_capacity(64);
    tweak_msg.extend_from_slice(&internal);
    tweak_msg.extend_from_slice(&leaf_hash);
    let tweak = Scalar::from_be_bytes(tagged_hash("TapTweak", &tweak_msg))
        .map_err(|_| VerifyError::new("ERR_BTC_COMMITMENT", "Taproot tweak out of range"))?;
    let (output, _) = key.add_tweak(&Secp256k1::verification_only(), &tweak)
        .map_err(|_| VerifyError::new("ERR_BTC_COMMITMENT", "invalid tweaked Taproot key"))?;
    Ok(output.serialize())
}

fn optional_u64(doc: &Value, key: &str, default: u64) -> Result<u64> {
    match doc.get(key) {
        None => Ok(default),
        Some(v) => v.as_u64().ok_or_else(|| VerifyError::new("ERR_SCHEMA", format!("{key} must be an unsigned integer"))),
    }
}

/// Verify evidence consistency only; the bundle cannot establish its own mainnet trust.
pub fn verify_bitcoin_anchor_bundle(doc: &Value) -> Result<Value> {
    verify_bitcoin_anchor_with_trusted_tip(doc, None, 1)
}

/// A trusted tip must be obtained independently from a validating mainnet node.
/// The offline verifier cannot establish freshness or consensus independently.
pub fn verify_bitcoin_anchor_with_trusted_tip(doc: &Value, trusted_mainnet_tip: Option<&str>, minimum_confirmations: u64) -> Result<Value> {
    let headers_arr = doc
        .get("headers_hex")
        .and_then(|v| v.as_array())
        .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "missing headers_hex array"))?;
    need((1..=10_000).contains(&headers_arr.len()), "ERR_BTC_HEADER", "header count out of bounds")?;
    let mut raw_headers = Vec::with_capacity(headers_arr.len());
    for h in headers_arr {
        let s = h
            .as_str()
            .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "header entry must be hex"))?;
        raw_headers.push(decode_hex_exact(s, Some(80))?);
    }
    let req_confs = optional_u64(doc, "required_confirmations", 1)?;
    need(minimum_confirmations >= 1, "ERR_SCHEMA", "minimum confirmations must be >= 1")?;
    need(req_confs >= 1, "ERR_SCHEMA", "required_confirmations must be >= 1")?;
    let req_confs = req_confs.max(minimum_confirmations);
    let anchor_header_idx = usize::try_from(optional_u64(doc, "anchor_header_index", 0)?)
        .map_err(|_| VerifyError::new("ERR_BTC_HEADER", "anchor header index overflow"))?;
    need(
        anchor_header_idx < raw_headers.len(),
        "ERR_BTC_HEADER",
        "anchor_header_index out of bounds",
    )?;
    let observed_confs = (raw_headers.len() - anchor_header_idx) as u64;
    need(
        observed_confs >= req_confs,
        "ERR_BTC_CONFIRMATIONS",
        format!("observed confirmations {observed_confs} < required {req_confs}"),
    )?;

    let enforce_retarget = match doc.get("enforce_retarget") {
        None => false,
        Some(v) => v.as_bool().ok_or_else(|| VerifyError::new("ERR_SCHEMA", "enforce_retarget must be boolean"))?,
    };
    let start_height = doc.get("start_height").map(|_| optional_u64(doc, "start_height", 0)).transpose()?;
    let (total_work, parsed_headers) =
        verify_header_chain(&raw_headers, enforce_retarget, start_height)?;
    let mut tip_hash_be = parsed_headers.last().expect("nonempty chain").hash_le;
    tip_hash_be.reverse();
    let mainnet_anchored = if let Some(pin) = trusted_mainnet_tip {
        let pin = decode_hex_exact(pin, Some(32))?;
        need(pin.as_slice() == tip_hash_be, "ERR_BTC_TRUST", "tip does not match independently trusted mainnet block hash")?;
        let mainnet_limit = compact_bits_to_target(0x1d00ffff)?;
        for h in &parsed_headers {
            need(compact_bits_to_target(h.bits)? <= mainnet_limit, "ERR_BTC_TRUST", "header target exceeds mainnet pow limit")?;
        }
        true
    } else { false };

    let tx_hex = doc
        .get("anchor_tx_hex")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "missing anchor_tx_hex"))?;
    let tx_bytes = hex::decode(tx_hex.trim_start_matches("0x"))
        .map_err(|_| VerifyError::new("ERR_BTC_TX", "invalid anchor_tx_hex"))?;
    let parsed_tx = parse_transaction_for_anchor(&tx_bytes)?;

    let branch_arr = doc
        .get("merkle_branch_hex")
        .and_then(|v| v.as_array())
        .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "missing merkle_branch_hex array"))?;
    need(branch_arr.len() <= 32, "ERR_BTC_MERKLE", "Merkle branch exceeds 32 levels")?;
    let mut branch_le = Vec::with_capacity(branch_arr.len());
    for item in branch_arr {
        let s = item
            .as_str()
            .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "merkle branch node must be hex"))?;
        let b = decode_hex_exact(s, Some(32))?;
        // Branch entries in RPC / standard tooling are display byte-order or internal LE; support internal LE directly
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&b);
        branch_le.push(arr);
    }
    let tx_index = u32::try_from(optional_u64(doc, "tx_index", 0)?)
        .map_err(|_| VerifyError::new("ERR_BTC_MERKLE", "tx index exceeds u32"))?;

    let anchor_hdr = &parsed_headers[anchor_header_idx];
    verify_btc_merkle_inclusion(
        parsed_tx.txid_le,
        anchor_hdr.merkle_root_le,
        &branch_le,
        tx_index,
    )?;

    let comm_hex = doc
        .get("commitment_hex")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "missing commitment_hex"))?;
    let comm = decode_hex_exact(comm_hex, Some(32))?;

    let mut expected_op_return = Vec::with_capacity(34);
    expected_op_return.push(0x6a);
    expected_op_return.push(0x20);
    expected_op_return.extend_from_slice(&comm);

    let op_return_matched = parsed_tx.output_scripts.iter().any(|s| s == &expected_op_return);
    let p2tr_matched = if let Some(internal) = doc.get("taproot_internal_key_hex") {
        let internal = decode_hex_exact(internal.as_str().ok_or_else(||
            VerifyError::new("ERR_SCHEMA", "taproot_internal_key_hex must be hex"))?, Some(32))?;
        let metadata = doc.get("taproot_metadata_hash_hex").map(|v|
            decode_hex_exact(v.as_str().ok_or_else(|| VerifyError::new("ERR_SCHEMA", "taproot_metadata_hash_hex must be hex"))?, Some(32))
        ).transpose()?;
        let key = taproot_commitment_key(&internal, &comm, metadata.as_deref())?;
        if let Some(claimed) = doc.get("expected_taproot_output_pubkey_hex") {
            let claimed = decode_hex_exact(claimed.as_str().ok_or_else(|| VerifyError::new("ERR_SCHEMA", "expected_taproot_output_pubkey_hex must be hex"))?, Some(32))?;
            need(claimed.as_slice() == key, "ERR_BTC_COMMITMENT", "claimed output key differs from derived commitment key")?;
        }
        let mut expected = vec![0x51, 0x20];
        expected.extend_from_slice(&key);
        parsed_tx.output_scripts.iter().any(|s| s == &expected)
    } else {
        false
    };

    need(op_return_matched || p2tr_matched, "ERR_BTC_COMMITMENT",
        "no txid-bound canonical OP_RETURN or recomputed Taproot commitment (uncommitted witness and bare claimed keys are insufficient)")?;

    let mut txid_be = parsed_tx.txid_le;
    txid_be.reverse();
    let mut blk_hash_be = anchor_hdr.hash_le;
    blk_hash_be.reverse();

    Ok(json!({
        "verified": true,
        "mainnet_anchored": mainnet_anchored,
        "trusted_tip_hash": if mainnet_anchored { Some(hex::encode(tip_hash_be)) } else { None },
        "consensus_or_freshness_independently_verified": false,
        "commitment_hex": hex::encode(&comm),
        "txid": hex::encode(txid_be),
        "anchor_block_hash": hex::encode(blk_hash_be),
        "confirmations": observed_confs,
        "required_confirmations": req_confs,
        "cumulative_chainwork": format!("0x{}", hex::encode(total_work)),
        "commitment_kind": if op_return_matched { "OP_RETURN_PUSH32" } else { "TAPROOT_P2TR_RECOMPUTED" }
    }))
}
