//! Stateless, offline v49 regtest anchor evidence. Commitments and the
//! selected validating-node view must come from independent verifier inputs.
use crate::bitcoin::{double_sha256, verify_bitcoin_anchor_bundle};
use crate::crypto::{raw_json, sha256_hex};
use crate::error::{need, Result, VerifyError};
use crate::files::read_bounded;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::Path;

const TIP_VERSION: &str = "ailee-bridge-regtest-tip/1";
const ATTACHMENT_VERSION: &str = "ailee-bridge-regtest-inclusion/1";
const GENESIS: &str = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";
const MAX_TIP: u64 = 512;
const MAX_PROOF: u64 = 24_576;
const ERR: &str = "ERR_BRIDGE_REGTEST_REFUSED";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tip {
    version: String,
    network: String,
    genesis: String,
    height: u64,
    hash: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attachment {
    version: String,
    network: String,
    commitment_hex: String,
    anchor_tx_hex: String,
    txid: String,
    tx_index: u64,
    merkle_branch_hex: Vec<String>,
    anchor_height: u64,
    anchor_block_hash: String,
    headers_hex: Vec<String>,
}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn display_hash(raw: &[u8]) -> String {
    let mut hash = double_sha256(raw);
    hash.reverse();
    hex::encode(hash)
}

fn decode(s: &str) -> Result<Vec<u8>> {
    hex::decode(s).map_err(|_| VerifyError::new(ERR, "invalid hexadecimal bytes"))
}

fn read(path: &Path, max: u64) -> Result<Vec<u8>> {
    read_bounded(path, max, false).map_err(|e| VerifyError::new(ERR, format!("read evidence: {e}")))
}

// Round-trip canonical compact JSON rejects duplicate keys, whitespace,
// noncanonical encodings and alternate numeric representations before crypto.
fn canonical<T: serde::de::DeserializeOwned>(raw: &[u8], max: u64) -> Result<T> {
    need(raw.len() as u64 <= max, ERR, "evidence exceeds size limit")?;
    let doc: Value =
        serde_json::from_slice(raw).map_err(|_| VerifyError::new(ERR, "invalid JSON"))?;
    let mut encoded = raw_json(&doc)?;
    encoded.pop();
    need(raw == encoded, ERR, "noncanonical JSON")?;
    serde_json::from_value(doc).map_err(|_| VerifyError::new(ERR, "invalid closed evidence schema"))
}

fn trusted_tip(raw: &[u8], pin: &str, minimum: u64) -> Result<Tip> {
    need(
        (3..=16).contains(&minimum),
        ERR,
        "confirmation policy must be 3..=16",
    )?;
    need(
        lower_hex(pin, 64) && sha256_hex(raw) == pin,
        ERR,
        "independent tip digest mismatch",
    )?;
    let tip: Tip = canonical(raw, MAX_TIP)?;
    need(
        tip.version == TIP_VERSION
            && tip.network == "regtest"
            && tip.genesis == GENESIS
            && (1..=1_000_000).contains(&tip.height)
            && lower_hex(&tip.hash, 64),
        ERR,
        "invalid regtest tip",
    )?;
    Ok(tip)
}

fn assess(raw: &[u8], commitment: &str, tip: &Tip, minimum: u64) -> Result<Value> {
    let a: Attachment = canonical(raw, MAX_PROOF)?;
    need(
        lower_hex(commitment, 64)
            && a.version == ATTACHMENT_VERSION
            && a.network == "regtest"
            && a.commitment_hex == commitment
            && a.tx_index == 1
            && lower_hex(&a.txid, 64)
            && lower_hex(&a.anchor_block_hash, 64),
        ERR,
        "attachment profile or commitment pin mismatch",
    )?;
    let tx = &a.anchor_tx_hex;
    need(
        (20..=16_384).contains(&tx.len()) && tx.len() % 2 == 0 && lower_hex(tx, tx.len()),
        ERR,
        "invalid transaction encoding",
    )?;
    let tx = decode(tx)?;
    need(
        tx[4] != 0 && display_hash(&tx) == a.txid,
        ERR,
        "legacy transaction id mismatch",
    )?;
    need(
        a.merkle_branch_hex.len() == 1 && lower_hex(&a.merkle_branch_hex[0], 64),
        ERR,
        "expected one coinbase sibling",
    )?;
    need((1..=16).contains(&a.headers_hex.len()), ERR, "header count")?;
    for h in &a.headers_hex {
        need(
            lower_hex(h, 160) && &h[144..152] == "ffff7f20",
            ERR,
            "invalid regtest header",
        )?;
    }
    let depth = a.headers_hex.len() as u64;
    let height = tip
        .height
        .checked_add(1)
        .and_then(|h| h.checked_sub(depth))
        .filter(|h| *h > 0)
        .ok_or_else(|| VerifyError::new(ERR, "invalid anchor height"))?;
    need(
        height == a.anchor_height
            && display_hash(&decode(&a.headers_hex[0])?) == a.anchor_block_hash,
        ERR,
        "anchor height or hash mismatch",
    )?;
    need(
        display_hash(&decode(a.headers_hex.last().unwrap())?) == tip.hash,
        ERR,
        "tip header mismatch",
    )?;
    let native = verify_bitcoin_anchor_bundle(&json!({
        "commitment_hex": commitment, "anchor_tx_hex": a.anchor_tx_hex,
        "merkle_branch_hex": a.merkle_branch_hex, "tx_index": 1,
        "headers_hex": a.headers_hex, "anchor_header_index": 0, "required_confirmations": 1
    }))?;
    need(
        native["verified"] == true
            && native["mainnet_anchored"] == false
            && native["commitment_kind"] == "OP_RETURN_PUSH32"
            && native["commitment_hex"] == commitment
            && native["txid"] == a.txid
            && native["anchor_block_hash"] == a.anchor_block_hash
            && native["confirmations"] == depth,
        ERR,
        "native proof result mismatch",
    )?;
    Ok(json!({
        "version": "ailee-native-bridge-anchor-result/1",
        "network": "regtest", "commitment": commitment, "attachment_sha256": sha256_hex(raw),
        "tip_hash": tip.hash, "tip_height": tip.height, "anchor_height": height,
        "anchor_block_hash": a.anchor_block_hash, "txid": a.txid,
        "confirmations": depth, "minimum_confirmations": minimum,
        "inclusion_verified": true, "confirmation_qualified": depth >= minimum,
        "status": if depth >= minimum { "regtest_confirmation_qualified" } else { "regtest_included" },
        "bridge_history_verified": false, "heartbeat_replayed": false,
        "reorganization_history_verified": false, "live_freshness_verified": false,
        "mainnet_anchored": false, "bitcoin_finality_verified": false,
        "execution_order_verified": false, "independence_proven": false,
        "operational_authority": false, "local_execution_authorized": false, "signing_authorized": false
    }))
}

pub fn verify_bridge_anchor(
    attachment: &Path,
    commitment: &str,
    tip: &Path,
    tip_sha256: &str,
    minimum: u64,
) -> Result<Value> {
    let tip = trusted_tip(&read(tip, MAX_TIP)?, tip_sha256, minimum)?;
    assess(&read(attachment, MAX_PROOF)?, commitment, &tip, minimum)
}

/// Both proofs are evaluated against the very same independently pinned tip.
/// Block inclusion order is not execution order, even at sufficient depth.
pub fn verify_bridge_pair_anchors(
    a: &Path,
    a_commitment: &str,
    b: &Path,
    b_commitment: &str,
    tip: &Path,
    tip_sha256: &str,
    minimum: u64,
) -> Result<Value> {
    need(
        a_commitment != b_commitment,
        ERR,
        "pair commitments must be distinct",
    )?;
    let tip = trusted_tip(&read(tip, MAX_TIP)?, tip_sha256, minimum)?;
    let a = assess(&read(a, MAX_PROOF)?, a_commitment, &tip, minimum)?;
    let b = assess(&read(b, MAX_PROOF)?, b_commitment, &tip, minimum)?;
    need(
        a["txid"] != b["txid"],
        ERR,
        "pair transactions must be distinct",
    )?;
    let ah = a["anchor_height"].as_u64().unwrap();
    let bh = b["anchor_height"].as_u64().unwrap();
    // Two chains ending at the same cryptographic tip must share any common
    // suffix; the independent pinned tip and verified header linkage bind it.
    let qualified = a["confirmation_qualified"] == true && b["confirmation_qualified"] == true;
    let order = if qualified && ah < bh {
        "a_before_b"
    } else if qualified && bh < ah {
        "b_before_a"
    } else {
        "unresolved"
    };
    Ok(json!({
        "version": "ailee-native-bridge-pair-anchor-result/1",
        "network": "regtest", "tip_hash": tip.hash, "tip_height": tip.height,
        "tip_sha256": tip_sha256, "minimum_confirmations": minimum,
        "pair_inclusion_verified": true, "pair_confirmation_qualified": qualified,
        "anchor_order": order, "a": a, "b": b,
        "bridge_pair_manifest_verified": false, "bridge_history_verified": false,
        "heartbeat_replayed": false, "reorganization_history_verified": false,
        "live_freshness_verified": false, "mainnet_anchored": false,
        "bitcoin_finality_verified": false, "execution_order_verified": false,
        "independence_proven": false, "operational_authority": false,
        "local_execution_authorized": false, "signing_authorized": false
    }))
}
