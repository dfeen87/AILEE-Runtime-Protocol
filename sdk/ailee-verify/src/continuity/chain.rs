//! One historical mainnet segment within a difficulty period. Supplied
//! checkpoints are trust assumptions, never independent chain selection.
use super::{err, snapshot, timestamp, Evidence, Policy, Review, ERR};
use crate::web_observation::lower_digest;
use ailee_verify::{
    bitcoin::{parse_header, verify_bitcoin_anchor_with_trusted_tip},
    crypto::{raw_json, sha256_hex},
    error::{need, Result},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Tip {
    height: u32,
    hash: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proof {
    headers_hex: Vec<String>,
    start_height: u32,
    enforce_retarget: bool,
    anchor_header_index: u32,
    required_confirmations: u32,
    anchor_tx_hex: String,
    merkle_branch_hex: Vec<String>,
    tx_index: u32,
    commitment_hex: String,
}
fn canonical_hex(s: &str) -> bool {
    !s.is_empty()
        && s.len().is_multiple_of(2)
        && s.bytes().all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f'))
}

fn validate(proof: &Proof, p: &Policy) -> Result<Value> {
    let n = proof.headers_hex.len();
    let start = proof.start_height;
    need(
        (2..=512).contains(&n)
            && proof.enforce_retarget
            && proof.anchor_header_index == 0
            && start > 0
            && start.checked_add((n - 1) as u32) == Some(p.observed.height)
            && start / 2016 == p.observed.height / 2016
            && (start..p.observed.height).contains(&p.checkpoint.height)
            && (1..=512).contains(&p.minimum_confirmations)
            && proof.required_confirmations >= 1
            && proof.required_confirmations as usize <= n
            && lower_digest(&p.commitment_hex)
            && proof.commitment_hex == p.commitment_hex
            && lower_digest(&p.txid)
            && proof.anchor_tx_hex.len() <= 65536
            && canonical_hex(&proof.anchor_tx_hex)
            && proof
                .headers_hex
                .iter()
                .all(|s| s.len() == 160 && canonical_hex(s))
            && proof.merkle_branch_hex.len() <= 32
            && proof.merkle_branch_hex.iter().all(|s| lower_digest(s))
            && (proof.tx_index as u64) < (1u64 << proof.merkle_branch_hex.len()),
        ERR,
        "unsupported proof profile",
    )?;
    for t in [&p.checkpoint, &p.observed, &p.selected] {
        need(
            t.height > 0 && lower_digest(&t.hash) && t.hash != "0".repeat(64),
            ERR,
            "invalid tip",
        )?;
    }
    let index = (p.checkpoint.height - start) as usize;
    let bytes = hex::decode(&proof.headers_hex[index]).map_err(|_| err("header encoding"))?;
    let mut hash = parse_header(&bytes)?.hash_le;
    hash.reverse();
    need(
        hex::encode(hash) == p.checkpoint.hash,
        ERR,
        "checkpoint mismatch",
    )?;
    let doc = serde_json::to_value(proof).map_err(|_| err("proof encoding"))?;
    let verified = verify_bitcoin_anchor_with_trusted_tip(&doc, Some(&p.observed.hash), 1)?;
    need(
        verified["mainnet_anchored"] == true
            && verified["txid"] == p.txid
            && verified["commitment_hex"] == p.commitment_hex
            && verified["commitment_kind"] == "OP_RETURN_PUSH32",
        ERR,
        "wrong association",
    )?;
    Ok(verified)
}

pub(super) fn replay(e: &Evidence, p: &Policy, review: &mut Review) -> Result<(Value, [u64; 2])> {
    let proof = validate(&e.proof, p).map_err(|_| err("bitcoin proof or checkpoint pins"))?;
    let tip_time = |i: usize, url: &str| -> Result<u64> {
        let captured = snapshot(&e.tips[i], url, "text/plain", 4096)
            .map_err(|_| err("bitcoin tip snapshot or digest"))?;
        need(
            captured.content().0 == p.observed.hash.as_bytes(),
            ERR,
            "contradictory bitcoin tip observations",
        )?;
        timestamp(&e.tips[i]["observation"])
    };
    let a = tip_time(0, "https://blockstream.info/api/blocks/tip/hash")?;
    let b = tip_time(1, "https://mempool.space/api/blocks/tip/hash")?;
    let before = review.holds.len();
    if review.at < a.max(b) {
        review.holds.push("future_tip");
    }
    if review.at.saturating_sub(a.min(b)) > p.max_capture_age {
        review.holds.push("stale_tip");
    }
    let old = &p.observed;
    let current = &p.selected;
    // No descendant or ancestry inference from a reported height alone.
    if current.height != old.height && current.hash == old.hash {
        review.holds.push("contradictory_height");
    } else if current.height < old.height {
        review.holds.push("rollback");
    } else if current.height > old.height {
        review.holds.push("superseded_tip");
    } else if current.hash != old.hash {
        review.holds.push("conflicting_tip");
    }
    let depth = e.proof.headers_hex.len() as u64;
    if depth < p.minimum_confirmations {
        review.holds.push("insufficient_confirmations");
    }
    Ok((
        json!({
            "observed":old,"checkpoint":p.checkpoint,"selected":current,
            "tip_observed_at":[a,b],"tip_observation_sha256":[e.tips[0]["observation_sha256"],e.tips[1]["observation_sha256"]],
            "proof_sha256":sha256_hex(&raw_json(&json!(e.proof))?),
            "start_height":e.proof.start_height,"segment_work":proof["cumulative_chainwork"],
            "commitment_hex":p.commitment_hex,"txid":p.txid,"anchor_block_hash":proof["anchor_block_hash"],
            "confirmations":depth,"minimum_confirmations":p.minimum_confirmations.max(e.proof.required_confirmations as u64),
            "historical_inclusion_verified":true,"qualifies_at_selected_tip":before==review.holds.len(),
            "association":"archived_transaction_only","chain_selection_verified":false,
            "source_independence_verified":false,"full_consensus_verified":false
        }),
        [a, b],
    ))
}
