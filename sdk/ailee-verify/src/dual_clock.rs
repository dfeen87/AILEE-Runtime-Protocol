use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::bitcoin::verify_bitcoin_anchor_with_trusted_tip;
use crate::crypto::{decode_hex_exact, sha256_hex};
use crate::error::{need, Result, VerifyError};

fn paper1_p_prefixed(raw: &[u8]) -> String {
    format!("0x{}", sha256_hex(raw))
}

fn verify_canonical_observation_journal(entries: &[Value]) -> Result<usize> {
    let mut prev_hash = sha256_hex(b"AILEE_DUAL_CLOCK_JOURNAL_GENESIS_V39B");
    let mut last_height: Option<u64> = None;
    let mut last_work: Option<Vec<u8>> = None;

    for (idx, e) in entries.iter().enumerate() {
        let obj = e
            .as_object()
            .ok_or_else(|| VerifyError::new("ERR_DUAL_CLOCK", "journal entry must be object"))?;
        let seq = obj
            .get("journal_seq")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| VerifyError::new("ERR_DUAL_CLOCK", "missing journal_seq"))?;
        need(
            seq == (idx as u64) + 1,
            "ERR_DUAL_CLOCK_SEQ",
            format!("journal_seq mismatch at index {idx}: got {seq}"),
        )?;

        let claimed_prev = obj
            .get("prev_entry_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        need(
            claimed_prev == prev_hash,
            "ERR_DUAL_CLOCK_CHAIN",
            format!("prev_entry_hash mismatch at seq {seq}"),
        )?;

        let source = obj.get("source").and_then(|v| v.as_str()).unwrap_or("");
        let source_seq = obj.get("source_seq").and_then(|v| v.as_u64()).unwrap_or(0);
        let fast_tick = obj
            .get("observed_at_fast_tick")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let blk = obj
            .get("block")
            .and_then(|v| v.as_object())
            .ok_or_else(|| VerifyError::new("ERR_DUAL_CLOCK", "missing block object"))?;
        let height = blk.get("height").and_then(|v| v.as_u64()).unwrap_or(0);
        let block_hash = blk.get("block_hash").and_then(|v| v.as_str()).unwrap_or("");
        let prev_block_hash = blk
            .get("prev_block_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let chainwork = blk.get("chainwork").and_then(|v| v.as_str()).unwrap_or("");
        let confirmations = blk.get("confirmations").and_then(|v| v.as_u64()).unwrap_or(0);
        let chain_name = blk.get("chain_name").and_then(|v| v.as_str()).unwrap_or("");
        let connected = blk
            .get("connected")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let val_status = obj
            .get("validation_status")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let freshness = obj
            .get("freshness")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let detail = obj.get("detail").and_then(|v| v.as_str()).unwrap_or("");

        let preimage = format!(
            "AILEE_OBS_V1|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            claimed_prev,
            seq,
            source,
            source_seq,
            fast_tick,
            height,
            block_hash,
            prev_block_hash,
            chainwork,
            confirmations,
            chain_name,
            if connected { 1 } else { 0 },
            val_status,
            freshness,
            detail
        );
        let recomputed = sha256_hex(preimage.as_bytes());
        let claimed_entry_hash = obj
            .get("entry_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        need(
            claimed_entry_hash == recomputed,
            "ERR_DUAL_CLOCK_HASH",
            format!("entry_hash mismatch at seq {seq}"),
        )?;

        if val_status == "VALIDATED" {
            let cw_bytes = decode_hex_exact(chainwork, Some(32))?;
            if let (Some(lh), Some(lw)) = (last_height, &last_work) {
                if height >= lh {
                    need(
                        &cw_bytes >= lw,
                        "ERR_DUAL_CLOCK_CHAINWORK",
                        format!("validated height {height} decreased chainwork vs height {lh}"),
                    )?;
                }
            }
            last_height = Some(height);
            last_work = Some(cw_bytes);
        }

        prev_hash = recomputed;
    }
    Ok(entries.len())
}

#[derive(Default)]
struct CheckpointReport {
    checked: usize,
    unverified_settlement_claims: usize,
    unverified_inclusion_claims: usize,
    consistent_inclusion_proofs: usize,
    trusted_mainnet_inclusions: usize,
}

fn checkpoint_u64(item: &Value, key: &str, default: u64) -> Result<u64> {
    item.get(key).map_or(Ok(default), |v| {
        v.as_u64().ok_or_else(|| VerifyError::new("ERR_CKPT_INVARIANT", format!("{key} must be an unsigned integer")))
    })
}

fn checkpoint_bool(item: &Value, key: &str) -> Result<bool> {
    item.get(key).map_or(Ok(false), |v| {
        v.as_bool().ok_or_else(|| VerifyError::new("ERR_CKPT_INVARIANT", format!("{key} must be boolean")))
    })
}

fn checkpoint_hash<'a>(item: &'a Value, key: &str, required: bool) -> Result<&'a str> {
    let hash = item.get(key).map_or(Some(""), Value::as_str)
        .ok_or_else(|| VerifyError::new("ERR_CKPT_INVARIANT", format!("{key} must be text")))?;
    need(
        (!required && hash.is_empty()) || (hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
        "ERR_CKPT_INVARIANT", format!("{key} must be 64 lowercase hex characters"),
    )?;
    Ok(hash)
}

fn verify_checkpoints(doc: &Value, trusted_tip: Option<&str>, minimum: u64) -> Result<CheckpointReport> {
    let checkpoints = doc.get("checkpoints").and_then(Value::as_array)
        .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "missing checkpoints array"))?;
    let mut report = CheckpointReport { checked: checkpoints.len(), ..Default::default() };
    let default_required = checkpoint_u64(doc, "required_confirmations", 1)?;
    need(default_required > 0, "ERR_CKPT_INVARIANT", "required_confirmations must be positive")?;

    for item in checkpoints {
        let state = item.get("state").and_then(Value::as_str).unwrap_or("");
        need(matches!(state, "PROVISIONAL" | "LOCALLY_COMMITTED" | "EXTERNALLY_OBSERVED"
            | "CONFIRMATION_QUALIFIED" | "ORPHANED" | "QUARANTINED"),
            "ERR_CKPT_INVARIANT", "unknown checkpoint state")?;
        let settled = checkpoint_bool(item, "on_chain_settled")?;
        let inclusion_claimed = checkpoint_bool(item, "anchor_inclusion_verified")?;
        let txid = checkpoint_hash(item, "settlement_txid", inclusion_claimed || settled)?;
        let block_hash = checkpoint_hash(item, "settlement_block_hash", inclusion_claimed || settled)?;
        let observed = checkpoint_u64(item, "observed_confirmations", 0)?;
        let required = checkpoint_u64(item, "required_confirmations", default_required)?;
        need(required > 0 && (settled == (state == "CONFIRMATION_QUALIFIED"))
            && (!settled || (inclusion_claimed && observed >= required))
            && (inclusion_claimed || (txid.is_empty() && block_hash.is_empty())),
            "ERR_CKPT_INVARIANT", "checkpoint settlement fields disagree")?;

        let Some(proof) = item.get("bitcoin_anchor_proof") else {
            report.unverified_settlement_claims += usize::from(settled);
            report.unverified_inclusion_claims += usize::from(inclusion_claimed);
            continue;
        };
        need(inclusion_claimed, "ERR_CKPT_INVARIANT", "proof requires an inclusion claim")?;
        let commit = item.get("local_anchor_commitment").and_then(Value::as_str)
            .ok_or_else(|| VerifyError::new("ERR_CKPT_INVARIANT", "proof requires a local anchor commitment"))?;
        let commitment_hex = hex::encode(decode_hex_exact(commit.strip_prefix("0x").unwrap_or(commit), Some(32))?);
        let anchor = verify_bitcoin_anchor_with_trusted_tip(
            proof, trusted_tip, if settled { minimum.max(required) } else { minimum },
        )?;
        need(
            anchor["txid"].as_str() == Some(txid)
                && anchor["anchor_block_hash"].as_str() == Some(block_hash)
                && anchor["commitment_hex"].as_str() == Some(commitment_hex.as_str())
                && anchor["confirmations"].as_u64() == Some(observed),
            "ERR_CKPT_INVARIANT", "Bitcoin proof does not match checkpoint evidence",
        )?;
        report.consistent_inclusion_proofs += 1;
        report.unverified_inclusion_claims += usize::from(anchor["mainnet_anchored"] != true);
        report.trusted_mainnet_inclusions += usize::from(anchor["mainnet_anchored"] == true);
        report.unverified_settlement_claims += usize::from(settled && anchor["mainnet_anchored"] != true);
    }
    Ok(report)
}

fn verify_paper1_empty_model_epochs(epochs: &[Value]) -> Result<usize> {
    let zero_root = format!("0x{}", "0".repeat(64));
    for item in epochs {
        let e = item
            .get("epoch_index")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| VerifyError::new("ERR_DUAL_CLOCK", "missing epoch_index"))?;
        let step_root = item
            .get("step_root")
            .and_then(|v| v.as_str())
            .ok_or_else(|| VerifyError::new("ERR_DUAL_CLOCK", "missing step_root"))?;
        let claimed_epoch_comm = item
            .get("epoch_commitment")
            .and_then(|v| v.as_str())
            .ok_or_else(|| VerifyError::new("ERR_DUAL_CLOCK", "missing epoch_commitment"))?;

        let tick_u64 = e
            .checked_mul(144)
            .ok_or_else(|| VerifyError::new("ERR_DUAL_CLOCK", "epoch tick overflow"))?;
        let mut preimage = Vec::new();
        preimage.extend_from_slice(&e.to_be_bytes());
        preimage.extend_from_slice(&tick_u64.to_be_bytes());
        preimage.extend_from_slice(zero_root.as_bytes());
        preimage.extend_from_slice(step_root.as_bytes());
        let expected_e = paper1_p_prefixed(&preimage);
        need(
            claimed_epoch_comm == expected_e,
            "ERR_PAPER1_EPOCH",
            format!("empty-model E_{e} commitment mismatch: expected {expected_e}, got {claimed_epoch_comm}"),
        )?;

        if let Some(claimed_anchor) = item.get("anchor_commitment").and_then(|v| v.as_str()) {
            let mut anchor_buf = Vec::new();
            anchor_buf.extend_from_slice(b"AILEE_ANCHOR_COMMIT_V2|");
            anchor_buf.extend_from_slice(&e.to_be_bytes());
            anchor_buf.extend_from_slice(&tick_u64.to_be_bytes());
            anchor_buf.extend_from_slice(expected_e.as_bytes());
            let mut s1 = Sha256::new();
            s1.update(&anchor_buf);
            let h1 = s1.finalize();
            let expected_anchor = format!("0x{}", hex::encode(h1));
            need(
                claimed_anchor == expected_anchor,
                "ERR_PAPER1_ANCHOR",
                format!("empty-model A_{e} commitment mismatch: expected {expected_anchor}, got {claimed_anchor}"),
            )?;
        }
    }
    Ok(epochs.len())
}

pub fn verify_dual_clock_bundle(doc: &Value) -> Result<Value> {
    verify_dual_clock_with_trusted_tip(doc, None, 1)
}

pub fn verify_dual_clock_with_trusted_tip(doc: &Value, trusted_tip: Option<&str>, minimum: u64) -> Result<Value> {
    need(minimum > 0, "ERR_CKPT_INVARIANT", "minimum confirmations must be positive")?;
    let mut journal_entries_checked = 0usize;
    let mut checkpoints = CheckpointReport::default();
    let mut paper1_epochs_checked = 0usize;

    if let Some(journal) = doc.get("journal_entries").and_then(|v| v.as_array()) {
        journal_entries_checked = verify_canonical_observation_journal(journal)?;
    } else if let Some(journal_obj) = doc.get("journal") {
        if let Some(entries) = journal_obj.get("entries").and_then(|v| v.as_array()) {
            journal_entries_checked = verify_canonical_observation_journal(entries)?;
        }
    }

    if doc.get("checkpoints").is_some() {
        checkpoints = verify_checkpoints(doc, trusted_tip, minimum)?;
    } else if let Some(cp_sm) = doc.get("checkpoint_state_machine") {
        if cp_sm.get("checkpoints").is_some() {
            checkpoints = verify_checkpoints(cp_sm, trusted_tip, minimum)?;
        }
    }

    if let Some(epochs) = doc.get("paper1_empty_model_epochs").and_then(|v| v.as_array()) {
        paper1_epochs_checked = verify_paper1_empty_model_epochs(epochs)?;
    }

    need(
        journal_entries_checked > 0 || checkpoints.checked > 0 || paper1_epochs_checked > 0,
        "ERR_SCHEMA",
        "dual-clock bundle must include at least one of journal_entries, checkpoints, or paper1_empty_model_epochs",
    )?;

    Ok(json!({
        "verified": checkpoints.unverified_inclusion_claims == 0,
        "unverified_inclusion_claims": checkpoints.unverified_inclusion_claims,
        "bundle_consistency_verified": true,
        "journal_entries_checked": journal_entries_checked,
        "checkpoints_checked": checkpoints.checked,
        "unverified_settlement_claims": checkpoints.unverified_settlement_claims,
        "consistent_bitcoin_inclusion_proofs": checkpoints.consistent_inclusion_proofs,
        "trusted_mainnet_inclusions": checkpoints.trusted_mainnet_inclusions,
        "chain_consensus_or_freshness_independently_verified": false,
        "paper1_epochs_checked": paper1_epochs_checked,
    }))
}
