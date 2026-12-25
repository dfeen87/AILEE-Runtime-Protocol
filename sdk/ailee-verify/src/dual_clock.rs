use serde_json::{json, Value};
use sha2::{Digest, Sha256};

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

fn verify_checkpoints(doc: &Value) -> Result<usize> {
    let ckpts = doc
        .get("checkpoints")
        .and_then(|v| v.as_array())
        .ok_or_else(|| VerifyError::new("ERR_SCHEMA", "missing checkpoints array"))?;
    let default_req_confs = doc
        .get("required_confirmations")
        .and_then(|v| v.as_u64())
        .unwrap_or(1);

    for item in ckpts {
        let state = item.get("state").and_then(|v| v.as_str()).unwrap_or("");
        let settled = item
            .get("on_chain_settled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let incl_verified = item
            .get("anchor_inclusion_verified")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let txid = item
            .get("settlement_txid")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let blk_hash = item
            .get("settlement_block_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let obs_confs = item
            .get("observed_confirmations")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let req_confs = item
            .get("required_confirmations")
            .and_then(|v| v.as_u64())
            .unwrap_or(default_req_confs);

        if settled || state == "CONFIRMATION_QUALIFIED" {
            need(
                state == "CONFIRMATION_QUALIFIED" && settled,
                "ERR_CKPT_INVARIANT",
                "on_chain_settled requires CONFIRMATION_QUALIFIED state",
            )?;
            need(
                incl_verified && !txid.is_empty() && !blk_hash.is_empty(),
                "ERR_CKPT_INVARIANT",
                "CONFIRMATION_QUALIFIED/on_chain_settled without verified anchor inclusion evidence",
            )?;
            need(
                obs_confs >= req_confs.max(1),
                "ERR_CKPT_INVARIANT",
                "CONFIRMATION_QUALIFIED with insufficient confirmations",
            )?;
        }
    }
    Ok(ckpts.len())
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
    let mut journal_entries_checked = 0usize;
    let mut checkpoints_checked = 0usize;
    let mut paper1_epochs_checked = 0usize;

    if let Some(journal) = doc.get("journal_entries").and_then(|v| v.as_array()) {
        journal_entries_checked = verify_canonical_observation_journal(journal)?;
    } else if let Some(journal_obj) = doc.get("journal") {
        if let Some(entries) = journal_obj.get("entries").and_then(|v| v.as_array()) {
            journal_entries_checked = verify_canonical_observation_journal(entries)?;
        }
    }

    if doc.get("checkpoints").is_some() {
        checkpoints_checked = verify_checkpoints(doc)?;
    } else if let Some(cp_sm) = doc.get("checkpoint_state_machine") {
        if cp_sm.get("checkpoints").is_some() {
            checkpoints_checked = verify_checkpoints(cp_sm)?;
        }
    }

    if let Some(epochs) = doc.get("paper1_empty_model_epochs").and_then(|v| v.as_array()) {
        paper1_epochs_checked = verify_paper1_empty_model_epochs(epochs)?;
    }

    need(
        journal_entries_checked > 0 || checkpoints_checked > 0 || paper1_epochs_checked > 0,
        "ERR_SCHEMA",
        "dual-clock bundle must include at least one of journal_entries, checkpoints, or paper1_empty_model_epochs",
    )?;

    Ok(json!({
        "verified": true,
        "journal_entries_checked": journal_entries_checked,
        "checkpoints_checked": checkpoints_checked,
        "paper1_epochs_checked": paper1_epochs_checked,
    }))
}
