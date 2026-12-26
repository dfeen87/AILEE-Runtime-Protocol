//! A narrow OP_RETURN profile for *conditional* checkpoint existence.
//! Only the caller selects a tip. Never fall back to unpinned verification.

use super::{read_evidence, VerifiedPrefix};
use crate::bitcoin::verify_bitcoin_anchor_with_trusted_tip;
use crate::error::{need, Result, VerifyError};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::Path;

const SCHEMA: &str = "ERR_CHECKPOINT_BITCOIN";

// A typed envelope rejects duplicate fields and publisher-selected trust
// parameters. The existing Bitcoin verifier handles tx, Merkle and header checks.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    commitment_hex: String,
    anchor_tx_hex: String,
    merkle_branch_hex: Vec<String>,
    tx_index: u32,
    headers_hex: Vec<String>,
    anchor_header_index: u64,
    required_confirmations: u64,
}

impl VerifiedPrefix {
    pub(super) fn check_bitcoin(
        &mut self,
        digest: &str,
        path: &Path,
        tip: &str,
        confirmations: u64,
    ) -> Result<()> {
        need(
            tip.len() == 64 && tip.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "ERR_BTC_TRUST",
            "expected independently obtained mainnet tip in lowercase display hex",
        )?;
        let raw = read_evidence(path, 256 * 1024)?;
        self.check_bitcoin_bytes(digest, &raw, tip, confirmations)
    }

    pub(super) fn check_bitcoin_bytes(
        &mut self, digest: &str, raw: &[u8], tip: &str, confirmations: u64,
    ) -> Result<()> {
        need(
            tip.len() == 64 && tip.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "ERR_BTC_TRUST",
            "expected independently obtained mainnet tip in lowercase display hex",
        )?;
        need(
            raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{'),
            SCHEMA,
            "expected JSON object",
        )?;
        let anchor: Anchor = serde_json::from_slice(raw).map_err(|_| {
            VerifyError::new(SCHEMA, "invalid or incomplete Bitcoin checkpoint object")
        })?;
        need(
            anchor.commitment_hex == digest,
            SCHEMA,
            "Bitcoin commitment does not match current checkpoint digest",
        )?;
        need(
            (1..=256).contains(&anchor.headers_hex.len())
                && anchor.anchor_tx_hex.len() <= 2 * 65536
                && anchor.merkle_branch_hex.len() <= 32,
            SCHEMA,
            "Bitcoin evidence outside checkpoint profile limits",
        )?;
        let doc = serde_json::to_value(anchor)
            .map_err(|_| VerifyError::new(SCHEMA, "cannot encode Bitcoin checkpoint object"))?;
        let result = verify_bitcoin_anchor_with_trusted_tip(&doc, Some(tip), confirmations)?;
        need(
            result["verified"] == true
                && result["mainnet_anchored"] == true
                && result["trusted_tip_hash"] == tip
                && result["commitment_hex"] == digest
                && result["commitment_kind"] == "OP_RETURN_PUSH32",
            SCHEMA,
            "missing tip-bound OP_RETURN checkpoint",
        )?;
        self.report["bitcoin_evidence"] = json!("conditional_on_pinned_tip");
        self.report["bitcoin_anchor"] = json!({
            "commitment_hex": digest,
            "trusted_tip_hash": tip,
            "anchor_block_hash": result["anchor_block_hash"],
            "txid": result["txid"],
            "confirmations": result["confirmations"],
            "required_confirmations": result["required_confirmations"],
            "consensus_or_freshness_independently_verified": false,
            "checkpoint_existence_bound": "by_anchor_block_in_pinned_chain"
        });
        // No trusted execution timestamp or wall-clock conversion.
        Ok(())
    }
}


pub(super) fn validate_interchange_anchor(raw: &[u8], digest: &str) -> Result<()> {
    const C: &str = "ERR_INTERCHANGE_ANCHOR_INVALID";
    need(raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{'), C, "expected JSON object")?;
    let a: Anchor = serde_json::from_slice(raw).map_err(|_|VerifyError::new(C,"invalid anchor JSON"))?;
    let hex = |s: &str, n: usize| s.len()==n && s.bytes().all(|b|matches!(b,b'0'..=b'9'|b'a'..=b'f'));
    need(a.commitment_hex==digest && hex(&a.commitment_hex,64)
        && a.anchor_tx_hex.len()>=2 && a.anchor_tx_hex.len()<=131072
        && a.anchor_tx_hex.len()%2==0 && hex(&a.anchor_tx_hex,a.anchor_tx_hex.len())
        && a.merkle_branch_hex.len()<=32 && a.merkle_branch_hex.iter().all(|x|hex(x,64))
        && (1..=256).contains(&a.headers_hex.len()) && a.headers_hex.iter().all(|x|hex(x,160))
        && a.anchor_header_index < a.headers_hex.len() as u64 && a.required_confirmations>=1,
        C,"invalid anchor profile or checkpoint commitment")
}
