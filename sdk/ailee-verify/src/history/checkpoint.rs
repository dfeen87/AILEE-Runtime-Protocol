//! Verifier-owned checkpoints. Match against the exact in-memory prefix that
//! passed authentication and replay. No automatic bootstrap or state update.

use super::{
    bytes, field, fields, message, read_cbor, text, Cbor, VerifiedPrefix, MAX_EVENTS, MISSING,
};
use crate::cbor::encode_cbor;
use crate::crypto::sha256_bytes;
use crate::error::{need, Result, VerifyError};
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

const VERSION: &str = "ailee-history-checkpoint/1";
const INVALID: &str = "ERR_CHECKPOINT_INVALID";
const INCLUSION: &str = "ERR_HISTORY_INCLUSION";

#[derive(Debug, Default, clap::Args)]
pub struct HistoryChecks {
    /// Retained checkpoint outside the bundle. Requires --previous-digest.
    #[arg(long)]
    pub previous: Option<PathBuf>,
    /// Domain-separated digest saved independently with the prior checkpoint.
    #[arg(long)]
    pub previous_digest: Option<String>,
    /// One-based position of an expected event. Requires --event-digest.
    #[arg(long)]
    pub event_index: Option<usize>,
    /// Domain-separated event digest obtained independently.
    #[arg(long)]
    pub event_digest: Option<String>,
    /// Signature over this exact checkpoint. Requires --witness-key.
    #[arg(long)]
    pub witness: Option<PathBuf>,
    /// Separately obtained witness Ed25519 public key in lowercase hex.
    #[arg(long)]
    pub witness_key: Option<String>,
    /// Offline OP_RETURN evidence for this checkpoint. Requires --trusted-mainnet-tip.
    #[arg(long)]
    pub bitcoin_bundle: Option<PathBuf>,
    /// Independently obtained validating-node tip in display hex. No live lookup.
    #[arg(long)]
    pub trusted_mainnet_tip: Option<String>,
    /// Local minimum for --bitcoin-bundle (default 1). Cannot lower the evidence requirement.
    #[arg(long)]
    pub minimum_confirmations: Option<u64>,
    /// Write this verified checkpoint to a NEW local file after all checks.
    #[arg(long)]
    pub checkpoint_out: Option<PathBuf>,
}

fn pair<A, B>(
    left: Option<A>,
    right: Option<B>,
    diagnostic: &'static str,
) -> Result<Option<(A, B)>> {
    match (left, right) {
        (Some(a), Some(b)) => Ok(Some((a, b))),
        (None, None) => Ok(None),
        _ => Err(VerifyError::new(MISSING, diagnostic)),
    }
}

fn save(path: &Path, checkpoint: &Cbor) -> Result<()> {
    let raw = encode_cbor(checkpoint)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .and_then(|mut file| {
            file.write_all(&raw)?;
            file.sync_all()
        })
        .map_err(|e| {
            VerifyError::new(
                "ERR_CHECKPOINT_WRITE",
                format!("cannot save a new checkpoint: {e}"),
            )
        })
}

impl VerifiedPrefix {
    pub(super) fn current(&self, id: &str) -> Result<Cbor> {
        let head = self
            .heads
            .last()
            .ok_or_else(|| VerifyError::new(MISSING, "no events"))?;
        let name = |s: &str| Cbor::Text(s.to_owned());
        Ok(Cbor::Map(vec![
            (name("version"), name(VERSION)),
            (name("history_id"), name(id)),
            (
                name("policy_digest"),
                Cbor::Bytes(self.policy_digest.to_vec()),
            ),
            (name("count"), Cbor::Int(self.heads.len() as i128)),
            (name("head"), Cbor::Bytes(head.to_vec())),
        ]))
    }

    fn check_retained(&mut self, id: &str, path: &Path, pin: &str) -> Result<()> {
        let prior = read_cbor(path, 512)?;
        fields(
            &prior,
            &["version", "history_id", "policy_digest", "count", "head"],
        )?;
        need(
            hex::encode(sha256_bytes(&message("checkpoint", &prior)?)) == pin,
            INVALID,
            "prior checkpoint does not match the retained digest",
        )?;
        need(
            text(&prior, "version")? == VERSION
                && text(&prior, "history_id")? == id
                && bytes(&prior, "policy_digest", 32)? == self.policy_digest,
            INVALID,
            "unexpected checkpoint version, history or policy",
        )?;
        let count = field(&prior, "count")?
            .as_int()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| (1..=MAX_EVENTS).contains(n))
            .ok_or_else(|| VerifyError::new(INVALID, "expected prior count in 1..=16"))?;
        let retained = bytes(&prior, "head", 32)?;
        let actual = self.heads.get(count - 1).ok_or_else(|| {
            VerifyError::new("ERR_HISTORY_ROLLBACK", "prefix ends before retained count")
        })?;
        need(
            actual == retained,
            "ERR_HISTORY_FORK",
            "different event at retained count",
        )?;
        self.report["retained_relation"] = json!(if self.heads.len() == count {
            "equal"
        } else {
            "extension"
        });
        self.report["retained_count"] = json!(count);
        self.report["retained_head"] = json!(hex::encode(retained));
        self.report["retained_digest"] = json!(pin);
        self.report["complete_through_retained_head"] = json!(true);
        Ok(())
    }

    fn check_witness(
        &mut self,
        current: &Cbor,
        path: &Path,
        pin: &str,
        trust: &super::operator::Trust,
    ) -> Result<()> {
        trust.witness_key(pin)?;
        let signed = read_cbor(path, 512)?;
        self.check_witness_value(current, &signed, pin, trust)
    }

    pub(super) fn check_witness_value(
        &mut self, current: &Cbor, signed: &Cbor, pin: &str, trust: &super::operator::Trust,
    ) -> Result<()> {
        let key = trust.witness_key(pin)?;
        fields(signed, &["checkpoint", "signature"])?;
        let body = field(signed, "checkpoint")?;
        need(
            encode_cbor(body)? == encode_cbor(current)?,
            "ERR_CHECKPOINT_WITNESS",
            "witness must cover the exact current checkpoint",
        )?;
        crate::crypto::verify_ed25519(
            &key,
            &message("witness", current)?,
            bytes(signed, "signature", 64)?,
        )?;
        self.report["witness_evidence"] = json!("pinned_signature_matched");
        self.report["witness_key"] = json!(pin);
        Ok(())
    }

    pub(super) fn check_history(
        &mut self,
        id: &str,
        trust: &super::operator::Trust,
        checks: &HistoryChecks,
    ) -> Result<()> {
        let current = self.current(id)?;
        let digest = hex::encode(sha256_bytes(&message("checkpoint", &current)?));
        self.report["checkpoint_digest"] = json!(digest);
        self.report["checkpoint_version"] = json!(VERSION);
        self.report["retained_relation"] = json!("unpinned");
        self.report["complete_through_retained_head"] = json!(false);
        self.report["omitted_suffix"] = json!("unknown");
        self.report["unresolved_reservations"] = json!("unknown");
        self.report["global_non_equivocation"] = json!(false);
        self.report["event_inclusion"] = json!("not_requested");
        if let Some((path, pin)) = pair(
            checks.previous.as_deref(),
            checks.previous_digest.as_deref(),
            "supply both --previous and --previous-digest",
        )? {
            self.check_retained(id, path, pin)?;
        }
        if let Some((position, expected)) = pair(
            checks.event_index,
            checks.event_digest.as_deref(),
            "supply both --event-index and --event-digest",
        )? {
            let actual = position
                .checked_sub(1)
                .and_then(|i| self.heads.get(i))
                .ok_or_else(|| {
                    VerifyError::new(INCLUSION, "expected event position outside prefix")
                })?;
            need(
                hex::encode(actual) == expected,
                INCLUSION,
                "different event at expected position",
            )?;
            self.report["event_inclusion"] = json!("matched");
            self.report["included_event_index"] = json!(position);
            self.report["included_event_digest"] = json!(expected);
        }
        if let Some((path, pin)) = pair(
            checks.witness.as_deref(),
            checks.witness_key.as_deref(),
            "supply both --witness and --witness-key",
        )? {
            self.check_witness(&current, path, pin, trust)?;
        }
        if let Some((path, tip)) = pair(
            checks.bitcoin_bundle.as_deref(),
            checks.trusted_mainnet_tip.as_deref(),
            "supply both --bitcoin-bundle and --trusted-mainnet-tip",
        )? {
            self.check_bitcoin(
                &digest,
                path,
                tip,
                checks.minimum_confirmations.unwrap_or(1),
            )?;
        } else {
            need(
                checks.minimum_confirmations.is_none(),
                MISSING,
                "--minimum-confirmations requires Bitcoin evidence and an independent tip",
            )?;
        }
        if let Some(path) = &checks.checkpoint_out {
            save(path, &current)?;
        }
        Ok(())
    }
}
