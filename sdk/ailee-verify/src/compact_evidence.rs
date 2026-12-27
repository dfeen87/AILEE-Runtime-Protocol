//! Offline two-member compact batch membership, not a history replay.
//! The expected manifest commitment is a verifier-controlled external input.
use crate::crypto::{raw_json, sha256_hex};
use crate::error::{need, Result, VerifyError};
use crate::files::read_bounded;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

const MAX: u64 = 16_384;
const ERR: &str = "ERR_COMPACT_EVIDENCE";
const MANIFEST_DOMAIN: &[u8] = b"ailee-compact-evidence-batch-1/manifest\0";
const LEAF_DOMAIN: &[u8] = b"ailee-compact-evidence-batch-1/leaf\0";
const NODE_DOMAIN: &[u8] = b"ailee-compact-evidence-batch-1/node\0";
const GENESIS: &str = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: String,
    profile: String,
    network: String,
    genesis: String,
    member_root: String,
    distinct_replayed_histories: u64,
    independently_replayed_execution_records: u64,
    upstream_commitment: String,
    upstream_intent_sha256: String,
    capsule_commitment: String,
    selected_native_root: String,
    selected_native_checkpoint_count: u64,
    local_only_checkpoint_count: u64,
    replayed_signed_epoch_count: u64,
    reconciliation_network: String,
    peer_trust_sha256: String,
    peer_a_head: String,
    peer_b_head: String,
    peer_a_package_sha256: String,
    peer_b_package_sha256: String,
    reconciliation_report_sha256: String,
    reconciliation_status: String,
    reconciliation_required: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct History {
    peer_id: String,
    bridge_commitment: String,
    stage_sha256: String,
    approval_sha256: String,
    bridge_enrollment_sha256: String,
    history_id: String,
    scope_challenge: String,
    trust_sha256: String,
    policy_digest: String,
    witness_key: String,
    execution_count: u64,
    execution_head: String,
    checkpoint_digest: String,
    package_sha256: String,
    witness_envelope_sha256: String,
    receipt_head_seq: u64,
    receipt_head_digest: String,
    decision_sha256: String,
    local_policy_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    version: String,
    history: History,
    upstream_commitment: String,
    capsule_commitment: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    version: String,
    commitment: String,
    index: u64,
    member: Member,
    sibling: String,
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|x| matches!(x, b'0'..=b'9' | b'a'..=b'f'))
        && value.bytes().any(|x| x != b'0')
}

fn digests(values: &[&str]) -> bool {
    values.iter().all(|v| lower_hex(v, 64))
}

fn domain_hash(domain: &[u8], raw: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(raw);
    h.finalize().into()
}

fn encoding(v: &Value) -> Result<Vec<u8>> {
    let mut bytes = raw_json(v).map_err(|_| VerifyError::new(ERR, "canonical encoding"))?;
    bytes.pop(); // raw_json includes a newline; compact evidence does not.
    Ok(bytes)
}

fn canonical<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<T> {
    need(
        !raw.is_empty() && raw.len() as u64 <= MAX && raw.is_ascii(),
        ERR,
        "bounded ASCII JSON required",
    )?;
    let value: Value =
        serde_json::from_slice(raw).map_err(|_| VerifyError::new(ERR, "invalid JSON"))?;
    // Exact round trip rejects duplicate keys, noncanonical whitespace,
    // alternate encodings, and ambiguous numeric representations.
    need(encoding(&value)? == raw, ERR, "noncanonical JSON")?;
    serde_json::from_value(value)
        .map_err(|_| VerifyError::new(ERR, "invalid closed evidence schema"))
}

fn manifest(raw: &[u8], pin: &str) -> Result<Manifest> {
    need(
        raw.len() as u64 <= MAX
            && lower_hex(pin, 64)
            && hex::encode(domain_hash(MANIFEST_DOMAIN, raw)) == pin,
        ERR,
        "independent manifest commitment mismatch",
    )?;
    let m: Manifest = canonical(raw)?;
    need(
        m.version == "ailee-compact-evidence-batch/1"
            && m.profile == "synthetic_two_history_qualification"
            && m.network == "mainnet"
            && m.genesis == GENESIS
            && m.reconciliation_network == "regtest"
            && m.distinct_replayed_histories == 2
            && (2..=2_000_000).contains(&m.independently_replayed_execution_records)
            && (1..=16_384).contains(&m.selected_native_checkpoint_count)
            && m.replayed_signed_epoch_count == 1
            && m.local_only_checkpoint_count.checked_add(1)
                == Some(m.selected_native_checkpoint_count),
        ERR,
        "unsupported profile or inconsistent declared counts",
    )?;
    need(
        digests(&[
            &m.member_root,
            &m.upstream_commitment,
            &m.upstream_intent_sha256,
            &m.capsule_commitment,
            &m.selected_native_root,
            &m.peer_trust_sha256,
            &m.peer_a_head,
            &m.peer_b_head,
            &m.peer_a_package_sha256,
            &m.peer_b_package_sha256,
            &m.reconciliation_report_sha256,
        ]) && m.peer_a_head != m.peer_b_head
            && m.peer_a_package_sha256 != m.peer_b_package_sha256,
        ERR,
        "invalid manifest digests",
    )?;
    need(
        matches!(
            m.reconciliation_status.as_str(),
            "peer_view_unavailable"
                | "common_chain_view"
                | "chain_view_unresolved"
                | "chain_view_lag"
                | "chain_view_divergence"
        ) && (m.reconciliation_status == "common_chain_view" || m.reconciliation_required),
        ERR,
        "inconsistent reconciliation declaration",
    )?;
    Ok(m)
}

fn member(raw: &[u8], m: &Manifest, pin: &str, index: u64) -> Result<(Proof, [u8; 32])> {
    let p: Proof = canonical(raw)?;
    let h = &p.member.history;
    need(
        p.version == "ailee-compact-evidence-member-proof/1"
            && p.index == index
            && p.commitment == pin
            && lower_hex(&p.sibling, 64)
            && p.member.version == "ailee-compact-evidence-member/1"
            && p.member.upstream_commitment == m.upstream_commitment
            && p.member.capsule_commitment == m.capsule_commitment,
        ERR,
        "member order or batch context mismatch",
    )?;
    need(
        matches!(h.peer_id.as_str(), "a" | "b")
            && lower_hex(&h.history_id, 32)
            && (1..=1_000_000).contains(&h.execution_count)
            && (1..=10_000).contains(&h.receipt_head_seq)
            && digests(&[
                &h.bridge_commitment,
                &h.stage_sha256,
                &h.approval_sha256,
                &h.bridge_enrollment_sha256,
                &h.scope_challenge,
                &h.trust_sha256,
                &h.policy_digest,
                &h.witness_key,
                &h.execution_head,
                &h.checkpoint_digest,
                &h.package_sha256,
                &h.witness_envelope_sha256,
                &h.receipt_head_digest,
                &h.decision_sha256,
                &h.local_policy_sha256,
            ]),
        ERR,
        "invalid closed history summary",
    )?;
    let v =
        serde_json::to_value(&p.member).map_err(|_| VerifyError::new(ERR, "member encoding"))?;
    let leaf = domain_hash(LEAF_DOMAIN, &encoding(&v)?);
    Ok((p, leaf))
}

pub fn verify_compact_evidence_pair_bytes(
    raw: &[u8],
    first: &[u8],
    second: &[u8],
    pin: &str,
) -> Result<Value> {
    let m = manifest(raw, pin)?;
    let (a, left) = member(first, &m, pin, 0)?;
    let (b, right) = member(second, &m, pin, 1)?;
    let x = &a.member.history;
    let y = &b.member.history;

    // The original closed two-history profile sorts by history ID, shares an
    // enrollment and requires distinct histories, signed evidence and roles.
    need(
        x.history_id < y.history_id
            && x.peer_id != y.peer_id
            && x.bridge_enrollment_sha256 == y.bridge_enrollment_sha256
            && x.execution_head != y.execution_head
            && x.stage_sha256 != y.stage_sha256
            && x.package_sha256 != y.package_sha256
            && x.approval_sha256 != y.approval_sha256
            && x.witness_key != y.witness_key
            && x.witness_envelope_sha256 != y.witness_envelope_sha256
            && x.receipt_head_digest != y.receipt_head_digest
            && x.bridge_commitment != y.bridge_commitment
            && x.scope_challenge != y.scope_challenge
            && x.trust_sha256 != y.trust_sha256
            && x.policy_digest != y.policy_digest
            && x.execution_count.checked_add(y.execution_count)
                == Some(m.independently_replayed_execution_records),
        ERR,
        "duplicate member, incompatible enrollment, or declared count mismatch",
    )?;
    let mut pair = [0u8; 64];
    pair[..32].copy_from_slice(&left);
    pair[32..].copy_from_slice(&right);
    need(
        left != right
            && a.sibling == hex::encode(right)
            && b.sibling == hex::encode(left)
            && hex::encode(domain_hash(NODE_DOMAIN, &pair)) == m.member_root,
        ERR,
        "leaf, sibling, or root mismatch",
    )?;

    Ok(json!({
        "version": "ailee-native-compact-evidence-pair-result/1",
        "commitment": pin,
        "manifest_sha256": sha256_hex(raw),
        "manifest_commitment_matched": true,
        "pair_membership_verified": true,
        "member_count": 2,
        "member_root": m.member_root,
        "member_leaf_sha256": [hex::encode(left), hex::encode(right)],
        "history_ids": [&x.history_id, &y.history_id],
        "declared_execution_record_count": m.independently_replayed_execution_records,
        "profile": m.profile,
        "manifest_network": m.network,
        "reconciliation_network": m.reconciliation_network,
        "qualification_only": true,
        "execution_replay_verified": false, "historical_execution_verified": false,
        "custody_chain_verified": false, "peer_reconciliation_verified": false,
        "native_continuity_verified": false, "bitcoin_inclusion_verified": false,
        "mainnet_anchored": false, "bitcoin_finality_verified": false,
        "settlement_verified": false, "freshness_verified": false,
        "global_non_equivocation_proven": false, "operational_authority": false,
        "independence_proven": false, "local_execution_authorized": false,
        "broadcast_authorized": false, "signing_authorized": false
    }))
}

pub fn verify_compact_evidence_pair(
    manifest: &Path,
    first: &Path,
    second: &Path,
    pin: &str,
) -> Result<Value> {
    let read = |path: &Path| {
        read_bounded(path, MAX, false)
            .map_err(|e| VerifyError::new(ERR, format!("read bounded evidence: {e}")))
    };
    let raw = read(manifest)?;
    let first = read(first)?;
    let second = read(second)?;
    verify_compact_evidence_pair_bytes(&raw, &first, &second, pin)
}
