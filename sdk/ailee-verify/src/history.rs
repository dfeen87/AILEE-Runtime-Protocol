//! Offline authentication for a single public qualification profile.
//! This code does not execute Wasm or accept trust roots from the publisher.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{json, Value};

use crate::cbor::{decode_cbor_with_bounds, encode_cbor, CborValue as Cbor};
use crate::crypto::{cose_key_thumbprint, sha256_bytes, verify_ed25519, ED_ALG};
use crate::error::{need, Result, VerifyError};
use crate::wire::{idempotency_key_hex, slot_key_hex};

const MAX_BYTES: usize = 32768;
const MAX_EVENTS: usize = 16;
const ROOT: &str = "f76139aa5881512619ae8fb821ac4112787d0306caf8147dbe08ba35d27908c4";
// Digest of the entire deterministic policy, including both delegated keys,
// the binary catalog, ABI, algorithm, operation, network, epoch and limits.
const POLICY: &str = "dd88ff8434933f91e9811516ea510f68ead0540e9898a5b9ace36c6c23894fa3";
const MISSING: &str = "ERR_HISTORY_MISSING";
const INVALID: &str = "ERR_HISTORY_INVALID";

fn field<'a>(obj: &'a Cbor, name: &str) -> Result<&'a Cbor> {
    obj.map_get_str(name)
        .ok_or_else(|| VerifyError::new(MISSING, format!("missing {name}")))
}

fn fields(obj: &Cbor, names: &[&str]) -> Result<()> {
    let pairs = obj
        .as_map()
        .ok_or_else(|| VerifyError::new(INVALID, "expected map"))?;
    need(
        pairs
            .iter()
            .all(|(key, _)| key.as_str().is_some_and(|k| names.contains(&k))),
        INVALID,
        "unexpected field",
    )?;
    // The strict CBOR parser already rejects duplicate keys.
    need(pairs.len() == names.len(), MISSING, "incomplete evidence")
}

fn text<'a>(obj: &'a Cbor, name: &str) -> Result<&'a str> {
    field(obj, name)?
        .as_str()
        .ok_or_else(|| VerifyError::new(INVALID, format!("{name} must be text")))
}

fn bytes<'a>(obj: &'a Cbor, name: &str, len: usize) -> Result<&'a [u8]> {
    field(obj, name)?
        .as_bytes()
        .filter(|v| v.len() == len)
        .ok_or_else(|| VerifyError::new(INVALID, format!("invalid {name} bytes")))
}

fn message(kind: &str, obj: &Cbor) -> Result<Vec<u8>> {
    let mut raw = format!("ailee-history-1/{kind}\0").into_bytes();
    raw.extend(encode_cbor(obj)?);
    Ok(raw)
}

fn identifier(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn supported_node(version: &str) -> bool {
    let mut parts = version.split('.');
    let number = |v: &str| {
        (1..=3).contains(&v.len())
            && v.bytes().all(|b| b.is_ascii_digit())
            && (v == "0" || !v.starts_with('0'))
    };
    matches!(parts.next(), Some("20" | "22" | "24" | "26"))
        && parts.next().is_some_and(number)
        && parts.next().is_some_and(number)
        && parts.next().is_none()
}

struct Authority<'a> {
    policy_digest: [u8; 32],
    issuer: &'a [u8],
    executor: &'a [u8],
    issuer_id: String,
    executor_id: String,
}

impl<'a> Authority<'a> {
    fn from_bundle(bundle: &'a Cbor) -> Result<Self> {
        let policy = field(bundle, "policy")?;
        let signed = message("policy", policy)?;
        let policy_digest = sha256_bytes(&signed);
        let root = bytes(policy, "root", 32)?;
        need(
            hex::encode(root) == ROOT && hex::encode(policy_digest) == POLICY,
            "ERR_HISTORY_POLICY",
            "unrecognized qualification key or policy",
        )?;
        verify_ed25519(root, &signed, bytes(bundle, "policy_signature", 64)?)?;
        let issuer = bytes(policy, "issuer", 32)?;
        let executor = bytes(policy, "executor", 32)?;
        need(
            issuer != executor && issuer != root && executor != root,
            INVALID,
            "overlapping key roles",
        )?;
        let artifact = bytes(bundle, "artifact", 41)?;
        need(
            sha256_bytes(artifact) == bytes(policy, "artifact_sha256", 32)?,
            INVALID,
            "artifact outside signed catalog",
        )?;
        Ok(Self {
            policy_digest,
            issuer,
            executor,
            issuer_id: hex::encode(cose_key_thumbprint(ED_ALG, issuer)?),
            executor_id: hex::encode(cose_key_thumbprint(ED_ALG, executor)?),
        })
    }

    fn check_event(
        &self,
        event: &Cbor,
        history_id: &str,
        seq: usize,
        previous: &[u8; 32],
        seen: &mut BTreeSet<String>,
    ) -> Result<Value> {
        fields(event, &["grant", "receipt", "signature"])?;
        let grant = field(event, "grant")?;
        fields(grant, &["request", "signature"])?;
        let request = field(grant, "request")?;
        fields(
            request,
            &[
                "history_id",
                "nonce",
                "policy_digest",
                "input",
                "input_sha256",
            ],
        )?;
        let nonce = text(request, "nonce")?;
        let input = bytes(request, "input", 8)?;
        need(
            identifier(nonce)
                && text(request, "history_id")? == history_id
                && bytes(request, "policy_digest", 32)? == self.policy_digest
                && bytes(request, "input_sha256", 32)? == sha256_bytes(input),
            INVALID,
            "invalid request scope or input binding",
        )?;
        let signed = message("request", request)?;
        verify_ed25519(self.issuer, &signed, bytes(grant, "signature", 64)?)?;

        let scoped = format!("{history_id}/{nonce}");
        let slot = slot_key_hex(&self.issuer_id, &self.executor_id, 1, &scoped)?;
        let idem = idempotency_key_hex(
            &self.issuer_id,
            &self.executor_id,
            &hex::encode(sha256_bytes(&signed)),
            1,
            &scoped,
        )?;
        let receipt = field(event, "receipt")?;
        fields(
            receipt,
            &[
                "sequence",
                "previous",
                "grant_digest",
                "slot_key",
                "idempotency_key",
                "node_version",
                "outcome",
                "output",
                "output_sha256",
            ],
        )?;
        need(
            field(receipt, "sequence")?.as_int() == Some(seq as i128)
                && bytes(receipt, "previous", 32)? == previous
                && bytes(receipt, "grant_digest", 32)? == sha256_bytes(&message("grant", grant)?)
                && text(receipt, "slot_key")? == slot
                && text(receipt, "idempotency_key")? == idem,
            INVALID,
            "receipt does not bind this grant and predecessor",
        )?;
        need(seen.insert(slot), INVALID, "repeated dispatch slot")?;
        let version = text(receipt, "node_version")?;
        let output = bytes(receipt, "output", 4)?;
        need(
            supported_node(version)
                && text(receipt, "outcome")? == "reported_output"
                && bytes(receipt, "output_sha256", 32)? == sha256_bytes(output),
            INVALID,
            "unsupported engine or invalid result binding",
        )?;
        verify_ed25519(
            self.executor,
            &message("receipt", receipt)?,
            bytes(event, "signature", 64)?,
        )?;
        Ok(json!({
            "sequence": seq, "nonce": nonce, "input_hex": hex::encode(input),
            "reported_output_hex": hex::encode(output), "node_version": version
        }))
    }
}

/// Verify a supplied prefix only. The caller must opt into the public fixture
/// keys and supply the intended history ID independently of the bundle.
pub fn verify_execution_assertions(
    path: &Path,
    expected_id: &str,
    qualification: bool,
) -> Result<Value> {
    need(
        qualification,
        "ERR_HISTORY_QUALIFICATION_REQUIRED",
        "public test identities require explicit --qualification",
    )?;
    need(
        identifier(expected_id),
        INVALID,
        "expected 32 lowercase hex digits for history ID",
    )?;
    let raw = crate::files::read_bounded(path, MAX_BYTES as u64, false).map_err(|e| {
        let code = if e.kind() == std::io::ErrorKind::NotFound {
            MISSING
        } else {
            "ERR_HISTORY_READ"
        };
        VerifyError::new(code, format!("cannot read evidence file: {e}"))
    })?;
    let bundle = decode_cbor_with_bounds(&raw, false, MAX_BYTES, MAX_EVENTS, 16)?;
    need(encode_cbor(&bundle)? == raw, INVALID, "noncanonical bundle")?;
    fields(
        &bundle,
        &[
            "history_id",
            "policy",
            "policy_signature",
            "artifact",
            "events",
            "head",
        ],
    )?;
    need(
        text(&bundle, "history_id")? == expected_id,
        INVALID,
        "wrong history ID",
    )?;
    let events = field(&bundle, "events")?
        .as_array()
        .ok_or_else(|| VerifyError::new(INVALID, "expected an array of events"))?;
    need(!events.is_empty(), MISSING, "no signed receipts")?;
    let authority = Authority::from_bundle(&bundle)?;
    let mut seen = BTreeSet::new();
    let mut head = [0u8; 32];
    let mut reports = Vec::with_capacity(events.len());
    for (index, event) in events.iter().enumerate() {
        reports.push(authority.check_event(event, expected_id, index + 1, &head, &mut seen)?);
        head = sha256_bytes(&message("event", event)?);
    }
    need(
        bytes(&bundle, "head", 32)? == head,
        INVALID,
        "incorrect history head",
    )?;
    let policy = field(&bundle, "policy")?;
    let root_id = cose_key_thumbprint(ED_ALG, bytes(policy, "root", 32)?)?;
    Ok(json!({
        "mode": "qualification",
        "profile": text(policy, "profile")?,
        "operation": text(policy, "operation")?,
        "engine": text(policy, "engine")?,
        "network": text(policy, "network")?,
        "epoch": field(policy, "epoch")?.as_int(),
        "artifact_sha256": hex::encode(bytes(policy, "artifact_sha256", 32)?),
        "root_kid": hex::encode(root_id),
        "prefix_linked": true,
        "assessment": "authenticated_fixture_assertions",
        "public_test_keys": true,
        "history_id": expected_id,
        "policy_digest": POLICY,
        "issuer_kid": authority.issuer_id,
        "executor_kid": authority.executor_id,
        "count": events.len(),
        "head": hex::encode(head),
        "assertions": reports,
        "execution_verified": false,
        "replay": "not_performed",
        "proof_verified": false,
        "operational_authority": false,
        "history_complete": false,
        "witness_evidence": "missing",
        "bitcoin_evidence": "missing",
        "time_evidence": "missing"
    }))
}
