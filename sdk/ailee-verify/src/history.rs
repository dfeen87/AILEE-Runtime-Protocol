//! Public qualification and separately pinned offline operator profiles.
//! Authenticate the whole prefix before any Wasm is interpreted.

mod anchor;
mod checkpoint;
pub use checkpoint::HistoryChecks;
mod interchange;
pub use interchange::{verify_history_interchange, InterchangeChecks};
mod operator;
mod wasm;
mod experimental_wasm;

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

struct CheckedEvent<'a> {
    artifact: &'a [u8],
    input: &'a [u8],
    reported: &'a [u8],
    report: Value,
}

struct Authority<'a> {
    artifact: &'a [u8],
    catalog: Option<[&'a [u8]; 2]>,
    policy_digest: [u8; 32],
    issuer: &'a [u8],
    executor: &'a [u8],
    issuer_id: String,
    executor_id: String,
}

impl<'a> Authority<'a> {
    fn from_bundle(bundle: &'a Cbor, trust: Option<&operator::Trust>) -> Result<Self> {
        let policy = field(bundle, "policy")?;
        let signed = message("policy", policy)?;
        let policy_digest = sha256_bytes(&signed);
        let root = bytes(policy, "root", 32)?;
        // Preserve the qualification command's diagnostic order even for multiple faults.
        if trust.is_none() {
            need(
                hex::encode(root) == ROOT && hex::encode(policy_digest) == POLICY,
                "ERR_HISTORY_POLICY",
                "unrecognized qualification key or policy",
            )?;
        }
        let signature = bytes(bundle, "policy_signature", 64)?;
        if let Some(pins) = trust {
            pins.check(&signed, signature)?;
        }
        verify_ed25519(root, &signed, signature)?;
        let issuer = bytes(policy, "issuer", 32)?;
        let executor = bytes(policy, "executor", 32)?;
        need(
            issuer != executor && issuer != root && executor != root,
            INVALID,
            "overlapping key roles",
        )?;
        let catalog = if trust.is_some_and(|pins| pins.catalog) {
            let items = field(bundle, "artifacts")?.as_array()
                .ok_or_else(|| VerifyError::new(INVALID, "expected catalog artifacts"))?;
            need(items.len() == 2, INVALID, "invalid artifact count")?;
            let add = items[0].as_bytes().ok_or_else(|| VerifyError::new(INVALID, "invalid add"))?;
            let mul = items[1].as_bytes().ok_or_else(|| VerifyError::new(INVALID, "invalid multiply"))?;
            need(hex::encode(add) == experimental_wasm::ADD && hex::encode(mul) == experimental_wasm::MUL
                && hex::encode(sha256_bytes(add)) == experimental_wasm::ADD_DIGEST
                && hex::encode(sha256_bytes(mul)) == experimental_wasm::MUL_DIGEST,
                INVALID, "artifact outside pinned catalog")?;
            Some([add, mul])
        } else { None };
        let artifact = if let Some([add, _]) = catalog { add } else {
        let artifact = bytes(bundle, "artifact", wasm::MODULE_BYTES)?;
        need(
            sha256_bytes(artifact) == bytes(policy, "artifact_sha256", 32)?,
            INVALID,
            "artifact outside signed catalog",
        )?;
            artifact
        };
        Ok(Self {
            artifact,
            catalog,
            policy_digest,
            issuer,
            executor,
            issuer_id: hex::encode(cose_key_thumbprint(ED_ALG, issuer)?),
            executor_id: hex::encode(cose_key_thumbprint(ED_ALG, executor)?),
        })
    }

    fn check_event<'b>(
        &'b self,
        event: &'b Cbor,
        history_id: &str,
        seq: usize,
        previous: &[u8; 32],
        seen: &mut BTreeSet<String>,
    ) -> Result<CheckedEvent<'b>> {
        fields(event, &["grant", "receipt", "signature"])?;
        let grant = field(event, "grant")?;
        fields(grant, &["request", "signature"])?;
        let request = field(grant, "request")?;
        if self.catalog.is_some() {
        fields(
            request,
            &[
                "history_id",
                "nonce",
                "policy_digest",
                "input",
                "input_sha256",
                "module_sha256",
            ],
        )?;
        } else {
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
        }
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
        let (artifact, catalog_module) = if let Some([add, mul]) = self.catalog {
            let digest = bytes(request, "module_sha256", 32)?;
            if sha256_bytes(add) == digest {
                (
                    add,
                    Some((experimental_wasm::ADD_DIGEST, experimental_wasm::ADD_EXPORT)),
                )
            } else if sha256_bytes(mul) == digest {
                (
                    mul,
                    Some((experimental_wasm::MUL_DIGEST, experimental_wasm::MUL_EXPORT)),
                )
            } else {
                return Err(VerifyError::new(INVALID, "module outside pinned catalog"));
            }
        } else {
            (self.artifact, None)
        };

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
        if self.catalog.is_some() {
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
                "module_sha256",
            ],
        )?;
            need(bytes(receipt, "module_sha256", 32)? == bytes(request, "module_sha256", 32)?, INVALID, "receipt module mismatch")?;
        } else {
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
        }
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
        let mut report = json!({
            "sequence": seq, "nonce": nonce, "input_hex": hex::encode(input),
            "reported_output_hex": hex::encode(output), "node_version": version
        });
        if let Some((module_sha256, operation)) = catalog_module {
            report["module_sha256"] = json!(module_sha256);
            report["operation"] = json!(operation);
        }
        Ok(CheckedEvent {
            artifact,
            input,
            reported: output,
            report,
        })
    }
}

struct VerifiedPrefix {
    report: Value,
    policy_digest: [u8; 32],
    heads: Vec<[u8; 32]>,
}

enum Check {
    Assertions,
    Replay,
}

/// Verify a supplied prefix only. The caller must opt into the public fixture
/// keys and supply the intended history ID independently of the bundle.
pub fn verify_execution_assertions(
    path: &Path,
    expected_id: &str,
    qualification: bool,
) -> Result<Value> {
    verify_prefix(path, expected_id, qualification, Check::Assertions, None)
        .map(|prefix| prefix.report)
}

/// Authenticate all supplied assertions and independently evaluate each call.
/// A match concerns these bytes only. It cannot establish a historical host or time.
pub fn verify_execution_replay(
    path: &Path,
    expected_id: &str,
    qualification: bool,
) -> Result<Value> {
    verify_prefix(path, expected_id, qualification, Check::Replay, None).map(|prefix| prefix.report)
}

/// Replay under a locally selected operator policy. No fixture fallback.
pub fn verify_operator_history(
    path: &Path,
    expected_id: &str,
    trust: &Path,
    trust_sha256: &str,
    checks: &HistoryChecks,
) -> Result<Value> {
    let pins = operator::Trust::read(trust, trust_sha256, expected_id)?;
    let mut prefix = verify_prefix(path, expected_id, false, Check::Replay, Some(&pins))?;
    prefix.check_history(expected_id, &pins, checks)?;
    let mut report = prefix.report;
    report["trust_sha256"] = json!(trust_sha256);
    report["locally_pinned_policy"] = json!(true);
    report["independence_proven"] = json!(false);
    Ok(report)
}

fn read_evidence(path: &Path, limit: usize) -> Result<Vec<u8>> {
    crate::files::read_bounded(path, limit as u64, false).map_err(|e| {
        let code = if e.kind() == std::io::ErrorKind::NotFound {
            MISSING
        } else {
            "ERR_HISTORY_READ"
        };
        VerifyError::new(code, format!("cannot read evidence file: {e}"))
    })
}

fn read_cbor(path: &Path, limit: usize) -> Result<Cbor> {
    let raw = read_evidence(path, limit)?;
    let bundle = decode_cbor_with_bounds(&raw, false, limit, MAX_EVENTS, 16)?;
    need(encode_cbor(&bundle)? == raw, INVALID, "noncanonical bundle")?;
    Ok(bundle)
}

fn verify_prefix(
    path: &Path,
    expected_id: &str,
    qualification: bool,
    check: Check,
    trust: Option<&operator::Trust>,
) -> Result<VerifiedPrefix> {
    need(
        qualification != trust.is_some(),
        "ERR_HISTORY_QUALIFICATION_REQUIRED",
        "public test identities require explicit --qualification",
    )?;
    need(
        identifier(expected_id),
        INVALID,
        "expected 32 lowercase hex digits for history ID",
    )?;
    let bundle = read_cbor(path, MAX_BYTES)?;
    verify_prefix_value(bundle, expected_id, qualification, check, trust)
}

fn verify_prefix_value(
    bundle: Cbor,
    expected_id: &str,
    qualification: bool,
    check: Check,
    trust: Option<&operator::Trust>,
) -> Result<VerifiedPrefix> {
    let artifact_field = if trust.is_some_and(|pins| pins.catalog) { "artifacts" } else { "artifact" };
    fields(&bundle, &["history_id", "policy", "policy_signature", artifact_field, "events", "head"])?;
    need(
        text(&bundle, "history_id")? == expected_id,
        INVALID,
        "wrong history ID",
    )?;
    let events = field(&bundle, "events")?
        .as_array()
        .ok_or_else(|| VerifyError::new(INVALID, "expected an array of events"))?;
    need(!events.is_empty(), MISSING, "no signed receipts")?;
    let authority = Authority::from_bundle(&bundle, trust)?;
    let mut seen = BTreeSet::new();
    let mut head = [0u8; 32];
    let mut heads = Vec::with_capacity(events.len());
    let mut checked = Vec::with_capacity(events.len());
    for (index, event) in events.iter().enumerate() {
        let mut entry = authority.check_event(event, expected_id, index + 1, &head, &mut seen)?;
        head = sha256_bytes(&message("event", event)?);
        if !qualification {
            entry.report["event_digest"] = json!(hex::encode(head));
            heads.push(head);
        }
        checked.push(entry);
    }
    need(
        bytes(&bundle, "head", 32)? == head,
        INVALID,
        "incorrect history head",
    )?;
    // Use the same authenticated in-memory bytes. Never reopen the path,
    // interpret presentation JSON or emit a partial success on a later error.
    if matches!(check, Check::Replay) {
        let module = if authority.catalog.is_none() { Some(wasm::Module::parse(authority.artifact)?) } else { None };
        for (index, event) in checked.iter_mut().enumerate() {
            let actual = if let Some(module) = &module { module.execute(event.input)? } else {
                experimental_wasm::replay(event.artifact, event.input).map_err(|e| VerifyError::new(INVALID, e))?
            };
            if actual != event.reported {
                return Err(VerifyError::new(
                    "ERR_REPLAY_OUTPUT_MISMATCH",
                    format!(
                        "event {} signed output {} differs from replayed output {}",
                        index + 1,
                        hex::encode(event.reported),
                        hex::encode(actual)
                    ),
                ));
            }
            event.report["replayed_output_hex"] = json!(hex::encode(actual));
        }
    }
    let reports: Vec<_> = checked.into_iter().map(|event| event.report).collect();
    let policy = field(&bundle, "policy")?;
    let root_id = cose_key_thumbprint(ED_ALG, bytes(policy, "root", 32)?)?;
    let operation = if authority.catalog.is_some() { "catalog" } else { text(policy, "operation")? };
    let artifact_hash = if authority.catalog.is_some() { Value::Null } else { json!(hex::encode(bytes(policy, "artifact_sha256", 32)?)) };
    let mut report = json!({
        "mode": text(policy, "mode")?,
        "profile": text(policy, "profile")?,
        "operation": operation,
        "engine": text(policy, "engine")?,
        "network": text(policy, "network")?,
        "epoch": field(policy, "epoch")?.as_int(),
        "artifact_sha256": artifact_hash,
        "root_kid": hex::encode(root_id),
        "prefix_linked": true,
        "assessment": "authenticated_fixture_assertions",
        "public_test_keys": qualification,
        "history_id": expected_id,
        "policy_digest": hex::encode(authority.policy_digest),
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
    });
    if matches!(check, Check::Replay) {
        report["assessment"] = json!(if qualification {
            "matched_fixture_replay"
        } else {
            "matched_offline_operator_replay"
        });
        report["replay"] = json!("matched");
        report["replay_engine"] = json!(if authority.catalog.is_some() { "ailee-catalog-i32/1" } else { "ailee-wasm-i32/1" });
        report["replay_verified"] = json!(true);
        report["historical_execution_verified"] = json!(false);
    }
    Ok(VerifiedPrefix {
        report,
        policy_digest: authority.policy_digest,
        heads,
    })
}

/// Reuse the operator policy reconstruction on enrollment-pinned CBOR bytes.
pub(crate) fn custody_trust(
    raw: &[u8], expected: &str, id: &str, policy: &str, witness: &str, custodian: &str,
) -> Result<bool> {
    let doc = decode_cbor_with_bounds(raw, false, 1024, 0, 16)?;
    need(encode_cbor(&doc)? == raw && hex::encode(bytes(&doc, "policy_digest", 32)?) == policy,
         "ERR_OPERATOR_TRUST", "noncanonical trust or policy mismatch")?;
    let trust = operator::Trust::parse(doc, expected, id)?;
    trust.witness_key(witness)?;
    trust.witness_key(custodian)?;
    Ok(trust.catalog)
}
