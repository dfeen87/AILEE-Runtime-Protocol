//! Bounded portable history envelope verification, independent of Python.
use super::{checkpoint::HistoryChecks, experimental_wasm, operator, Cbor, Check, VerifiedPrefix};
use crate::cbor::{decode_cbor_with_bounds, encode_cbor_with_bounds};
use crate::crypto::{cose_key_thumbprint, sha256_bytes, ED_ALG};
use crate::error::{need, Result, VerifyError};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const FORMAT: &str = "ailee-history-interchange/1";
const MAX_PACKAGE: usize = 307_200;
const MAX_NO_ANCHOR: usize = 36_864;
const MANIFEST: &str = "ERR_INTERCHANGE_MANIFEST_MISMATCH";
const PROFILE: &str = "ERR_INTERCHANGE_PROFILE_MISMATCH";
const ARTIFACT: &str = "ERR_INTERCHANGE_ARTIFACT_MISMATCH";
const CHECKPOINT: &str = "ERR_INTERCHANGE_CHECKPOINT_MISMATCH";
const WITNESS: &str = "ERR_INTERCHANGE_WITNESS_INVALID";
const ANCHOR: &str = "ERR_INTERCHANGE_ANCHOR_INVALID";
const TRUST: &str = "ERR_INTERCHANGE_TRUST_MISMATCH";
const ID: &str = "ERR_INTERCHANGE_HISTORY_MISMATCH";

#[derive(Debug, Default, clap::Args)]
pub struct InterchangeChecks {
    /// Independently retained checkpoint file and digest (both required together).
    #[arg(long)]
    pub previous: Option<PathBuf>,
    #[arg(long)]
    pub previous_digest: Option<String>,
    #[arg(long)]
    pub event_index: Option<usize>,
    #[arg(long)]
    pub event_digest: Option<String>,
    /// Independently pinned witness key; embedded witness is required if supplied.
    #[arg(long)]
    pub witness_key: Option<String>,
    /// Independently pinned mainnet tip; embedded anchor is required if supplied.
    #[arg(long)]
    pub trusted_mainnet_tip: Option<String>,
    #[arg(long)]
    pub minimum_confirmations: Option<u64>,
}
fn get<'a>(v: &'a Cbor, key: &str, code: &str) -> Result<&'a Cbor> {
    v.map_get_str(key)
        .ok_or_else(|| VerifyError::new(code, format!("missing {key}")))
}
fn shape(v: &Cbor, names: &[&str], code: &str) -> Result<()> {
    let m = v
        .as_map()
        .ok_or_else(|| VerifyError::new(code, "expected map"))?;
    need(
        m.len() == names.len()
            && m.iter()
                .all(|(k, _)| k.as_str().is_some_and(|s| names.contains(&s))),
        code,
        "unexpected fields",
    )
}
fn text<'a>(v: &'a Cbor, k: &str, code: &str) -> Result<&'a str> {
    get(v, k, code)?
        .as_str()
        .ok_or_else(|| VerifyError::new(code, format!("invalid {k}")))
}
fn bytes<'a>(v: &'a Cbor, k: &str, min: usize, max: usize, code: &str) -> Result<&'a [u8]> {
    get(v, k, code)?
        .as_bytes()
        .filter(|b| (min..=max).contains(&b.len()))
        .ok_or_else(|| VerifyError::new(code, format!("invalid {k}")))
}
fn integer(v: &Cbor, k: &str, min: usize, max: usize, code: &str) -> Result<usize> {
    get(v, k, code)?
        .as_int()
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| (min..=max).contains(n))
        .ok_or_else(|| VerifyError::new(code, format!("invalid {k}")))
}
fn lower_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
}
fn strict(raw: &[u8], max: usize, arrays: usize, maps: usize) -> Result<Cbor> {
    let v = decode_cbor_with_bounds(raw, false, max, arrays, maps).map_err(|e| {
        VerifyError::new(
            match e.code.as_str() {
                "ERR_CBOR_DUPLICATE_KEY" => "ERR_INTERCHANGE_DUPLICATE_KEY",
                "ERR_FRAME_TOO_LARGE" => "ERR_INTERCHANGE_SIZE",
                _ => "ERR_INTERCHANGE_CBOR",
            },
            e.code,
        )
    })?;
    need(
        encode_cbor_with_bounds(&v, 0, max, arrays, maps)? == raw,
        "ERR_INTERCHANGE_CBOR",
        "noncanonical CBOR",
    )?;
    Ok(v)
}
fn hash_domain(domain: &[u8], raw: &[u8]) -> [u8; 32] {
    let mut data = Vec::with_capacity(domain.len() + raw.len());
    data.extend_from_slice(domain);
    data.extend_from_slice(raw);
    sha256_bytes(&data)
}
fn attachment(
    env: &Cbor,
    m: &Cbor,
    k: &str,
    sha: &str,
    len: &str,
    max: usize,
    code: &str,
) -> Result<Option<Vec<u8>>> {
    let a = get(env, k, code)?;
    if a == &Cbor::Null {
        need(
            get(m, sha, code)? == &Cbor::Null && get(m, len, code)? == &Cbor::Null,
            code,
            "absent attachment metadata mismatch",
        )?;
        return Ok(None);
    }
    let raw = bytes(env, k, 1, max, code)?;
    need(
        integer(m, len, 1, max, code)? == raw.len()
            && bytes(m, sha, 32, 32, code)? == sha256_bytes(raw),
        code,
        "attachment digest or length mismatch",
    )?;
    Ok(Some(raw.to_vec()))
}
struct Package {
    manifest_digest: [u8; 32],
    bundle: Cbor,
    checkpoint: Cbor,
    witness: Option<Cbor>,
    anchor: Option<Vec<u8>>,
    history_id: String,
    trust_sha256: String,
    catalog: bool,
}
fn parse(raw: &[u8]) -> Result<Package> {
    need(!raw.is_empty(), "ERR_INTERCHANGE_CBOR", "empty package")?;
    need(
        raw.len() <= MAX_PACKAGE,
        "ERR_INTERCHANGE_SIZE",
        "package too large",
    )?;
    let env = strict(raw, MAX_PACKAGE, 16, 32)?;
    shape(
        &env,
        &[
            "version",
            "manifest",
            "manifest_digest",
            "bundle",
            "checkpoint",
            "witness",
            "bitcoin_anchor",
        ],
        "ERR_INTERCHANGE_FIELDS",
    )?;
    need(
        text(&env, "version", "ERR_INTERCHANGE_UNKNOWN_VERSION")? == FORMAT,
        "ERR_INTERCHANGE_UNKNOWN_VERSION",
        "unknown version",
    )?;
    if get(&env, "bitcoin_anchor", ANCHOR)? == &Cbor::Null {
        need(
            raw.len() <= MAX_NO_ANCHOR,
            "ERR_INTERCHANGE_SIZE",
            "package without anchor exceeds size",
        )?;
    }
    let m = get(&env, "manifest", "ERR_INTERCHANGE_FIELDS")?;
    shape(
        m,
        &[
            "format",
            "history_profile",
            "trust_version",
            "history_id",
            "epoch",
            "network",
            "operator_key_id",
            "issuer_key_id",
            "executor_key_id",
            "policy_digest",
            "declared_trust_sha256",
            "bundle_sha256",
            "bundle_bytes",
            "event_count",
            "head",
            "complete_history",
            "checkpoint_digest",
            "checkpoint_sha256",
            "checkpoint_bytes",
            "artifact_refs",
            "witness_sha256",
            "witness_bytes",
            "bitcoin_anchor_sha256",
            "bitcoin_anchor_bytes",
        ],
        "ERR_INTERCHANGE_FIELDS",
    )?;
    need(
        text(m, "format", "ERR_INTERCHANGE_UNKNOWN_VERSION")? == FORMAT,
        "ERR_INTERCHANGE_UNKNOWN_VERSION",
        "manifest format mismatch",
    )?;
    let canonical = encode_cbor_with_bounds(m, 0, MAX_NO_ANCHOR, 2, 32)
        .map_err(|_| VerifyError::new("ERR_INTERCHANGE_CBOR", "invalid manifest encoding"))?;
    let md = hash_domain(b"ailee-interchange-1/manifest\0", &canonical);
    need(
        bytes(
            &env,
            "manifest_digest",
            32,
            32,
            "ERR_INTERCHANGE_MANIFEST_DIGEST",
        )? == md,
        "ERR_INTERCHANGE_MANIFEST_DIGEST",
        "manifest digest mismatch",
    )?;
    let profile = text(m, "history_profile", "ERR_INTERCHANGE_UNKNOWN_PROFILE")?;
    let (catalog, trust_version) = match profile {
        "ailee-execution-history/operator-v1" => (false, "ailee-operator-trust/1"),
        "ailee-runtime-execution/operator-v1" => (true, "ailee-runtime-operator-trust/1"),
        _ => {
            return Err(VerifyError::new(
                "ERR_INTERCHANGE_UNKNOWN_PROFILE",
                "unknown profile",
            ))
        }
    };
    need(
        text(m, "trust_version", PROFILE)? == trust_version,
        PROFILE,
        "trust version and profile mismatch",
    )?;
    let id = text(m, "history_id", ID)?;
    need(lower_hex(id, 32), ID, "invalid history id")?;
    integer(m, "epoch", 1, 1, "ERR_INTERCHANGE_EPOCH_MISMATCH")?;
    need(
        text(m, "network", MANIFEST)? == "synthetic-offline"
            && get(m, "complete_history", MANIFEST)? == &Cbor::Bool(true),
        MANIFEST,
        "invalid network or complete-history declaration",
    )?;
    for k in [
        "operator_key_id",
        "issuer_key_id",
        "executor_key_id",
        "policy_digest",
        "declared_trust_sha256",
        "bundle_sha256",
        "head",
        "checkpoint_digest",
        "checkpoint_sha256",
    ] {
        bytes(m, k, 32, 32, MANIFEST)?;
    }
    let count = integer(m, "event_count", 0, 16, MANIFEST)?;
    need(count > 0, "ERR_INTERCHANGE_EMPTY_HISTORY", "empty history")?;
    integer(m, "bundle_bytes", 1, 32768, "ERR_INTERCHANGE_SIZE")?;
    integer(m, "checkpoint_bytes", 1, 512, CHECKPOINT)?;
    let refs = get(m, "artifact_refs", ARTIFACT)?
        .as_array()
        .ok_or_else(|| VerifyError::new(ARTIFACT, "expected artifact refs"))?;
    let expected = if catalog {
        vec![
            (experimental_wasm::ADD_DIGEST, "add"),
            (experimental_wasm::MUL_DIGEST, "mul"),
        ]
    } else {
        vec![(experimental_wasm::ADD_DIGEST, "add")]
    };
    need(
        refs.len() == expected.len(),
        ARTIFACT,
        "wrong artifact count",
    )?;
    for (r, (digest, export)) in refs.iter().zip(&expected) {
        shape(r, &["sha256", "export", "bytes"], ARTIFACT)?;
        need(
            hex::encode(bytes(r, "sha256", 32, 32, ARTIFACT)?) == *digest
                && text(r, "export", ARTIFACT)? == *export
                && integer(r, "bytes", 41, 41, ARTIFACT)? == 41,
            ARTIFACT,
            "artifact ref differs from catalog",
        )?;
    }
    let bundle_raw = bytes(&env, "bundle", 1, 32768, MANIFEST)?;
    need(
        bundle_raw.len() == integer(m, "bundle_bytes", 1, 32768, MANIFEST)?
            && sha256_bytes(bundle_raw) == bytes(m, "bundle_sha256", 32, 32, MANIFEST)?,
        MANIFEST,
        "bundle digest or length mismatch",
    )?;
    let b = strict(bundle_raw, 32768, 16, 16)?;
    let artifact_field = if catalog { "artifacts" } else { "artifact" };
    shape(
        &b,
        &[
            "history_id",
            "policy",
            "policy_signature",
            artifact_field,
            "events",
            "head",
        ],
        MANIFEST,
    )?;
    let events = get(&b, "events", MANIFEST)?
        .as_array()
        .ok_or_else(|| VerifyError::new(MANIFEST, "expected events"))?;
    need(
        !events.is_empty(),
        "ERR_INTERCHANGE_EMPTY_HISTORY",
        "empty bundle",
    )?;
    need(
        events.len() == count
            && bytes(&b, "head", 32, 32, MANIFEST)? == bytes(m, "head", 32, 32, MANIFEST)?,
        MANIFEST,
        "count or head mismatch",
    )?;
    need(
        text(&b, "history_id", ID)? == id,
        ID,
        "bundle history mismatch",
    )?;
    let policy = get(&b, "policy", MANIFEST)?;
    need(
        text(policy, "profile", PROFILE)? == profile,
        PROFILE,
        "policy profile mismatch",
    )?;
    integer(policy, "epoch", 1, 1, "ERR_INTERCHANGE_EPOCH_MISMATCH")?;
    need(
        text(policy, "network", MANIFEST)? == "synthetic-offline",
        MANIFEST,
        "policy network mismatch",
    )?;
    let pd = hash_domain(
        b"ailee-history-1/policy\0",
        &encode_cbor_with_bounds(policy, 0, 32768, 16, 16)?,
    );
    need(
        pd == bytes(m, "policy_digest", 32, 32, MANIFEST)?,
        "ERR_INTERCHANGE_POLICY_MISMATCH",
        "policy digest mismatch",
    )?;
    for (role, kid) in [
        ("root", "operator_key_id"),
        ("issuer", "issuer_key_id"),
        ("executor", "executor_key_id"),
    ] {
        need(
            cose_key_thumbprint(ED_ALG, bytes(policy, role, 32, 32, MANIFEST)?)?
                == bytes(m, kid, 32, 32, MANIFEST)?,
            MANIFEST,
            "role key mismatch",
        )?;
    }
    let artifacts = if catalog {
        get(&b, artifact_field, ARTIFACT)?
            .as_array()
            .ok_or_else(|| VerifyError::new(ARTIFACT, "expected artifacts"))?
            .iter()
            .collect::<Vec<_>>()
    } else {
        vec![get(&b, artifact_field, ARTIFACT)?]
    };
    need(
        artifacts.len() == expected.len(),
        ARTIFACT,
        "artifact count mismatch",
    )?;
    for (artifact, (digest, _)) in artifacts.into_iter().zip(&expected) {
        let a = artifact
            .as_bytes()
            .filter(|x| x.len() == 41)
            .ok_or_else(|| VerifyError::new(ARTIFACT, "invalid artifact bytes"))?;
        need(
            hex::encode(sha256_bytes(a)) == *digest,
            ARTIFACT,
            "artifact digest mismatch",
        )?;
    }
    let checkpoint_raw = bytes(&env, "checkpoint", 1, 512, CHECKPOINT)?;
    let checkpoint = strict(checkpoint_raw, 512, 0, 16)
        .map_err(|_| VerifyError::new(CHECKPOINT, "invalid checkpoint CBOR"))?;
    shape(
        &checkpoint,
        &["version", "history_id", "policy_digest", "count", "head"],
        CHECKPOINT,
    )?;
    need(
        text(&checkpoint, "version", CHECKPOINT)? == "ailee-history-checkpoint/1"
            && text(&checkpoint, "history_id", CHECKPOINT)? == id
            && integer(&checkpoint, "count", 1, 16, CHECKPOINT)? == count
            && bytes(&checkpoint, "policy_digest", 32, 32, CHECKPOINT)? == pd
            && bytes(&checkpoint, "head", 32, 32, CHECKPOINT)?
                == bytes(m, "head", 32, 32, MANIFEST)?,
        CHECKPOINT,
        "checkpoint does not match manifest",
    )?;
    let cd = hash_domain(b"ailee-history-1/checkpoint\0", checkpoint_raw);
    need(
        integer(m, "checkpoint_bytes", 1, 512, CHECKPOINT)? == checkpoint_raw.len()
            && bytes(m, "checkpoint_sha256", 32, 32, CHECKPOINT)? == sha256_bytes(checkpoint_raw)
            && bytes(m, "checkpoint_digest", 32, 32, CHECKPOINT)? == cd,
        CHECKPOINT,
        "checkpoint digest or length mismatch",
    )?;
    let witness = attachment(
        &env,
        m,
        "witness",
        "witness_sha256",
        "witness_bytes",
        512,
        WITNESS,
    )?
    .map(|raw| -> Result<Cbor> {
        let w = strict(&raw, 512, 0, 16)
            .map_err(|_| VerifyError::new(WITNESS, "invalid witness CBOR"))?;
        shape(&w, &["checkpoint", "signature"], WITNESS)?;
        bytes(&w, "signature", 64, 64, WITNESS)?;
        need(
            encode_cbor_with_bounds(get(&w, "checkpoint", WITNESS)?, 0, 512, 0, 16)?
                == checkpoint_raw,
            WITNESS,
            "witness checkpoint mismatch",
        )?;
        Ok(w)
    })
    .transpose()?;
    let anchor = attachment(
        &env,
        m,
        "bitcoin_anchor",
        "bitcoin_anchor_sha256",
        "bitcoin_anchor_bytes",
        256 * 1024,
        ANCHOR,
    )?;
    if let Some(a) = &anchor {
        super::anchor::validate_interchange_anchor(a, &hex::encode(cd))?;
    }
    Ok(Package {
        manifest_digest: md,
        bundle: b,
        checkpoint,
        witness,
        anchor,
        history_id: id.to_owned(),
        trust_sha256: hex::encode(bytes(m, "declared_trust_sha256", 32, 32, MANIFEST)?),
        catalog,
    })
}

/// Verify an entire untrusted envelope using only caller-selected trust and proof pins.
/// This never writes state, follows package-selected paths, or contacts a network.
pub fn verify_history_interchange(
    path: &Path,
    id: &str,
    trust: &Path,
    trust_sha256: &str,
    checks: &InterchangeChecks,
) -> Result<Value> {
    let raw = crate::files::read_bounded(path, MAX_PACKAGE as u64, false).map_err(|e| {
        VerifyError::new(
            if e.kind() == std::io::ErrorKind::InvalidData {
                "ERR_INTERCHANGE_SIZE"
            } else {
                "ERR_INTERCHANGE_FILE"
            },
            "cannot read bounded package",
        )
    })?;
    let pkg = parse(&raw)?;
    need(pkg.history_id == id, ID, "independent history ID mismatch")?;
    need(
        lower_hex(trust_sha256, 64) && pkg.trust_sha256 == trust_sha256,
        TRUST,
        "manifest differs from independent trust digest",
    )?;
    let pins = operator::Trust::read(trust, trust_sha256, id)?;
    need(
        pins.catalog == pkg.catalog,
        PROFILE,
        "independent trust profile mismatch",
    )?;
    let mut prefix: VerifiedPrefix =
        super::verify_prefix_value(pkg.bundle, id, false, Check::Replay, Some(&pins))?;
    let retained = HistoryChecks {
        previous: checks.previous.clone(),
        previous_digest: checks.previous_digest.clone(),
        event_index: checks.event_index,
        event_digest: checks.event_digest.clone(),
        ..Default::default()
    };
    prefix.check_history(id, &pins, &retained)?;
    let current = prefix.current(id)?;
    need(
        encode_cbor_with_bounds(&current, 0, 512, 0, 16)?
            == encode_cbor_with_bounds(&pkg.checkpoint, 0, 512, 0, 16)?,
        CHECKPOINT,
        "authenticated checkpoint mismatch",
    )?;
    if let Some(key) = &checks.witness_key {
        let signed = pkg.witness.as_ref().ok_or_else(|| {
            VerifyError::new(
                "ERR_INTERCHANGE_WITNESS_REQUIRED",
                "pinned witness required",
            )
        })?;
        prefix.check_witness_value(&current, signed, key, &pins)?;
    } else if pkg.witness.is_some() {
        prefix.report["witness_evidence"] = json!("unpinned_evidence_not_trusted");
    }
    if let Some(tip) = &checks.trusted_mainnet_tip {
        let anchor = pkg.anchor.as_deref().ok_or_else(|| {
            VerifyError::new("ERR_INTERCHANGE_BITCOIN_REQUIRED", "pinned anchor required")
        })?;
        let digest = prefix.report["checkpoint_digest"]
            .as_str()
            .ok_or_else(|| VerifyError::new(CHECKPOINT, "missing verified checkpoint digest"))?
            .to_owned();
        prefix.check_bitcoin_bytes(
            &digest,
            anchor,
            tip,
            checks.minimum_confirmations.unwrap_or(1),
        )?;
    } else {
        need(
            checks.minimum_confirmations.is_none(),
            ANCHOR,
            "minimum confirmations require independent tip",
        )?;
        if pkg.anchor.is_some() {
            prefix.report["bitcoin_evidence"] = json!("unpinned_tip_not_verified");
        }
    }
    let mut report = prefix.report;
    report["interchange_format"] = json!(FORMAT);
    report["package_sha256"] = json!(hex::encode(sha256_bytes(&raw)));
    report["manifest_digest"] = json!(hex::encode(pkg.manifest_digest));
    report["trust_sha256"] = json!(trust_sha256);
    report["locally_pinned_policy"] = json!(true);
    report["independence_proven"] = json!(false);
    report["local_execution_authorized"] = json!(false);
    report["authorization_scope"] = json!("remote_peer_history_only");
    report["trust_policy_modified"] = json!(false);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frozen_interchange_structural_vectors() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/interchange-v1");
        let manifest_bytes = std::fs::read(root.join("manifest.json")).unwrap();
        assert_eq!(
            hex::encode(sha256_bytes(&manifest_bytes)),
            "d501e90e05f913e91b8cf6fb8d3d523d1ac51b5cbbdc24130d609c1ee7e38da6"
        );
        let manifest: Value = serde_json::from_slice(&manifest_bytes).unwrap();
        let cases = manifest["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 31);
        for case in cases {
            let name = case["case"].as_str().unwrap();
            let raw = std::fs::read(root.join(format!("{name}.cbor"))).unwrap();
            assert_eq!(
                hex::encode(sha256_bytes(&raw)),
                case["sha256"].as_str().unwrap()
            );
            let result = parse(&raw);
            let expected = case["parse"].as_str().unwrap();
            match result {
                Ok(_) => assert_eq!(expected, "ok", "{name}"),
                Err(e) => assert_eq!(e.code, expected, "{name}: {e}"),
            }
        }
    }

    #[test]
    fn embedded_anchor_is_not_a_trust_root() {
        use std::io::Write;
        fn set(v: &mut Cbor, key: &str, value: Cbor) {
            match v {
                Cbor::Map(entries) => {
                    let (_, target) = entries
                        .iter_mut()
                        .find(|(k, _)| k.as_str() == Some(key))
                        .unwrap();
                    *target = value;
                }
                _ => panic!("expected map"),
            }
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/interchange-v1");
        let mut env = strict(
            &std::fs::read(root.join("catalog-two.cbor")).unwrap(),
            MAX_PACKAGE,
            16,
            32,
        )
        .unwrap();
        let mut m = get(&env, "manifest", MANIFEST).unwrap().clone();
        let digest = hex::encode(bytes(&m, "checkpoint_digest", 32, 32, MANIFEST).unwrap());
        // Syntactically valid but deliberately not a valid Bitcoin transaction or header.
        let anchor=serde_json::to_vec(&json!({
            "commitment_hex":digest,"anchor_tx_hex":"00","merkle_branch_hex":[],
            "tx_index":0,"headers_hex":["00".repeat(80)],"anchor_header_index":0,"required_confirmations":1
        })).unwrap();
        set(
            &mut m,
            "bitcoin_anchor_sha256",
            Cbor::Bytes(sha256_bytes(&anchor).to_vec()),
        );
        set(
            &mut m,
            "bitcoin_anchor_bytes",
            Cbor::Int(anchor.len() as i128),
        );
        let md = hash_domain(
            b"ailee-interchange-1/manifest\0",
            &encode_cbor_with_bounds(&m, 0, MAX_NO_ANCHOR, 2, 32).unwrap(),
        );
        set(&mut env, "manifest", m);
        set(&mut env, "manifest_digest", Cbor::Bytes(md.to_vec()));
        set(&mut env, "bitcoin_anchor", Cbor::Bytes(anchor));
        let raw = encode_cbor_with_bounds(&env, 0, MAX_PACKAGE, 16, 32).unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&raw).unwrap();
        let id = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let pin = "52a5a3744d69f4837263884622e62e52e0400db5fea9ecea7d54d44385909f94";
        let trust = root.join("catalog-trust.cbor");
        let v =
            verify_history_interchange(file.path(), id, &trust, pin, &InterchangeChecks::default())
                .unwrap();
        assert_eq!(v["bitcoin_evidence"], "unpinned_tip_not_verified");
        let checks = InterchangeChecks {
            trusted_mainnet_tip: Some("00".repeat(32)),
            ..Default::default()
        };
        assert!(verify_history_interchange(file.path(), id, &trust, pin, &checks).is_err());
    }
}
