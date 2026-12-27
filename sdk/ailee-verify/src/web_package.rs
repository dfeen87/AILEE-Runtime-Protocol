//! Offline 1.8F interchange. The fixed roles are byte ranges, never file names.
//! Trust inputs and the selected workload come only from the recipient.
use crate::{
    web_anchor::{self, Tip},
    web_compute::{self, VerifiedReceipt},
    web_io,
    web_observation::{self, WebCapture},
};
use ailee_verify::{
    crypto::sha256_hex,
    error::{need, Result, VerifyError},
    files::read_bounded,
};
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const ERR: &str = "ERR_WEB_PACKAGE";
const VERSION: &str = "ailee-web-package/1";
const MAGIC: &[u8] = b"AILEE-WEB\x01";
const DOMAIN: &[u8] = b"ailee-web-package/1\0";
const MAX_MANIFEST: usize = 1024;
const MAX_ANCHOR: u64 = 256 * 1024;
const MAX_PACKAGE: u64 = (MAGIC.len() + 4 + MAX_MANIFEST) as u64
    + web_observation::MAX_SNAPSHOT
    + web_compute::MAX_RECEIPT
    + MAX_ANCHOR;

fn err(detail: &'static str) -> VerifyError {
    VerifyError::new(ERR, detail)
}

#[derive(Clone, Copy, ValueEnum, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Target {
    Receipt,
    Observation,
}
impl Target {
    fn binding(self) -> &'static str {
        match self {
            Self::Receipt => "computation",
            Self::Observation => "observation",
        }
    }
}

#[derive(Args)]
pub struct Export {
    #[arg(long)]
    snapshot: PathBuf,
    #[arg(long)]
    receipt: PathBuf,
    /// Replay the closed byte profile with this chunk size before exporting.
    #[arg(long)]
    chunk_bytes: u32,
    #[arg(long, requires = "anchor_target")]
    anchor_proof: Option<PathBuf>,
    #[arg(long, value_enum, requires = "anchor_proof")]
    anchor_target: Option<Target>,
    /// New file only. Contains potentially sensitive raw response bytes.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Args)]
pub struct Verify {
    #[arg(long)]
    package: PathBuf,
    #[command(flatten)]
    policy: Policy,
    /// Open the offline explorer only after all checks succeed.
    #[arg(long)]
    pub explore: bool,
}

// Both standalone and graph recipients must make the same local choices.
#[derive(Args, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    /// Independently obtained manifest commitment (lowercase hex).
    #[arg(long)]
    pub(crate) expected_package_sha256: String,
    /// Independently obtained SHA-256 of the exact response body.
    #[arg(long)]
    expected_sha256: String,
    /// Only ailee-web-byte-profile/1 is supported. No code is loaded.
    #[arg(long)]
    workload: String,
    #[arg(long)]
    chunk_bytes: u32,
    /// Required exactly when an anchor is present.
    #[arg(long, value_enum, requires = "minimum_confirmations")]
    #[serde(skip_serializing_if = "Option::is_none")]
    anchor_target: Option<Target>,
    #[arg(long, requires = "anchor_target")]
    #[serde(skip_serializing_if = "Option::is_none")]
    minimum_confirmations: Option<u64>,
    /// Independently obtained validating-mainnet tip, in display order.
    #[arg(
        long,
        requires = "anchor_target",
        conflicts_with = "expected_synthetic_tip"
    )]
    #[serde(skip_serializing_if = "Option::is_none")]
    trusted_mainnet_tip: Option<String>,
    /// Test only. One easy-target fixture header, never mainnet qualification.
    #[arg(long, requires = "anchor_target")]
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_synthetic_tip: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    bytes: u64,
    sha256: String,
}
impl Member {
    fn new(data: &[u8]) -> Self {
        Self {
            bytes: data.len() as u64,
            sha256: sha256_hex(data),
        }
    }
    fn take<'a>(&self, remaining: &mut &'a [u8], limit: u64) -> Result<&'a [u8]> {
        need(
            (1..=limit).contains(&self.bytes),
            ERR,
            "member length outside profile",
        )?;
        let (member, tail) = remaining
            .split_at_checked(self.bytes as usize)
            .ok_or_else(|| err("missing or truncated member"))?;
        need(
            self.sha256 == sha256_hex(member),
            ERR,
            "exact member digest mismatch",
        )?;
        *remaining = tail;
        Ok(member)
    }
}

// The declared order, compact encoding, ASCII constants, unsigned decimal
// lengths and lowercase digests uniquely determine the v1 manifest bytes.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: String,
    snapshot: Member,
    receipt: Member,
    anchor: Option<Member>,
    anchor_target: Option<Target>,
}
impl Manifest {
    fn encode(&self) -> Result<Vec<u8>> {
        let raw = serde_json::to_vec(self).map_err(|_| err("manifest encoding"))?;
        need(raw.len() <= MAX_MANIFEST, ERR, "manifest too large")?;
        Ok(raw)
    }
}

fn commitment(manifest: &[u8]) -> String {
    sha256_hex(&[DOMAIN, manifest].concat())
}
fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    read_bounded(path, limit, false).map_err(|_| err("cannot read bounded regular evidence file"))
}

struct Members<'a> {
    snapshot: &'a [u8],
    receipt: &'a [u8],
    anchor: Option<&'a [u8]>,
}

pub struct Verified {
    pub capture: WebCapture,
    pub receipt: VerifiedReceipt,
    pub anchor: Option<Value>,
    pub commitment: String,
}

impl Members<'_> {
    fn evaluate(
        &self,
        chunk: u32,
        body_pin: Option<&str>,
        target: Option<Target>,
        tip: Tip<'_>,
        minimum: u64,
    ) -> Result<(WebCapture, VerifiedReceipt, Option<Value>)> {
        let capture = web_observation::snapshot_bytes(self.snapshot, body_pin)?;
        let receipt = web_compute::replay_bytes(&capture, self.receipt, chunk)?;
        let anchor = match (self.anchor, target) {
            (None, None) => None,
            (Some(raw), Some(t)) => Some(web_anchor::bind_anchor(
                &capture,
                Some(&receipt),
                t.binding(),
                raw,
                tip,
                minimum,
            )?),
            _ => return Err(err("proof and binding target must occur together")),
        };
        Ok((capture, receipt, anchor))
    }
}

pub fn export(args: Export) -> Result<Value> {
    web_compute::validate_chunk(args.chunk_bytes)?;
    let snapshot = read(&args.snapshot, web_observation::MAX_SNAPSHOT)?;
    let receipt = read(&args.receipt, web_compute::MAX_RECEIPT)?;
    let proof = args
        .anchor_proof
        .as_deref()
        .map(|p| read(p, MAX_ANCHOR))
        .transpose()?;
    let members = Members {
        snapshot: &snapshot,
        receipt: &receipt,
        anchor: proof.as_deref(),
    };
    let manifest = Manifest {
        version: VERSION.into(),
        snapshot: Member::new(&snapshot),
        receipt: Member::new(&receipt),
        anchor: members.anchor.map(Member::new),
        anchor_target: args.anchor_target,
    }
    .encode()?;
    let pin = commitment(&manifest);
    // Check exactly the buffers that will be written. The sender's inclusion
    // check is unqualified and cannot select the recipient's trust policy.
    members.evaluate(
        args.chunk_bytes,
        None,
        args.anchor_target,
        Tip::Unqualified,
        1,
    )?;
    let mut output = MAGIC.to_vec();
    output.extend((manifest.len() as u32).to_be_bytes());
    output.extend(manifest);
    output.extend(snapshot);
    output.extend(receipt);
    if let Some(raw) = proof {
        output.extend(raw);
    }
    need(output.len() as u64 <= MAX_PACKAGE, ERR, "package too large")?;
    web_io::create_new(&args.output, &output, ERR)?;
    Ok(json!({
        "version":VERSION,"assessment":"exported_for_independent_verification",
        "package_sha256":pin,"package_bytes":output.len(),"anchor_target":args.anchor_target,
        "recipient_trust_established":false,"operational_authority":false
    }))
}

fn unpack<'a>(raw: &'a [u8], expected: &str, target: Option<Target>) -> Result<Members<'a>> {
    let framed = raw
        .strip_prefix(MAGIC)
        .ok_or_else(|| err("unknown package version"))?;
    let (size, tail) = framed
        .split_first_chunk::<4>()
        .ok_or_else(|| err("missing manifest length"))?;
    let len = u32::from_be_bytes(*size) as usize;
    need(
        (1..=MAX_MANIFEST).contains(&len),
        ERR,
        "manifest length outside profile",
    )?;
    let (encoded, mut rest) = tail
        .split_at_checked(len)
        .ok_or_else(|| err("truncated manifest"))?;
    need(
        commitment(encoded) == expected,
        ERR,
        "independent package commitment mismatch",
    )?;
    let m: Manifest =
        serde_json::from_slice(encoded).map_err(|_| err("invalid manifest schema"))?;
    need(
        m.version == VERSION && m.encode()? == encoded,
        ERR,
        "noncanonical or unsupported manifest",
    )?;
    need(
        m.anchor_target == target && m.anchor.is_some() == target.is_some(),
        ERR,
        "anchor differs from recipient selection",
    )?;
    let snapshot = m.snapshot.take(&mut rest, web_observation::MAX_SNAPSHOT)?;
    let receipt = m.receipt.take(&mut rest, web_compute::MAX_RECEIPT)?;
    let anchor = m
        .anchor
        .map(|a| a.take(&mut rest, MAX_ANCHOR))
        .transpose()?;
    need(rest.is_empty(), ERR, "unexpected extra package bytes")?;
    Ok(Members {
        snapshot,
        receipt,
        anchor,
    })
}

pub fn verify(args: &Verify) -> Result<Verified> {
    verify_path(&args.package, &args.policy)
}

pub(crate) fn verify_path(package: &Path, args: &Policy) -> Result<Verified> {
    need(
        args.workload == web_compute::WORKLOAD,
        ERR,
        "unsupported recipient workload",
    )?;
    web_compute::validate_chunk(args.chunk_bytes)?;
    need(
        web_observation::lower_digest(&args.expected_package_sha256)
            && web_observation::lower_digest(&args.expected_sha256),
        ERR,
        "independent package and body pins required",
    )?;
    let (tip, minimum) = match (
        args.anchor_target,
        args.trusted_mainnet_tip.as_deref(),
        args.expected_synthetic_tip.as_deref(),
        args.minimum_confirmations,
    ) {
        (None, None, None, None) => (Tip::Unqualified, 1),
        (Some(_), Some(t), None, Some(n @ 1..=10000)) if web_observation::lower_digest(t) => {
            (Tip::Mainnet(t), n)
        }
        (Some(_), None, Some(t), Some(1)) if web_observation::lower_digest(t) => {
            (Tip::Synthetic(t), 1)
        }
        _ => return Err(err(
            "anchored verification requires one independent tip and a valid confirmation policy",
        )),
    };
    let bytes = read(package, MAX_PACKAGE)?;
    let members = unpack(&bytes, &args.expected_package_sha256, args.anchor_target)?;
    let (capture, receipt, anchor) = members.evaluate(
        args.chunk_bytes,
        Some(&args.expected_sha256),
        args.anchor_target,
        tip,
        minimum,
    )?;
    Ok(Verified {
        capture,
        receipt,
        anchor,
        commitment: args.expected_package_sha256.clone(),
    })
}

impl Verified {
    pub fn report(&self) -> Result<Value> {
        Ok(json!({
            "version":VERSION,"assessment":"offline_pinned_package_replayed",
            "package_sha256":self.commitment,"package_commitment_matched":true,
            "member_digests_matched":true,"pin_source_independence_verified":false,
            "computation_report":self.receipt.assessment(&self.capture,"independently_replayed_here")?,
            "separate_anchor_assessment":self.anchor,
            "historical_capture_authenticated":false,"publisher_claims_verified":false,
            "historical_time_verified":false,"original_remote_execution_verified":false,
            "physical_execution_verified":false,"independent_administration_verified":false,
            "bitcoin_finality_verified":false,"operational_authority":false
        }))
    }
}
