//! Closed, deterministic byte-profile workload over already consistency-checked
//! capture bytes. Content-only cache, not execution authority or proof of
//! publisher identity. Imported receipts are never admitted without replay.
use crate::web_observation::{self, WebCapture};
use ailee_verify::{
    error::{need, Result, VerifyError},
    files::read_bounded,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::VecDeque, hint::black_box, path::Path, time::Instant};

pub mod efficiency;

const ERR: &str = "ERR_WEB_COMPUTATION";
const VERSION: &str = "ailee-web-computation-receipt/1";
pub(crate) const WORKLOAD: &str = "ailee-web-byte-profile/1";
const POLICY: &str = "ailee-web-byte-profile/1;max-body=1048576;chunk=power-of-two-256..65536;histogram=256-byte-values;ascii-printable=32..126;ascii-whitespace=9,10,11,12,13,32;lf=10;nul=0;utf8=strict;tree=sha256-indexed-len-leaves-ordered-pair-duplicate-last-empty-domain;root=body-length-chunk-size-leaf-count-tree;no-network,no-code-execution,no-authority";
const MAX_BODY: usize = 1024 * 1024;
pub(crate) const MAX_RECEIPT: u64 = 32768;
const CACHE_CAP: usize = 16;
pub const DEFAULT_CHUNK: u32 = 4096;

fn error(detail: &'static str) -> VerifyError {
    VerifyError::new(ERR, detail)
}

fn digest(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}
fn hash_json<T: Serialize>(domain: &[u8], v: &T) -> Result<String> {
    let bytes = serde_json::to_vec(v).map_err(|_| error("cannot encode typed computation"))?;
    Ok(hex::encode(digest(domain, &[&bytes])))
}
fn policy_digest() -> String {
    hex::encode(digest(
        b"ailee-web-compute/1/policy\0",
        &[POLICY.as_bytes()],
    ))
}
pub fn validate_chunk(chunk: u32) -> Result<()> {
    need(
        (256..=65536).contains(&chunk) && chunk.is_power_of_two(),
        ERR,
        "chunk bytes must be a power of two between 256 and 65536",
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    workload: String,
    policy_sha256: String,
    body_sha256: String,
    body_bytes: u64,
    chunk_bytes: u32,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    byte_count: u64,
    ascii_printable_bytes: u64,
    ascii_whitespace_bytes: u64,
    non_ascii_bytes: u64,
    line_feed_count: u64,
    nul_bytes: u64,
    distinct_byte_values: u32,
    utf8_valid: bool,
    byte_histogram: Vec<u64>,
    chunk_count: u32,
    chunk_root_sha256: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    version: String,
    request: Request,
    request_sha256: String,
    result: Profile,
    result_sha256: String,
    receipt_sha256: String,
}

/// Only this module can construct an evaluated artifact; no deserialization
/// directly into VerifiedReceipt. It means the deterministic content result
/// was computed/replayed locally, not that a remote system executed it.
#[derive(Debug, Clone)]
pub(crate) struct VerifiedReceipt(Receipt);
impl VerifiedReceipt {
    pub(crate) fn to_json(&self) -> Result<Value> {
        serde_json::to_value(&self.0).map_err(|_| error("cannot encode computation receipt"))
    }
    pub(crate) fn digest(&self) -> &str {
        &self.0.receipt_sha256
    }
    pub(crate) fn matches_capture(&self, capture: &WebCapture) -> bool {
        let (bytes, hash) = capture.content();
        self.0.request.body_sha256 == hash && self.0.request.body_bytes == bytes.len() as u64
    }
    pub(crate) fn assessment(&self, capture: &WebCapture, work_mode: &str) -> Result<Value> {
        need(
            self.matches_capture(capture),
            ERR,
            "receipt body does not match current capture",
        )?;
        Ok(json!({
            "version":"ailee-web-computation-assessment/1",
            "assessment":work_mode,
            "local_deterministic_output_matched":true,
            "independent_replay_performed_this_action":work_mode=="independently_replayed_here",
            "receipt":self.to_json()?,
            "input_observation_report":capture.report(),
            "original_remote_execution_verified":false,
            "historical_capture_authenticated":false,
            "publisher_claims_verified":false,
            "bitcoin_anchor_verified":false,
            "dual_clock_execution_history_verified":false,
            "operational_authority":false,
            "energy_effect_measured":false,
        }))
    }
}
fn request(capture: &WebCapture, chunk: u32) -> Result<Request> {
    request_content(capture.content(), chunk)
}
fn request_content((bytes, hash): (&[u8], &str), chunk: u32) -> Result<Request> {
    validate_chunk(chunk)?;
    need(
        bytes.len() <= MAX_BODY
            && hash.len() == 64
            && hash.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f')),
        ERR,
        "capture content outside profile",
    )?;
    // The only source is immutable, previously rehashed/captured bytes.
    // No URL, timestamp, owner or TLS assertion enters this content-only key.
    Ok(Request {
        workload: WORKLOAD.into(),
        policy_sha256: policy_digest(),
        body_sha256: hash.into(),
        body_bytes: bytes.len() as u64,
        chunk_bytes: chunk,
    })
}

fn profile(bytes: &[u8], chunk: u32) -> Result<Profile> {
    validate_chunk(chunk)?;
    need(bytes.len() <= MAX_BODY, ERR, "body exceeds workload bound")?;
    let mut histogram = vec![0u64; 256];
    for &b in bytes {
        histogram[b as usize] += 1;
    }
    let mut tree: Vec<[u8; 32]> = bytes
        .chunks(chunk as usize)
        .enumerate()
        .map(|(i, part)| {
            digest(
                b"ailee-web-compute/1/chunk\0",
                &[
                    &(i as u32).to_be_bytes(),
                    &(part.len() as u32).to_be_bytes(),
                    part,
                ],
            )
        })
        .collect();
    let chunk_count = tree.len() as u32;
    if tree.is_empty() {
        tree.push(digest(b"ailee-web-compute/1/empty\0", &[]));
    }
    while tree.len() > 1 {
        tree = tree
            .chunks(2)
            .map(|pair| {
                digest(
                    b"ailee-web-compute/1/node\0",
                    &[&pair[0], pair.get(1).unwrap_or(&pair[0])],
                )
            })
            .collect();
    }
    let root = hex::encode(digest(
        b"ailee-web-compute/1/root\0",
        &[
            &(bytes.len() as u64).to_be_bytes(),
            &chunk.to_be_bytes(),
            &chunk_count.to_be_bytes(),
            &tree[0],
        ],
    ));
    Ok(Profile {
        byte_count: bytes.len() as u64,
        ascii_printable_bytes: histogram[32..=126].iter().sum(),
        ascii_whitespace_bytes: [9, 10, 11, 12, 13, 32]
            .into_iter()
            .map(|i| histogram[i])
            .sum(),
        non_ascii_bytes: histogram[128..].iter().sum(),
        line_feed_count: histogram[10],
        nul_bytes: histogram[0],
        distinct_byte_values: histogram.iter().filter(|&&n| n > 0).count() as u32,
        utf8_valid: std::str::from_utf8(bytes).is_ok(),
        byte_histogram: histogram,
        chunk_count,
        chunk_root_sha256: root,
    })
}
fn request_hash(r: &Request) -> Result<String> {
    hash_json(b"ailee-web-compute/1/request\0", r)
}
fn receipt_hash(req: &str, res: &str) -> Result<String> {
    let req = hex::decode(req).map_err(|_| error("invalid request digest"))?;
    let res = hex::decode(res).map_err(|_| error("invalid result digest"))?;
    need(
        req.len() == 32 && res.len() == 32,
        ERR,
        "invalid digest length",
    )?;
    Ok(hex::encode(digest(
        b"ailee-web-compute/1/receipt\0",
        &[&req, &res],
    )))
}
fn compute_for(capture: &WebCapture, r: Request) -> Result<VerifiedReceipt> {
    compute_content(capture.content().0, r)
}
fn compute_content(bytes: &[u8], r: Request) -> Result<VerifiedReceipt> {
    let result = profile(bytes, r.chunk_bytes)?;
    let request_sha256 = request_hash(&r)?;
    let result_sha256 = hash_json(b"ailee-web-compute/1/result\0", &result)?;
    let receipt_sha256 = receipt_hash(&request_sha256, &result_sha256)?;
    Ok(VerifiedReceipt(Receipt {
        version: VERSION.into(),
        request: r,
        request_sha256,
        result,
        result_sha256,
        receipt_sha256,
    }))
}

pub(crate) fn compute(capture: &WebCapture, chunk: u32) -> Result<VerifiedReceipt> {
    compute_for(capture, request(capture, chunk)?)
}

pub(crate) fn replay(capture: &WebCapture, path: &Path, chunk: u32) -> Result<VerifiedReceipt> {
    let bytes = read_bounded(path, MAX_RECEIPT, false)
        .map_err(|_| error("cannot read bounded computation receipt"))?;
    replay_bytes(capture, &bytes, chunk)
}

pub(crate) fn replay_bytes(
    capture: &WebCapture,
    bytes: &[u8],
    chunk: u32,
) -> Result<VerifiedReceipt> {
    let expected = request(capture, chunk)?;
    need(
        bytes.len() as u64 <= MAX_RECEIPT,
        ERR,
        "receipt exceeds bound",
    )?;
    let supplied: Receipt = crate::web_io::named(bytes)
        .ok_or_else(|| error("closed computation receipt schema required"))?;
    need(
        supplied.version == VERSION
            && supplied.request == expected
            && supplied.request_sha256 == request_hash(&expected)?,
        ERR,
        "computation receipt request differs from independently selected input/workload/policy",
    )?;
    let reproduced = compute_for(capture, expected)?;
    // Recompute every derived field and all domain-separated digests. A
    // coherently rehashed false result cannot be admitted by a hash alone.
    need(
        supplied == reproduced.0,
        ERR,
        "computation receipt differs from deterministic replay",
    )?;
    Ok(reproduced)
}

#[derive(Default)]
pub(crate) struct Cache {
    entries: VecDeque<VerifiedReceipt>,
    evaluations: u64,
    hits: u64,
    admissions: u64,
    evictions: u64,
}
impl Cache {
    pub(crate) fn admit(&mut self, receipt: VerifiedReceipt) {
        self.entries
            .retain(|old| old.0.request_sha256 != receipt.0.request_sha256);
        if self.entries.len() >= CACHE_CAP {
            self.entries.pop_front();
            self.evictions += 1;
        }
        self.entries.push_back(receipt);
        self.admissions += 1;
    }
    pub(crate) fn get_or_compute(
        &mut self,
        capture: &WebCapture,
        chunk: u32,
    ) -> Result<(VerifiedReceipt, bool)> {
        self.get_or_compute_content(capture.content(), chunk)
    }
    fn get_or_compute_content(
        &mut self,
        content: (&[u8], &str),
        chunk: u32,
    ) -> Result<(VerifiedReceipt, bool)> {
        let r = request_content(content, chunk)?;
        let key = request_hash(&r)?;
        if let Some(existing) = self.entries.iter().find(|v| v.0.request_sha256 == key) {
            need(
                existing.0.request == r,
                ERR,
                "request digest collision or context mismatch",
            )?;
            self.hits += 1;
            return Ok((existing.clone(), true));
        }
        let fresh = compute_content(content.0, r)?;
        self.evaluations += 1;
        self.admit(fresh.clone());
        Ok((fresh, false))
    }
    pub(crate) fn replay_and_admit(
        &mut self,
        capture: &WebCapture,
        path: &Path,
        chunk: u32,
    ) -> Result<VerifiedReceipt> {
        let verified = replay(capture, path, chunk)?;
        self.evaluations += 1;
        self.admit(verified.clone());
        Ok(verified)
    }
}

pub fn compute_snapshot(path: &Path, pin: Option<&str>, chunk: u32) -> Result<Value> {
    validate_chunk(chunk)?;
    let c = web_observation::load_snapshot(path, pin)?;
    compute(&c, chunk)?.to_json()
}
pub fn verify_snapshot_computation(
    path: &Path,
    pin: Option<&str>,
    receipt: &Path,
    chunk: u32,
) -> Result<Value> {
    validate_chunk(chunk)?;
    let c = web_observation::load_snapshot(path, pin)?;
    replay(&c, receipt, chunk)?.assessment(&c, "independently_replayed_here")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn process_cpu_ns() -> Option<u64> {
    use rustix::time::{clock_gettime, ClockId};
    let t = clock_gettime(ClockId::ProcessCPUTime);
    u64::try_from(t.tv_sec)
        .ok()?
        .checked_mul(1_000_000_000)?
        .checked_add(u64::try_from(t.tv_nsec).ok()?)
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn process_cpu_ns() -> Option<u64> {
    None
}

#[derive(Serialize)]
struct Sample {
    full_analysis_runs: u64,
    content_cache_hits: u64,
    logical_input_bytes_processed: u64,
    wall_ns: u64,
    process_cpu_ns: Option<u64>,
}
fn sample(
    c: &WebCapture,
    chunk: u32,
    count: u32,
    reuse: bool,
    reference: &VerifiedReceipt,
) -> Result<Sample> {
    // Both arms start with the same already-checked in-memory bytes. Both
    // materialize the same full receipt and compare it to the same reference.
    let mut cache = Cache::default();
    let cpu = process_cpu_ns();
    let wall = Instant::now();
    for _ in 0..count {
        let r = if reuse {
            cache.get_or_compute(c, chunk)?.0
        } else {
            compute(c, chunk)?
        };
        need(
            black_box(&r.0) == &reference.0,
            ERR,
            "paired benchmark result mismatch",
        )?;
    }
    let wall_ns = u64::try_from(wall.elapsed().as_nanos()).map_err(|_| error("timing overflow"))?;
    let cpu = match (cpu, process_cpu_ns()) {
        (Some(a), Some(b)) => b.checked_sub(a),
        _ => None,
    };
    let evaluations = if reuse {
        cache.evaluations
    } else {
        count as u64
    };
    Ok(Sample {
        full_analysis_runs: evaluations,
        content_cache_hits: cache.hits,
        logical_input_bytes_processed: evaluations * c.content().0.len() as u64,
        wall_ns,
        process_cpu_ns: cpu,
    })
}
pub fn benchmark(
    path: &Path,
    pin: Option<&str>,
    chunk: u32,
    requests: u32,
    rounds: u32,
) -> Result<Value> {
    validate_chunk(chunk)?;
    need(
        (2..=64).contains(&requests) && (1..=7).contains(&rounds),
        ERR,
        "benchmark requires 2–64 requests and 1–7 rounds",
    )?;
    let c = web_observation::load_snapshot(path, pin)?;
    let reference = compute(&c, chunk)?;
    let mut all = Vec::new();
    let (mut base_wall, mut reuse_wall, mut base_cpu, mut reuse_cpu) =
        (0u64, 0u64, Some(0u64), Some(0u64));
    let add = |a: Option<u64>, b: Option<u64>| a.zip(b).and_then(|(x, y)| x.checked_add(y));
    for i in 0..rounds {
        let (baseline, reuse) = if i % 2 == 0 {
            (
                sample(&c, chunk, requests, false, &reference)?,
                sample(&c, chunk, requests, true, &reference)?,
            )
        } else {
            let reuse = sample(&c, chunk, requests, true, &reference)?;
            (sample(&c, chunk, requests, false, &reference)?, reuse)
        };
        need(
            baseline.full_analysis_runs == requests as u64
                && reuse.full_analysis_runs == 1
                && reuse.content_cache_hits == (requests - 1) as u64,
            ERR,
            "benchmark workload count mismatch",
        )?;
        base_wall = base_wall
            .checked_add(baseline.wall_ns)
            .ok_or_else(|| error("timing overflow"))?;
        reuse_wall = reuse_wall
            .checked_add(reuse.wall_ns)
            .ok_or_else(|| error("timing overflow"))?;
        base_cpu = add(base_cpu, baseline.process_cpu_ns);
        reuse_cpu = add(reuse_cpu, reuse.process_cpu_ns);
        all.push(
            json!({"round":i+1,"order":if i%2==0{"baseline_then_reuse"}else{"reuse_then_baseline"},
            "baseline":baseline,"reuse":reuse}),
        );
    }
    Ok(json!({
        "version":"ailee-web-computation-benchmark/1",
        "scope":"single-process local paired deterministic content profile; acquisition excluded",
        "request_sha256":reference.0.request_sha256,"receipt_sha256":reference.digest(),
        "body_bytes":c.content().0.len(),"requests_per_arm_per_round":requests,"round_count":rounds,
        "all_outputs_identical":true,
        "baseline_full_analysis_runs":requests as u64*rounds as u64,
        "reuse_full_analysis_runs":rounds,
        "avoided_full_analysis_runs":(requests-1) as u64*rounds as u64,
        "baseline_wall_ns":base_wall,"reuse_wall_ns":reuse_wall,
        "baseline_process_cpu_ns":base_cpu,"reuse_process_cpu_ns":reuse_cpu,
        "network_requests_during_benchmark":0,
        "energy_joules":null,"energy_effect_measured":false,"physical_energy_harvested":false,
        "operational_authority":false,"rounds":all,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_profile_and_byte_classes() {
        let a = profile(&[], 256).unwrap();
        assert_eq!(a.chunk_count, 0);
        assert_eq!(
            a.chunk_root_sha256,
            "f0a24e982f64627c35b318a8c35c8aa4a1b8e2394538bf52e8c1561df60ab7d2"
        );
        assert_eq!(a.byte_count, 0);
        assert!(a.utf8_valid);
        let b = profile(b"A z\t\n\0\xff", 256).unwrap();
        assert_eq!(b.byte_count, 7);
        assert_eq!(b.ascii_printable_bytes, 3);
        assert_eq!(b.ascii_whitespace_bytes, 3);
        assert_eq!(b.non_ascii_bytes, 1);
        assert_eq!(b.line_feed_count, 1);
        assert_eq!(b.nul_bytes, 1);
        assert!(!b.utf8_valid);
        assert_eq!(b.distinct_byte_values, 7);
        assert_eq!(b.byte_histogram.iter().sum::<u64>(), 7);
    }
    #[test]
    fn chunk_tree_binds_content_order_length_and_chunk_size() {
        let body = (0..700).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let a = profile(&body, 256).unwrap();
        assert_eq!(a.chunk_count, 3);
        assert_eq!(
            a.chunk_root_sha256,
            "d9a084a66331da3beee8b7ffa46e5a643907656b1678efa1381b6378f4e5a885"
        );
        let b = profile(&body, 512).unwrap();
        assert_ne!(a.chunk_root_sha256, b.chunk_root_sha256);
        let mut changed = body.clone();
        changed.swap(0, 1);
        let c = profile(&changed, 256).unwrap();
        assert_eq!(a.byte_histogram, c.byte_histogram);
        assert_ne!(a.chunk_root_sha256, c.chunk_root_sha256);
        assert_ne!(
            a.chunk_root_sha256,
            profile(&body[..699], 256).unwrap().chunk_root_sha256
        );
        assert!(profile(&body, 257).is_err());
        assert!(profile(&vec![0; MAX_BODY + 1], 256).is_err());
    }
}
