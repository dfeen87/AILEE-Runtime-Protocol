//! Experimental 1.8E mixed-trace efficiency qualification. No node control,
//! automatic policy promotion, power privilege escalation, or energy claims.
//! The synthetic corpus is not a web observation. The same closed workload
//! and evaluated result type are used by all strategies.

use super::{
    compute_content, digest, process_cpu_ns, request_content, request_hash, Cache, Request,
    VerifiedReceipt, CACHE_CAP,
};
use ailee_verify::{
    crypto::sha256_hex,
    error::{need, Result, VerifyError},
    files::read_bounded,
};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    hint::black_box,
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const ERR: &str = "ERR_WEB_EFFICIENCY";
const FORMAT: &str = "ailee-web-efficiency-benchmark/1";
const METER_FORMAT: &str = "ailee-web-energy-meter-pair/1";
const GHOST_CAP: usize = 32;
const MAX_LOGICAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_WINDOW_NS: u64 = 120_000_000_000;
const MAX_REPORT: u64 = 256 * 1024;
const MAX_METER: u64 = 512 * 1024;
fn required_option<'de, D, T>(d: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d)
}
fn err(s: &'static str) -> VerifyError {
    VerifyError::new(ERR, s)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Scenario {
    Repeated,
    Unique,
    Mixed,
    Changed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Strategy {
    Baseline,
    Fifo,
    Adaptive,
}
const STRATEGIES: [Strategy; 3] = [Strategy::Baseline, Strategy::Fifo, Strategy::Adaptive];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Job {
    index: usize,
    chunk: u32,
}
struct Content {
    bytes: Vec<u8>,
    sha: String,
}
impl Content {
    fn reference(&self) -> (&[u8], &str) {
        (&self.bytes, &self.sha)
    }
}
struct Trace {
    jobs: Vec<Job>,
    corpus: Vec<Content>,
    expected: Vec<VerifiedReceipt>,
    request_trace_sha256: String,
    output_trace_sha256: String,
    bytes_per_trace: u64,
}
fn jobs(s: Scenario) -> Vec<Job> {
    let mut out = Vec::new();
    let mut add = |index, chunk| out.push(Job { index, chunk });
    match s {
        Scenario::Repeated => {
            for _ in 0..64 {
                add(0, 4096);
            }
        }
        Scenario::Unique => {
            for i in 0..64 {
                add(i, 4096);
            }
        }
        Scenario::Mixed => {
            for i in 0..16 {
                add(0, 4096);
                add(0, 8192);
                add(1, 4096);
                add(2, 4096);
                for cold in 0..4 {
                    add(3 + i * 4 + cold, 4096);
                }
            }
        }
        Scenario::Changed => {
            for i in 0..16 {
                add(0, 4096);
                add(0, 8192);
                add(i + 1, 4096);
                add(i + 1, 8192);
                add(0, 4096);
            }
        }
    }
    out
}
fn content_len(index: usize, max: u32) -> usize {
    let n = max as usize;
    match index % 3 {
        0 => n,
        1 => (n / 4).max(64),
        _ => (n / 16).max(64),
    }
}
fn validate_args(s: Scenario, body: u32, rounds: u32, reps: u32) -> Result<()> {
    need(
        (64..=262144).contains(&body) && (1..=6).contains(&rounds) && (1..=64).contains(&reps),
        ERR,
        "body 64..262144 bytes, rounds 1..6, repetitions 1..64",
    )?;
    let bytes: u64 = jobs(s)
        .iter()
        .map(|j| content_len(j.index, body) as u64)
        .sum();
    need(
        bytes
            .checked_mul(rounds as u64)
            .and_then(|n| n.checked_mul(reps as u64))
            .and_then(|n| n.checked_mul(3))
            .is_some_and(|n| n <= MAX_LOGICAL_BYTES),
        ERR,
        "experiment exceeds total 4 GiB worst-case logical work budget",
    )
}
fn trace(s: Scenario, body: u32) -> Result<Trace> {
    let jobs = jobs(s);
    let count = jobs
        .iter()
        .map(|j| j.index)
        .max()
        .ok_or_else(|| err("empty trace"))?
        + 1;
    let corpus = (0..count)
        .map(|i| {
            let mut b = (0..content_len(i, body))
                .map(|n| ((n * 17 + i * 31 + n / 251) % 256) as u8)
                .collect::<Vec<_>>();
            b[..4].copy_from_slice(&(i as u32).to_be_bytes());
            let sha = sha256_hex(&b);
            Content { bytes: b, sha }
        })
        .collect::<Vec<_>>();
    let mut expected = Vec::new();
    let mut rq = Vec::new();
    let mut rs = Vec::new();
    let mut bytes_per_trace = 0u64;
    for j in &jobs {
        let content = corpus[j.index].reference();
        let req = request_content(content, j.chunk)?;
        let receipt = compute_content(content.0, req)?;
        rq.extend(hex::decode(&receipt.0.request_sha256).map_err(|_| err("request trace digest"))?);
        rs.extend(hex::decode(receipt.digest()).map_err(|_| err("output trace digest"))?);
        bytes_per_trace += content.0.len() as u64;
        expected.push(receipt);
    }
    let n = (jobs.len() as u32).to_be_bytes();
    Ok(Trace {
        jobs,
        corpus,
        expected,
        bytes_per_trace,
        request_trace_sha256: hex::encode(digest(
            b"ailee-web-efficiency/1/request-trace\0",
            &[&n, &rq],
        )),
        output_trace_sha256: hex::encode(digest(
            b"ailee-web-efficiency/1/output-trace\0",
            &[&n, &rs],
        )),
    })
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Counters {
    requests_completed: u64,
    full_analysis_runs: u64,
    cache_hits: u64,
    cache_admissions: u64,
    cache_evictions: u64,
    probation_bypasses: u64,
    ghost_evictions: u64,
    logical_input_bytes_processed: u64,
}
impl Counters {
    fn add(&mut self, other: &Self) -> Result<()> {
        macro_rules! plus {
            ($f:ident) => {
                self.$f = self
                    .$f
                    .checked_add(other.$f)
                    .ok_or_else(|| err("counter overflow"))?;
            };
        }
        plus!(requests_completed);
        plus!(full_analysis_runs);
        plus!(cache_hits);
        plus!(cache_admissions);
        plus!(cache_evictions);
        plus!(probation_bypasses);
        plus!(ghost_evictions);
        plus!(logical_input_bytes_processed);
        Ok(())
    }
}

// Experimental second-sighting admission, LRU resident results, FIFO ghost
// keys. Ghost entries never hold result data or grant reuse.
#[derive(Default)]
struct Adaptive {
    entries: VecDeque<VerifiedReceipt>,
    ghosts: VecDeque<(String, Request)>,
    counters: Counters,
}
impl Adaptive {
    fn eval(&mut self, content: (&[u8], &str), chunk: u32) -> Result<VerifiedReceipt> {
        let req = request_content(content, chunk)?;
        let key = request_hash(&req)?;
        self.counters.requests_completed += 1;
        if let Some(i) = self.entries.iter().position(|r| r.0.request_sha256 == key) {
            need(
                self.entries[i].0.request == req,
                ERR,
                "adaptive resident digest mismatch",
            )?;
            let result = self
                .entries
                .remove(i)
                .ok_or_else(|| err("resident entry disappeared"))?;
            self.entries.push_back(result.clone());
            self.counters.cache_hits += 1;
            return Ok(result);
        }
        let ghost = self.ghosts.iter().position(|(k, _)| k == &key);
        if let Some(i) = ghost {
            need(
                self.ghosts[i].1 == req,
                ERR,
                "adaptive ghost digest mismatch",
            )?;
        }
        let r = compute_content(content.0, req.clone())?;
        self.counters.full_analysis_runs += 1;
        self.counters.logical_input_bytes_processed += content.0.len() as u64;
        if let Some(i) = ghost {
            self.ghosts.remove(i);
            if self.entries.len() >= CACHE_CAP {
                self.entries.pop_front();
                self.counters.cache_evictions += 1;
            }
            self.entries.push_back(r.clone());
            self.counters.cache_admissions += 1;
        } else {
            if self.ghosts.len() >= GHOST_CAP {
                self.ghosts.pop_front();
                self.counters.ghost_evictions += 1;
            }
            self.ghosts.push_back((key, req));
            self.counters.probation_bypasses += 1;
        }
        Ok(r)
    }
}

// Independent deterministic counter oracle uses only synthetic job IDs and
// parameters, not receipt objects, not the actual cache implementation.
fn expected_counts(t: &Trace, strategy: Strategy, reps: u32) -> Result<Counters> {
    let mut total = Counters::default();
    for _ in 0..reps {
        let mut residents = VecDeque::<Job>::new();
        let mut ghosts = VecDeque::<Job>::new();
        let mut c = Counters::default();
        for &job in &t.jobs {
            c.requests_completed += 1;
            if let Some(i) = residents.iter().position(|j| *j == job) {
                c.cache_hits += 1;
                if strategy == Strategy::Adaptive {
                    residents.remove(i);
                    residents.push_back(job);
                }
                continue;
            }
            c.full_analysis_runs += 1;
            c.logical_input_bytes_processed += t.corpus[job.index].bytes.len() as u64;
            let admit = match strategy {
                Strategy::Baseline => false,
                Strategy::Fifo => true,
                Strategy::Adaptive => {
                    if let Some(i) = ghosts.iter().position(|j| *j == job) {
                        ghosts.remove(i);
                        true
                    } else {
                        if ghosts.len() == GHOST_CAP {
                            ghosts.pop_front();
                            c.ghost_evictions += 1;
                        }
                        ghosts.push_back(job);
                        c.probation_bypasses += 1;
                        false
                    }
                }
            };
            if admit {
                if residents.len() == CACHE_CAP {
                    residents.pop_front();
                    c.cache_evictions += 1;
                }
                residents.push_back(job);
                c.cache_admissions += 1;
            }
        }
        total.add(&c)?;
    }
    Ok(total)
}
fn unix_ns() -> Result<u64> {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| err("local clock unavailable"))?;
    u64::try_from(t.as_nanos()).map_err(|_| err("local clock overflow"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    round: u32,
    strategy: Strategy,
    window_start_unix_ns: u64,
    window_end_unix_ns: u64,
    wall_ns: u64,
    #[serde(deserialize_with = "required_option")]
    process_cpu_ns: Option<u64>,
    counters: Counters,
    output_trace_sha256: String,
}
fn sample(t: &Trace, strategy: Strategy, round: u32, reps: u32) -> Result<Sample> {
    let mut total = Counters::default();
    let cpu = process_cpu_ns();
    let start = unix_ns()?;
    let wall = Instant::now();
    for _ in 0..reps {
        let mut fixed = Cache::default();
        let mut adaptive = Adaptive::default();
        let mut c = Counters::default();
        for (j, reference) in t.jobs.iter().zip(&t.expected) {
            need(
                wall.elapsed() <= Duration::from_nanos(MAX_WINDOW_NS),
                ERR,
                "benchmark arm deadline exceeded",
            )?;
            let content = t.corpus[j.index].reference();
            let r = match strategy {
                Strategy::Baseline => {
                    c.requests_completed += 1;
                    c.full_analysis_runs += 1;
                    c.logical_input_bytes_processed += content.0.len() as u64;
                    compute_content(content.0, request_content(content, j.chunk)?)?
                }
                Strategy::Fifo => {
                    let (r, hit) = fixed.get_or_compute_content(content, j.chunk)?;
                    c.requests_completed += 1;
                    if !hit {
                        c.logical_input_bytes_processed += content.0.len() as u64;
                    }
                    r
                }
                Strategy::Adaptive => adaptive.eval(content, j.chunk)?,
            };
            need(
                black_box(&r.0) == &reference.0,
                ERR,
                "mixed trace output mismatch",
            )?;
        }
        if strategy == Strategy::Fifo {
            c.full_analysis_runs = fixed.evaluations;
            c.cache_hits = fixed.hits;
            c.cache_admissions = fixed.admissions;
            c.cache_evictions = fixed.evictions;
        }
        if strategy == Strategy::Adaptive {
            c = adaptive.counters;
        }
        total.add(&c)?;
    }
    let wall_ns = u64::try_from(wall.elapsed().as_nanos()).map_err(|_| err("timing overflow"))?;
    let end = unix_ns()?;
    let cpu = cpu
        .zip(process_cpu_ns())
        .and_then(|(a, b)| b.checked_sub(a));
    need(
        total == expected_counts(t, strategy, reps)?,
        ERR,
        "runtime cache counters differ from independent trace oracle",
    )?;
    let sample = Sample {
        round,
        strategy,
        window_start_unix_ns: start,
        window_end_unix_ns: end,
        wall_ns,
        process_cpu_ns: cpu,
        counters: total,
        output_trace_sha256: t.output_trace_sha256.clone(),
    };
    validate_window(&sample)?;
    Ok(sample)
}
fn validate_window(s: &Sample) -> Result<()> {
    let delta = s
        .window_end_unix_ns
        .checked_sub(s.window_start_unix_ns)
        .ok_or_else(|| err("local clock moved backward"))?;
    need(
        s.wall_ns > 0
            && s.wall_ns <= MAX_WINDOW_NS
            && delta > 0
            && s.window_start_unix_ns > 0
            // Tolerate clock granularity, but never allow a tiny arm's UTC
            // interval to disappear inside a fixed millisecond of slack.
            && delta.abs_diff(s.wall_ns) <= (s.wall_ns / 100).max(10_000).min(s.wall_ns/10)
            // One synchronous worker. Allow for sampling overhead.
            && s.process_cpu_ns.is_none_or(|cpu|cpu<=s.wall_ns+1_000_000u64.max(s.wall_ns/100)),
        ERR,
        "inconsistent benchmark window clocks",
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Total {
    strategy: Strategy,
    counters: Counters,
    wall_ns: u64,
    #[serde(deserialize_with = "required_option")]
    process_cpu_ns: Option<u64>,
}
fn totals(samples: &[Sample]) -> Result<Vec<Total>> {
    STRATEGIES
        .into_iter()
        .map(|strategy| {
            let mut t = Total {
                strategy,
                counters: Counters::default(),
                wall_ns: 0,
                process_cpu_ns: Some(0),
            };
            for s in samples.iter().filter(|s| s.strategy == strategy) {
                t.counters.add(&s.counters)?;
                t.wall_ns = t
                    .wall_ns
                    .checked_add(s.wall_ns)
                    .ok_or_else(|| err("timing overflow"))?;
                t.process_cpu_ns = t
                    .process_cpu_ns
                    .zip(s.process_cpu_ns)
                    .map(|(a, b)| a.checked_add(b).ok_or_else(|| err("CPU total overflow")))
                    .transpose()?;
            }
            Ok(t)
        })
        .collect()
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Benchmark {
    version: String,
    scenario: Scenario,
    max_body_bytes: u32,
    round_count: u32,
    repetitions_per_arm: u32,
    jobs_per_trace: usize,
    corpus_count: usize,
    bytes_per_trace: u64,
    request_trace_sha256: String,
    output_trace_sha256: String,
    all_outputs_identical: bool,
    #[serde(deserialize_with = "required_option")]
    energy_joules: Option<u64>,
    energy_effect_measured: bool,
    physical_energy_harvested: bool,
    operational_authority: bool,
    policy_activated: bool,
    network_requests: u64,
    samples: Vec<Sample>,
    totals: Vec<Total>,
}
pub fn benchmark(scenario: Scenario, body: u32, rounds: u32, reps: u32) -> Result<Value> {
    validate_args(scenario, body, rounds, reps)?;
    let t = trace(scenario, body)?;
    let mut samples = Vec::new();
    for round in 0..rounds {
        // Rotate order each round; six rounds gives each strategy two turns
        // in each position. Recreate both cache types each trace repetition.
        for i in 0..3 {
            let current = sample(&t, STRATEGIES[(i + round as usize) % 3], round + 1, reps)?;
            if let Some(previous) = samples.last() {
                check_sequence(previous, &current)?;
            }
            samples.push(current);
        }
    }
    let total = totals(&samples)?;
    serde_json::to_value(Benchmark {
        version: FORMAT.into(),
        scenario,
        max_body_bytes: body,
        round_count: rounds,
        repetitions_per_arm: reps,
        jobs_per_trace: t.jobs.len(),
        corpus_count: t.corpus.len(),
        bytes_per_trace: t.bytes_per_trace,
        request_trace_sha256: t.request_trace_sha256,
        output_trace_sha256: t.output_trace_sha256,
        all_outputs_identical: true,
        energy_joules: None,
        energy_effect_measured: false,
        physical_energy_harvested: false,
        operational_authority: false,
        policy_activated: false,
        network_requests: 0,
        samples,
        totals: total,
    })
    .map_err(|_| err("benchmark serialization failed"))
}

fn check_sequence(previous: &Sample, current: &Sample) -> Result<()> {
    need(
        current.window_start_unix_ns >= previous.window_end_unix_ns
            && previous.process_cpu_ns.is_some() == current.process_cpu_ns.is_some(),
        ERR,
        "overlapping windows or inconsistent CPU timing availability",
    )
}

fn validate_report(r: &Benchmark) -> Result<()> {
    need(
        r.version == FORMAT
            && r.all_outputs_identical
            && r.energy_joules.is_none()
            && !r.energy_effect_measured
            && !r.physical_energy_harvested
            && !r.operational_authority
            && !r.policy_activated
            && r.network_requests == 0,
        ERR,
        "invalid benchmark scope",
    )?;
    validate_args(
        r.scenario,
        r.max_body_bytes,
        r.round_count,
        r.repetitions_per_arm,
    )?;
    need(
        r.samples.len() == (r.round_count * 3) as usize,
        ERR,
        "wrong benchmark sample count",
    )?;
    let t = trace(r.scenario, r.max_body_bytes)?;
    need(
        r.jobs_per_trace == t.jobs.len()
            && r.corpus_count == t.corpus.len()
            && r.bytes_per_trace == t.bytes_per_trace
            && r.request_trace_sha256 == t.request_trace_sha256
            && r.output_trace_sha256 == t.output_trace_sha256,
        ERR,
        "benchmark trace differs from reconstructed workload",
    )?;
    for (i, s) in r.samples.iter().enumerate() {
        let round = (i / 3) as u32;
        need(
            s.round == round + 1
                && s.strategy == STRATEGIES[(i % 3 + round as usize) % 3]
                && s.output_trace_sha256 == t.output_trace_sha256
                && s.counters == expected_counts(&t, s.strategy, r.repetitions_per_arm)?,
            ERR,
            "benchmark sample differs from trace/order oracle",
        )?;
        validate_window(s)?;
        if i > 0 {
            check_sequence(&r.samples[i - 1], s)?;
        }
    }
    need(
        r.totals == totals(&r.samples)?,
        ERR,
        "benchmark totals mismatch",
    )
}

// Bounded operator-supplied power evidence. The file binds exact benchmark
// bytes and same-round time windows. Numerical consistency is not sensor
// authenticity, calibration, independent alignment, or actual energy proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Scope {
    WholeSystemInput,
    CpuPackage,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Provenance {
    SyntheticTest,
    OperatorSuppliedMeter,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reading {
    offset_ns: u64,
    power_microwatts: u64,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MeterWindow {
    strategy: Strategy,
    window_start_unix_ns: u64,
    window_end_unix_ns: u64,
    readings: Vec<Reading>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MeterPair {
    version: String,
    benchmark_sha256: String,
    round: u32,
    meter_id: String,
    calibration_reference: String,
    scope: Scope,
    provenance: Provenance,
    time_resolution_ns: u64,
    max_sample_gap_ns: u64,
    baseline: MeterWindow,
    comparison: MeterWindow,
}
fn printable(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}
fn integrate(window: &MeterWindow, s: &Sample, res: u64, max_gap: u64) -> Result<u64> {
    need(
        window.strategy == s.strategy
            && window.window_start_unix_ns == s.window_start_unix_ns
            && window.window_end_unix_ns == s.window_end_unix_ns,
        ERR,
        "meter window does not bind exact benchmark arm",
    )?;
    need(
        (3..=4096).contains(&window.readings.len())
            && window.readings[0].offset_ns == 0
            && window
                .readings
                .last()
                .is_some_and(|r| r.offset_ns == s.wall_ns)
            && s.wall_ns
                >= res
                    .checked_mul(10)
                    .ok_or_else(|| err("meter resolution overflow"))?,
        ERR,
        "meter requires full resolved interval coverage",
    )?;
    need(
        window
            .readings
            .iter()
            .all(|r| r.power_microwatts <= 1_000_000_000),
        ERR,
        "meter power exceeds supported 1000 W bound",
    )?;
    let mut numerator = 0u128;
    for pair in window.readings.windows(2) {
        let dt = pair[1]
            .offset_ns
            .checked_sub(pair[0].offset_ns)
            .ok_or_else(|| err("meter reading order"))?;
        need(
            dt >= res && dt <= max_gap,
            ERR,
            "meter reading gap outside declared bounds",
        )?;
        // (µW * ns) / 1e9 = µJ; trapezoid average imposes factor 2.
        numerator = numerator
            .checked_add(
                (pair[0].power_microwatts as u128 + pair[1].power_microwatts as u128) * dt as u128,
            )
            .ok_or_else(|| err("energy integration overflow"))?;
    }
    // Round once at the end to nearest integer microjoule (half-up).
    u64::try_from((numerator + 1_000_000_000) / 2_000_000_000)
        .map_err(|_| err("energy conversion overflow"))
}
pub fn assess_energy(benchmark_path: &Path, meter_path: &Path) -> Result<Value> {
    let bench_bytes = read_bounded(benchmark_path, MAX_REPORT, false)
        .map_err(|_| err("cannot read bounded benchmark report"))?;
    let report: Benchmark = crate::web_io::named(&bench_bytes)
        .ok_or_else(|| err("closed benchmark report required"))?;
    validate_report(&report)?;
    let meter_bytes = read_bounded(meter_path, MAX_METER, false)
        .map_err(|_| err("cannot read bounded meter evidence"))?;
    let m: MeterPair = crate::web_io::named(&meter_bytes)
        .ok_or_else(|| err("closed meter pair schema required"))?;
    let hash = sha256_hex(&bench_bytes);
    need(
        m.version == METER_FORMAT
            && m.benchmark_sha256 == hash
            && (1..=report.round_count).contains(&m.round)
            && printable(&m.meter_id)
            && printable(&m.calibration_reference)
            && m.time_resolution_ns >= 1
            && m.max_sample_gap_ns >= m.time_resolution_ns
            && m.max_sample_gap_ns <= 1_000_000_000
            && m.baseline.strategy == Strategy::Baseline
            && m.comparison.strategy != Strategy::Baseline,
        ERR,
        "invalid meter binding or scope",
    )?;
    let find = |strategy| {
        report
            .samples
            .iter()
            .find(|s| s.round == m.round && s.strategy == strategy)
            .ok_or_else(|| err("missing meter arm"))
    };
    let a = find(Strategy::Baseline)?;
    let b = find(m.comparison.strategy)?;
    need(
        a.counters.requests_completed == b.counters.requests_completed
            && a.output_trace_sha256 == b.output_trace_sha256,
        ERR,
        "unequal completed workload",
    )?;
    let ea = integrate(&m.baseline, a, m.time_resolution_ns, m.max_sample_gap_ns)?;
    let eb = integrate(&m.comparison, b, m.time_resolution_ns, m.max_sample_gap_ns)?;
    let difference = i64::try_from(ea)
        .ok()
        .zip(i64::try_from(eb).ok())
        .and_then(|(a, b)| a.checked_sub(b))
        .ok_or_else(|| err("energy difference overflow"))?;
    Ok(json!({
        "version":"ailee-web-energy-assessment/1","assessment":if m.provenance==Provenance::SyntheticTest{
            "synthetic_meter_arithmetic_only"}else{"operator_supplied_meter_arithmetic_only"},
        "benchmark_sha256":hash,"meter_sha256":sha256_hex(&meter_bytes),"request_trace_sha256":report.request_trace_sha256,"output_trace_sha256":report.output_trace_sha256,
        "round":m.round,"meter_id":m.meter_id,"calibration_reference":m.calibration_reference,"scope":m.scope,"provenance":m.provenance,
        "comparison_strategy":m.comparison.strategy,"completed_requests_each":a.counters.requests_completed,
        "baseline_integrated_microjoules":ea,"comparison_integrated_microjoules":eb,
        "difference_microjoules":difference,
        "arithmetic_and_report_binding_checked":true,"sensor_authenticity_verified":false,
        "sensor_calibration_verified":false,"independent_clock_alignment_verified":false,
        "actual_workload_execution_independently_verified":false,"energy_effect_independently_verified":false,
        "physical_energy_harvested":false,"policy_activated":false,"operational_authority":false
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trapezoid_known_varying_power_and_boundary_checks() {
        let s = Sample {
            round: 1,
            strategy: Strategy::Baseline,
            window_start_unix_ns: 1000,
            window_end_unix_ns: 1_000_001_000,
            wall_ns: 1_000_000_000,
            process_cpu_ns: None,
            counters: Counters::default(),
            output_trace_sha256: "0".repeat(64),
        };
        let mut w = MeterWindow {
            strategy: Strategy::Baseline,
            window_start_unix_ns: s.window_start_unix_ns,
            window_end_unix_ns: s.window_end_unix_ns,
            readings: vec![
                Reading {
                    offset_ns: 0,
                    power_microwatts: 1_000_000,
                },
                Reading {
                    offset_ns: 500_000_000,
                    power_microwatts: 3_000_000,
                },
                Reading {
                    offset_ns: 1_000_000_000,
                    power_microwatts: 5_000_000,
                },
            ],
        };
        assert_eq!(
            integrate(&w, &s, 1_000_000, 500_000_000).unwrap(),
            3_000_000
        );
        assert!(integrate(&w, &s, 1_000_000, 499_999_999).is_err());
        w.readings[2].offset_ns = 999_999_999;
        assert!(integrate(&w, &s, 1_000_000, 500_000_000).is_err());
    }
}
