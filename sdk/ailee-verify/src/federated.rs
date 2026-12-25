use std::collections::BTreeSet;

use serde_json::{json, Value};

use crate::crypto::{decode_hex_exact, sha256_hex, verify_ed25519};
use crate::error::{need, Result, VerifyError};

const MAX_PARTICIPANTS: u64 = 128;
const MAX_MODEL_COORDINATES: usize = 65_536;
const MAX_SAMPLES_PER_WORKER: u64 = 1_000_000_000;
const MAX_EPSILON_FP: u64 = 1_000_000_000;

fn valid_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn canonical_model_hash(value: &str) -> Option<&str> {
    let hex = value.strip_prefix("0x").unwrap_or(value);
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).then_some(hex)
}

fn required_u64(map: &serde_json::Map<String, Value>, key: &str) -> Result<u64> {
    map.get(key).and_then(Value::as_u64)
        .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", format!("{key} must be an unsigned integer")))
}

fn encode_f32_le(vals: &[f32]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(vals.len() * 4);
    for &f in vals {
        need(f.is_finite(), "ERR_FL_NONFINITE", "FL delta contains NaN or Inf weight")?;
        out.extend_from_slice(&f.to_le_bytes());
    }
    Ok(out)
}

fn clip_l2(weights: &mut [f32], clip_norm: f64) -> Result<()> {
    need(
        clip_norm.is_finite() && clip_norm > 0.0,
        "ERR_FL_SCHEMA",
        "clip_norm must be finite and positive",
    )?;
    let sum_sq = weights.iter().fold(0.0, |sum, &w| f64::from(w).mul_add(f64::from(w), sum));
    let norm = sum_sq.sqrt();
    let scale = if norm > clip_norm { clip_norm / norm } else { 1.0 };
    for w in weights {
        let clipped = (f64::from(*w) * scale) as f32;
        *w = if clipped == 0.0 { 0.0 } else { clipped };
    }
    Ok(())
}

fn l2_dist_sq(a: &[f32], b: &[f32]) -> f64 {
    a.iter().zip(b).fold(0.0, |sum, (&x, &y)| {
        let d = f64::from(x) - f64::from(y);
        d.mul_add(d, sum)
    })
}

fn parse_weights(val: &Value) -> Result<Vec<f32>> {
    let arr = val
        .as_array()
        .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "weights must be an array"))?;
    need((1..=MAX_MODEL_COORDINATES).contains(&arr.len()), "ERR_FL_SCHEMA", "weight dimensions out of bounds")?;
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let num = v
            .as_f64()
            .ok_or_else(|| VerifyError::new("ERR_FL_NONFINITE", "weight must be finite number"))?;
        let weight = num as f32;
        need(weight.is_finite(), "ERR_FL_NONFINITE", "non-finite FL weight")?;
        out.push(weight);
    }
    Ok(out)
}

pub fn verify_federated_round_bundle(doc: &Value) -> Result<Value> {
    let task = doc
        .get("task")
        .and_then(|v| v.as_object())
        .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "missing task object"))?;
    let task_id = task.get("task_id").and_then(Value::as_str).filter(|s| valid_id(s))
        .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "invalid task ID"))?;
    let current_round = required_u64(task, "current_round")?;
    let total_rounds = required_u64(task, "total_rounds")?;
    need(current_round < total_rounds && total_rounds <= u64::from(u32::MAX),
        "ERR_FL_SCHEMA", "round is outside task bounds")?;
    let global_model_before = task.get("global_model_hash_before").and_then(Value::as_str)
        .filter(|s| canonical_model_hash(s).is_some())
        .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "invalid global_model_hash_before"))?;
    let clip_norm = task.get("clip_norm").and_then(Value::as_f64)
        .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "missing numeric clip_norm"))?;
    let strategy = task.get("aggregation_strategy").and_then(Value::as_str)
        .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "missing aggregation strategy"))?;
    let min_participants = required_u64(task, "min_participants")?;
    let max_participants = required_u64(task, "max_participants")?;
    need((1..=MAX_PARTICIPANTS).contains(&max_participants)
        && (1..=max_participants).contains(&min_participants),
        "ERR_FL_QUORUM", "invalid participant bounds")?;
    let require_zk_proof = task.get("require_zk_proof").and_then(Value::as_bool)
        .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "require_zk_proof must be boolean"))?;
    need(!require_zk_proof, "ERR_FL_PROOF",
        "real ZK verification is unsupported by the offline replay; refusing proof-required round")?;
    let qualification = task.get("qualification_only").and_then(Value::as_bool)
        .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "qualification_only must be boolean"))?;
    let remaining_epsilon = required_u64(task, "remaining_epsilon_fp")?;
    need((1..=MAX_EPSILON_FP).contains(&remaining_epsilon), "ERR_FL_BUDGET", "epsilon budget exhausted or out of bounds")?;
    let mut epsilon_round = 0;
    let mut signatures_checked = 0usize;
    let mut mock_commitments_checked = 0usize;

    let deltas_val = doc
        .get("deltas")
        .and_then(|v| v.as_array())
        .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "missing deltas array"))?;
    need(
        (min_participants as usize..=max_participants as usize).contains(&deltas_val.len()),
        "ERR_FL_QUORUM",
        format!("delta count {} < min_participants {min_participants}", deltas_val.len()),
    )?;

    #[derive(Clone)]
    struct WorkerDelta {
        worker_id: String,
        samples: u64,
        weights: Vec<f32>,
    }

    let mut seen_workers = BTreeSet::new();
    let mut workers: Vec<WorkerDelta> = Vec::with_capacity(deltas_val.len());
    let mut expected_dim: Option<usize> = None;

    for d in deltas_val {
        let wid = d
            .get("worker_id")
            .and_then(|v| v.as_str())
            .filter(|s| valid_id(s))
            .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "invalid worker ID"))?
            .to_string();
        need(
            seen_workers.insert(wid.clone()),
            "ERR_FL_DUPLICATE",
            format!("duplicate worker submission: {wid}"),
        )?;

        let samples = d
            .get("num_samples_trained")
            .and_then(|v| v.as_u64())
            .filter(|&s| (1..=MAX_SAMPLES_PER_WORKER).contains(&s))
            .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", format!("worker {wid} sample count out of bounds")))?;
        let eps_fp = d.get("epsilon_spent_fp").map_or(Some(0), Value::as_u64)
            .ok_or_else(|| VerifyError::new("ERR_FL_BUDGET", "epsilon_spent_fp must be an integer"))?;
        need(eps_fp <= remaining_epsilon, "ERR_FL_BUDGET", "reported epsilon exceeds the remaining budget")?;
        epsilon_round = epsilon_round.max(eps_fp);

        let mut weights = parse_weights(
            d.get("weights")
                .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "missing worker weights"))?,
        )?;
        match expected_dim {
            None => expected_dim = Some(weights.len()),
            Some(dim) => need(
                weights.len() == dim,
                "ERR_FL_DIM",
                format!("worker {wid} weight dimension {} != {dim}", weights.len()),
            )?,
        }

        let raw_bytes = encode_f32_le(&weights)?;
        let binding_preimage = format!(
            "AILEE_FL_DELTA_V1|{}|{}|{}|{}|{}|{}|{}",
            task_id,
            current_round,
            wid,
            global_model_before,
            sha256_hex(&raw_bytes),
            samples,
            eps_fp
        );
        let binding_hash = sha256_hex(binding_preimage.as_bytes());

        match (d.get("worker_ed25519_pub_hex"), d.get("worker_ed25519_sig_hex")) {
            (None, None) => {},
            (Some(pk), Some(sig)) => {
                let pk_hex = pk.as_str().ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "worker public key must be hex"))?;
                let sig_hex = sig.as_str().ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "worker signature must be hex"))?;
                let msg = decode_hex_exact(&binding_hash, Some(32))?;
                let pk_bytes = decode_hex_exact(pk_hex, Some(32))?;
                let sig_bytes = decode_hex_exact(sig_hex, Some(64))?;
                verify_ed25519(&pk_bytes, &msg, &sig_bytes)?;
                signatures_checked += 1;
            },
            _ => return Err(VerifyError::new("ERR_FL_SCHEMA", "partial worker signature evidence")),
        }

        if d.get("proof_hash").is_some() {
            need(qualification, "ERR_FL_PROOF", "mock commitments require qualification mode")?;
            let p_hash = d
                .get("proof_hash")
                .and_then(|v| v.as_str())
                .ok_or_else(|| VerifyError::new("ERR_FL_PROOF", format!("worker {wid} missing proof_hash")))?;
            let expected_mock = sha256_hex(format!("MOCK_ZK_PROOF:{task_id}:{binding_hash}").as_bytes());
            need(
                p_hash == expected_mock,
                "ERR_FL_PROOF",
                format!("worker {wid} proof_hash commitment mismatch"),
            )?;
            mock_commitments_checked += 1;
        }

        clip_l2(&mut weights, clip_norm)?;
        workers.push(WorkerDelta {
            worker_id: wid,
            samples,
            weights,
        });
    }

    workers.sort_by(|a, b| a.worker_id.cmp(&b.worker_id));
    let dim = expected_dim.unwrap();
    let n = workers.len();
    let mut agg = vec![0.0f32; dim];
    let mut excluded_workers = Vec::new();

    match strategy {
        "KRUM" => {
            let f = required_u64(task, "num_byzantine")?;
            need(f <= MAX_PARTICIPANTS / 2 && min_participants >= 2 * f + 3,
                "ERR_FL_QUORUM", "Krum requires at least 2f + 3 workers")?;
            let m = n - (f as usize) - 2;
            let mut scores: Vec<(f64, usize)> = Vec::with_capacity(n);
            for i in 0..n {
                let mut dists: Vec<f64> = (0..n)
                    .filter(|&j| j != i)
                    .map(|j| l2_dist_sq(&workers[i].weights, &workers[j].weights))
                    .collect();
                dists.sort_by(|a, b| a.total_cmp(b));
                let s: f64 = dists.iter().take(m).sum();
                scores.push((s, i));
            }
            scores.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let winner = scores[0].1;
            agg.copy_from_slice(&workers[winner].weights);
            for &(_, idx) in scores.iter().rev().take(f as usize) {
                if idx != winner {
                    excluded_workers.push(workers[idx].worker_id.clone());
                }
            }
        }
        "MEDIAN" => {
            for k in 0..dim {
                let mut col: Vec<f64> = workers.iter().map(|w| f64::from(w.weights[k])).collect();
                col.sort_by(|a, b| a.total_cmp(b));
                agg[k] = if n % 2 == 1 {
                    col[n / 2] as f32
                } else {
                    (0.5 * (col[n / 2 - 1] + col[n / 2])) as f32
                };
            }
        }
        "TRIMMED_MEAN" => {
            let trim = if n > 2 { 1 } else { 0 };
            for k in 0..dim {
                let mut col: Vec<f64> = workers.iter().map(|w| f64::from(w.weights[k])).collect();
                col.sort_by(|a, b| a.total_cmp(b));
                let slice = &col[trim..(n - trim)];
                let sum: f64 = slice.iter().sum();
                agg[k] = (sum / slice.len() as f64) as f32;
            }
        }
        "FEDAVG" => {
            let total_samples = workers.iter().map(|w| w.samples).sum::<u64>() as f64;
            for k in 0..dim {
                let weighted: f64 = workers
                    .iter()
                    .fold(0.0, |sum, w| f64::from(w.weights[k]).mul_add(w.samples as f64 / total_samples, sum));
                agg[k] = weighted as f32;
            }
        }
        other => {
            return Err(VerifyError::new(
                "ERR_FL_SCHEMA",
                format!("unsupported FL aggregation_strategy: {other}"),
            ));
        }
    }

    let final_model = if let Some(prev_val) = task.get("prev_global_weights") {
        let prev = parse_weights(prev_val)?;
        need(prev.len() == dim, "ERR_FL_DIM", "prev_global_weights dimension mismatch")?;
        let previous_hash = sha256_hex(&encode_f32_le(&prev)?);
        need(canonical_model_hash(global_model_before) == Some(previous_hash.as_str()),
            "ERR_FL_REPLAY_MISMATCH", "previous model bytes do not match the declared model hash")?;
        prev.iter().zip(agg.iter()).map(|(p, a)| p + a).collect()
    } else {
        need(qualification && current_round == 0, "ERR_FL_SCHEMA", "previous model weights are required")?;
        agg
    };

    let model_bytes = encode_f32_le(&final_model)?;
    let model_hash_after = sha256_hex(&model_bytes);

    if let Some(claimed_hash) = doc.get("claimed_model_hash_after") {
        need(
            claimed_hash.as_str().and_then(canonical_model_hash) == Some(model_hash_after.as_str()),
            "ERR_FL_REPLAY_MISMATCH",
            format!("claimed_model_hash_after mismatch: expected {model_hash_after}"),
        )?;
    }

    Ok(json!({
        "verified": true,
        "zk_proof_verified": false,
        "mock_proof_commitments_checked": mock_commitments_checked,
        "worker_signatures_checked": signatures_checked,
        "worker_identity_authorized": false,
        "differential_privacy_verified": false,
        "qualification_only": qualification,
        "reported_epsilon_spent_fp": epsilon_round,
        "remaining_epsilon_fp": remaining_epsilon - epsilon_round,
        "rounds_complete": current_round + 1 == total_rounds,
        "byzantine_guarantee_independently_verified": false,
        "task_id": task_id,
        "round": current_round,
        "strategy": strategy,
        "worker_count": n,
        "excluded_byzantine_workers": excluded_workers,
        "model_hash_after": model_hash_after,
    }))
}
