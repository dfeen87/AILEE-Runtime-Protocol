use std::collections::BTreeSet;

use serde_json::{json, Value};

use crate::crypto::{decode_hex_exact, sha256_hex, verify_ed25519};
use crate::error::{need, Result, VerifyError};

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
    let sum_sq: f64 = weights.iter().map(|&w| f64::from(w) * f64::from(w)).sum();
    let norm = sum_sq.sqrt();
    if norm > clip_norm && norm > 0.0 {
        let scale = clip_norm / norm;
        for w in weights.iter_mut() {
            *w = (f64::from(*w) * scale) as f32;
        }
    }
    Ok(())
}

fn l2_dist_sq(a: &[f32], b: &[f32]) -> f64 {
    a.iter()
        .zip(b.iter())
        .map(|(&x, &y)| {
            let d = f64::from(x) - f64::from(y);
            d * d
        })
        .sum()
}

fn parse_weights(val: &Value) -> Result<Vec<f32>> {
    let arr = val
        .as_array()
        .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "weights must be an array"))?;
    need(!arr.is_empty(), "ERR_FL_SCHEMA", "weights array cannot be empty")?;
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let num = v
            .as_f64()
            .ok_or_else(|| VerifyError::new("ERR_FL_NONFINITE", "weight must be finite number"))?;
        need(num.is_finite(), "ERR_FL_NONFINITE", "non-finite FL weight")?;
        out.push(num as f32);
    }
    Ok(out)
}

pub fn verify_federated_round_bundle(doc: &Value) -> Result<Value> {
    let task = doc
        .get("task")
        .and_then(|v| v.as_object())
        .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "missing task object"))?;
    let task_id = task
        .get("task_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "missing task.task_id"))?;
    let current_round = task
        .get("current_round")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let global_model_before = task
        .get("global_model_hash_before")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "missing global_model_hash_before"))?;
    let clip_norm = task
        .get("clip_norm")
        .and_then(|v| v.as_f64())
        .unwrap_or(1.0);
    let strategy = task
        .get("aggregation_strategy")
        .and_then(|v| v.as_str())
        .unwrap_or("FEDAVG");
    let min_participants = task
        .get("min_participants")
        .and_then(|v| v.as_u64())
        .unwrap_or(1) as usize;
    let require_zk_proof = match task.get("require_zk_proof") {
        None => false,
        Some(v) => v.as_bool().ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "require_zk_proof must be boolean"))?,
    };
    // This offline replay verifier has no real ZK proof verification backend.
    // A deterministic mock transcript hash is never cryptographic proof.
    need(!require_zk_proof, "ERR_FL_PROOF",
        "real ZK verification is unsupported by the offline replay; refusing proof-required round")?;
    let mut signatures_checked = 0usize;
    let mut mock_commitments_checked = 0usize;

    let deltas_val = doc
        .get("deltas")
        .and_then(|v| v.as_array())
        .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "missing deltas array"))?;
    need(
        deltas_val.len() >= min_participants && !deltas_val.is_empty(),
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
            .filter(|s| !s.is_empty())
            .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", "worker_id empty"))?
            .to_string();
        need(
            seen_workers.insert(wid.clone()),
            "ERR_FL_DUPLICATE",
            format!("duplicate worker submission: {wid}"),
        )?;

        let samples = d
            .get("num_samples_trained")
            .and_then(|v| v.as_u64())
            .filter(|&s| s > 0)
            .ok_or_else(|| VerifyError::new("ERR_FL_SCHEMA", format!("worker {wid} has zero samples")))?;
        let eps_fp = d.get("epsilon_spent_fp").and_then(|v| v.as_u64()).unwrap_or(0);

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
            need(n >= 3, "ERR_FL_QUORUM", "KRUM requires at least 3 workers")?;
            let f = task
                .get("num_byzantine")
                .and_then(|v| v.as_u64())
                .map(|x| x as usize)
                .unwrap_or_else(|| (n - 1) / 3);
            let f_clamped = f.min(n.saturating_sub(2));
            let m = (n - f_clamped - 2).max(1);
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
            for &(_, idx) in scores.iter().rev().take(f_clamped) {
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
        "TRIMMED_MEAN" | "BULYAN" => {
            let trim = if n > 2 { 1 } else { 0 };
            for k in 0..dim {
                let mut col: Vec<f64> = workers.iter().map(|w| f64::from(w.weights[k])).collect();
                col.sort_by(|a, b| a.total_cmp(b));
                let slice = &col[trim..(n - trim)];
                let sum: f64 = slice.iter().sum();
                agg[k] = (sum / slice.len() as f64) as f32;
            }
        }
        "FEDAVG" | "FEDPROX" | "FEDADAM" | "SCAFFOLD" => {
            let total_samples: f64 = workers.iter().map(|w| w.samples as f64).sum();
            for k in 0..dim {
                let weighted: f64 = workers
                    .iter()
                    .map(|w| f64::from(w.weights[k]) * (w.samples as f64 / total_samples))
                    .sum();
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
        need(
            prev.len() == dim,
            "ERR_FL_DIM",
            "prev_global_weights dimension mismatch",
        )?;
        prev.iter().zip(agg.iter()).map(|(p, a)| p + a).collect()
    } else {
        agg.clone()
    };

    let model_bytes = encode_f32_le(&final_model)?;
    let model_hash_after = sha256_hex(
        format!(
            "AILEE_FL_MODEL_V1|{}|{}|{}",
            global_model_before,
            current_round,
            sha256_hex(&model_bytes)
        )
        .as_bytes(),
    );

    if let Some(claimed_hash) = doc.get("claimed_model_hash_after").and_then(|v| v.as_str()) {
        need(
            claimed_hash.trim_start_matches("0x").eq_ignore_ascii_case(&model_hash_after),
            "ERR_FL_REPLAY_MISMATCH",
            format!("claimed_model_hash_after mismatch: expected {model_hash_after}, got {claimed_hash}"),
        )?;
    }

    Ok(json!({
        "verified": true,
        "zk_proof_verified": false,
        "mock_proof_commitments_checked": mock_commitments_checked,
        "worker_signatures_checked": signatures_checked,
        "worker_identity_authorized": false,
        "byzantine_guarantee_independently_verified": false,
        "task_id": task_id,
        "round": current_round,
        "strategy": strategy,
        "worker_count": n,
        "excluded_byzantine_workers": excluded_workers,
        "model_hash_after": model_hash_after,
    }))
}
