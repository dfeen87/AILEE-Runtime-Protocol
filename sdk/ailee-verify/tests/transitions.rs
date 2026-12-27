//! Contract: full enroll-to-first-import, one rotation, two reservations,
//! interrupted intent and one recovery. No continuation or inferred import result.
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value as V};
use sha2::{Digest, Sha256};
use std::process::{Command, Output};
fn sample() -> (V, V) {
    (
        serde_json::from_str(include_str!("fixtures/transitions-v1/evidence.json")).unwrap(),
        serde_json::from_str(include_str!("fixtures/transitions-v1/pins.json")).unwrap(),
    )
}
fn call(bytes: &[u8], pins: &V, legacy: bool) -> Output {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("input");
    std::fs::write(&f, bytes).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    cmd.env_clear()
        .env("PATH", "")
        .args(if legacy {
            ["verify-custody-chain", "--receipts"]
        } else {
            ["verify-custody-transitions", "--evidence"]
        })
        .arg(f);
    for (k, v) in pins.as_object().unwrap() {
        if !legacy || k != "target_sha256" {
            cmd.arg(format!("--{}", k.replace('_', "-"))).arg(
                v.as_str()
                    .map(String::from)
                    .unwrap_or_else(|| v.to_string()),
            );
        }
    }
    cmd.output().unwrap()
}
fn run(v: &V, p: &V, old: bool) -> Output {
    call(v.to_string().as_bytes(), p, old)
}
fn accepted(out: Output) -> V {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}
fn denied(out: Output) {
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("ERR_"),
        "{:?}",
        out
    )
}
fn hash(b: impl AsRef<[u8]>) -> V {
    json!(hex::encode(Sha256::digest(b)))
}
fn dom(label: &str, x: &V) -> String {
    format!("ailee-continuity-1/{label}\0{x}")
}
fn snapshot(e: &V, i: usize) -> V {
    serde_json::from_str(e["snapshots"][i].as_str().unwrap()).unwrap()
}
fn change(e: &mut V, i: usize, key: &str, v: V) {
    let mut s = snapshot(e, i);
    s[key] = v;
    e["snapshots"][i] = json!(serde_json::to_string_pretty(&s).unwrap() + "\n");
}
// Deterministic synthetic custodian. Replace BOTH pins after each mutation so
// failures cannot be attributed to an old terminal hash or invalid signature.
fn sign(e: &mut V, p: &mut V, fault: &str) {
    let k = SigningKey::from_bytes(&[73; 32]);
    p["custodian_key"] = json!(hex::encode(k.verifying_key().to_bytes()));
    e["enrollment"]["custodian_pub_hex"] = p["custodian_key"].clone();
    p["enrollment_digest"] = hash(dom("enrollment", &e["enrollment"]));
    let mut prev = json!("0".repeat(64));
    let mut state = prev.clone();
    for i in 0..11 {
        let mut r = e["receipts"][i]["record"].clone();
        r["custodian_pub_hex"] = p["custodian_key"].clone();
        r["enrollment_digest"] = p["enrollment_digest"].clone();
        r["predecessor_digest"] = prev.clone();
        if i == 0 {
            r["request_digest"] = hash(dom(
                "request",
                &json!({"peer_id":"a","enrollment_digest":p["enrollment_digest"],"w_head":r["new_witness_head"]}),
            ));
        } else {
            let s = snapshot(e, i - 1);
            r["prior_state_sha256"] = state.clone();
            state = hash(e["snapshots"][i - 1].as_str().unwrap());
            r["new_state_sha256"] = state.clone();
            if i == 7 && fault == "label" {
                r["transition"] = json!("witness_signed")
            }
            if i == 8 && fault == "decision" {
                r["decision_sha256"] = hash("different")
            }
            if i == 8 && fault == "package" {
                r["package_sha256"] = hash("other")
            }
            r["request_id"] = hash(dom(
                "request",
                &json!({"run_id":p["run_id"],"peer_id":"a","transition":r["transition"],"revision":s["revision"],"state_sha256":state}),
            ));
            if i == 6 && fault == "id" {
                r["request_id"] = hash("unrelated")
            }
            if i == 6 && fault == "reuse" {
                r["request_id"] = e["receipts"][3]["record"]["request_id"].clone()
            }
            r["request_digest"] = hash(dom(
                "request",
                &json!({"transition":r["transition"],"expected_seq":i,"expected_record_digest":prev,"old_state_sha256":r["prior_state_sha256"],"new_state_sha256":state,"package_sha256":r["package_sha256"],"decision_sha256":r["decision_sha256"],"reason_sha256":r["reason_sha256"]}),
            ));
            if i == 9 && fault == "digest" {
                r["request_digest"] = hash("wrong")
            }
        }
        prev = hash(dom("record", &r));
        let mut b = json!({"version":"ailee-continuity-receipt/1","record":r,"record_digest":prev});
        b["signature"] = json!(hex::encode(
            k.sign(dom("receipt", &b).as_bytes()).to_bytes()
        ));
        e["receipts"][i] = b;
        if i == 0 {
            p["retained_digest"] = prev.clone()
        }
    }
    p["expected_head_digest"] = prev;
}
#[test]
fn captured_and_synthetic() {
    let (mut e, mut p) = sample();
    for synthetic in [false, true] {
        if synthetic {
            sign(&mut e, &mut p, "")
        }
        assert_eq!(
            accepted(run(&e["receipts"], &p, true))["transition_semantics_verified"],
            false
        );
        let v = accepted(run(&e, &p, false));
        assert_eq!(v["transition_semantics_verified"], true);
        assert_eq!(
            v["transition_scope"],
            "enroll-to-first-import-one-disable-reenable-interrupted-intent-recovery"
        );
        assert_eq!(v["control_transitions_verified"], 2);
        assert_eq!(v["attempt_reservations_verified"], 2);
        assert_eq!(v["recovery_rounds_verified"], 1);
        assert_eq!(v["accepted_version_advances"], 1);
        assert_eq!(v["state_snapshots_verified"], 10);
        for field in [
            "operational_authority",
            "rpc_permit_consumption_verified",
            "live_freshness_verified",
            "physical_execution_verified",
            "independence_proven",
            "clock_timing_verified",
            "global_non_equivocation",
            "rollback_against_joint_compromise",
            "import_execution_verified",
            "package_replay_verified",
            "decision_correctness_verified",
            "listener_epoch_verified",
            "authorization_verified",
            "operational_configuration_verified",
            "runtime_callback_trace_verified",
        ] {
            assert_eq!(v[field], false)
        }
    }
}
#[test]
fn signed_state_lies() {
    for (i, key, value) in [
        (3, "generation", json!(2)),
        (1, "generation", json!(4)),
        (2, "generation", json!(1)),
        (2, "enabled", json!(false)),
        (3, "config_sha256", hash("bad")),
        (4, "attempts", json!(0)),
        (5, "attempts", json!(9)),
        (5, "remaining", json!({"index":2,"package":1})),
        (5, "revision", json!(8)),
        (5, "revision", json!(true)),
        (6, "intent", json!(null)),
        (7, "intent", snapshot(&sample().0, 0)["accepted"].clone()),
        (8, "remaining", json!({"index":1,"package":1})),
        (8, "accepted", snapshot(&sample().0, 9)["accepted"].clone()),
        (9, "accepted", snapshot(&sample().0, 0)["accepted"].clone()),
        (8, "signed", json!("00")),
        (6, "extra", json!(1)),
    ] {
        let (mut e, mut p) = sample();
        change(&mut e, i, key, value);
        sign(&mut e, &mut p, "");
        accepted(run(&e["receipts"], &p, true));
        denied(run(&e, &p, false))
    }
}
#[test]
fn signed_record_lies() {
    for f in ["id", "reuse", "digest", "label", "decision", "package"] {
        let (mut e, mut p) = sample();
        sign(&mut e, &mut p, f);
        if f != "reuse" {
            accepted(run(&e["receipts"], &p, true));
        }
        denied(run(&e, &p, false));
    }
}
#[test]
fn boundary() {
    let (e, p) = sample();
    for name in [
        "retained_digest",
        "expected_head_digest",
        "target_sha256",
        "enrollment_digest",
        "custodian_key",
    ] {
        let mut q = p.clone();
        q[name] = hash("wrong");
        denied(run(&e, &q, false))
    }
    let mut q = p.clone();
    q.as_object_mut()
        .unwrap()
        .retain(|k, _| !k.starts_with("expected"));
    denied(run(&e, &q, false));
    for raw in [
        b"{".to_vec(),
        vec![32; 2_000_000],
        format!("{e}\n").into_bytes(),
        format!("{{\"version\":0,{}", &e.to_string()[1..]).into_bytes(),
    ] {
        denied(call(&raw, &p, false))
    }
    for k in 0..6 {
        let mut a = e.clone();
        match k {
            0 => a["version"] = json!("unsupported"),
            1 => a["enrollment"]["limits"]["max_rounds"] = json!(1),
            2 => {
                a["snapshots"].as_array_mut().unwrap().pop();
            }
            3 => change(&mut a, 1, "enabled", json!(true)),
            4 => a["receipts"][2]["signature"] = json!("00".repeat(64)),
            _ => a["snapshots"][1] = json!("{}"),
        };
        denied(run(&a, &p, false))
    }
}

#[test]
fn resigned_enrollment_lies() {
    for kind in ["tls", "host", "profile", "trust", "limits"] {
        let (mut e, mut p) = sample();
        let enrollment = &mut e["enrollment"];
        let peers = &mut enrollment["inventory"]["topology"]["peers"];
        match kind {
            "tls" => peers[1]["client_spki_sha256"] = peers[0]["client_spki_sha256"].clone(),
            "host" => peers[1]["endpoint"] = peers[0]["endpoint"].clone(),
            "profile" => peers[1]["history_profile"] = json!("unknown"),
            "trust" => enrollment["trust_files_hex"]["a"] = json!("01"),
            _ => enrollment["limits"]["max_rounds"] = json!(1),
        }
        let approval = hash(serde_json::to_string_pretty(&enrollment["inventory"]).unwrap() + "\n");
        enrollment["approval_sha256"] = approval.clone();
        for i in 0..10 {
            change(&mut e, i, "approval", approval.clone())
        }
        sign(&mut e, &mut p, "");
        accepted(run(&e["receipts"], &p, true));
        denied(run(&e, &p, false));
    }
}
#[test]
fn no_truncated_or_duplicate_success() {
    for cut in [9, 10, 12] {
        let (mut e, mut p) = sample();
        let rs = e["receipts"].as_array_mut().unwrap();
        if cut == 12 {
            rs.push(rs[10].clone())
        } else {
            rs.truncate(cut)
        }
        p["expected_head_seq"] = json!(cut);
        p["expected_head_digest"] = rs.last().unwrap()["record_digest"].clone();
        denied(run(&e, &p, false));
    }
}

// Make the *whole* later trace internally consistent with an unauthorized
// generation jump, including state, receipt, control and audit generations.
// The chain-only verifier accepts monotonicity; replay must reject the jump.
#[test]
fn coherent_resigned_generation_jump() {
    let (mut e, mut p) = sample();
    for i in 1..10 {
        let mut state = snapshot(&e, i);
        state["generation"] = json!(state["generation"].as_u64().unwrap() + 1);
        for list in ["controls", "audit"] {
            for item in state[list].as_array_mut().unwrap() {
                item["generation"] = json!(item["generation"].as_u64().unwrap() + 1);
            }
        }
        e["receipts"][i + 1]["record"]["peer_generation"] = state["generation"].clone();
        e["snapshots"][i] = json!(serde_json::to_string_pretty(&state).unwrap() + "\n");
    }
    sign(&mut e, &mut p, "");
    accepted(run(&e["receipts"], &p, true));
    denied(run(&e, &p, false));
}

// Extra attempts with a coherent monotonic record history must not pass as
// exactly one index and one package reservation.
#[test]
fn coherent_resigned_attempt_jump() {
    let (mut e, mut p) = sample();
    for i in 4..10 {
        let mut state = snapshot(&e, i);
        state["attempts"] = json!(state["attempts"].as_u64().unwrap() + 1);
        for item in state["audit"].as_array_mut().unwrap() {
            item["attempts"] = json!(item["attempts"].as_u64().unwrap() + 1);
        }
        e["receipts"][i + 1]["record"]["attempts_consumed"] = state["attempts"].clone();
        e["snapshots"][i] = json!(serde_json::to_string_pretty(&state).unwrap() + "\n");
    }
    sign(&mut e, &mut p, "");
    accepted(run(&e["receipts"], &p, true));
    denied(run(&e, &p, false));
}
