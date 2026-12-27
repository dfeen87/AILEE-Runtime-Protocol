use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    process::{Command, Output},
};
fn cli() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    c.env_clear().env("PATH", "");
    c
}
fn benchmark(s: &str, body: &str, rounds: &str, reps: &str) -> Output {
    cli()
        .args([
            "benchmark-web-efficiency",
            "--scenario",
            s,
            "--body-bytes",
            body,
            "--rounds",
            rounds,
            "--repetitions",
            reps,
        ])
        .output()
        .unwrap()
}
fn accept(o: Output) -> Value {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}
fn reject(o: Output) -> String {
    assert!(
        !o.status.success(),
        "unexpected success: {}",
        String::from_utf8_lossy(&o.stdout)
    );
    assert!(o.stdout.is_empty());
    let e = String::from_utf8(o.stderr).unwrap();
    assert!(e.contains("ERR_WEB_EFFICIENCY"), "{e}");
    e
}
fn total<'a>(r: &'a Value, strategy: &str) -> &'a Value {
    r["totals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["strategy"] == strategy)
        .unwrap()
}
fn sample<'a>(r: &'a Value, round: u64, strategy: &str) -> &'a Value {
    r["samples"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["round"] == round && s["strategy"] == strategy)
        .unwrap()
}
fn assess(b: &Path, m: &Path) -> Output {
    cli()
        .arg("assess-web-energy")
        .arg("--benchmark")
        .arg(b)
        .arg("--meter")
        .arg(m)
        .output()
        .unwrap()
}
fn hash(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}
fn save(p: &Path, v: &Value) -> String {
    let b = serde_json::to_vec_pretty(v).unwrap();
    std::fs::write(p, &b).unwrap();
    hash(&b)
}
fn window(s: &Value, power: u64) -> Value {
    let ns = s["wall_ns"].as_u64().unwrap();
    assert!(ns >= 10);
    json!({"strategy":s["strategy"],"window_start_unix_ns":s["window_start_unix_ns"],"window_end_unix_ns":s["window_end_unix_ns"],
      "readings":[{"offset_ns":0,"power_microwatts":power},{"offset_ns":ns/2,"power_microwatts":power},{"offset_ns":ns,"power_microwatts":power}]})
}
fn meter(r: &Value, hash: &str) -> Value {
    json!({"version":"ailee-web-energy-meter-pair/1","benchmark_sha256":hash,"round":1,
        "meter_id":"synthetic-meter","calibration_reference":"arithmetic fixture only",
        "scope":"whole_system_input","provenance":"synthetic_test","time_resolution_ns":1,"max_sample_gap_ns":1000000000,
        "baseline":window(sample(r,1,"baseline"),2_000_000),
        "comparison":window(sample(r,1,"adaptive"),3_000_000)})
}
#[test]
fn repeated_and_unique_show_policy_tradeoff_not_universal_gain() {
    let r = accept(benchmark("repeated", "64", "1", "1"));
    assert_eq!(total(&r, "baseline")["counters"]["full_analysis_runs"], 64);
    assert_eq!(total(&r, "fifo")["counters"]["full_analysis_runs"], 1);
    assert_eq!(total(&r, "adaptive")["counters"]["full_analysis_runs"], 2);
    assert_eq!(total(&r, "adaptive")["counters"]["cache_hits"], 62);
    let r = accept(benchmark("unique", "64", "1", "1"));
    for name in ["baseline", "fifo", "adaptive"] {
        assert_eq!(total(&r, name)["counters"]["full_analysis_runs"], 64);
        assert_eq!(total(&r, name)["counters"]["cache_hits"], 0);
    }
    assert_eq!(total(&r, "fifo")["counters"]["cache_evictions"], 48);
    assert_eq!(total(&r, "adaptive")["counters"]["cache_admissions"], 0);
    assert_eq!(total(&r, "adaptive")["counters"]["probation_bypasses"], 64);
    assert_eq!(total(&r, "adaptive")["counters"]["ghost_evictions"], 32);
}
#[test]
fn hot_churn_admission_preserves_repeated_content_and_all_outputs() {
    let r = accept(benchmark("mixed", "1024", "3", "2"));
    assert_eq!(r["jobs_per_trace"], 128);
    assert_eq!(r["all_outputs_identical"], true);
    let a = total(&r, "adaptive");
    let f = total(&r, "fifo");
    assert_eq!(a["counters"]["requests_completed"], 768);
    assert_eq!(a["counters"]["full_analysis_runs"], 432); // 72 per cold trace
    assert_eq!(a["counters"]["cache_admissions"], 24);
    assert_eq!(a["counters"]["cache_evictions"], 0);
    assert!(
        a["counters"]["full_analysis_runs"].as_u64().unwrap()
            < f["counters"]["full_analysis_runs"].as_u64().unwrap()
    );
    assert_eq!(r["samples"][0]["strategy"], "baseline");
    assert_eq!(r["samples"][3]["strategy"], "fifo");
    assert_eq!(r["samples"][6]["strategy"], "adaptive");
    assert_eq!(r["network_requests"], 0);
    assert!(r["energy_joules"].is_null());
    assert_eq!(r["policy_activated"], false);
    assert_eq!(r["energy_effect_measured"], false);
}
#[test]
fn changed_workload_parameters_and_content_are_distinct() {
    let a = accept(benchmark("changed", "64", "1", "1"));
    let b = accept(benchmark("repeated", "64", "1", "1"));
    assert_ne!(a["request_trace_sha256"], b["request_trace_sha256"]);
    assert_ne!(a["output_trace_sha256"], b["output_trace_sha256"]);
    assert!(
        total(&a, "adaptive")["counters"]["full_analysis_runs"]
            .as_u64()
            .unwrap()
            > 2
    );
    let c = accept(benchmark("changed", "65", "1", "1"));
    assert_ne!(a["request_trace_sha256"], c["request_trace_sha256"]);
}
#[test]
fn benchmark_bounds_fail_before_work() {
    for (s, body, rounds, reps) in [
        ("mixed", "63", "1", "1"),
        ("unique", "262145", "1", "1"),
        ("mixed", "64", "7", "1"),
        ("mixed", "64", "1", "65"),
        ("mixed", "262144", "6", "64"),
    ] {
        reject(benchmark(s, body, rounds, reps));
    }
}
#[test]
fn meter_integration_binds_windows_and_checks_normalized_arithmetic() {
    let d = tempfile::tempdir().unwrap();
    let b = d.path().join("bench.json");
    let m = d.path().join("meter.json");
    let r = accept(benchmark("mixed", "1024", "1", "2"));
    let h = save(&b, &r);
    let data = meter(&r, &h);
    save(&m, &data);
    let e = accept(assess(&b, &m));
    let a = sample(&r, 1, "baseline")["wall_ns"].as_u64().unwrap() as u128;
    let c = sample(&r, 1, "adaptive")["wall_ns"].as_u64().unwrap() as u128;
    let expected_a = ((a * 2_000_000 + 500_000_000) / 1_000_000_000) as u64;
    let expected_c = ((c * 3_000_000 + 500_000_000) / 1_000_000_000) as u64;
    assert_eq!(e["baseline_integrated_microjoules"], expected_a);
    assert_eq!(e["comparison_integrated_microjoules"], expected_c);
    assert_eq!(
        e["difference_microjoules"],
        expected_a as i64 - expected_c as i64
    );
    assert_eq!(e["assessment"], "synthetic_meter_arithmetic_only");
    assert_eq!(e["arithmetic_and_report_binding_checked"], true);
    for k in [
        "sensor_authenticity_verified",
        "sensor_calibration_verified",
        "independent_clock_alignment_verified",
        "actual_workload_execution_independently_verified",
        "energy_effect_independently_verified",
        "physical_energy_harvested",
        "policy_activated",
        "operational_authority",
    ] {
        assert_eq!(e[k], false, "{k}");
    }
    let mut data = data;
    for x in data["baseline"]["readings"].as_array_mut().unwrap() {
        x["power_microwatts"] = json!(0);
    }
    for x in data["comparison"]["readings"].as_array_mut().unwrap() {
        x["power_microwatts"] = json!(1_000_000_000u64);
    }
    save(&m, &data);
    assert!(
        accept(assess(&b, &m))["difference_microjoules"]
            .as_i64()
            .unwrap()
            < 0
    );
}
#[test]
fn meter_wrong_digest_window_gaps_and_untrusted_benchmark_rejected() {
    let d = tempfile::tempdir().unwrap();
    let b = d.path().join("bench.json");
    let m = d.path().join("meter.json");
    let r = accept(benchmark("mixed", "64", "1", "2"));
    let h = save(&b, &r);
    let original = meter(&r, &h);
    let mut cases = Vec::new();
    let mut v = original.clone();
    v["benchmark_sha256"] = json!("a".repeat(64));
    cases.push(v);
    let mut v = original.clone();
    v["baseline"]["window_start_unix_ns"] = json!(1);
    cases.push(v);
    let mut v = original.clone();
    v["comparison"]["readings"][0]["offset_ns"] = json!(1);
    cases.push(v);
    let mut v = original.clone();
    v["comparison"]["readings"][1]["offset_ns"] = json!(0);
    cases.push(v);
    let mut v = original.clone();
    v["baseline"]["readings"][1]["power_microwatts"] = json!(1_000_000_001u64);
    cases.push(v);
    let mut v = original.clone();
    v["max_sample_gap_ns"] = json!(1);
    cases.push(v);
    let mut v = original.clone();
    v["calibration_reference"] = json!("");
    cases.push(v);
    let mut v = original.clone();
    v["comparison"]["strategy"] = json!("baseline");
    cases.push(v);
    for v in cases {
        save(&m, &v);
        reject(assess(&b, &m));
    }
    let mut forged = r.clone();
    forged["samples"][0]["counters"]["full_analysis_runs"] = json!(1);
    forged["totals"][0]["counters"]["full_analysis_runs"] = json!(1);
    let hash = save(&b, &forged);
    let mut v = original.clone();
    v["benchmark_sha256"] = json!(hash);
    save(&m, &v);
    assert!(reject(assess(&b, &m)).contains("trace/order oracle"));
    let mut forged = r.clone();
    forged["energy_effect_measured"] = json!(true);
    let h = save(&b, &forged);
    let mut v = original;
    v["benchmark_sha256"] = json!(h);
    save(&m, &v);
    reject(assess(&b, &m));
}

#[test]
fn review_meter_denies_blank_identifiers_positional_readings_and_scope_overrides() {
    let d = tempfile::tempdir().unwrap();
    let b = d.path().join("bench");
    let m = d.path().join("meter");
    let report = accept(benchmark("unique", "64", "1", "1"));
    let data = meter(&report, &save(&b, &report));
    for (path, bad) in [
        ("/baseline", json!("cpu_package")),
        ("/meter_id", json!("  ")),
        ("/calibration_reference", json!("  ")),
        ("/baseline/readings/0", json!([0, 2000000])),
    ] {
        let mut v = data.clone();
        if path == "/baseline" {
            v["baseline"]["scope"] = bad;
        } else {
            *v.pointer_mut(path).unwrap() = bad;
        }
        save(&m, &v);
        reject(assess(&b, &m));
    }
}

#[test]
fn review_impossible_cpu_totals_are_not_accepted_as_null_or_matching() {
    let d = tempfile::tempdir().unwrap();
    let b = d.path().join("bench");
    let m = d.path().join("meter");
    for rounds in ["1", "2"] {
        let mut report = accept(benchmark("unique", "64", rounds, "1"));
        report["samples"][0]["process_cpu_ns"] = json!(u64::MAX);
        report["totals"][0]["process_cpu_ns"] = if rounds == "1" {
            json!(u64::MAX)
        } else {
            Value::Null
        };
        save(&m, &meter(&report, &save(&b, &report)));
        reject(assess(&b, &m));
    }
}

#[test]
fn review_short_arm_utc_collapse_is_not_clock_alignment() {
    let d = tempfile::tempdir().unwrap();
    let b = d.path().join("bench");
    let m = d.path().join("meter");
    let mut report = accept(benchmark("repeated", "64", "1", "1"));
    let s = &mut report["samples"][1];
    s["wall_ns"] = json!(900_000);
    s["window_end_unix_ns"] = json!(s["window_start_unix_ns"].as_u64().unwrap() + 1);
    s["process_cpu_ns"] = json!(800_000);
    report["totals"][1]["wall_ns"] = json!(900_000);
    report["totals"][1]["process_cpu_ns"] = json!(800_000);
    let mut pair = meter(&report, &save(&b, &report));
    pair["comparison"] = window(&report["samples"][1], 2_000_000);
    save(&m, &pair);
    reject(assess(&b, &m));
}
