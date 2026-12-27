//! Closed v1 trace language for the v48 first-import recovery path.
//! Reconstruct every mutable field from the previous expected state. Only
//! reasons, timestamps and reported delivery status are observations.
use super::*;
use crate::cbor::{decode_cbor, encode_cbor, CborValue as C};
use crate::crypto::decode_hex_exact;
const ERR: &str = "ERR_CUSTODY_TRANSITION";
const PROFILE: &str = "ailee-custody-transitions/1";
fn check(ok: bool, msg: &str) -> Result<()> {
    need(ok, ERR, msg)
}
fn bad() -> VerifyError {
    VerifyError::new(ERR, "invalid trace encoding or field")
}
fn text(x: &Value) -> Result<&str> {
    x.as_str().ok_or_else(bad)
}
fn number(x: &Value, min: u64, max: u64) -> Result<u64> {
    x.as_u64()
        .filter(|v| (min..=max).contains(v))
        .ok_or_else(bad)
}
fn fields(x: &Value, names: &str) -> Result<()> {
    let map = x.as_object().ok_or_else(bad)?;
    check(
        map.len() == names.split_whitespace().count()
            && names.split_whitespace().all(|k| map.contains_key(k)),
        "closed schema",
    )
}
fn hashes(x: &Value, names: &str) -> Result<()> {
    for k in names.split_whitespace() {
        digest(text(&x[k])?, false, k)?;
    }
    Ok(())
}
fn dom(label: &str, x: &Value) -> Result<String> {
    Ok(sha256_hex(&preimage(
        format!("ailee-continuity-1/{label}\0").as_bytes(),
        x,
    )?))
}
fn pretty(x: &Value) -> Result<String> {
    Ok(serde_json::to_string_pretty(x).map_err(|_| bad())? + "\n")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trace {
    version: String,
    enrollment: Value,
    receipts: Vec<Receipt>,
    snapshots: Vec<String>,
}

fn context<'a>(e: &'a Value, r: &Record) -> Result<&'a Value> {
    fields(e,"version custodian_id custodian_pub_hex run_id inventory approval_sha256 trust_files_hex limits verifier_sha256")?;
    check(
        canonical(e)?.len() <= 32768
            && dom("enrollment", e)? == r.enrollment_digest
            && e["version"] == "ailee-continuity-custodian/1"
            && e["custodian_id"] == r.custodian_id
            && e["custodian_pub_hex"] == r.custodian_pub_hex
            && e["run_id"] == r.run_id,
        "enrollment pin or scope",
    )?;
    hashes(e, "verifier_sha256 approval_sha256")?;
    check(
        e["limits"]
            == json!({"max_rounds":128,"round_deadline_s":150,"slot_quota_bytes":16777216,"max_attempts_per_round":8}),
        "unsupported limits",
    )?;
    let inv = &e["inventory"];
    fields(
        inv,
        "generation config_sha256 routes seal store_meta topology",
    )?;
    hashes(inv, "seal store_meta config_sha256")?;
    check(
        e["approval_sha256"] == sha256_hex(pretty(inv)?.as_bytes())
            && inv["generation"] == r.config_generation
            && inv["config_sha256"] == r.config_sha256
            && inv["seal"] != r.custodian_pub_hex,
        "configuration",
    )?;
    let top = &inv["topology"];
    fields(
        top,
        "max_retries peers poll_interval_s recipient_id version",
    )?;
    check(
        top["version"] == "ailee-network-topology/1"
            && top["recipient_id"] == "w"
            && top["peers"].as_array().is_some_and(|x| x.len() == 2),
        "topology",
    )?;
    number(&top["max_retries"], 0, 3)?;
    number(&top["poll_interval_s"], 30, 3600)?;
    fields(&inv["routes"], "a b")?;
    fields(&e["trust_files_hex"], "a b")?;
    check(pretty(top)?.len() <= 8192, "topology size")?;
    let mut hosts = HashSet::new();
    let mut tls = HashSet::new();
    let mut keys = HashSet::from([r.custodian_pub_hex.clone(), text(&inv["seal"])?.to_owned()]);
    for (i, id) in ["a", "b"].iter().copied().enumerate() {
        let peer = &top["peers"][i];
        fields(peer,"client_ca_sha256 client_spki_sha256 enabled endpoint epoch generation history_id history_profile peer_id policy_digest require_witness server_ca_sha256 server_spki_sha256 trust_sha256 witness_key")?;
        hashes(peer,"client_ca_sha256 client_spki_sha256 policy_digest server_ca_sha256 server_spki_sha256 trust_sha256 witness_key")?;
        number(&peer["generation"], 1, MAX_GENERATION - 1)?;
        let hid = text(&peer["history_id"])?;
        let witness = text(&peer["witness_key"])?;
        check(
            peer["peer_id"] == id
                && peer["epoch"] == 1
                && peer["enabled"] == true
                && peer["require_witness"] == true
                && lower_hex(hid, 32, false)
                && keys.insert(witness.to_owned()),
            "peer",
        )?;
        let endpoint = text(&peer["endpoint"])?
            .strip_prefix("https://")
            .ok_or_else(bad)?;
        for pin in [
            "server_ca_sha256",
            "client_ca_sha256",
            "server_spki_sha256",
            "client_spki_sha256",
        ] {
            check(tls.insert(text(&peer[pin])?), "shared TLS pin")?;
        }
        let addr = endpoint
            .parse::<std::net::SocketAddrV4>()
            .map_err(|_| bad())?;
        check(
            hosts.insert(*addr.ip())
                && addr.ip().is_private()
                && addr.port() > 0
                && addr.to_string() == endpoint,
            "unsupported endpoint",
        )?;
        let route = &inv["routes"][id];
        let names = if route.get("bearer_token_file").is_some() {
            "ca_cert client_cert client_key bearer_token_file"
        } else {
            "ca_cert client_cert client_key"
        };
        fields(route, names)?;
        hashes(route, names)?;
        check(route["ca_cert"] == peer["server_ca_sha256"], "route CA")?;
        let raw = decode_hex_exact(text(&e["trust_files_hex"][id])?, None)?;
        check(
            raw.len() <= 1024
                && hex::encode(&raw) == e["trust_files_hex"][id]
                && sha256_hex(&raw) == peer["trust_sha256"],
            "trust bytes",
        )?;
        let doc = decode_cbor(&raw, false)?;
        for role in ["root", "issuer", "executor"] {
            let key = doc
                .map_get_str(role)
                .and_then(C::as_bytes)
                .ok_or_else(bad)?;
            check(
                key != [0; 32] && keys.insert(hex::encode(key)),
                "shared or empty role key",
            )?;
        }
        let catalog = crate::history::custody_trust(
            &raw,
            text(&peer["trust_sha256"])?,
            hid,
            text(&peer["policy_digest"])?,
            witness,
            &r.custodian_pub_hex,
        )?;
        check(
            peer["history_profile"]
                == if catalog {
                    "ailee-runtime-execution/operator-v1"
                } else {
                    "ailee-execution-history/operator-v1"
                },
            "history profile",
        )?;
    }
    let peers = &top["peers"];
    check(
        peers[0]["history_id"] != peers[1]["history_id"],
        "history overlap",
    )?;
    let peer = &peers[match r.peer_id.as_str() {
        "a" => 0,
        "b" => 1,
        _ => return Err(bad()),
    }];
    check(
        peer["history_id"] == r.history_id
            && peer["policy_digest"] == r.policy_digest
            && peer["trust_sha256"] == r.trust_sha256
            && peer["generation"] == r.peer_generation
            && r.peer_generation <= MAX_GENERATION - 3,
        "scope or generation",
    )?;
    Ok(peer)
}

// Deterministic CBOR policy and witness, distinct from custody JSON domains.
fn heads(r: &Record, peer: &Value, signed: &Value) -> Result<(Value, Value)> {
    let witness = text(&peer["witness_key"])?;
    let policy = C::Bytes(decode_hex_exact(&r.policy_digest, Some(32))?);
    let C::Map(mut entries) = C::from_json(
        &json!({"trust_sha256":r.trust_sha256,"history_id":r.history_id,"witness_key_hex":witness,"trusted_mainnet_tip":null,"minimum_confirmations":null,"require_witness":true,"require_bitcoin":false}),
    )?
    else {
        return Err(bad());
    };
    entries.push((C::Text("policy_digest".into()), policy.clone()));
    let local = sha256_hex(
        &[
            b"ailee-interchange-1/local-policy\0".as_slice(),
            &encode_cbor(&C::Map(entries))?,
        ]
        .concat(),
    );
    let w = &r.new_witness_head;
    let raw = decode_hex_exact(text(signed)?, None)?;
    check(
        raw.len() <= 1024
            && hex::encode(&raw) == *signed
            && sha256_hex(&raw) == w.envelope_sha256
            && w.count > 0,
        "witness binding",
    )?;
    let env = decode_cbor(&raw, false)?;
    check(
        encode_cbor(&env)? == raw && env.as_map().is_some_and(|m| m.len() == 2),
        "witness encoding",
    )?;
    let cp = env.map_get_str("checkpoint").ok_or_else(bad)?;
    let sig = env
        .map_get_str("signature")
        .and_then(C::as_bytes)
        .ok_or_else(bad)?;
    let C::Map(mut expected) = C::from_json(
        &json!({"version":"ailee-history-checkpoint/1","history_id":r.history_id,"count":w.count}),
    )?
    else {
        return Err(bad());
    };
    expected.push((C::Text("policy_digest".into()), policy));
    expected.push((
        C::Text("head".into()),
        C::Bytes(decode_hex_exact(&w.head, Some(32))?),
    ));
    let bytes = encode_cbor(cp)?;
    check(
        bytes == encode_cbor(&C::Map(expected))?
            && w.checkpoint_digest
                == sha256_hex(&[b"ailee-history-1/checkpoint\0".as_slice(), &bytes].concat()),
        "checkpoint",
    )?;
    verify_ed25519(
        &decode_hex_exact(witness, Some(32))?,
        &[b"ailee-history-1/witness\0".as_slice(), &bytes].concat(),
        sig,
    )?;
    let empty = json!({"version":0,"count":0,"head":ZERO,"checkpoint":"","checkpoint_digest":null,"package":null,"decision":null,"policy":local});
    let target = json!({"version":1,"count":w.count,"head":w.head,"checkpoint":hex::encode(bytes),"checkpoint_digest":w.checkpoint_digest,"policy":local,"package":null,"decision":null});
    Ok((empty, target))
}

fn accepted(row: &Value) -> Value {
    json!({"version":row["version"],"count":row["count"],"head":row["head"],"checkpoint_digest":row["checkpoint_digest"],"package_sha256":row["package"],"decision_sha256":row["decision"],"policy":row["policy"]})
}
fn finish(s: &mut Value, input: &Value, status: &str) -> Result<()> {
    let row = &s["accepted"];
    let audit = json!({"attempts":s["attempts"],"decision":row["decision"],"error":null,"generation":s["generation"],"retries":[],"round":s["round"],"selected":s["selected"],"signed_digest":s["signed_digest"],"status":status,"version":row["version"]});
    s["audit"].as_array_mut().ok_or_else(bad)?.push(audit);
    s["eligible_ns"] = json!(number(&input["eligible_ns"], 1, i64::MAX as u64)?);
    s["phase"] = json!("idle");
    Ok(())
}
const LABELS: [&str; 11] = [
    "enroll",
    "state_sync",
    "disable",
    "reenable",
    "state_sync",
    "reserve_attempt",
    "reserve_attempt",
    "intent",
    "state_sync",
    "state_sync",
    "commit_complete",
];

fn replay(t: &Trace, target_pin: &str) -> Result<()> {
    let g = &t.receipts[0].record;
    let peer = context(&t.enrollment, g)?;
    let budget = number(&t.enrollment["inventory"]["topology"]["max_retries"], 0, 3)? + 1;
    let states = t
        .snapshots
        .iter()
        .map(|raw| {
            check(raw.is_ascii() && raw.len() <= 16384, "snapshot bound")?;
            serde_json::from_str::<Value>(raw).map_err(|_| bad())
        })
        .collect::<Result<Vec<_>>>()?;
    let signed = &states[0]["signed"];
    let (empty, mut target) = heads(g, peer, signed)?;
    let proposed = &states[6]["intent"]["target"];
    hashes(proposed, "package decision")?;
    for k in ["package", "decision"] {
        target[k] = proposed[k].clone();
    }
    check(
        sha256_hex(&canonical(&target)?) == target_pin,
        "independent import target",
    )?;
    let w = &g.new_witness_head;
    let mut s = json!({"version":"ailee-local-pull-state/1","peer":g.peer_id,"run_id":g.run_id,"approval":t.enrollment["approval_sha256"],"config_generation":g.config_generation,"config_sha256":g.config_sha256,"generation":g.peer_generation,"enabled":true,"revision":0,"round":0,"selected":null,"cursor":"","phase":"idle","intent":null,"attempts":0,"remaining":{},"exhausted":0,"hold":null,"accepted":empty,"signed":signed,"signed_count":w.count,"signed_digest":w.checkpoint_digest,"retained":[],"audit":[],"controls":[],"eligible_ns":0,"deadline_ns":0});
    let mut prior = ZERO.to_string();
    for (i, receipt) in t.receipts.iter().enumerate() {
        let r = &receipt.record;
        check(
            r.transition == LABELS[i]
                && r.prior_state_sha256 == prior
                && r.prior_witness_head == *w
                && r.new_witness_head == *w
                && json!(r.prior_accepted_head) == accepted(&s["accepted"]),
            "unsupported step or prior head",
        )?;
        let mut reason = None;
        let mut next = ZERO.to_string();
        if i > 0 {
            let input = &states[i - 1];
            s["revision"] = json!(i);
            match i {
                1 => (),
                2 | 3 => {
                    let why = text(&input["controls"][i - 2]["reason"])?;
                    check(
                        (1..=160).contains(&why.len())
                            && why.bytes().all(|b| (32..127).contains(&b)),
                        "control reason",
                    )?;
                    reason = Some(sha256_hex(
                        format!("ailee-continuity-1/reason\0{why}").as_bytes(),
                    ));
                    let generation = g.peer_generation + i as u64 - 1;
                    s["generation"] = json!(generation);
                    s["enabled"] = json!(i == 3);
                    s["controls"].as_array_mut().ok_or_else(bad)?.push(json!({"action":if i==2{"disable"}else{"resume"},"generation":generation,"round":0,"reason":why}));
                }
                4 | 9 => {
                    let recover = i == 9;
                    let n = if recover { 0 } else { budget };
                    s["round"] = json!(if recover { 2 } else { 1 });
                    s["phase"] = json!(if recover { "recover" } else { "poll" });
                    s["errors"] = json!([]);
                    s["deadline_ns"] = json!(number(
                        &input["deadline_ns"],
                        150_000_000_000,
                        i64::MAX as u64
                    )?);
                    s["remaining"] = json!({"index":n,"package":n});
                }
                5 | 6 => {
                    s["attempts"] = json!(i - 4);
                    s["remaining"][if i == 5 { "index" } else { "package" }] = json!(budget - 1);
                    if i == 6 {
                        s["selected"] = target["package"].clone();
                    }
                }
                7 => {
                    s["retained"] = json!([target["package"]]);
                    s["phase"] = json!("commit");
                    s["intent"] = json!({"digest":target["package"],"target":target});
                }
                8 => finish(&mut s, input, "interrupted")?,
                10 => {
                    let status = text(&input["audit"][1]["status"])?;
                    check(
                        matches!(status, "new" | "duplicate"),
                        "unsupported delivery report",
                    )?;
                    s["accepted"] = target.clone();
                    s["cursor"] = target["package"].clone();
                    s["intent"] = Value::Null;
                    finish(&mut s, input, status)?;
                }
                _ => return Err(bad()),
            }
            let expected = pretty(&s)?;
            check(
                t.snapshots[i - 1] == expected,
                &format!("unexpected state at revision {i}"),
            )?;
            next = sha256_hex(expected.as_bytes());
        }
        let pending = if s["intent"].is_null() {
            None
        } else {
            Some(dom("intent", &s["intent"])?)
        };
        let bound = matches!(i, 7 | 10);
        check(
            r.new_state_sha256 == next
                && r.pending_intent_digest == pending
                && r.reason_sha256 == reason
                && r.package_sha256.as_deref()
                    == if bound {
                        target["package"].as_str()
                    } else {
                        None
                    }
                && r.decision_sha256.as_deref()
                    == if bound {
                        target["decision"].as_str()
                    } else {
                        None
                    }
                && json!(r.new_accepted_head) == accepted(&s["accepted"])
                && s["round"] == r.round
                && s["attempts"] == r.attempts_consumed
                && s["generation"] == r.peer_generation,
            "receipt does not describe state",
        )?;
        let request = if i == 0 {
            json!({"enrollment_digest":g.enrollment_digest,"peer_id":g.peer_id,"w_head":w})
        } else {
            json!({"transition":r.transition,"expected_seq":i,"expected_record_digest":r.predecessor_digest,"old_state_sha256":prior,"new_state_sha256":next,"package_sha256":r.package_sha256,"decision_sha256":r.decision_sha256,"reason_sha256":reason})
        };
        check(
            r.request_digest == dom("request", &request)?
                && r.request_id
                    == dom(
                        "request",
                        &json!({"run_id":g.run_id,"peer_id":g.peer_id,"transition":r.transition,"revision":i,"state_sha256":next}),
                    )?,
            "request binding",
        )?;
        prior = next;
    }
    Ok(())
}

/// Verify the entire v1 language or return an error. No live state is consulted.
pub fn verify_custody_transitions(path: &Path, pins: &CustodyPins, target: &str) -> Result<Value> {
    verify_custody_transitions_with_rows(path, pins, target).map(|(report, _)| report)
}

/// Project the exact authenticated and replayed receipt objects, without a
/// second read of the input path. The existing report is unchanged.
pub fn verify_custody_transitions_with_rows(
    path: &Path, pins: &CustodyPins, target: &str,
) -> Result<(Value, Vec<Value>)> {
    validate_pins(pins)?;
    check(
        pins.retained_seq == 1
            && pins.expected_head_seq == Some(11)
            && pins.expected_head_digest.is_some(),
        "both endpoints required",
    )?;
    digest(target, false, "target")?;
    let raw = crate::files::read_bounded(path, 262144, false).map_err(|_| bad())?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| bad())?;
    check(
        raw.is_ascii() && canonical(&v)? == raw,
        "noncanonical evidence",
    )?;
    let trace: Trace = serde_json::from_value(v).map_err(|_| bad())?;
    check(
        trace.version == PROFILE && trace.receipts.len() == 11 && trace.snapshots.len() == 10,
        "unsupported or partial profile",
    )?;
    let mut out = authenticate(&trace.receipts, pins)?;
    replay(&trace, target)?;
    out["transition_semantics_verified"] = json!(true);
    out["transition_profile"] = json!(PROFILE);
    out["transition_scope"] =
        json!("enroll-to-first-import-one-disable-reenable-interrupted-intent-recovery");
    out["target_sha256"] = json!(target);
    out["state_snapshots_verified"] = json!(10);
    out["accepted_version_advances"] = json!(1);
    out["control_transitions_verified"] = json!(2);
    out["attempt_reservations_verified"] = json!(2);
    out["recovery_rounds_verified"] = json!(1);
    for field in [
        "rpc_permit_consumption_verified",
        "physical_execution_verified",
        "clock_timing_verified",
        "import_execution_verified",
        "package_replay_verified",
        "listener_epoch_verified",
        "decision_correctness_verified",
        "authorization_verified",
        "operational_configuration_verified",
        "runtime_callback_trace_verified",
    ] {
        out[field] = json!(false);
    }
    let rows = trace.receipts.iter().enumerate().map(|(i, receipt)| {
        let r = &receipt.record;
        json!({
            "seq": r.seq, "transition": r.transition, "peer_generation": r.peer_generation,
            "generation_changed": (i > 0).then(|| trace.receipts[i - 1].record.peer_generation != r.peer_generation),
            "round": r.round, "attempts_consumed": r.attempts_consumed,
            "accepted_version": r.new_accepted_head.version,
            "record_digest": receipt.record_digest,
            "predecessor_digest": r.predecessor_digest,
            "prior_state_sha256": r.prior_state_sha256, "new_state_sha256": r.new_state_sha256,
            "transition_semantics_verified": true, "operational_authority": false
        })
    }).collect();
    Ok((out, rows))
}
