//! Reconstruct the complete lab transcript. The scoped hash chain attests
//! supplied payloads only. Snapshot inventory files are outside this package.
use super::{check, document, invalid, pin, sha, Member, Result};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub(super) struct History {
    pub(super) count: u64,
    pub(super) age: u64,
    pub(super) root: String,
    pub(super) selection: String,
}

fn journal(outage: u64, tick: u64) -> Vec<Value> {
    let mut previous = sha(b"AILEE_DUAL_CLOCK_JOURNAL_GENESIS_V39B");
    let mut parent = "0".repeat(64);
    let mut rows = Vec::new();
    for j in 0u64..3 {
        let connected = j > 0;
        let height = j.saturating_sub(1);
        let (source, at, block, prev, work, confs, chain, status, fresh, detail) = if connected {
            let hash = sha(format!("AILEE_SIM_BLOCK|{height}|{parent}|{height}").as_bytes());
            (
                2,
                tick,
                hash,
                parent.clone(),
                format!("{:064x}", j * 2),
                3 - j,
                "simulated",
                "VALIDATED",
                "FRESH",
                "Reconciled authoritative Bitcoin block observation",
            )
        } else {
            (
                1,
                outage,
                String::new(),
                String::new(),
                String::new(),
                0,
                "",
                "UNAVAILABLE",
                "NODE_UNAVAILABLE",
                "Simulated Bitcoin node is unavailable",
            )
        };
        let seq = j + 1;
        let live = u8::from(connected);
        let entry=sha(format!("AILEE_OBS_V1|{previous}|{seq}|RPC_RECONCILE|{source}|{at}|{height}|{block}|{prev}|{work}|{confs}|{chain}|{live}|{status}|{fresh}|{detail}").as_bytes());
        rows.push(json!({"prev_entry_hash":previous,"journal_seq":seq,"source":"RPC_RECONCILE",
            "source_seq":source,"observed_at_fast_tick":at,"height":height,"block_hash":block,
            "prev_block_hash":prev,"chainwork":work,"confirmations":confs,"chain_name":chain,
            "connected":connected,"validation_status":status,"freshness":fresh,"detail":detail,"entry_hash":entry}));
        previous = entry;
        if connected {
            parent = block;
        }
    }
    rows
}

fn normalized(v: &Value) -> Result<String> {
    let text = v.as_str().ok_or_else(invalid)?;
    let hex = text.strip_prefix("0x").unwrap_or(text);
    check(pin(hex), "checkpoint digest")?;
    Ok(hex.to_owned())
}
fn continuity(role: &str, parts: &[&str]) -> String {
    sha(format!("ailee-runtime-continuity-1/{role}\0{}", parts.join("\0")).as_bytes())
}

pub(super) fn replay(
    p: &Member,
    raw: &[u8],
    meta: &[u8],
    payloads: &mut BTreeSet<(String, String)>,
) -> Result<History> {
    check(
        sha(raw) == p.raw_pin && sha(meta) == p.meta_pin,
        "native pins",
    )?;
    let d = document(raw, true)?;
    let snapshot = document(meta, true)?;
    let cps = d["checkpoints"].as_array().ok_or_else(invalid)?;
    check(
        (2..=p.max_count as usize + 1).contains(&cps.len()),
        "checkpoint count",
    )?;
    let count = cps.len() as u64 - 1;
    let tick = count * 50;
    let age = tick - 50;
    check(age <= p.max_age, "checkpoint age")?;
    let outage = d["journal_tail"][0]["observed_at_fast_tick"]
        .as_u64()
        .ok_or_else(invalid)?;
    check((1..tick).contains(&outage), "outage tick")?;
    let rows = journal(outage, tick);
    let tip = &rows[2];
    let scope = &p.scope;
    let mut root = continuity("genesis", &[scope, "SIMULATED"]);
    for (j, cp) in cps.iter().enumerate() {
        let active = j as u64 == count;
        let epoch = count.min(j as u64 + 1);
        let id = format!("ckpt-{}-e{j}", j + 1);
        let at = epoch * 50;
        let (kind, state, anchor) = if active {
            ("PROVISIONAL", json!(""), json!("none"))
        } else {
            let state = normalized(&cp["local_state_root"])?;
            let anchor = normalized(&cp["local_anchor_commitment"])?;
            let leaf = continuity(
                "checkpoint",
                &[
                    scope,
                    &epoch.to_string(),
                    &at.to_string(),
                    &epoch.to_string(),
                    &id,
                    &state,
                    &anchor,
                ],
            );
            root = continuity("link", &[&root, &leaf]);
            payloads.insert((state, anchor));
            (
                "LOCALLY_COMMITTED",
                cp["local_state_root"].clone(),
                cp["local_anchor_commitment"].clone(),
            )
        };
        check(
            *cp == json!({"checkpoint_id":id,"fast_tick_index":at,"local_epoch_id":epoch,
            "local_state_root":state,"local_anchor_commitment":anchor,"state":kind,
            "required_confirmations":3,"observed_block_hash":"","observed_chainwork":"",
            "observed_prev_hash":"","observed_height":0,"observed_confirmations":0,
            "on_chain_settled":false,"anchor_inclusion_verified":false,"quarantine_reason":"",
            "settlement_block_hash":"","settlement_txid":""}),
            "checkpoint state",
        )?;
    }
    let hash = tip["block_hash"].as_str().ok_or_else(invalid)?;
    let selection = continuity("selection", &[scope, &root, &count.to_string(), "1", hash]);
    let mut c = json!({"scope":scope,"root":root,"checkpoint_count":count,"last_tick":tick,
        "last_epoch":count,"selected":{"checkpoint_count":count,"external_tip_hash":hash,
        "external_tip_height":1,"root":root,"selection_id":selection}});
    let inventory = &snapshot["continuity_inventory"];
    check(
        inventory.as_object().is_some_and(|o| o.len() == 3)
            && ["heartbeat.ckpt", "checkpoints.json", "journal.json"]
                .iter()
                .all(|k| inventory[*k].as_str().is_some_and(pin)),
        "snapshot inventory",
    )?;
    check(
        snapshot
            == json!({"active_provisional_checkpoint_id":cps[count as usize]["checkpoint_id"],
        "continuity":c,"continuity_inventory":inventory,"external_connected":true,
        "format":"AILEE_DUAL_CLOCK_META_V1","mode":"SIMULATED","required_confirmations":3,
        "rpc_seq":2,"wnn_omega":126000.0}),
        "snapshot metadata",
    )?;
    let flags = json!({"version":"AILEE_RUNTIME_CONTINUITY_V1","selection_status":"selected",
        "selection_persisted":true,"pending_after_selection":0,"broadcast_authorized":false,
        "execution_authorized":false,"independent_administration_proven":false,
        "per_checkpoint_anchor_scan_enabled":false,"settlement_verified":false,"transaction_created":false});
    c.as_object_mut()
        .ok_or_else(invalid)?
        .extend(flags.as_object().ok_or_else(invalid)?.clone());
    let last = &cps[count as usize - 1];
    check(
        d == json!({"checkpoint_count":count+1,"checkpoints":cps,"completed_epochs":count,
        "continuity":c,"continuity_snapshot_pin":p.meta_pin,"external_connected":true,
        "external_tip_hash":hash,"external_height":1,"external_chainwork":tip["chainwork"],
        "fast_tick_index":tick,"journal_size":3,"journal_tail":rows,"last_journal_entry_hash":tip["entry_hash"],
        "local_epoch_id":count,"mode":"SIMULATED","local_state_root":last["local_state_root"],
        "last_local_anchor_commitment":last["local_anchor_commitment"],"quarantined":false,
        "rollback_count":0,"rollbacks":[],"rpc_reconcile_error":""}),
        "native transcript",
    )?;
    Ok(History {
        count,
        age,
        root,
        selection,
    })
}
