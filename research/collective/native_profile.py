"""Closed SIMULATED lab profile with a single outage and complete recovery journal."""
import json
import re
from pilots.mainnet import chain_view as cv, observatory as obs


def journal(outage, tick):
    previous = cv.sha(b"AILEE_DUAL_CLOCK_JOURNAL_GENESIS_V39B")
    parent = "0"*64
    rows = []
    for j in range(3):
        connected = j > 0
        height = max(0, j-1)
        block = cv.sha(f"AILEE_SIM_BLOCK|{height}|{parent}|{height}".encode()) if connected else ""
        fields = dict(prev_entry_hash=previous, journal_seq=j+1, source="RPC_RECONCILE",
                      source_seq=2 if connected else 1, observed_at_fast_tick=tick if connected else outage,
                      height=height, block_hash=block, prev_block_hash=parent if connected else "",
                      chainwork=f"{2*j:064x}" if connected else "", confirmations=3-j if connected else 0,
                      chain_name="simulated" if connected else "", connected=connected,
                      validation_status="VALIDATED" if connected else "UNAVAILABLE",
                      freshness="FRESH" if connected else "NODE_UNAVAILABLE",
                      detail="Reconciled authoritative Bitcoin block observation" if connected
                      else "Simulated Bitcoin node is unavailable")
        payload = "|".join(str(int(v) if type(v) is bool else v) for v in fields.values())
        previous = cv.sha(("AILEE_OBS_V1|"+payload).encode())
        rows.append(dict(fields, entry_hash=previous))
        if connected:
            parent = block
    return rows


def exact(raw, expected):
    # JsonCpp uses sorted ASCII keys and indentation. No escaped strings in this profile.
    compact = re.sub(rb'"[^"]*"|[ \t\r\n]+', lambda m: m[0] if m[0][:1] == b'"' else b'', raw)
    cv.require(b'\\' not in raw and compact == cv.canonical(expected), "native profile")


def check(offer):
    d = obs.strict_runtime_json(offer.raw)
    meta = obs.strict_runtime_json(offer.meta)
    try:
        c, cps = d["continuity"], d["checkpoints"]
        n = c["checkpoint_count"]
        tick = 50*n
        outage = d["journal_tail"][0]["observed_at_fast_tick"]
        cv.require(cv.strict_int(outage, 1, tick-1), "outage")
        rows = journal(outage, tick)
        tip = rows[-1]
        checkpoints = []
        for j, cp in enumerate(cps):
            active = j == n
            epoch = min(j+1, n)
            checkpoints.append(dict(checkpoint_id=f"ckpt-{j+1}-e{j}", fast_tick_index=50*epoch,
                local_epoch_id=epoch, local_state_root="" if active else cp["local_state_root"],
                local_anchor_commitment="none" if active else cp["local_anchor_commitment"],
                state="PROVISIONAL" if active else "LOCALLY_COMMITTED", required_confirmations=3,
                observed_block_hash="", observed_chainwork="", observed_prev_hash="", observed_height=0,
                observed_confirmations=0, on_chain_settled=False, anchor_inclusion_verified=False,
                quarantine_reason="", settlement_block_hash="", settlement_txid=""))
        base = dict(scope=c["scope"], root=c["root"], checkpoint_count=n, last_tick=tick,
                    last_epoch=n, selected=c["selected"])
        exact(offer.meta, dict(active_provisional_checkpoint_id=checkpoints[-1]["checkpoint_id"],
              continuity=base, continuity_inventory=meta["continuity_inventory"], external_connected=True,
              format="AILEE_DUAL_CLOCK_META_V1", mode="SIMULATED", required_confirmations=3,
              rpc_seq=2, wnn_omega=126000.0))
        continuity = dict(base, version="AILEE_RUNTIME_CONTINUITY_V1", selection_status="selected",
            selection_persisted=True, pending_after_selection=0, broadcast_authorized=False,
            execution_authorized=False, independent_administration_proven=False,
            per_checkpoint_anchor_scan_enabled=False, settlement_verified=False, transaction_created=False)
        exact(offer.raw, dict(checkpoint_count=n+1, checkpoints=checkpoints, completed_epochs=n,
            continuity=continuity, continuity_snapshot_pin=cv.sha(offer.meta),
            external_connected=True, external_tip_hash=tip["block_hash"], external_height=1,
            external_chainwork=tip["chainwork"], fast_tick_index=tick, journal_size=3, journal_tail=rows,
            last_journal_entry_hash=tip["entry_hash"], local_epoch_id=n, mode="SIMULATED",
            local_state_root=cps[-2]["local_state_root"],
            last_local_anchor_commitment=cps[-2]["local_anchor_commitment"], quarantined=False,
            rollback_count=0, rollbacks=[], rpc_reconcile_error=""))
    except (KeyError, IndexError, TypeError, ValueError):
        raise cv.ViewRefused("native profile") from None
