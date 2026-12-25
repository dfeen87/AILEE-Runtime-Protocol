# Phase 42D Multi-Host Failure Laboratory Runbook

> **Central V42 Invariants:**
> 1. **A lost connection may delay knowledge of an outcome, but it must never create new authority or permit the same grant to execute again.**
> 2. **Peer timestamps are never a trusted global ordering mechanism; every execution, dispatch, and witness cutoff is governed strictly by the evaluator's own local monotonic clock.**
> 3. **No automatic failover may ever create competing execution authority.**

---

## 1. Topology Modes (Explicitly Labeled, Never Conflated)

Every run stamps `topology_manifest.topology_mode` directly inside `qualification.json` and is checked independently by `verify_phase42d_archive.py`:

| Mode | Network Isolation | Fault Injection Primitive | When Used |
|---|---|---|---|
| `two_actual_hosts` | Two separate physical/VM hosts (`HOST_A_IP != HOST_B_IP`, neither loopback) | Linux `nftables`/`tc` or macOS `pf`/`dnctl` | Manual physical/VM lab |
| `ci_isolated_netns` | Two isolated Linux network namespaces (`ailee_host_a` `10.201.0.10/32` <-> `ailee_host_b` `10.202.0.20/32`) routed over a real `veth` pair | Kernel `nftables` silent `DROP` + kernel `tc netem` delay (or in-netns external L4 fallback if kernel omits `sch_netem`) | Automated CI gate (`.github/workflows/phase42d.yml`) |
| `local_unprivileged_wire_proxy` | Single-host unprivileged dev fallback binding `host-a` onto a detected non-loopback NIC (`en0`) routed through an external L4 proxy outside node processes | `WireFaultProxyController` silent packet drop & per-route RTT shaping | Unprivileged local macOS / Linux development |

`verify_phase42d_archive.py` **rejects** any archive claiming `two_actual_hosts` or `ci_isolated_netns` with loopback (`127.0.0.1`) or equal (`host_a_ip == host_b_ip`) endpoints, or identical host/namespace fingerprints.

---

## 2. Two-Host Authorized Role Placement

All cryptographic keypairs across all roles are pairwise disjoint (15 distinct Ed25519 keys, 14 distinct ML-DSA-65 keys):

- **`host-a` (Coordination & Observation Host):**
  - `node_issuer_42d.py`: coordinator, SQLite WAL durable dispatch journal, bare COSE continuity chain, independent `(head_digest, expected_count)` retainer, C2SP checkpoint monitor, and `CLOCK_MONOTONIC` round deadline evaluator.
  - `ts_service_42d.mjs`: isolated SCRAPI/RFC 9942 Transparency Service (`log_key`, `ts_role`).
  - `witness_42d.mjs` (`w0`, `w1`, `w2`): Trust Roots A, B, C.
- **`host-b` (Execution & Remote Witnessing Host):**
  - `node_exec_42d.py`: mTLS 1.3 (`0-RTT` / tickets disabled) admission server + SQLite WAL `UNIQUE(slot_key)` + `min_accepted_epoch` fencing + decoupled `phase41d` supervised `ailee_phase41d_worker` (`Ambient-AI-VCP-System` `3a194bb34ab5f3aa2e2a36e6d30b1ff919594047`).
  - `witness_42d.mjs` (`w3`, `w4`, `w5`, `w6`): Trust Roots D, E, F, G.

---

## 3. Two-Host Native Firewall & Shaping Runbooks

Always inject **silent blackholes (`drop`)**, never TCP `reset` (`RST`), so timeouts exercise the evaluator's local monotonic deadline rather than instant socket failure.

### Linux (`nftables` + `tc netem`)
```bash
# 1. Initialize filter chain on host-a / host-b
sudo nft add table inet ailee_filter
sudo nft add chain inet ailee_filter output '{ type filter hook output priority 0 ; policy accept ; }'

# 2. Asymmetric blackhole: drop host-b -> host-a executor responses (run on host-b)
sudo nft add rule inet ailee_filter output ip daddr "$HOST_A_IP" tcp sport "$EXEC_PORT" drop

# 3. Asymmetric forward drop: drop host-a -> host-b executor traffic (run on host-a)
sudo nft add rule inet ailee_filter output ip daddr "$HOST_B_IP" tcp dport "$EXEC_PORT" drop

# 4. Target witness latency on host-b witnesses (1150ms egress -> ~2300ms SYN-ACK + response RTT > 1500ms budget)
sudo tc qdisc replace dev "$NIC_B" root handle 1: prio
sudo tc qdisc add dev "$NIC_B" parent 1:3 handle 30: netem delay 1150ms
for wport in $W3_PORT $W4_PORT $W5_PORT $W6_PORT; do
  sudo tc filter add dev "$NIC_B" protocol ip parent 1:0 prio 3 u32 \
    match ip protocol 6 0xff match ip sport "$wport" 0xffff flowid 1:3
done

# 5. Heal
sudo nft flush table inet ailee_filter
sudo tc qdisc del dev "$NIC_B" root || true
```

### macOS (`pf` + `dnctl`)
```bash
# 1. Asymmetric silent blackhole (drop host-b -> host-a on executor port)
printf "block drop out quick on en0 proto tcp from any port %s to %s\n" "$EXEC_PORT" "$HOST_A_IP" \
  | sudo pfctl -a ailee42d -f - && sudo pfctl -E

# 2. Witness latency via dummynet pipe (+2000ms RTT)
sudo dnctl pipe 42 config delay 1000ms
printf "dummynet out quick on en0 proto tcp from any port { %s, %s, %s, %s } to %s pipe 42\n" \
  "$W3_PORT" "$W4_PORT" "$W5_PORT" "$W6_PORT" "$HOST_A_IP" \
  | sudo pfctl -a ailee42d -f -

# 3. Heal
sudo pfctl -a ailee42d -F all
sudo dnctl pipe 42 delete || true
```

---

## 4. Allowlist Configuration & Anti-Failover Fencing Contract

`allowlist_42d.json` (`schema: ailee-42d-allowlist-v1`) pins:
- `epoch_keys['1']`, `epoch_keys['2']`: `node_id`, `tls_cert_sha256`, `tls_spki_sha256`, `ed25519_pub_hex`, `mldsa65_pub_hex`, `endpoint_ip`.
- `executor`: `node_id`, `tls_cert_sha256`, `tls_spki_sha256`, `ed25519_pub_hex`, `mldsa65_pub_hex`, `endpoint_ip`.
- `recovery_authority`: dual public keys authorizing governed `epoch -> epoch + 1` rotation.
- `fenced_standby`: explicit standby peer (`urn:ailee:42d:standby:issuer`) permitted to authenticate at TLS so its fail-closed rejection (`AUTHORITY_FENCED`) is cryptographically testable over mTLS 1.3.

Invariants enforced on `node-executor`:
1. Any `DispatchGrant` or `StatusQuery` from `fenced_standby` is rejected fail-closed with signed `WireReject(AUTHORITY_FENCED)` and logged to `anomalies`; zero worker spawns occur.
2. Any `GovernedEpochAdvance` must carry joint valid signatures from `recovery_authority` (`ailee-42d-recovery-auth-v1`) and replacement issuer (`ailee-42d-replacement-pop-v1`, distinct raw keys) binding `(old_epoch, new_epoch, quarantine_head_digest, expected_count, new_tls_spki_sha256)`.
3. Once `min_accepted_epoch = 2` commits durably to SQLite WAL, every epoch-1 dispatch fails closed with signed `WireReject(STALE_EPOCH)`, while prior epoch-1 `slot_key` and `TERMINAL_HOLD` records stay immutable.

---

## 5. Monotonic Deadlines, Clock-Skew Testing & Fault Log Format

Every timeout uses `CLOCK_MONOTONIC` (`time.monotonic_ns()`):
- `node-issuer`: `dispatch_ack_deadline` and `witness_round_deadline`.
- `node-executor`: `worker_exec_deadline` armed atomically on writing `0x01` `GO` byte.

Peer wall-clock fields (`advisory_utc_ns`, `X-AILEE-Advisory-UTC-NS`, C2SP cosignature timestamps) are injected with `+600s` (on `host-a` / issuer) and `-600s` (on `host-b` executor & witnesses) in Scenario 12:
- Authority sequence follows `(epoch, sequence_no, prev_event)` strictly even across a `-1200s` backward advisory wall-clock jump.
- Late `-600s`-backdated witness votes arriving after `round_deadline` (`1500ms`) still freeze admission at `HOLD_INSUFFICIENT_DISTINCT_VOTES`.
- Skewed `+600s` / `-600s` metadata still triggers `STALE_EPOCH` for `epoch < min_accepted_epoch`.

Every injected network fault is recorded to `fault_events.jsonl` (POSIX `O_APPEND` + `fsync`):
```json
{"action":"drop_b_to_a","advisory_utc_ns":...,"delay_ms":0,"direction":"drop_b_to_a","mechanism":"linux_netns_nftables_drop","mono_ns":...,"ports":[...],"rule_spec":"...","seq":1}
```
