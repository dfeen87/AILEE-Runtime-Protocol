"""Bounded public inputs and exact, locally pinned offline native invocations."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import tempfile

from pilots.interchange import contract as wire
from pilots.network import components as op, custodian
from . import contract as b
from .contract import require


def sha(raw):
    return sha256(raw).hexdigest()


def compact(obj):
    return custodian._canon(obj)


def parse(raw, limit, *, array=False):
    require(wire.is_bytes_len(raw, 1, limit), "JSON size")
    # Bound nesting and token count before the stdlib allocates containers.
    quoted = escaped = False
    depth = tokens = 0
    for ch in raw:
        if escaped:
            escaped = False
        elif quoted and ch == 92:
            escaped = True
        elif ch == 34:
            quoted = not quoted
        elif not quoted:
            if ch in b"{[":
                depth += 1
                tokens += 1
            elif ch in b"}]":
                depth -= 1
            elif ch == 44:
                tokens += 1
            elif ch == 45:
                # Only unsigned integers, including in signed receipt JSON.
                raise ValueError("bridge: negative JSON number")
            require(0 <= depth <= 16 and tokens <= 4096, "JSON limits")
    if array:
        # A wrapper permits reuse of the operator duplicate and float checks.
        doc = op.parse_strict_json(b'{"chain":' + raw + b'}', max_bytes=limit + 10)
        b.fields(doc, "chain")
        require(type(doc["chain"]) is list and len(doc["chain"]) == len(b.TRANSITIONS), "chain size")
        return doc["chain"]
    return op.parse_strict_json(raw, max_bytes=limit)


def _run(command, root):
    rc, out, err = op.run_scrubbed(command, cwd=root, env={"PATH": ""}, timeout_s=15)
    require(rc == 0 and not err, "native refusal: " + command[1])
    return out


@dataclass(frozen=True)
class Binaries:
    clock: str
    clock_sha256: str
    verifier: str
    verifier_sha256: str

    def rollover(self):
        # 'verifier' selects the unmodified native executable snapshot path.
        with op.executable_snapshot(self.clock, self.clock_sha256, kind="verifier") as (cmd, _):
            raw = _run([*cmd, "--mode", "SIMULATED", "--fast-ticks", "50",
                        "--required-confs", "2"], Path(cmd[0]).parent)
        doc = parse(raw, b.MAX_CLOCK)
        b.exact(doc, mode="SIMULATED", fast_tick_index=50, local_epoch_id=1, completed_epochs=1,
                checkpoint_count=2, journal_size=2, quarantined=False, rollback_count=0,
                rpc_reconcile_error="", rollbacks=[])
        cp, provisional = doc["checkpoints"]
        b.exact(cp, state="EXTERNALLY_OBSERVED", checkpoint_id="ckpt-1-e0", fast_tick_index=50,
                local_epoch_id=1, required_confirmations=2, on_chain_settled=False,
                anchor_inclusion_verified=False, local_state_root=doc["local_state_root"],
                local_anchor_commitment=doc["last_local_anchor_commitment"])
        b.exact(provisional, state="PROVISIONAL", checkpoint_id="ckpt-2-e1")
        root, anchor = cp["local_state_root"], cp["local_anchor_commitment"]
        require(root.startswith("0x") and anchor.startswith("0x"), "clock encoding")
        entries = doc["journal_tail"]
        require(len(entries) == 2, "journal")
        for seq, entry in enumerate(entries, 1):
            b.exact(entry, journal_seq=seq, chain_name="simulated", observed_at_fast_tick=50,
                    source="RPC_RECONCILE", validation_status="VALIDATED")
        b.exact(entries[1], prev_entry_hash=entries[0]["entry_hash"], entry_hash=doc["last_journal_entry_hash"])
        report = compact(doc)
        return report, dict(**b.TARGET, state_root=root[2:], local_anchor=anchor[2:],
                            journal_size=2, journal_head=entries[-1]["entry_hash"], report_sha256=sha(report))

    def _verify(self, args, files):
        with tempfile.TemporaryDirectory(prefix="ailee-bridge-") as scratch, op.executable_snapshot(
                self.verifier, self.verifier_sha256, kind="verifier") as (cmd, _):
            root = Path(scratch)
            require(_run([*cmd, "--version"], root).strip() == b"ailee-verify 1.3.0", "offline version")
            for name, data in files.items():
                op.atomic_write_new_mode(root / name, data, 0o400)
            raw = _run([*cmd, *args], root)
            for name, data in files.items():
                require(op.read_checked_file(root / name, len(data), allowed_modes={0o400})[0] == data,
                        "changed native input")
            return parse(raw, wire.MAX_VERIFIER_STDOUT_BYTES)

    def history(self, scope, trust, pkg):
        args = ["verify-history-interchange", "--package", "package", "--trust", "trust",
                "--history-id", scope["history_id"], "--trust-sha256", scope["trust_sha256"]]
        if pkg.witness_raw is not None:
            args += ["--witness-key", scope["witness_key"]]
        return self._verify(args, {"package": pkg.raw, "trust": trust})

    def custody(self, scope, approval, chain):
        return self._verify([
            "verify-custody-chain", "--receipts", "chain", "--custodian-key", scope["custodian_key"],
            "--custodian-id", scope["custodian_id"], "--run-id", scope["run_id"], "--peer-id", "a",
            "--enrollment-digest", scope["enrollment_digest"], "--retained-seq", "1",
            "--retained-digest", scope["retained_digest"], "--expected-head-seq", str(approval["head_seq"]),
            "--expected-head-digest", approval["head_digest"],
        ], {"chain": chain})
