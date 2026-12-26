"""Explicit 48C pull steps. Production is blocked pending independent 48D custody.

Only the disposable exercise can be opened. No scheduler is installed. A
caller may drive tick() at any cadence. Each worker admits at most one due
round, never a queue. All cooperating control changes serialize at W.
"""

from __future__ import annotations

import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from pathlib import Path

_REAL_MONOTONIC = time.monotonic

from pilots.execution_history import profile as h
from pilots.interchange import contract, importer, store
from . import _sync_io as io, components as c
from ._disposable import DisposableReference, REF_ERROR, STATE_MAX
from .components import OperatorError, require
from .custodian import CustodianPin, ERR_REQUIRED, LocalCustodianClient
from .custodian_transport import RemoteCustodianClient

VERSION = "ailee-local-pull-state/1"
MAX_ROUNDS = 128
SLOT_QUOTA = (32 << 20) // 2
ROUND_NS = 150_000_000_000
TRANSIENT = {"ERR_TRANSPORT_UNAVAILABLE", "ERR_TRANSPORT_RATE_LIMITED"}
SKIP = {"ERR_HISTORY_ROLLBACK", "ERR_TRANSPORT_NOT_FOUND"}
DEADLINE = "ERR_SYNC_DEADLINE"
FENCE = "ERR_SYNC_FENCED"
STATE = "ERR_SYNC_STATE"
QUOTA = "ERR_SYNC_QUOTA"
inventory = io.inventory


def _public(status, *, run=None, peer_id=None, **values):
    extra = {}
    if run is not None and not getattr(run.ref, "is_disposable", True):
        extra["custody_mode"] = run.ref.mode
        extra["custody_independence_proven"] = False
        extra["cross_host_custody"] = (
            "blocked_48e2" if type(run.ref) is RemoteCustodianClient else "blocked_48e"
        )
        if peer_id is not None:
            seq, r_digest = run.ref.retained_head(peer_id)
            extra["custodian_seq"] = seq
            extra["custodian_record_digest"] = r_digest
        return dict(**c._base_epistemics(), status=status, disposable_test_only=False,
                    independent_reference=False, **extra, **values)
    return dict(**c._base_epistemics(), status=status, disposable_test_only=True,
                independent_reference=False, **values)


def open_run(directory, *, run_id, expected_config_sha256, expected_generation,
             authorize=False, create=False, reference=None, disposable_test=False,
             custodian_pin=None):
    """Require fresh affirmative authorization on every process open, including resume.

    Refuses operation without either an explicit audited 48D/48E.1 custodian client
    (`LocalCustodianClient` or `RemoteCustodianClient` + exact `CustodianPin`,
    `disposable_test=False`) or an explicit disposable 48C test reference
    (`disposable_test=True`). Never falls back from a missing/invalid custodian
    to the disposable adapter.
    """
    c.require_non_root()
    require(authorize is True and type(create) is bool, "ERR_SYNC_AUTHORIZATION")
    if disposable_test is True:
        require(type(reference) is DisposableReference and custodian_pin is None, REF_ERROR)
        c._check_disjoint_paths([directory, reference.root], "reference")
    else:
        is_local = type(reference) is LocalCustodianClient
        is_remote = type(reference) is RemoteCustodianClient
        require(
            disposable_test is False
            and (is_local or is_remote)
            and type(custodian_pin) is CustodianPin
            and reference.pin == custodian_pin,
            ERR_REQUIRED,
            "independent custody required; disposable fallback refused",
        )
        if is_local:
            c._check_disjoint_paths([directory, reference.root, reference.state_dir], "reference")
        else:
            c._check_disjoint_paths([directory, reference.state_dir], "reference")
    c._check_hex64_nonzero(run_id, "run ID")
    with c.directory_lock(directory):
        cfg, digest = c.load_component_config(directory, expected_role="relying")
        require(cfg["enabled"] and digest == expected_config_sha256 and type(expected_generation) is int
                and expected_generation == cfg["generation"], FENCE)
        # The approval is fixed before run creation and independent of all index hints.
        approved = io.inventory(directory)
        require(approved["config_sha256"] == digest, FENCE)
        reference.check(approved, run_id)
        c.check_pinned_binary(cfg["verifier_bin"], cfg["verifier_sha256"], kind="verifier")
        c.check_pinned_binary(cfg["interop_bin"], cfg["interop_sha256"], kind="interop")
        run = _Run(directory, run_id, approved, reference)
        if create:
            c.validate_component(directory, expected_role="relying", check_binaries=False)
            require(not run.root.exists() and not run.root.is_symlink(), STATE)
            run.root.mkdir(mode=0o700)
            c.sync_directory(directory)
            for worker in run.workers.values():
                worker.initialize()
        else:
            c.check_private_dir(run.root)
            for worker in run.workers.values():
                # Do not repair or bootstrap a missing peer on restart.
                worker.check_open()
        return run


class _Run:
    def __init__(self, directory, run_id, approval, reference):
        self.directory = directory
        self.run_id = run_id
        self.root = directory / "sync"
        self.approval = approval
        self.ref = reference
        self.interval = approval["topology"]["poll_interval_s"] * 1_000_000_000
        self.attempts = 1 + approval["topology"]["max_retries"]
        self.workers = {p["peer_id"]: _Peer(self, p) for p in approval["topology"]["peers"]}

    def step(self, peer_id):
        require(type(peer_id) is str and peer_id in self.workers, "ERR_SYNC_PEER")
        try:
            return self.workers[peer_id].step()
        except (OperatorError, contract.InterchangeError) as exc:
            return _public("blocked", run=self, peer_id=peer_id, error=exc.code)
        except OSError:
            return _public("blocked", run=self, peer_id=peer_id, error="ERR_SYNC_IO")

    def tick(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            return dict(zip(self.workers, pool.map(self.step, self.workers)))

    def resume_peer(self, peer_id, *, expected_generation, authorize=False, reason):
        """Manual same-enrollment resumption after retirement or partition only."""
        c._check_reason(reason)
        require(type(peer_id) is str and peer_id in self.workers and authorize is True, "ERR_SYNC_AUTHORIZATION")
        worker = self.workers[peer_id]
        with c.directory_lock(worker.slot, timeout=0), c.directory_lock(self.directory):
            state = worker.load()
            require(type(expected_generation) is int and state["generation"] == expected_generation
                    and expected_generation < c.MAX_GENERATION - 1 and worker.peer["enabled"]
                    and state["round"] < MAX_ROUNDS and state["intent"] is None
                    and state["phase"] in ("idle", "poll")
                    and (not state["enabled"] or state["hold"] in TRANSIENT)
                    and (state["hold"] is None or state["hold"] in TRANSIENT), FENCE)
            worker.check_files(state)
            worker.fence(state, active=False)
            # Bound control history independently of polling and leave room
            # for retirement even when no further approval can be admitted.
            require(len(c.encode_canonical_json({"history": state["controls"]})) < 32768, QUOTA)
            state["controls"].append(dict(action="resume", generation=expected_generation + 1,
                                          reason=reason, round=state["round"]))
            state.update(enabled=True, generation=expected_generation + 1, exhausted=0, hold=None)
            if state["phase"] == "poll":
                worker.finish(state, "discarded", transition="reenable", reason=reason)
            else:
                worker.save(state, transition="reenable", reason=reason)
            worker.generation = state["generation"]
            worker.due = time.monotonic_ns() + self.interval
            return _public("resumed", run=self, peer_id=peer_id, generation=worker.generation)

    def disable_peer(self, peer_id, *, expected_generation, reason):
        c._check_reason(reason)
        require(type(peer_id) is str and peer_id in self.workers, "ERR_SYNC_PEER")
        worker = self.workers[peer_id]
        with c.directory_lock(self.directory, timeout=ROUND_NS / 1e9):
            state = worker.load()
            require(type(expected_generation) is int and state["generation"] == expected_generation
                    and state["enabled"] and expected_generation < c.MAX_GENERATION, FENCE)
            worker.fence(state, active=False)
            state["controls"].append(dict(action="disable", generation=expected_generation + 1,
                                          reason=reason, round=state["round"]))
            state.update(enabled=False, generation=expected_generation + 1)
            worker.save(state, transition="disable", reason=reason)
        # Do not wait on the worker while holding its commit gate.
        with c.directory_lock(worker.slot, timeout=ROUND_NS / 1e9):
            with c.directory_lock(self.directory):
                final = worker.load()
                require(not final["enabled"] and final["generation"] == expected_generation + 1, FENCE)
                return _public("disabled", run=self, peer_id=peer_id,
                               generation=final["generation"], pending=final["intent"] is not None)


class _Peer:
    def __init__(self, run, peer):
        self.run = run
        self.peer = peer
        self.pid = peer["peer_id"]
        self.slot = run.root / self.pid
        self.path = self.slot / "state.json"
        self.approval = run.approval
        self.binding = dict(version=VERSION, peer=self.pid, run_id=run.run_id,
                            approval=io.sha(c.encode_canonical_json(run.approval)),
                            config_sha256=run.approval["config_sha256"], config_generation=run.approval["generation"])
        self.generation = peer["generation"]
        self.seen = None
        self.due = 0

    def initialize(self):
        signed, cp = self.run.ref.signed(self.peer)
        row = io.row(io.snapshot(self.run.directory, self.peer))
        require(row["count"] == row["version"] == 0 and self.peer["generation"] < c.MAX_GENERATION, STATE)
        self.slot.mkdir(mode=0o700)
        c.sync_directory(self.run.root)
        state = dict(**self.binding, generation=self.peer["generation"], enabled=self.peer["enabled"],
                     revision=0, round=0, selected=None, cursor="", phase="idle", intent=None,
                     attempts=0, remaining={}, exhausted=0, hold=None, accepted=row,
                     signed=signed.hex(), signed_count=cp["count"], signed_digest=h.digest("checkpoint", cp).hex(),
                     retained=[], audit=[], controls=[],
                     eligible_ns=0, deadline_ns=0)
        self.save(state, initial=True)

    def check_open(self):
        state = self.load()
        self.check_files(state)
        self.fence(state, active=False)
        self.generation = state["generation"]
        self.seen = state["revision"]
        self.due = time.monotonic_ns() + self.run.interval

    def _real_deadline(self, state):
        if getattr(self.run.ref, "is_disposable", True) or not state.get("deadline_ns"):
            return None
        left_ns = state["deadline_ns"] - time.monotonic_ns()
        require(left_ns > 0, DEADLINE)
        return _REAL_MONOTONIC() + (left_ns / 1e9)

    def _ref_check(self, ref, approval, run_id, *, deadline=None):
        if deadline is None or getattr(ref, "is_disposable", True):
            return ref.check(approval, run_id)
        return ref.check(approval, run_id, _deadline=deadline)

    def _ref_compare(self, ref, pid, raw, *, deadline=None):
        if deadline is None or getattr(ref, "is_disposable", True):
            return ref.compare(pid, raw)
        return ref.compare(pid, raw, _deadline=deadline)

    def _ref_signed(self, ref, peer, *, deadline=None):
        if deadline is None or getattr(ref, "is_disposable", True):
            return ref.signed(peer)
        return ref.signed(peer, _deadline=deadline)

    def load(self, *, _deadline=None):
        c.check_private_dir(self.run.root)
        c.check_private_dir(self.slot)
        self._ref_check(self.run.ref, self.approval, self.run.run_id, deadline=_deadline)
        raw = io.secret(self.path, STATE_MAX)
        self._ref_compare(self.run.ref, self.pid, raw, deadline=_deadline)
        state = c.parse_strict_json(raw, max_bytes=STATE_MAX, code=STATE)
        require(all(state.get(k) == v for k, v in self.binding.items())
                and contract.is_strict_int(state.get("round"), 0, MAX_ROUNDS)
                and contract.is_strict_int(state.get("attempts"), 0, 8 * state["round"])
                and state.get("phase") in ("idle", "poll", "commit", "recover")
                and type(state.get("enabled")) is bool
                and contract.is_strict_int(state.get("generation"), self.peer["generation"], c.MAX_GENERATION)
                and contract.is_strict_int(state.get("revision"), 1, 2**63-1)
                and type(state.get("controls")) is list
                and state["generation"] == self.peer["generation"] + len(state["controls"])
                and type(state.get("audit")) is list
                and len(state["audit"]) == state["round"] - int(state["phase"] != "idle")
                and type(state.get("retained")) is list and len(state["retained"]) <= 17
                and (state.get("cursor") == "" or contract.is_hex(state.get("cursor"), 64))
                and (state.get("selected") is None or contract.is_hex(state.get("selected"), 64))
                and type(state.get("accepted")) is dict and type(state.get("remaining")) is dict
                and (not state["round"] or (state["remaining"].keys() == {"index", "package"}
                     and all(contract.is_strict_int(n, 0, self.run.attempts) for n in state["remaining"].values()))),
                STATE)
        return state

    def save(self, state, *, initial=False, transition="state_sync",
             package_sha256=None, decision_sha256=None, reason=None, _deadline=None):
        # W's gate is held. A late worker never overwrites an intervening disable.
        old = None
        if not initial:
            current = self.load(_deadline=_deadline)
            require(current["revision"] == state["revision"], FENCE)
            old = c.encode_canonical_json(current)
        state["revision"] += 1
        raw = c.encode_canonical_json(state)
        require(len(raw) <= STATE_MAX, QUOTA)
        if getattr(self.run.ref, "is_disposable", True):
            self.run.ref.replace(self.pid, old, raw)
        else:
            extra = {"_deadline": _deadline} if _deadline is not None else {}
            self.run.ref.replace(
                self.pid, old, raw, transition=transition,
                package_sha256=package_sha256, decision_sha256=decision_sha256, reason=reason,
                **extra,
            )
        if initial:
            c.atomic_write_new_mode(self.path, raw)
        else:
            c.atomic_replace_private(self.path, raw)
        require(io.secret(self.path, STATE_MAX) == raw, STATE)
        self._ref_compare(self.run.ref, self.pid, raw, deadline=_deadline)
        self.seen = state["revision"]

    def fence(self, state, *, active=True, _deadline=None):
        run = self.run
        cfg, digest = c.load_component_config(run.directory, expected_role="relying")
        require(digest == self.binding["config_sha256"] and cfg["enabled"] is True
                and cfg["generation"] == self.binding["config_generation"]
                and io.sha(io.secret(run.directory / "topology.json", 8192)) == cfg["topology_sha256"], FENCE)
        if active:
            require(state["enabled"] and self.peer["enabled"] and state["generation"] == self.generation
                    and not state["hold"], FENCE)
        require(self.load(_deadline=_deadline)["revision"] == state["revision"], FENCE)
        db = run.directory / "store"
        _, pub = store._load_seal_key(db)
        with store._transaction(db) as conn:
            store._check_schema(conn)
            meta, _, _ = store._load_meta(conn, pub)
        require(pub.hex() == self.approval["seal"] and io.sha(meta) == self.approval["store_meta"], FENCE)
        snap = io.snapshot(run.directory, self.peer)
        require(io.secret(run.directory / "trust" / (self.pid + ".cbor"), contract.MAX_TRUST_BYTES)
                == snap.pin["trust_cbor"], FENCE)
        for pin in cfg["local_trust_sha256s"]:
            require(io.sha(io.secret(run.directory / "local_trust" / (pin + ".cbor"), contract.MAX_TRUST_BYTES))
                    == pin, FENCE)
        actual = io.row(snap)
        intent = state["intent"]
        require(actual == state["accepted"] or (intent and actual == intent["target"]), "ERR_SYNC_CONTINUITY")
        signed, cp = self._ref_signed(run.ref, self.peer, deadline=_deadline)
        require(cp["count"] >= actual["count"] and
                (cp["count"] != actual["count"] or cp["head"].hex() == actual["head"])
                and (signed.hex() == state["signed"] or cp["count"] > state["signed_count"]), REF_ERROR)
        state.update(signed=signed.hex(), signed_count=cp["count"], signed_digest=h.digest("checkpoint", cp).hex())
        files = io.read_route(run.directory, self.peer)
        require({k: io.sha(v) for k, v in files.items()} == self.approval["routes"][self.pid], FENCE)
        return cfg, snap, files

    def check_files(self, state):
        # Two 16 MiB partitions include room for state and its atomic replacement.
        retained = set(state["retained"])
        if state["intent"]:
            retained.add(state["selected"])
        size = 2 * STATE_MAX
        for digest in retained:
            require(contract.is_hex(digest, 64), STATE)
            raw = io.secret(self.slot / digest, contract.MAX_PACKAGE_BYTES)
            require(io.sha(raw) == digest, STATE)
            size += len(raw)
        for entry in self.slot.iterdir():
            require(entry.name == self.path.name or entry.name in retained, STATE)
        require(size + contract.MAX_PACKAGE_BYTES <= SLOT_QUOTA, QUOTA)

    def step(self):
        with c.directory_lock(self.slot, timeout=0):
            with c.directory_lock(self.run.directory):
                state = self.load()
                if not state["enabled"]:
                    return _public("disabled", run=self.run, peer_id=self.pid)
                require(state["generation"] == self.generation, FENCE)
                if state["hold"]:
                    return _public("held", run=self.run, peer_id=self.pid, error=state["hold"])
                now = time.monotonic_ns()
                if self.seen != state["revision"]:
                    self.seen, self.due = state["revision"], now + self.run.interval
                if state["phase"] != "idle":
                    self.fence(state)
                    if state["phase"] == "recover":
                        state["hold"] = "ERR_SYNC_RECOVERY_INTERRUPTED"
                    return self.finish(state, "interrupted", error=state["hold"])
                if state["round"] >= MAX_ROUNDS:
                    return _public("exhausted", run=self.run, peer_id=self.pid, pending=bool(state["intent"]))
                if now < self.due:
                    return _public("waiting", run=self.run, peer_id=self.pid)
                self.check_files(state)
                self.fence(state)
                recovery = state["intent"] is not None
                state.update(round=state["round"] + 1, deadline_ns=now + ROUND_NS,
                             phase="recover" if recovery else "poll", errors=[],
                             remaining={name: 0 if recovery else self.run.attempts for name in ("index", "package")})
                if not recovery:
                    state["selected"] = None
                self.save(state)
            return self.execute(state, recovery)

    def budget(self, state, seconds=0):
        require(time.monotonic_ns() + seconds * 1_000_000_000 < state["deadline_ns"], DEADLINE)

    def gate(self, state):
        self.budget(state)
        return c.directory_lock(self.run.directory, timeout=(state["deadline_ns"] - time.monotonic_ns()) / 1e9)

    def get(self, state, kind):
        for attempt in range(self.run.attempts):
            if attempt:
                self.budget(state, attempt)
                time.sleep(attempt)
            with self.gate(state):
                self.budget(state, 10)
                dl = self._real_deadline(state)
                _, _, files = self.fence(state, _deadline=dl)
                require(state["remaining"][kind] > 0, STATE)
                state["remaining"][kind] -= 1
                state["attempts"] += 1
                self.save(state, transition="reserve_attempt", _deadline=dl)
            try:
                return io.fetch(self.peer, files, state["selected"], lambda s: self.budget(state, s))
            except contract.InterchangeError as exc:
                if exc.code not in TRANSIENT or not state["remaining"][kind]:
                    raise
                state["errors"].append(exc.code)
        raise OperatorError(STATE)

    def execute(self, state, recovery):
        try:
            if recovery:
                raw = io.secret(self.slot / state["selected"], contract.MAX_PACKAGE_BYTES)
            else:
                doc = self.get(state, "index")
                self.budget(state)
                state["selected"] = io.select_digest(doc, state["cursor"])
                if state["selected"] is None:
                    with c.directory_lock(self.run.directory):
                        dl = self._real_deadline(state)
                        self.fence(state, _deadline=dl)
                        self.budget(state)
                        return self.finish(state, "empty", _deadline=dl)
                raw = self.get(state, "package")
            self.budget(state)
            require(type(raw) is bytes and io.sha(raw) == state["selected"], "ERR_TRANSPORT_DIGEST_MISMATCH")
            pkg = contract.parse_package(raw)
            with self.gate(state):
                return self.admit(state, pkg, recovery)
        except (OperatorError, contract.InterchangeError) as exc:
            # A split state write, revoked approval or unknown CAS must not
            # overwrite the durable intent with an assumed negative decision.
            with c.directory_lock(self.run.directory):
                if state["phase"] == "idle":
                    raise
                if state["phase"] == "commit" and not isinstance(exc, contract.InterchangeError):
                    raise
                self.fence(state)
                if recovery or state["phase"] == "commit" or exc.code not in TRANSIENT | SKIP:
                    state["hold"] = exc.code
                if exc.code == "ERR_INTERCHANGE_CONFLICT":
                    state["intent"] = None
                return self.finish(state, "held" if state["hold"] else "refused", error=exc.code)

    def admit(self, state, pkg, recovery):
        self.budget(state, 15)
        dl = self._real_deadline(state)
        cfg, snap, _ = self.fence(state, _deadline=dl)
        with tempfile.TemporaryDirectory(prefix="ailee-sync-") as tmp, c.executable_snapshot(
                cfg["verifier_bin"], cfg["verifier_sha256"], kind="verifier") as (prefix, _):
            verifier = Path(prefix[0])
            package, target = io.preflight(Path(tmp), verifier, pkg, snap, lambda s: self.budget(state, s))
            if pkg.event_count > snap.state["count"]:
                require(pkg.witness_raw.hex() == state["signed"], "ERR_SYNC_OUTSTANDING")
            if recovery:
                require(state["intent"]["target"] == target and state["intent"]["digest"] == pkg.package_sha256,
                        "ERR_SYNC_CONTINUITY")
            else:
                path = self.slot / pkg.package_sha256
                if pkg.package_sha256 not in state["retained"]:
                    c.atomic_write_new_mode(path, pkg.raw)
                    state["retained"].append(pkg.package_sha256)
                state.update(phase="commit", intent=dict(digest=pkg.package_sha256, target=target))
                self.save(state, transition="intent", package_sha256=pkg.package_sha256,
                          decision_sha256=target["decision"], _deadline=self._real_deadline(state))
            # Hold the same gate through the unchanged v47 verifier/CAS and
            # completion. Local custodian owns its own lock per call.
            ref_lock = c.directory_lock(self.run.ref.root) if getattr(self.run.ref, "is_disposable", True) else nullcontext()
            with ref_lock:
                _, prior, _ = self.fence(state, _deadline=self._real_deadline(state))
                require(io.row(prior) == io.row(snap), "ERR_SYNC_CONTINUITY")
                if pkg.event_count > prior.state["count"]:
                    require(pkg.witness_raw.hex() == state["signed"], "ERR_SYNC_OUTSTANDING")
                self.budget(state, 2 * contract.VERIFIER_TIMEOUT_S)
                receipt = importer.import_package(
                    directory=self.run.directory / "store", package_path=package,
                    peer_trust_sha256=self.peer["trust_sha256"], history_id=self.peer["history_id"],
                    verifier_bin=verifier)
                self.budget(state)
                _, after, _ = self.fence(state, _deadline=self._real_deadline(state))
                require(io.row(after) == target and receipt["package_sha256"] == target["package"]
                        and receipt["row_version"] == target["version"]
                        and receipt["decision_sha256"] == target["decision"] == contract.decision_digest(receipt["verdict"])
                        and receipt["delivery"] == ("duplicate" if io.row(prior) == target else "new"),
                        "ERR_SYNC_RECEIPT")
                self.budget(state)
            state.update(accepted=target, intent=None)
            return self.finish(state, receipt["delivery"], receipt=receipt, recovered=recovery,
                               _deadline=self._real_deadline(state))

    def finish(self, state, status, *, error=None, receipt=None, recovered=False, transition=None, reason=None, _deadline=None):
        if error in TRANSIENT:
            state["exhausted"] += 1
            if state["exhausted"] >= 3:
                state["hold"], status = error, "suspended"
        elif status != "interrupted":
            state["exhausted"] = 0
        if state["selected"] and (receipt or error in SKIP):
            state["cursor"] = state["selected"]
        state["audit"].append(dict(round=state["round"], selected=state["selected"], status=status,
                                   error=error, attempts=state["attempts"], retries=state["errors"],
                                   generation=state["generation"], signed_digest=state["signed_digest"],
                                   version=state["accepted"]["version"], decision=state["accepted"]["decision"]))
        self.due = time.monotonic_ns() + self.run.interval
        state.update(phase="idle", eligible_ns=self.due)
        if receipt is not None:
            self.save(state, transition="commit_complete",
                      package_sha256=receipt["package_sha256"],
                      decision_sha256=receipt["decision_sha256"], _deadline=_deadline)
        else:
            self.save(state, transition=transition or "state_sync", reason=reason, _deadline=_deadline)
        self.due = time.monotonic_ns() + self.run.interval
        if receipt and time.monotonic_ns() >= state["deadline_ns"]:
            return _public("blocked", run=self.run, peer_id=self.pid, error=DEADLINE)
        return _public(status, run=self.run, peer_id=self.pid, peer=self.pid, round=state["round"],
                       attempts=state["attempts"], error=error, receipt=receipt, recovered=recovered)
