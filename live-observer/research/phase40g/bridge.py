"""Offline proposal/receipt interoperability laboratory. Never submits a VCP task."""
import copy
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "phase40f"))
from engine import Journal, canonical, decode, require, sha, integer

UPSTREAM = "3a194bb34ab5f3aa2e2a36e6d30b1ff919594047"
SCOPE = "OFFLINE_VCP_PROPOSAL_AND_LOCAL_DIGEST_REPLAY_ONLY"
POLICY = {"schema": "ailee-40g-policy-v1", "scope": SCOPE,
          "upstream_commit": UPSTREAM, "operation": "RECOMPUTE_40F_RECEIPT_DIGEST",
          "required_target_profile": "protected_hybrid_pq", "ttl_ms": 60000,
          "max_admissions": 128}
PH = sha(POLICY)
BOUNDARY = {"network_dispatched": False, "vcp_authorized": False,
            "hybrid_signature_verified": False, "zk_proof_verified": False,
            "worker_authenticated": False, "bitcoin_settlement": False,
            "physical_execution_attested": False}
# VCP canonical_json_digest uses sorted compact JSON, *without* a trailing LF,
# and SHA3-256, distinct from 40F's SHA-256 over canonical JSON with LF.
# The supported payload contains only ASCII hex strings and small integers.
def vcp_json_digest(x):
    return hashlib.sha3_256(json.dumps(x, sort_keys=True, separators=(",", ":"),
                                   ensure_ascii=False, allow_nan=False).encode()).hexdigest()

def exact(a, b, msg):
    require(canonical(a) == canonical(b), msg)

def replay_snapshot(snapshot, trusted_root):
    """Trust anchor is supplied separately by the local caller, never by the proposal."""
    require(isinstance(snapshot, dict) and snapshot.get("journal_root") == trusted_root,
            "untrusted snapshot root")
    require(isinstance(snapshot.get("entries"), list) and 0 < len(snapshot["entries"]) <= 512,
            "invalid snapshot size")
    with tempfile.TemporaryDirectory() as d:
        j = Journal(Path(d) / "source.sqlite")
        try:
            for e in snapshot["entries"]:
                result = j.append(e["payload"]["event"])
                require(result["status"] == "APPENDED", "duplicate source event")
            actual = j.export()
            exact(actual, snapshot, "source semantic replay mismatch")
            return actual
        finally:
            j.close()

def proposal(snapshot, trusted_root, local_epoch, now_ms):
    require(integer(local_epoch, 1) and integer(now_ms), "invalid local epoch or clock")
    j = replay_snapshot(snapshot, trusted_root)
    require(j["state"]["hold"] is False, "source governance hold")
    entry = j["entries"][-1]["payload"]
    receipt = entry["receipt"]
    require(entry["decision"] == "ADMITTED_LOCAL_HASH_RECEIPT" and receipt is not None,
            "latest entry is not an admitted receipt")
    issued = entry["event"]["evaluated_at_ms"]
    require(issued <= now_ms < issued + POLICY["ttl_ms"], "source receipt outside proposal window")
    payload = {"operation": POLICY["operation"], "receipt_sha256": receipt["receipt_sha256"],
               "journal_root": trusted_root, "reported_height": receipt["reported_height"],
               "source_policy_sha256": receipt["policy_sha256"]}
    # This is a proposal envelope, not a TaskSubmission or protected authorization.
    candidate = {"task_type": "computation", "inputs": payload,
                 "requirements": {"min_nodes": 1, "max_execution_time_sec": 1,
                                  "require_gpu": False, "require_proof": True},
                 "security_profile": POLICY["required_target_profile"],
                 "workload_binding": "LOCAL_REFERENCE_ONLY_NOT_REGISTERED_IN_VCP",
                 "input_sha3_256": vcp_json_digest(payload),
                 "missing_remote_prerequisites": ["authenticated_submitter", "current_vcp_governance",
                     "trusted_circuit_and_vk", "registered_workload", "protected_result_verification"]}
    body = {"schema": "ailee-40g-vcp-proposal-v1", "scope": SCOPE,
            "policy_sha256": PH, "upstream_commit": UPSTREAM, "local_epoch": local_epoch,
            "issued_at_ms": issued, "expires_at_ms": issued + POLICY["ttl_ms"],
            "source_journal_root": trusted_root, "candidate": candidate, "boundary": BOUNDARY}
    return {**body, "proposal_sha256": sha(body)}

def grant(p, secret, nonce):
    """Local operator's lab-only HMAC grant; not a VCP signature or remote credential."""
    require(type(secret) is bytes and len(secret) >= 32, "invalid local test key")
    require(type(nonce) is str and len(nonce) == 64 and all(c in "0123456789abcdef" for c in nonce),
            "invalid nonce")
    body = {"schema": "ailee-40g-local-grant-v1", "scope": SCOPE,
            "proposal_sha256": p["proposal_sha256"], "local_epoch": p["local_epoch"],
            "expires_at_ms": p["expires_at_ms"], "nonce": nonce,
            "action": "LOCAL_REFERENCE_REPLAY_ONLY"}
    return {**body, "mac_sha256": hmac.new(secret, canonical(body), hashlib.sha256).hexdigest()}

def result_for(p, receipt):
    body = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    computed = sha(body)
    require(computed == p["candidate"]["inputs"]["receipt_sha256"], "receipt mismatch")
    out = {"schema": "ailee-40g-local-reference-result-v1", "scope": SCOPE,
           "proposal_sha256": p["proposal_sha256"], "receipt_sha256": computed,
           "input_sha3_256": p["candidate"]["input_sha3_256"],
           "local_epoch": p["local_epoch"], "status": "RECOMPUTED_LOCALLY",
           "boundary": BOUNDARY}
    return {**out, "result_sha256": sha(out)}

class AdmissionLedger:
    """Single local transaction; one admission per source receipt across epochs."""
    def __init__(self, path, secret):
        require(type(secret) is bytes and len(secret) >= 32, "invalid local key")
        self.secret = secret
        self.db = sqlite3.connect(path, isolation_level=None, timeout=5)
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS admissions(receipt TEXT PRIMARY KEY, nonce TEXT UNIQUE NOT NULL, proposal TEXT UNIQUE NOT NULL, result BLOB NOT NULL, record_mac TEXT NOT NULL)")
    def close(self):
        self.db.close()
    def count(self):
        return self.db.execute("SELECT count(*) FROM admissions").fetchone()[0]
    def _record_mac(self, receipt, nonce, proposal_id, raw):
        return hmac.new(self.secret, canonical({"domain": "40G_LOCAL_LEDGER_V1",
                        "receipt": receipt, "nonce": nonce, "proposal": proposal_id,
                        "result_bytes_sha256": hashlib.sha256(raw).hexdigest()}),
                        hashlib.sha256).hexdigest()
    def _check_records(self):
        rows = self.db.execute("SELECT receipt, nonce, proposal, result, record_mac FROM admissions LIMIT 129").fetchall()
        require(len(rows) <= POLICY["max_admissions"], "ledger capacity exceeded")
        for receipt, nonce, proposal_id, raw, mac in rows:
            require(type(raw) is bytes and len(raw) <= 4096 and type(mac) is str
                    and hmac.compare_digest(mac, self._record_mac(receipt, nonce, proposal_id, raw)),
                    "stored local admission integrity mismatch")
    def admit(self, p, authorization, snapshot, trusted_root, current_local_epoch, now_ms):
        expected = proposal(snapshot, trusted_root, current_local_epoch, now_ms)
        exact(p, expected, "proposal differs from independently supplied source and policy")
        require(isinstance(authorization, dict), "missing local grant")
        expected_grant = grant(expected, self.secret, authorization.get("nonce"))
        require(hmac.compare_digest(str(authorization.get("mac_sha256")), expected_grant["mac_sha256"]),
                "local grant authentication failed")
        exact(authorization, expected_grant, "grant context mismatch")
        result = result_for(expected, snapshot["entries"][-1]["payload"]["receipt"])
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._check_records()
            require(self.count() < POLICY["max_admissions"], "admission capacity exhausted")
            raw = canonical(result)
            r, n, q = result["receipt_sha256"], authorization["nonce"], p["proposal_sha256"]
            self.db.execute("INSERT INTO admissions VALUES (?,?,?,?,?)", (r, n, q, raw, self._record_mac(r,n,q,raw)))
            self.db.commit()
            return result
        except sqlite3.IntegrityError as exc:
            self.db.rollback()
            raise ValueError("duplicate receipt, nonce or proposal") from exc
        except BaseException:
            self.db.rollback()
            raise
