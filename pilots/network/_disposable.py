"""TEST ONLY. A second directory models ordered writes, never independent custody.

No production adapter exists. A single administrator can rewind both copies.
Nothing here can authorize signing, deployment, or an independent-host claim.
"""

from dataclasses import dataclass
from pathlib import Path

from pilots.execution_history import profile as h
from pilots.interchange import contract
from . import components as c
from .components import require
from ._sync_io import secret

STATE_MAX = 256 * 1024
REF_ERROR = "ERR_SYNC_REFERENCE"


@dataclass(frozen=True)
class DisposableReference:
    root: Path

    @classmethod
    def provision(cls, root, *, inventory, run_id, signed):
        """Explicit test ceremony. Supply public witness envelopes out of band."""
        root.mkdir(mode=0o700)
        ref = cls(root)
        c.atomic_write_new_mode(root / "approval", c.encode_canonical_json(
            dict(version="disposable-test-only/1", inventory=inventory, run_id=run_id)))
        for peer in inventory["topology"]["peers"]:
            pid = c._check_node_id(peer["peer_id"])
            raw = signed[pid]
            _verify(peer, raw)
            c.atomic_write_new_mode(root / (pid + ".signed"), raw)
        c.sync_directory(root.parent)
        return ref

    def check(self, inventory, run_id):
        c.check_private_dir(self.root)
        raw = secret(self.root / "approval", 32768)
        require(raw == c.encode_canonical_json(dict(
            version="disposable-test-only/1", inventory=inventory, run_id=run_id)), REF_ERROR)

    def signed(self, peer):
        raw = secret(self.root / (c._check_node_id(peer["peer_id"]) + ".signed"), contract.MAX_WITNESS_BYTES)
        return raw, _verify(peer, raw)

    def record_signed(self, peer, raw):
        """Simulate a later separately supplied signing record, never a network hint."""
        with c.directory_lock(self.root):
            old, cp = self.signed(peer)
            updated = _verify(peer, raw)
            require(raw == old or updated["count"] > cp["count"], REF_ERROR)
            c.atomic_replace_private(self.root / (peer["peer_id"] + ".signed"), raw)

    def compare(self, pid, raw):
        require(secret(self.root / (pid + ".state"), STATE_MAX) == raw, REF_ERROR)

    def replace(self, pid, old, new):
        # A split write is deliberately a manual hold. Never guess which
        # version to trust, even if their counters happen to agree.
        with c.directory_lock(self.root):
            path = self.root / (pid + ".state")
            if old is None:
                c.atomic_write_new_mode(path, new)
            else:
                self.compare(pid, old)
                c.atomic_replace_private(path, new)


def _verify(peer, raw):
    try:
        require(type(raw) is bytes and 0 < len(raw) <= contract.MAX_WITNESS_BYTES, REF_ERROR)
        doc = h.canonical(raw)
        cp = doc["checkpoint"]
        h.fields(doc, "checkpoint", "signature")
        h.fields(cp, "version", "history_id", "policy_digest", "count", "head")
        require(cp["version"] == "ailee-history-checkpoint/1" and cp["history_id"] == peer["history_id"]
                and cp["policy_digest"] == bytes.fromhex(peer["policy_digest"])
                and contract.is_strict_int(cp["count"], 0, h.MAX_EVENTS) and contract.is_bstr32(cp["head"])
                and (cp["count"] or cp["head"] == h.GENESIS), REF_ERROR)
        h.verify(bytes.fromhex(peer["witness_key"]), "witness", cp, doc["signature"])
        return cp
    except (KeyError, TypeError, ValueError, h.PilotError) as exc:
        raise c.OperatorError(REF_ERROR) from exc
