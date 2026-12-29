"""Local navigation between cases. No protocol messages, trust decisions or payments."""

import secrets
import time
from pathlib import Path

from premium import atomic, encode, init, parse, require, sha

# Once an acceptance could exist, keep recovery on the original journal.
BLOCKED = {"accepted", "wallet", "signed", "pending", "proof", "confirmed", "hold", "reversed", "invoiced"}
PUBLIC_FIELDS = (
    "role",
    "stage",
    "key",
    "peer",
    "driver",
    "request_id",
    "pin",
    "draft_sha256",
    "evidence_sha256",
    "agreement_sha256",
    "report",
    "invoice_id",
    "quote_sat",
    "expires",
    "history",
    "revision",
)


def snapshot(case):
    # No case path, token, evidence bytes, private identity, payment file or credentials.
    return {k: case.s[k] for k in PUBLIC_FIELDS if k in case.s}


def saved(case):
    if case.s["role"] != "buyer":
        return None
    if case.s.get("draft_sha256"):
        return {"sha": case.s["draft_sha256"], "expires": case.s["expires"], "name": "draft.json"}
    path = case.root / "retained.json"
    if path.is_file():
        return parse(path.read_bytes())


def retained_bytes(case):
    draft = saved(case)
    require(draft and draft["expires"] > int(time.time()), "The retained draft expired. Build a new unsigned request.")
    require(draft["name"] in ("draft.json", "saved-request.json"), "Unknown draft")
    path = case.root / draft["name"]
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 16384, "Draft unavailable")
    data = path.read_bytes()
    require(sha(data) == draft["sha"], "Draft changed. Keep the original case for review.")
    return data


def identity_intact(case):
    try:
        if case.ex("inbox")["operator"] != case.s["key"]:
            return False
        if "peer" in case.s:
            mine, peer = case.s["key"], case.s["peer"]
            buyer, worker = (mine, peer) if case.s["role"] == "buyer" else (peer, mine)
            if case.read("trust.json") != {
                "version": "ailee-discovery-trust/1",
                "network": "regtest",
                "requesters": [buyer],
                "providers": [worker],
            }:
                return False
        if (case.root / "relay-state.sqlite3").exists() or (case.root / "transport-keys.json").exists():
            from transport import TransportKeys

            keys = TransportKeys.load(case.root)
            if case.s.get("transport_key") and keys.sign_pub_hex != case.s["transport_key"]:
                return False
        return True
    except (ValueError, OSError, KeyError, TypeError):
        return False


def check_sender(case, action, data):
    # A different claimed key is a warning only. The original native verifier is
    # still required on every import. Never pair with a key read from an archive.
    routes = {
        "read_quote": (["ad.json"], "ad.json", ("body", "issuer_key")),
        "inquiry": (["request.json", "manifest.json", "meta.json"], "request.json", ("body", "issuer_key")),
        "proposal": (["proposal.json", "manifest.json", "feed.json"], "proposal.json", ("order", "requester_key")),
        "agreement": (["agreement.json"], "agreement.json", ("order", "provider_id")),
        "authorization": (["authorization.json"], "authorization.json", ("order", "requester_key")),
        "verify": (["delivery.json"], "delivery.json", ("order", "provider_id")),
        "receive_review": (["registration.json", "review.json", "head.json"], "registration.json", ("identity", "key")),
        "inspect": (["invoice.json"], "invoice.json", ("body", "operator_registration", "identity", "key")),
        "reconcile": (["receipt.json"], "receipt.json", ("delivery", "order", "requester_key")),
    }
    if action not in routes:
        return
    names, doc, path = routes[action]
    files = case.incoming(data, names, action == "authorization", action in ("receive_review", "reconcile"))
    key = parse(files[doc])
    for field in path:
        key = key[field]
    require(
        key == case.s["peer"],
        "This file names a different counterpart key. Check the order and compare keys separately. If the other machine lost its identity, open Case recovery. Trust is unchanged.",
    )


class Workspace:
    """One server and one lock per persistent workspace, one active case at a time."""

    def __init__(self, base):
        require(
            not (base.name.startswith("case-") and (base.parent / "preview-cases.json").exists()),
            "Reopen the original workspace directory to resume the active case.",
        )
        self.base = base
        self.index = base / "preview-cases.json"
        self.records = parse(self.index.read_bytes()) if self.index.exists() else []
        self.root = base
        if self.records:
            name = self.records[-1]["next"]
            require(
                Path(name).name == name and name.startswith("case-") and not (base / name).is_symlink(),
                "Invalid case index",
            )
            self.root = base / name

    def view(self, case):
        s = case.s
        draft = saved(case)
        return dict(
            generation=len(self.records) + 1,
            archives=[r["audit"] for r in self.records],
            fresh_allowed=s["stage"] not in BLOCKED
            and not any(stage in BLOCKED for stage, _ in s["history"])
            and "peer" in s,
            retained_until=draft["expires"] if draft else None,
            retained_sha=draft["sha"] if draft else None,
        )

    def fresh(self, case, revision, consent, reason, reuse):
        require(
            consent is True and reason in ("lost", "changed") and type(reuse) is bool,
            "Confirm the identity change and the new case explicitly.",
        )
        require(
            revision == case.s["revision"] and self.view(case)["fresh_allowed"] and identity_intact(case),
            "Keep the current case. Refresh its status and check the original identity.",
        )
        require(case.recovered() is None, "An invoice or reservation exists. Reconcile the original case first.")
        # A stopped case may hide a prior reservation or an attempted dispatch.
        jobs = case.ex("inbox")["orders"]
        require(
            all(j["state"] != "indeterminate" for j in jobs),
            "Indeterminate work. Preserve the journal and contact your counterpart before continuing.",
        )
        data = retained_bytes(case) if reuse else None
        folder = "case-" + secrets.token_hex(12)
        target = self.base / folder
        if case.s["role"] == "buyer":
            init(
                target,
                "buyer",
                case.s["address"],
                case.s["manifest"],
                case.root / "evidence",
                service_selectable=bool(case.s.get("service_selectable")),
            )
        else:
            init(target, "operator", case.s["address"], costs=case.root / "costs.json")
        if data:
            atomic(target / "saved-request.json", data)
            atomic(target / "retained.json", encode({**saved(case), "name": "saved-request.json"}))
        old = dict(**snapshot(case), archived_at=int(time.time()), reason=reason, number=len(self.records) + 1)
        records = [*self.records, dict(audit=old, next=folder)]
        atomic(self.index, encode(records))
        self.records = records
        self.root = target
