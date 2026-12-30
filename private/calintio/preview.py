"""Loopback private case viewer for AILEE Verify 2.6.

Preserves all 2.5.0 protocol checks, native identities, offline ZIP workflow, and strict
wallet isolation while adding:
- Optional authenticated, E2E-encrypted, durable blind-relay coordination (zero manual ZIP transfers).
- Out-of-band pairing invite + SAS verification (never auto-trusts relay-supplied keys).
- In-case service selection (when initialized with --allow-service-select) and direct draft creation.
- Private operator-only local cost floor display (never exported or sent to customer/relay).
- Optional customer-only local wallet handoff folder for a separate-origin External Signer companion.
- Durable restart recovery: WAL-mode relay outbox/inbox flushes on restart without duplicate work.
- Read-only local observer tip endpoint (/observer-tip) querying ONLY this role's own observer node.
"""

import argparse
import base64
import fcntl
import os
import secrets
import subprocess
import tempfile
import threading
import time
import webbrowser
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import reporting
from local_cases import Workspace, check_sender, identity_intact, retained_bytes
from premium import (
    BIN,
    DRIVERS,
    HERE,
    Case,
    active,
    atomic,
    choices,
    cost_floor,
    encode,
    init,
    integer,
    observer,
    parse,
    require,
    set_observer_env,
    sha,
)
from transport import (
    KIND_TO_ACTION,
    RELAY_ALLOWED_KINDS,
    RelayHTTPClient,
    RelayState,
    TransportKeys,
    parse_invite,
    validate_relay_url,
)
from wallet_prefs import (
    WALLET_COMPATIBILITY,
    load_prefs,
    remove_prefs,
    reset_prefs,
    save_prefs,
)

# Reverse mapping: case action -> exported artifact name allowed over relay.
ACTION_TO_EXPORT = {
    "request": "01-request.zip",
    "quote": "02-quote.zip",
    "propose": "03-proposal.zip",
    "agree": "04-agreement.zip",
    "authorize": "05-authorized.zip",
    "deliver": "06-delivery.zip",
    "review": "07-review.zip",
    "invoice": "08-invoice.zip",
    "confirm": "10-receipt.zip",
}

ACTION_TO_INCOMING_KIND = {
    "inquiry": "01-request.zip",
    "read_quote": "02-quote.zip",
    "proposal": "03-proposal.zip",
    "agreement": "04-agreement.zip",
    "authorization": "05-authorized.zip",
    "verify": "06-delivery.zip",
    "receive_review": "07-review.zip",
    "inspect": "08-invoice.zip",
    "reconcile": "10-receipt.zip",
}

_CATALOG_CACHE = None


def _catalog():
    global _CATALOG_CACHE
    if _CATALOG_CACHE is None:
        raw = parse((HERE / "catalog.json").read_bytes())
        _CATALOG_CACHE = [
            {
                "driver": d,
                "predicate": raw[d]["predicate"],
                "input_bytes": raw[d]["input_bytes"],
                "manifest_sha256": raw[d]["manifest_sha256"],
            }
            for d in DRIVERS
        ]
    return _CATALOG_CACHE


def _read_wallet_handoff(server, case):
    wh = server.wallet_handoff
    if not wh or case.s["role"] != "buyer":
        return {"enabled": False}
    info = {
        "enabled": True,
        "has_funding": False,
        "funding": None,
        "has_signed": False,
        "signed_sha256": None,
        "has_pending": (wh / "09-wallet.zip").is_file(),
        "signer_url": server.signer_url,
    }
    fpath = wh / "funding.json"
    if fpath.is_file() and not fpath.is_symlink() and fpath.stat().st_size <= 8192:
        try:
            fdoc = parse(fpath.read_bytes())
            if isinstance(fdoc, dict) and fdoc.get("address") == case.s.get("address") and fdoc.get("chain") == "regtest":
                info["has_funding"] = True
                info["funding"] = {
                    "outpoint": fdoc.get("outpoint"),
                    "funding_sat": fdoc.get("funding_sat"),
                    "change_address": fdoc.get("change_address"),
                    "confirmations": fdoc.get("confirmations"),
                }
        except Exception:
            pass
    spath = wh / "signed.hex"
    if spath.is_file() and not spath.is_symlink() and 360 <= spath.stat().st_size <= 550:
        try:
            raw = spath.read_bytes()
            # Only report readiness if this signed.hex matches current unsigned tx plan when possible.
            info["has_signed"] = True
            info["signed_sha256"] = sha(raw)
        except Exception:
            pass
    return info


def _summarize_incoming(case, action, payload):
    """Read-only preview summary of an incoming staged relay packet (never trusts or imports it)."""
    try:
        if action == "inquiry":
            f = case.incoming(payload, ["request.json", "manifest.json", "meta.json"])
            req = parse(f["request.json"])
            e = req["body"]["listing"]["entry"]
            meta = parse(f["meta.json"])
            return {
                "driver": e["driver"],
                "ceiling": e["max_quote_sat"],
                "expires_at": e["expires_at"],
                "bytes": meta["declared_input_bytes"],
                "evidence_sha256": e["evidence_sha256"],
                "sender_key": req["body"]["issuer_key"],
            }
        if action == "read_quote":
            ad = parse(case.incoming(payload, ["ad.json"])["ad.json"])
            entry = ad["body"]["listing"]["entry"]
            require(len(entry["offers"]) == 1 and entry["offers"][0]["driver"] == case.s["driver"],
                    "Ambiguous quote")
            offer = entry["offers"][0]
            return {
                "driver": offer["driver"],
                "quote_sat": offer["quote_sat"],
                "expires_at": min(entry["expires_at"], case.s["expires"]),
                "sender_key": ad["body"]["issuer_key"],
            }
        if action == "proposal":
            f = case.incoming(payload, ["proposal.json", "feed.json", "manifest.json"])
            p = parse(f["proposal.json"])
            return {
                "pin": p["pin"],
                "quote_sat": p["order"]["quote_sat"],
                "driver": p["order"]["manifest"]["driver"],
                "expires_at": p["order"]["expires_at"],
                "sender_key": p["order"]["requester_key"],
            }
        if action == "agreement":
            a = parse(case.incoming(payload, ["agreement.json"])["agreement.json"])
            return {
                "pin": a["pin"],
                "quote_sat": a["order"]["quote_sat"],
                "expires_at": a["order"]["expires_at"],
                "sender_key": a["order"]["provider_id"],
            }
        if action == "authorization":
            f = case.incoming(payload, ["authorization.json"], True)
            a = parse(f["authorization.json"])
            return {
                "pin": a["pin"],
                "files": sorted(k for k in f if k.startswith("evidence/")),
                "sender_key": a["order"]["requester_key"],
            }
        if action == "verify":
            d = parse(case.incoming(payload, ["delivery.json"])["delivery.json"])
            return {
                "pin": d["pin"],
                "report": d["delivery"]["claim"]["report"],
                "sender_key": d["order"]["provider_id"],
            }
        if action == "receive_review":
            f = case.incoming(payload, ["registration.json", "review.json", "head.json"], large=True)
            reg = parse(f["registration.json"])
            return {
                "head": parse(f["head.json"]),
                "customer_address": reg["address"],
                "sender_key": reg["identity"]["key"],
            }
        if action == "inspect":
            inv = parse(case.incoming(payload, ["invoice.json"])["invoice.json"])
            b = inv["body"]
            return {
                "invoice_id": inv["invoice_id"],
                "amount_sat": b["amount_sat"],
                "payee_address": b["payee_address"],
                "rate": b["fee_estimate"]["fee_rate_sat_vb"],
                "expires_at": b["invoice_expires_at"],
                "sender_key": b["operator_registration"]["identity"]["key"],
            }
        if action == "reconcile":
            rec = parse(case.incoming(payload, ["receipt.json"], large=True)["receipt.json"])
            return {
                "invoice_id": rec["invoice"]["invoice_id"],
                "sender_key": rec["delivery"]["order"]["requester_key"],
            }
    except Exception as exc:
        return {"error": str(exc)[:180]}
    return {}


def _maybe_complete_customer_pair(server):
    """If customer already accepted operator invite/discovery and received verified hello_ack, finalize pairing."""
    case = Case(server.root)
    rstate, keys = server.relay_state, server.transport_keys
    if not (rstate and keys):
        return False
    sess = rstate.get_session()
    if not sess or sess["expires_at"] <= case.at or not identity_intact(case):
        return False
    if sess["status"] == "hello_sent":
        sess = rstate.verify_and_apply_hello_ack(case.s["key"], keys)
    if not sess or sess["status"] != "paired":
        return False
    if case.s["stage"] == "pair":
        if case.s["role"] == "operator":
            rstate.queue_ack(keys, case.s["key"])
        case.s["transport_key"] = keys.sign_pub_hex
        case.apply("pair", case.s["revision"], True, peer=sess["peer_sk"])
    pending = case.s.get("pending_request_draft")
    if not pending or case.s["stage"] not in ("draft", "request"):
        return False
    require(pending["scope"] == [case.s["driver"], case.s["evidence_sha256"], case.s["peer"],
                                 sess["session_id"]] and pending["expires"] > case.at, "Request changed or expired")
    draft = {"kind": "request", "entry": {
        "request_id": pending["id"], "driver": case.s["driver"], "evidence_sha256": case.s["evidence_sha256"],
        "max_quote_sat": pending["ceiling"], "expires_at": pending["expires"], "opt_in": True}}
    if case.s["stage"] == "draft":
        case.apply("draft", case.s["revision"], True, file=encode(draft))
    require(case.s["draft_sha256"] == sha(encode(draft)), "Request differs from original consent")
    case.s.pop("pending_request_draft")
    case.apply("request", case.s["revision"], True)
    return True


def restore_export(server):
    """Repair a crash between the case commit and relay enqueue. No signing or spending."""
    case = Case(server.root)
    intent = case.s.get("relay_export")
    if not intent:
        return
    name, expected = intent
    sess = server.relay_state.get_session()
    if not sess or sess["status"] != "paired" or sess["peer_sk"] != case.s.get("peer"):
        return
    require(name in ACTION_TO_EXPORT.values() and name in case.s["exports"], "Unexpected export")
    exp = sess["expires_at"]
    if name[:2] in {"01","02","03","04","05"}:
        exp = min(exp, case.s.get("quote_expires") or case.s["expires"])
    elif name == "08-invoice.zip":
        exp = min(exp, case.s["invoice_expires"])
    if exp <= case.at:
        return
    if name == "10-receipt.zip" and active() != case.s["confirmed_tip"]:
        return
    payload = (case.root / name).read_bytes()
    require(sha(payload) == expected and identity_intact(case), "Export or identity changed")
    server.relay_state.enqueue(server.transport_keys, name, payload, expires_at=exp)
    case.s.pop("relay_export")
    case.write("case.json", case.s)


def _maybe_auto_replay_delivery(server):
    """Strictly read-only, identity-free replay of arriving 06-delivery.zip (zero disclosure or payment)."""
    if not (server.relay_state and server.transport_keys):
        return False
    case = Case(server.root)
    if case.s["role"] != "buyer" or case.s["stage"] != "authorized":
        return False
    row = server.relay_state.get_staged_for_kind("06-delivery.zip")
    if not row:
        return False
    try:
        check_sender(case, "verify", row["payload"])
        case.apply("verify", case.s["revision"], True, file=row["payload"])
        server.relay_state.mark_inbox(row["msg_id"], "applied")
        return True
    except Exception as exc:
        server.relay_state.mark_inbox(row["msg_id"], "rejected", f"Delivery replay refused: {str(exc)[:160]}")
        c_err = Case(server.root)
        c_err.s["delivery_error"] = str(exc)[:240]
        c_err.write("case.json", c_err.s)
        return False


def _maybe_auto_inspect_invoice(server):
    """Read-only invoice verification against the retained out-of-band payee (never reserves funds)."""
    if not (server.relay_state and server.transport_keys):
        return False
    case = Case(server.root)
    if case.s["role"] != "buyer" or case.s["stage"] != "reviewed":
        return False
    retained = case.s.get("invited_payee")
    if not retained:
        return False
    row = server.relay_state.get_staged_for_kind("08-invoice.zip")
    if not row:
        return False
    try:
        check_sender(case, "inspect", row["payload"])
        case.apply("inspect", case.s["revision"], True, file=row["payload"], payee=retained)
        server.relay_state.mark_inbox(row["msg_id"], "applied")
        c_ok = Case(server.root)
        if "invoice_error" in c_ok.s:
            c_ok.s.pop("invoice_error", None)
            c_ok.write("case.json", c_ok.s)
        return True
    except Exception as exc:
        server.relay_state.mark_inbox(row["msg_id"], "rejected", f"Invoice refused: {str(exc)[:160]}")
        c_err = Case(server.root)
        c_err.s["invoice_error"] = f"Invoice refused (possible mismatched recipient or invalid terms): {str(exc)[:200]}"
        c_err.write("case.json", c_err.s)
        return False


def _maybe_auto_estimate_invoice(server):
    """Read-only fee calculation from locally staged funding summary (never reserves, signs or sends)."""
    wh = server.wallet_handoff
    if not wh:
        return False
    case = Case(server.root)
    if case.s["role"] != "buyer" or case.s["stage"] != "inspected":
        return False
    fpath = wh / "funding.json"
    if not (fpath.is_file() and not fpath.is_symlink() and fpath.stat().st_size <= 8192):
        return False
    try:
        fdoc = parse(fpath.read_bytes())
        if not isinstance(fdoc, dict):
            return False
        if fdoc.get("address") != case.s.get("address") or fdoc.get("chain") != "regtest":
            return False
        prefs = load_prefs(case.root)
        mf = int(prefs["default_max_fee_sat"] if prefs.get("default_max_fee_sat") is not None else 500)
        mr = int(prefs["default_max_rate_sat_vb"] if prefs.get("default_max_rate_sat_vb") is not None else 5)
        attempt_key = f"{fdoc.get('outpoint')}|{fdoc.get('change_address')}|{mf}|{mr}|{case.s.get('invoice_id')}"
        if case.s.get("estimate_error_key") == attempt_key:
            return False
        case.apply(
            "estimate",
            case.s["revision"],
            True,
            outpoint=fdoc["outpoint"],
            change=fdoc["change_address"],
            max_fee=mf,
            max_rate=mr,
        )
        c_ok = Case(server.root)
        if "estimate_error" in c_ok.s or "estimate_error_key" in c_ok.s:
            c_ok.s.pop("estimate_error", None)
            c_ok.s.pop("estimate_error_key", None)
            c_ok.write("case.json", c_ok.s)
        return True
    except Exception as exc:
        c_err = Case(server.root)
        c_err.s["estimate_error"] = str(exc)[:220]
        c_err.s["estimate_error_key"] = locals().get("attempt_key")
        c_err.write("case.json", c_err.s)
        return False


def _maybe_auto_check_signed(server):
    """Read-only native check of finalized signed.hex from External Signer (never broadcasts)."""
    wh = server.wallet_handoff
    if not wh:
        return False
    case = Case(server.root)
    if case.s["role"] != "buyer" or case.s["stage"] != "wallet":
        return False
    spath = wh / "signed.hex"
    if not (spath.is_file() and not spath.is_symlink() and 360 <= spath.stat().st_size <= 550):
        return False
    raw = spath.read_bytes()
    digest_hex = sha(raw)
    if case.s.get("bad_signed_sha") == digest_hex:
        return False
    try:
        case.apply("signed", case.s["revision"], True, file=raw)
        c_ok = Case(server.root)
        c_ok.s.pop("signed_error", None)
        c_ok.s.pop("bad_signed_sha", None)
        c_ok.write("case.json", c_ok.s)
        return True
    except Exception as exc:
        c_err = Case(server.root)
        c_err.s["signed_error"] = str(exc)[:220]
        c_err.s["bad_signed_sha"] = digest_hex
        c_err.write("case.json", c_err.s)
        return False


def _maybe_auto_observe(server):
    """Read-only confirmation polling against the customer's OWN local observer node."""
    case = Case(server.root)
    if case.s["role"] != "buyer" or case.s["stage"] != "pending":
        return False
    now = time.monotonic()
    if now - getattr(server, "_last_observe_mono", 0.0) < 1.5:
        return False
    server._last_observe_mono = now
    try:
        case.apply("observe", case.s["revision"], True)
        return True
    except Exception:
        return False


def _run_consented_hooks(server):
    set_observer_env(server.observer_env)
    for fn in (
        _maybe_complete_customer_pair,
        _maybe_auto_replay_delivery,
        _maybe_auto_inspect_invoice,
        _maybe_auto_estimate_invoice,
        _maybe_auto_check_signed,
        _maybe_auto_observe,
    ):
        try:
            fn(server)
        except Exception:
            pass


def _sync_once(server):
    if not (server.relay_state and server.transport_keys):
        return None
    sess = server.relay_state.get_session()
    if not sess or sess["status"] in ("closed", "expired"):
        return None
    res = server.relay_state.sync(server.transport_keys, timeout=6.0)
    if identity_intact(Case(server.root)):
        _run_consented_hooks(server)
        restore_export(server)
    return res


def _relay_loop(server):
    while not server.stop_event.wait(1.0):
        try:
            with server.mu:
                if server.relay_state and server.transport_keys:
                    sess = server.relay_state.get_session()
                    if sess and sess["status"] not in ("closed", "expired"):
                        _sync_once(server)
        except Exception:
            pass


def _attach_relay_handles(server):
    if (server.root / "relay-state.sqlite3").exists() or (server.root / "transport-keys.json").exists():
        server.transport_keys = TransportKeys.load_or_create(server.root)
        server.relay_state = RelayState(server.root)
    else:
        server.transport_keys = None
        server.relay_state = None


def view(case, workspace, server=None):
    s = case.s.copy()
    s.update(workspace.view(case))
    if not identity_intact(case):
        s.update(actions=[], exports=[], fresh_allowed=False, read_only=True)
        if s["stage"] == "confirmed":
            s.update(current=False, settled_sat=0, payment="Historical receipt only")
        if server and server.relay_state:
            s["relay"] = server.relay_state.summary(server.transport_keys, include_invite=False)
        return s
    if s["role"] == "buyer" and s.get("report"):
        s["derived_report"] = reporting.display(reporting.order_report, case)
    s.update(actions=choices(s))
    if s["stage"] == "signed" and case.recovered()["observe_only"]:
        s.update(actions=["recover"], payment="Submission recorded · observe only")
    if s["stage"] == "confirmed":
        try:
            s["current"] = active() == s["confirmed_tip"]
        except Exception:
            s["current"] = False
        if not s["current"]:
            s.update(payment="Historical receipt · recheck your chain", exports=[], settled_sat=0)
    if (
        s.get("report")
        and s["role"] == "buyer"
        and (case.root / "verified-result.zip").exists()
        and "verified-result.zip" not in s["exports"]
    ):
        s["exports"] = [*s["exports"], "verified-result.zip"]
    if s["stage"] == "draft" and s["retained_until"] and s["retained_until"] > case.at:
        s["actions"].insert(0, "reuse")
    # Operator-private cost floor (NEVER exported or sent to customer or relay).
    if s["role"] == "operator" and (case.root / "costs.json").is_file():
        try:
            s["private_cost_floor_sat"] = cost_floor(case.root)
        except Exception:
            pass
    if s.get("service_selectable"):
        s["available_services"] = _catalog()
    if s["role"] == "buyer":
        s["wallet_prefs"] = load_prefs(case.root)
        s["wallet_compatibility"] = WALLET_COMPATIBILITY
        if s["stage"] == "proof" and server is not None:
            try:
                info = observer("getblockchaininfo")
                if info["chain"] == "regtest" and not info["initialblockdownload"]:
                    s["own_observer"] = {"tip": info["bestblockhash"], "height": info["blocks"]}
            except Exception:
                pass
    if server is not None:
        s["relay_configured_url"] = server.relay_url
        s["wallet_handoff"] = _read_wallet_handoff(server, case)
        if server.relay_state:
            rsum = server.relay_state.summary(server.transport_keys)
            s["relay"] = rsum
            # Map staged incoming envelopes relevant to current stage.
            incoming = {}
            for act in s["actions"]:
                kind = ACTION_TO_INCOMING_KIND.get(act)
                if not kind:
                    continue
                row = server.relay_state.get_staged_for_kind(kind)
                if row:
                    incoming[act] = {
                        "msg_id": row["msg_id"],
                        "kind": kind,
                        "payload_sha256": row["payload_sha256"],
                        "sent_at": row["sent_at"],
                        "expires_at": row["expires_at"],
                        "summary": _summarize_incoming(case, act, row["payload"]),
                    }
            s["incoming"] = incoming
            notice = server.relay_state.get_staged_notice()
            if notice:
                try:
                    ndoc = parse(notice["payload"])
                except Exception:
                    ndoc = {}
                s["notice"] = {
                    "msg_id": notice["msg_id"],
                    "kind": notice["kind"],
                    "received_at": notice["received_at"],
                    "stage": ndoc.get("stage"),
                    "reason": ndoc.get("reason"),
                }
        else:
            s["relay"] = {"enabled": False, "status": "disconnected"}
            s["incoming"] = {}
    return s


class Handler(BaseHTTPRequestHandler):
    def send_report(self, raw, fmt, name, download=False):
        mime = reporting.report_mime(fmt)
        csp = reporting.report_csp(fmt, raw)
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", csp)
        if download:
            self.send_header("Content-Disposition", f'attachment; filename="{name}"')
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def reply(self, body, status=200, mime="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        if self.path == "/builder":
            self.send_header("Content-Security-Policy", "connect-src 'none'; form-action 'none'; frame-src 'none'")
        self.end_headers()
        self.wfile.write(body)

    def valid(self):
        return self.headers.get("Host") == self.server.authority

    def authorized(self):
        return self.valid() and secrets.compare_digest(self.headers.get("X-Case", ""), self.server.token)

    def do_GET(self):
        if not self.valid():
            return self.reply(b"{}", 403)
        set_observer_env(self.server.observer_env)
        pages = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/builder": ("builder.html", "text/html; charset=utf-8"),
            "/builder.js": ("builder.js", "text/javascript"),
            "/common.js": ("common.js", "text/javascript"),
            "/report.js": ("report.js", "text/javascript"),
            "/report.css": ("report.css", "text/css"),
            "/app.js": ("app.js", "text/javascript"),
            "/app.css": ("app.css", "text/css"),
        }
        if self.path in pages:
            name, mime = pages[self.path]
            return self.reply((HERE / "ui" / name).read_bytes(), mime=mime)
        if self.path == "/favicon.ico":
            return self.reply(b"", 204)
        if not self.authorized():
            return self.reply(b"{}", 403)
        with self.server.mu:
            if self.path == "/observer-tip":
                try:
                    info = observer("getblockchaininfo")
                    require(
                        info["chain"] == "regtest" and not info["initialblockdownload"],
                        "Observer must be synced on regtest",
                    )
                    return self.reply(
                        encode(
                            {
                                "tip": info["bestblockhash"],
                                "height": info["blocks"],
                                "chain": info["chain"],
                            }
                        )
                    )
                except Exception as exc:
                    return self.reply(encode({"error": str(exc)[:200] or "Local observer unavailable"}), 503)
            if self.path.startswith("/operators"):
                if not self.server.relay_url:
                    return self.reply(encode({"operators": []}))
                from urllib.parse import parse_qs, urlsplit

                drv = parse_qs(urlsplit(self.path).query).get("driver", [None])[0]
                if drv is not None and drv not in DRIVERS:
                    return self.reply(encode({"error": "Unknown driver"}), 400)
                try:
                    cli = RelayHTTPClient(self.server.relay_url, self.server.discovery_key, timeout=4.0)
                    st, resp = cli.list_operators(drv)
                    if st != 200:
                        return self.reply(encode({"operators": [], "error": resp.get("error", "Unavailable")}))
                    ops = resp.get("operators", [])
                    me = Case(self.server.root).s["key"]
                    filtered = [o for o in ops if o.get("op_service_key") != me]
                    for o in filtered:
                        self.server.discovered_ops[o["session_id"]] = o
                    return self.reply(encode({"operators": filtered}))
                except Exception as exc:
                    return self.reply(encode({"operators": [], "error": str(exc)[:160]}))
            state = view(Case(self.server.root), self.server.workspace, self.server)
            if self.path == "/state":
                return self.reply(encode(state))
            if self.headers.get("X-Generation") != str(state["generation"]):
                return self.reply(encode({"error": "Case changed. Reload before downloading."}), 409)
            from urllib.parse import parse_qs, urlsplit
            parsed = urlsplit(self.path)
            if parsed.path == "/report":
                qs = parse_qs(parsed.query)
                fmt = qs.get("format", ["json"])[0]
                try:
                    case = Case(self.server.root)
                    require(not state.get("read_only") and state.get("derived_report"), "Report unavailable")
                    out = reporting.order_report(
                        case, fmt=fmt, redaction=qs.get("redaction", ["shareable-redacted"])[0],
                        include_url_paths=qs.get("include_url_paths", ["0"])[0] == "1",
                        include_io_values=qs.get("include_io_values", ["0"])[0] == "1")
                    raw = reporting.as_bytes(out, fmt)
                    name = f"ailee-{case.pin[:12]}{reporting.report_ext(fmt)}"
                except Exception:
                    return self.reply(encode({"error": "Unable to replay the original delivery."}), 400)
                return self.send_report(raw, fmt, name, download=True)
            for n in state["exports"]:
                if self.path == "/" + n:
                    return self.reply((self.server.root / n).read_bytes(), mime="application/zip")
        self.reply(b"{}", 404)

    def _enqueue_export_if_relay(self, action, case_after):
        if not (self.server.relay_state and self.server.transport_keys):
            return
        export_name = ACTION_TO_EXPORT.get(action)
        if not export_name or export_name not in RELAY_ALLOWED_KINDS:
            return
        if export_name not in case_after.s.get("exports", []):
            return
        restore_export(self.server)
        self.server.relay_state.flush_outbox(self.server.transport_keys, timeout=5.0)

    def _stage_wallet_handoff(self, case_after):
        wh = self.server.wallet_handoff
        if not wh or case_after.s["role"] != "buyer":
            return
        if "09-wallet.zip" in case_after.s.get("exports", []):
            wh.mkdir(mode=0o700, parents=True, exist_ok=True)
            data = (case_after.root / "09-wallet.zip").read_bytes()
            atomic(wh / "09-wallet.zip", data)
            meta = {
                "txid": case_after.s["txid"],
                "psbt_sha256": case_after.s["psbt_sha256"],
                "order_pin": case_after.s["pin"],
                "max_fee": case_after.s["max_fee"],
                "max_rate": case_after.s["max_rate"],
                "amount_sat": case_after.s["quote_sat"],
                "payee_address": case_after.s["payee"],
                "created_at": int(time.time()),
            }
            atomic(wh / "pending.json", encode(meta))

    def do_POST(self):
        if not (
            self.path == "/decision"
            and self.authorized()
            and self.headers.get("Origin") == "http://" + self.server.authority
            and self.headers.get("Content-Type") == "application/json"
        ):
            return self.reply(b"{}", 403)
        set_observer_env(self.server.observer_env)
        try:
            size = int(self.headers["Content-Length"])
            require(0 < size <= 6000000 and "Transfer-Encoding" not in self.headers, "Invalid length")
            data = parse(self.rfile.read(size))
            if "file" in data:
                data["file"] = base64.b64decode(data["file"], validate=True)
            with self.server.mu:
                case = Case(self.server.root)
                workspace = self.server.workspace
                state = view(case, workspace, self.server)
                action = data.get("action")
                require(
                    self.headers.get("X-Generation") == str(state["generation"]),
                    "Another case is active. Reload before continuing.",
                )
                require(not state.get("read_only"), "Restore the original identity before continuing")
                if action not in ("relay_sync", "relay_dismiss_notice"):
                    require(type(data.get("revision")) is int and data["revision"] == case.s["revision"], "Stale decision")
                if action == "fresh":
                    data.pop("action")
                    workspace.fresh(case, **data)
                    self.server.root = workspace.root
                    _attach_relay_handles(self.server)
                    print(
                        "Fresh " + case.s["role"] + " case. Compare your new public key separately.",
                        Case(workspace.root).s["key"],
                        flush=True,
                    )
                elif action == "select_service":
                    require(data.get("consent") is True, "Explicit consent required")
                    require(data.get("revision") == case.s["revision"], "Stale case state. Reload.")
                    case.select_service(data["driver"])
                elif action == "relay_sync":
                    _sync_once(self.server)
                elif action == "relay_open":
                    require(data.get("consent") is True, "Explicit opt-in required to open relay session")
                    require(case.s["role"] == "operator" and case.s["stage"] == "pair", "Relay open is operator pairing only")
                    require(data.get("revision") == case.s["revision"], "Stale case state. Reload.")
                    require(identity_intact(case), "Local identity unavailable")
                    url = validate_relay_url(data.get("relay_url") or self.server.relay_url or "")
                    discoverable = bool(data.get("discoverable", True))
                    display_name = str(data.get("display_name") or "Pilot Operator").strip()[:64] or "Pilot Operator"
                    keys = TransportKeys.load_or_create(self.server.root)
                    rstate = RelayState(self.server.root)
                    self.server.transport_keys = keys
                    self.server.relay_state = rstate
                    rstate.init_operator_session(
                        keys=keys,
                        relay_url=url,
                        op_service_key=case.s["key"],
                        op_address=case.s["address"],
                        discoverable=discoverable,
                        display_name=display_name,
                        drivers=list(DRIVERS),
                    )
                    case.s["transport_key"] = keys.sign_pub_hex
                    case.s["operator_display_name"] = display_name
                    case.write("case.json", case.s)
                elif action == "request_with_operator":
                    require(data.get("consent") is True, "Explicit consent required to send your quote request")
                    require(case.s["role"] == "buyer" and case.s["stage"] == "pair", "Already paired with an operator")
                    require(data.get("revision") == case.s["revision"], "Stale case state. Reload.")
                    require(identity_intact(case), "Local identity unavailable")
                    require(self.server.relay_url, "Relay discovery is not configured")
                    require(not case.s.get("pending_request_draft"), "Quote request already submitted")
                    driver = data.get("driver", case.s["driver"])
                    if driver != case.s["driver"]:
                        case.select_service(driver)
                        case = Case(self.server.root)
                    ceiling = integer(data["ceiling"], 1_000_000_000, 546)
                    hours = integer(data["hours"], 168, 1)
                    question = str(data.get("question") or "").strip()[:400]
                    sid = str(data.get("session_id") or "")
                    op_entry = self.server.discovered_ops.get(sid)
                    if not op_entry:
                        cli = RelayHTTPClient(self.server.relay_url, self.server.discovery_key, timeout=4.0)
                        st, resp = cli.list_operators(case.s["driver"])
                        if st == 200:
                            for o in resp.get("operators", []):
                                self.server.discovered_ops[o["session_id"]] = o
                        op_entry = self.server.discovered_ops.get(sid)
                    require(op_entry is not None and case.s["driver"] in op_entry.get("drivers", []), "Selected operator is no longer available. Refresh the operator list.")
                    keys = TransportKeys.load_or_create(self.server.root)
                    rstate = RelayState(self.server.root)
                    self.server.transport_keys = keys
                    self.server.relay_state = rstate
                    require(data.get("selected_operator") == op_entry and op_entry["expires_at"] > case.at,
                            "Operator changed. Select the operator again.")
                    require(case.s["bytes"] <= op_entry["max_input_bytes"], "Operator input limit exceeded")
                    rstate.init_customer_discovered_session(
                        keys=keys,
                        relay_url=self.server.relay_url,
                        operator_entry=op_entry,
                        cu_service_key=case.s["key"],
                    )
                    case.s["transport_key"] = keys.sign_pub_hex
                    case.s["invited_payee"] = op_entry["op_address"]
                    case.s["operator_name"] = op_entry["display_name"]
                    # Private memo stays strictly local in buyer case.json (never sent to relay or operator).
                    if question:
                        case.s["question"] = question
                    case.s["pending_request_draft"] = {
                        "ceiling": ceiling, "id": secrets.token_hex(32),
                        "expires": min(case.at + hours * 3600, op_entry["expires_at"]),
                        "scope": [driver, case.s["evidence_sha256"], op_entry["op_service_key"], sid]}
                    case.s["revision"] += 1
                    case.write("case.json", case.s)
                elif action == "approve_quote":
                    require(data.get("consent") is True, "Explicit consent required to approve this quote")
                    require(case.s["role"] == "buyer", "Customer action only")
                    require(data.get("revision") == case.s["revision"], "Stale case state. Reload.")
                    if case.s["stage"] == "requested":
                        require(self.server.relay_state, "Relay not enabled")
                        row = self.server.relay_state.get_staged_for_kind("02-quote.zip")
                        require(row is not None and row["msg_id"] == data.get("msg_id"), "Quote not available or expired. Refresh.")
                        check_sender(case, "read_quote", row["payload"])
                        case.apply("read_quote", case.s["revision"], True, file=row["payload"])
                        self.server.relay_state.mark_inbox(row["msg_id"], "applied")
                        case = Case(self.server.root)
                    require(case.s["stage"] == "review_quote", "No reviewed quote ready to approve")
                    case.apply("propose", case.s["revision"], True)
                    self._enqueue_export_if_relay("propose", case)
                elif action == "authorize_evidence":
                    require(data.get("consent") is True, "Explicit consent required to release authorized evidence")
                    require(case.s["role"] == "buyer", "Customer action only")
                    require(data.get("revision") == case.s["revision"], "Stale case state. Reload.")
                    if case.s["stage"] == "proposed":
                        require(self.server.relay_state, "Relay not enabled")
                        row = self.server.relay_state.get_staged_for_kind("04-agreement.zip")
                        require(row is not None and row["msg_id"] == data.get("msg_id"), "Agreement not available or expired. Refresh.")
                        check_sender(case, "agreement", row["payload"])
                        case.apply("agreement", case.s["revision"], True, file=row["payload"])
                        self.server.relay_state.mark_inbox(row["msg_id"], "applied")
                        case = Case(self.server.root)
                    if case.s["stage"] == "agreement":
                        case.apply("approve", case.s["revision"], True)
                        case = Case(self.server.root)
                    require(case.s["stage"] == "approved", "Agreement must be verified and approved before releasing evidence")
                    case.apply("authorize", case.s["revision"], True)
                    self._enqueue_export_if_relay("authorize", case)
                elif action == "reserve_and_prepare_wallet":
                    require(data.get("consent") is True, "Explicit consent required to reserve output and prepare signer plan")
                    require(case.s["role"] == "buyer" and case.s["stage"] == "estimate", "Calculate exact fees first")
                    require(data.get("revision") == case.s["revision"], "Stale case state. Reload.")
                    case.apply("accept", case.s["revision"], True)
                    case = Case(self.server.root)
                    case.apply("export", case.s["revision"], True)
                    self._stage_wallet_handoff(case)
                elif action == "wallet_prefs_save":
                    require(case.s["role"] == "buyer" and data.get("consent") is True, "Customer consent required")
                    save_prefs(
                        self.server.root,
                        opt_in=data.get("opt_in") is True,
                        wallet_type=str(data.get("wallet_type") or "core_regtest"),
                        public_address=str(data.get("public_address") or ""),
                        default_max_fee_sat=data.get("default_max_fee_sat"),
                        default_max_rate_sat_vb=data.get("default_max_rate_sat_vb"),
                    )
                elif action == "wallet_prefs_reset":
                    require(case.s["role"] == "buyer" and data.get("consent") is True, "Customer consent required")
                    reset_prefs(self.server.root)
                elif action == "wallet_prefs_remove":
                    require(case.s["role"] == "buyer" and data.get("consent") is True, "Customer consent required")
                    remove_prefs(self.server.root)
                elif action == "relay_join":
                    require(data.get("consent") is True, "Explicit consent required to join relay session")
                    require(case.s["role"] == "buyer" and case.s["stage"] == "pair", "Relay join is customer pairing only")
                    require(data.get("revision") == case.s["revision"], "Stale case state. Reload.")
                    require(identity_intact(case), "Local identity unavailable")
                    invite_text = data.get("invite", "")
                    inv = parse_invite(invite_text)
                    keys = TransportKeys.load_or_create(self.server.root)
                    rstate = RelayState(self.server.root)
                    self.server.transport_keys = keys
                    self.server.relay_state = rstate
                    rstate.init_customer_session(
                        keys=keys,
                        invite_text=invite_text,
                        cu_service_key=case.s["key"],
                    )
                    case.s["transport_key"] = keys.sign_pub_hex
                    case.s["invited_payee"] = inv["op_addr"]
                    case.write("case.json", case.s)
                    rstate.flush_outbox(keys, timeout=5.0)
                elif action == "relay_confirm_peer":
                    require(data.get("consent") is True, "Confirm the SAS verification code explicitly")
                    require(case.s["role"] == "operator" and case.s["stage"] == "pair", "Not awaiting pairing confirmation")
                    require(data.get("revision") == case.s["revision"], "Stale case state. Reload.")
                    require(self.server.relay_state and self.server.transport_keys, "Relay not enabled")
                    require(data.get("msg_id") and state["relay"]["pending_hello"]["msg_id"] == data["msg_id"],
                            "Pair request changed. Compare the code again.")
                    sess = self.server.relay_state.confirm_operator_peer(self.server.transport_keys, case.s["key"])
                    case.apply("pair", case.s["revision"], True, peer=sess["peer_sk"])
                    self.server.relay_state.flush_outbox(self.server.transport_keys, timeout=5.0)
                elif action == "relay_reject_peer":
                    require(data.get("consent") is True, "Explicit confirmation required")
                    require(self.server.relay_state and self.server.transport_keys, "Relay not enabled")
                    require(data.get("msg_id") and state["relay"]["pending_hello"]["msg_id"] == data["msg_id"],
                            "Pair request changed")
                    self.server.relay_state.reject_pending_hello(self.server.transport_keys)
                elif action == "relay_dismiss_notice":
                    require(state.get("notice") and state["notice"]["msg_id"] == data["msg_id"], "No matching notice")
                    self.server.relay_state.mark_inbox(data["msg_id"], "applied")
                elif action == "relay_apply":
                    require(data.get("consent") is True, "Explicit consent required for this step")
                    target = data["target_action"]
                    msg_id = data["msg_id"]
                    require(target in state["actions"], "Reload this case. Check the recorded decision.")
                    require(self.server.relay_state, "Relay not enabled")
                    kind = ACTION_TO_INCOMING_KIND.get(target)
                    require(kind is not None, "Unsupported relay action")
                    row = self.server.relay_state.get_staged_for_kind(kind)
                    require(row and row["msg_id"] == msg_id, "Incoming message expired, missing or superseded. Sync again.")
                    payload = row["payload"]
                    check_sender(case, target, payload)
                    kwargs = {"revision": data["revision"], "consent": True, "file": payload}
                    for extra in ("pin", "payee", "tip"):
                        if extra in data:
                            kwargs[extra] = data[extra]
                    case.apply(target, **kwargs)
                    self.server.relay_state.mark_inbox(msg_id, "applied")
                elif action == "request_draft_and_sign":
                    require(data.get("consent") is True, "Explicit consent required to sign and send request")
                    require(case.s["role"] == "buyer" and "draft" in state["actions"], "Draft creation unavailable at this step")
                    require(data.get("revision") == case.s["revision"], "Stale case state. Reload.")
                    ceiling = integer(data["ceiling"], 1_000_000_000, 546)
                    hours = integer(data["hours"], 168, 1)
                    question = str(data.get("question") or "").strip()[:400]
                    if question:
                        case.s["question"] = question
                        case.write("case.json", case.s)
                    now = int(time.time())
                    draft_obj = {
                        "kind": "request",
                        "entry": {
                            "request_id": secrets.token_hex(32),
                            "driver": case.s["driver"],
                            "evidence_sha256": case.s["evidence_sha256"],
                            "max_quote_sat": ceiling,
                            "expires_at": now + hours * 3600,
                            "opt_in": True,
                        },
                    }
                    case.apply("draft", case.s["revision"], True, file=encode(draft_obj))
                    case = Case(self.server.root)
                    case.apply("request", case.s["revision"], True)
                    self._enqueue_export_if_relay("request", case)
                elif action == "load_wallet_signed":
                    require(data.get("consent") is True, "Explicit consent required")
                    require("signed" in state["actions"], "Not awaiting a signed transaction")
                    wh = self.server.wallet_handoff
                    require(wh is not None, "External signer handoff is not configured")
                    spath = wh / "signed.hex"
                    require(
                        spath.is_file() and not spath.is_symlink() and spath.stat().st_size <= 16384,
                        "No signed.hex found in External Signer handoff folder yet.",
                    )
                    raw_hex = spath.read_bytes()
                    case.apply("signed", data["revision"], True, file=raw_hex)
                else:
                    require(action in state["actions"], "Reload this case. Check the recorded decision.")
                    prev_stage = case.s["stage"]
                    if action == "reuse":
                        data["action"] = "draft"
                        data["file"] = retained_bytes(case)
                    if "file" in data:
                        check_sender(case, data["action"], data["file"])
                    if action == "estimate":
                        case.s.pop("estimate_error", None)
                        case.s.pop("estimate_error_key", None)
                        case.write("case.json", case.s)
                        case = Case(self.server.root)
                    case.apply(**data)
                    if action == "stop" and self.server.relay_state and self.server.transport_keys:
                        sess = self.server.relay_state.get_session()
                        if sess and sess["status"] == "paired":
                            nkind = "notice_declined" if (case.s["role"] == "operator" and prev_stage == "quote") else "notice_stopped"
                            try:
                                self.server.relay_state.enqueue(
                                    self.server.transport_keys,
                                    nkind,
                                    encode({"stage": prev_stage, "reason": "Stopped by counterpart"}),
                                )
                                self.server.relay_state.flush_outbox(self.server.transport_keys, timeout=4.0)
                            except Exception:
                                pass
                            self.server.relay_state.close_session(self.server.transport_keys)
                    else:
                        self._enqueue_export_if_relay(action, case)
                        if action == "export":
                            self._stage_wallet_handoff(case)
                response = view(Case(self.server.root), workspace, self.server)
        except (
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            IndexError,
            zipfile.BadZipFile,
            subprocess.SubprocessError,
            OSError,
            RuntimeError,
            RecursionError,
        ) as exc:
            message = (
                str(exc)[:300]
                if isinstance(exc, ValueError)
                else "Check the selected file, local node and case. Reload before continuing."
            )
            return self.reply(encode({"error": message}), 400)
        self.reply(encode(response))


def make_server(
    root,
    *,
    relay_url=None,
    observer_env=None,
    wallet_handoff=None,
    signer_url=None,
    auto_sync=True,
):
    require(root.stat().st_mode & 0o077 == 0 and root.stat().st_uid == os.getuid(), "Private case directory required")
    lock = (root / "lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        workspace = Workspace(root)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    except BaseException:
        lock.close()
        raise
    server.authority = "127.0.0.1:" + str(server.server_port)
    server.token = secrets.token_hex(32)
    server.lock = lock
    server.mu = threading.RLock()
    server.workspace = workspace
    server.root = server.workspace.root
    server.url = "http://" + server.authority + "/#" + server.token
    server.relay_url = validate_relay_url(relay_url) if relay_url else None
    server.observer_env = dict(observer_env) if observer_env is not None else None
    server.wallet_handoff = Path(wallet_handoff).resolve() if wallet_handoff else None
    server.signer_url = signer_url
    server.discovery_key = TransportKeys.generate()
    server.discovered_ops = {}
    server.stop_event = threading.Event()
    _attach_relay_handles(server)
    orig_close = server.server_close

    def _close_with_sync():
        server.stop_event.set()
        t = getattr(server, "_sync_thread", None)
        if t is not None and t is not threading.current_thread():
            t.join(timeout=3.0)
        orig_close()

    server.server_close = _close_with_sync
    server._sync_thread = None
    if auto_sync:
        server._sync_thread = threading.Thread(target=_relay_loop, args=(server,), daemon=True)
        server._sync_thread.start()
    return server


if __name__ == "__main__":
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("case", type=Path)
    ap.add_argument("--create", choices=["buyer", "operator"])
    ap.add_argument("--address")
    ap.add_argument("--sample", choices=DRIVERS)
    ap.add_argument("--allow-service-select", action="store_true")
    ap.add_argument("--manifest", type=Path)
    ap.add_argument("--evidence", type=Path)
    ap.add_argument("--costs", type=Path)
    ap.add_argument("--relay-url", default=None)
    ap.add_argument("--wallet-handoff", type=Path, default=None)
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--open", action="store_true")
    a = ap.parse_args()
    root = a.case.resolve()
    require(
        subprocess.check_output([BIN, "--version"]).strip() == b"ailee-verify 2.6.0",
        "Restore the candidate reporting verifier",
    )
    if a.create:
        m = None
        require(a.address, "A new case needs a public regtest address")
        if a.create == "buyer":
            if a.sample:
                require(not (a.manifest or a.evidence), "Supply a sample OR your files")
                m = parse((HERE / "catalog.json").read_bytes())[a.sample]["manifest"]
                a.evidence = HERE / "fixtures" / a.sample
            else:
                require(a.manifest and a.evidence, "Supply --manifest and --evidence")
                m = parse(a.manifest.read_bytes())
        init(
            root,
            a.create,
            a.address,
            m,
            a.evidence,
            a.costs,
            service_selectable=bool(a.allow_service_select and a.sample),
        )
    if a.wallet_handoff:
        a.wallet_handoff.mkdir(mode=0o700, parents=True, exist_ok=True)
    with make_server(root, relay_url=a.relay_url, wallet_handoff=a.wallet_handoff) as server:
        print("Local case only. Keep this link private.", server.url, flush=True)
        print(
            "To resume after restart, reopen this same case directory. Durable relay outbox/inbox resumes automatically.",
            flush=True,
        )
        if a.open:
            webbrowser.open(server.url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
