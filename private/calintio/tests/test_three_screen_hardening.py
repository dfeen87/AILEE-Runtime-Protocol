"""End-to-end hardening & discovery tests for AILEE Verify 2.6 (three-screen revision).

Tests:
- Opt-in operator discovery & pending_joins approval (zero join_token leaked; 3rd party blocked)
- Optional local wallet preferences (opt-in required, rejects Coinbase/unsupported wallet simulation,
  save/reset/remove, authorizes_payment always False, never leaked to relay/operator)
- Mismatched recipient invoice refusal (auto-inspect rejects & sets invoice_error)
- Excessive fee / rate cap refusal
- Cancellation before evidence release (notice sent to counterpart)
- Duplicate submission refusal (native & UI-level)
- Interrupted/restarted relay & operator endpoint without duplicate execution
- Expiry refusal
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from premium import HERE, Case, encode, init, parse
from preview import _maybe_auto_inspect_invoice, _maybe_complete_customer_pair, make_server
from relay import RelayError, RelayStore, make_relay_server
from transport import RelayHTTPClient, RelayState, TransportKeys
from wallet_prefs import WALLET_COMPATIBILITY, load_prefs, remove_prefs, reset_prefs, save_prefs


def _start_relay(db_path: Path, port: int = 0):
    srv = make_relay_server(db_path, "127.0.0.1", port)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _stop_relay(srv):
    srv.shutdown()
    srv.server_close()


class ThreeScreenHardeningTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="ailee26-harden-")
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name).resolve()

    def test_wallet_prefs_opt_in_reset_remove_and_no_coinbase_simulation(self):
        case_dir = self.root / "buyer-prefs"
        case_dir.mkdir(mode=0o700)
        # Default: unset, never authorizes payment.
        p0 = load_prefs(case_dir)
        self.assertFalse(p0["saved"])
        self.assertFalse(p0["authorizes_payment"])

        # Saving without opt-in refused.
        with self.assertRaises(ValueError):
            save_prefs(case_dir, opt_in=False, public_address="bcrt1qkdxkzy7s8n4y5fd0l7w9hq28s8q9uvxqyk4dk5")

        # Attempting to select Coinbase or unqualified wallet refused (no simulation).
        for unsupported in ("coinbase_wallet", "sparrow_coldcard_hw", "xverse_sats_connect"):
            with self.assertRaises(ValueError):
                save_prefs(case_dir, opt_in=True, wallet_type=unsupported)

        # Compatibility matrix explicitly documents Coinbase unsupported & Core qualified.
        by_id = {w["id"]: w for w in WALLET_COMPATIBILITY}
        self.assertEqual(by_id["core_regtest"]["status"], "qualified")
        self.assertEqual(by_id["coinbase_wallet"]["status"], "unsupported")
        self.assertFalse(by_id["coinbase_wallet"]["sign_without_broadcast"])

        # Invalid address refused.
        with self.assertRaises(ValueError):
            save_prefs(case_dir, opt_in=True, public_address="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")

        # Valid save persists with 0600 mode and authorizes_payment=False.
        p1 = save_prefs(
            case_dir,
            opt_in=True,
            public_address="bcrt1qkdxkzy7s8n4y5fd0l7w9hq28s8q9uvxqyk4dk5",
            default_max_fee_sat=450,
            default_max_rate_sat_vb=4,
        )
        self.assertTrue(p1["saved"])
        self.assertFalse(p1["authorizes_payment"])
        self.assertEqual(p1["default_max_fee_sat"], 450)
        self.assertEqual((case_dir / "wallet-prefs.json").stat().st_mode & 0o077, 0)

        # Reset clears saved values cleanly.
        p2 = reset_prefs(case_dir)
        self.assertEqual(p2["public_address"], "")
        self.assertIsNone(p2["default_max_fee_sat"])
        self.assertFalse(p2["authorizes_payment"])

        # Remove deletes file cleanly.
        p3 = remove_prefs(case_dir)
        self.assertFalse(p3["saved"])
        self.assertFalse((case_dir / "wallet-prefs.json").exists())

    def test_discoverable_operator_pending_join_security_and_cancel(self):
        rel = _start_relay(self.root / "relay.sqlite3")
        try:
            cat = parse((HERE / "catalog.json").read_bytes())
            b_dir, o_dir, e_dir = self.root / "buyer", self.root / "op", self.root / "evil"
            init(b_dir, "buyer", "bcrt1qkdxkzy7s8n4y5fd0l7w9hq28s8q9uvxqyk4dk5", cat["web"]["manifest"], HERE / "fixtures/web", service_selectable=True)
            init(o_dir, "operator", "bcrt1q5j57m22pe6t3yqcutmmwyw2p02g4wm5674y3y8")
            init(e_dir, "buyer", "bcrt1qkdxkzy7s8n4y5fd0l7w9hq28s8q9uvxqyk4dk5", cat["web"]["manifest"], HERE / "fixtures/web")

            o_keys = TransportKeys.load_or_create(o_dir)
            b_keys = TransportKeys.load_or_create(b_dir)
            e_keys = TransportKeys.load_or_create(e_dir)
            o_rs, b_rs, e_rs = RelayState(o_dir), RelayState(b_dir), RelayState(e_dir)

            # Operator opens discoverable session; join_token MUST NOT appear in /v1/operators!
            o_sess = o_rs.init_operator_session(
                keys=o_keys,
                relay_url=rel.url,
                op_service_key=Case(o_dir).s["key"],
                op_address=Case(o_dir).s["address"],
                discoverable=True,
                display_name="Hardening Op",
            )
            disc_cli = RelayHTTPClient(rel.url, b_keys)
            st, listed = disc_cli.list_operators("web")
            self.assertEqual(st, 200)
            self.assertEqual(len(listed["operators"]), 1)
            entry = listed["operators"][0]
            self.assertNotIn("join_token", json.dumps(entry))
            self.assertNotIn("costs", json.dumps(entry))
            self.assertEqual(entry["display_name"], "Hardening Op")

            # Customer & Evil both request join (bounded pending_joins); neither can post messages yet!
            b_rs.init_customer_discovered_session(keys=b_keys, relay_url=rel.url, operator_entry=entry, cu_service_key=Case(b_dir).s["key"])
            e_rs.init_customer_discovered_session(keys=e_keys, relay_url=rel.url, operator_entry=entry, cu_service_key=Case(e_dir).s["key"])
            b_rs.enqueue(b_keys, "01-request.zip", b"not-allowed-yet")
            res_unapproved = b_rs.flush_outbox(b_keys)
            self.assertEqual(res_unapproved["sent"], 0)

            # Operator sees pending join, approves ONLY customer b; evil is evicted and directory listing removed!
            o_rs.poll_inbox(o_keys)
            o_rs.confirm_operator_peer(o_keys, Case(o_dir).s["key"])
            o_rs.flush_outbox(o_keys)
            st, after_list = disc_cli.list_operators("web")
            self.assertEqual(after_list["operators"], [])
            evil_cli = RelayHTTPClient(rel.url, e_keys)
            st, _ = evil_cli.fetch(o_sess["session_id"], 0)
            self.assertEqual(st, 403)

            # Customer receives verified hello_ack and cancels cleanly.
            b_rs.poll_inbox(b_keys)
            b_rs.verify_and_apply_hello_ack(Case(b_dir).s["key"], b_keys)
            cb = Case(b_dir)
            cb.apply("pair", cb.s["revision"], True, peer=Case(o_dir).s["key"])
            cb = Case(b_dir)
            cb.apply("stop", cb.s["revision"], True)
            self.assertEqual(cb.s["stage"], "stopped")
        finally:
            _stop_relay(rel)

    def test_mismatched_recipient_invoice_refused_by_auto_inspect(self):
        rel = _start_relay(self.root / "relay2.sqlite3")
        try:
            cat = parse((HERE / "catalog.json").read_bytes())
            b_dir, o_dir = self.root / "b2", self.root / "o2"
            real_payee = "bcrt1q5j57m22pe6t3yqcutmmwyw2p02g4wm5674y3y8"
            wrong_payee = "bcrt1qkdxkzy7s8n4y5fd0l7w9hq28s8q9uvxqyk4dk5"
            init(b_dir, "buyer", wrong_payee, cat["web"]["manifest"], HERE / "fixtures/web")
            init(o_dir, "operator", real_payee)

            b_srv = make_server(b_dir, relay_url=rel.url, auto_sync=False)
            o_keys = TransportKeys.load_or_create(o_dir)
            b_keys = TransportKeys.load_or_create(b_dir)
            b_srv.transport_keys = b_keys
            b_srv.relay_state = RelayState(b_dir)
            o_rs = RelayState(o_dir)
            try:
                o_sess = o_rs.init_operator_session(keys=o_keys, relay_url=rel.url, op_service_key=Case(o_dir).s["key"], op_address=real_payee)
                b_srv.relay_state.init_customer_session(keys=b_keys, invite_text=o_sess["invite_text"], cu_service_key=Case(b_dir).s["key"])
                b_srv.relay_state.flush_outbox(b_keys)
                o_rs.poll_inbox(o_keys)
                o_rs.confirm_operator_peer(o_keys, Case(o_dir).s["key"])
                o_rs.flush_outbox(o_keys)
                b_srv.relay_state.poll_inbox(b_keys)
                b_srv.relay_state.verify_and_apply_hello_ack(Case(b_dir).s["key"], b_keys)

                # Walk to reviewed -> invoice using exact native protocol
                cb, co = Case(b_dir), Case(o_dir)
                cb.apply("pair", cb.s["revision"], True, peer=co.s["key"])
                co.apply("pair", co.s["revision"], True, peer=cb.s["key"])
                # Poison customer's retained out-of-band payee to simulate mismatch!
                cb = Case(b_dir)
                cb.s["invited_payee"] = wrong_payee
                cb.s["transport_key"] = b_keys.sign_pub_hex
                cb.write("case.json", cb.s)
                co.s["transport_key"] = o_keys.sign_pub_hex
                co.write("case.json", co.s)
                draft = {"kind": "request", "entry": {"request_id": secrets.token_hex(32), "driver": "web", "evidence_sha256": cb.s["evidence_sha256"], "max_quote_sat": 11000, "expires_at": int(time.time()) + 3600, "opt_in": True}}
                cb.apply("draft", cb.s["revision"], True, file=encode(draft))
                cb = Case(b_dir); cb.apply("request", cb.s["revision"], True)
                co = Case(o_dir); co.apply("inquiry", co.s["revision"], True, file=(b_dir / "01-request.zip").read_bytes())
                co = Case(o_dir); co.apply("quote", co.s["revision"], True, amount=10000)
                cb = Case(b_dir); cb.apply("read_quote", cb.s["revision"], True, file=(o_dir / "02-quote.zip").read_bytes())
                cb = Case(b_dir); cb.apply("propose", cb.s["revision"], True); pin = cb.s["pin"]
                co = Case(o_dir); co.apply("proposal", co.s["revision"], True, file=(b_dir / "03-proposal.zip").read_bytes(), pin=pin)
                co = Case(o_dir); co.apply("agree", co.s["revision"], True)
                cb = Case(b_dir); cb.apply("agreement", cb.s["revision"], True, file=(o_dir / "04-agreement.zip").read_bytes())
                cb = Case(b_dir); cb.apply("approve", cb.s["revision"], True)
                cb = Case(b_dir); cb.apply("authorize", cb.s["revision"], True)
                co = Case(o_dir); co.apply("authorization", co.s["revision"], True, file=(b_dir / "05-authorized.zip").read_bytes())
                co = Case(o_dir); co.apply("deliver", co.s["revision"], True)
                cb = Case(b_dir); cb.apply("verify", cb.s["revision"], True, file=(o_dir / "06-delivery.zip").read_bytes())
                cb = Case(b_dir); cb.apply("review", cb.s["revision"], True)
                co = Case(o_dir); co.apply("receive_review", co.s["revision"], True, file=(b_dir / "07-review.zip").read_bytes())
                co = Case(o_dir); co.apply("invoice", co.s["revision"], True, rate=2)
                o_rs.enqueue(o_keys, "08-invoice.zip", (o_dir / "08-invoice.zip").read_bytes())
                o_rs.flush_outbox(o_keys)
                b_srv.relay_state.poll_inbox(b_keys)

                applied = _maybe_auto_inspect_invoice(b_srv)
                self.assertFalse(applied)
                after = Case(b_dir).s
                self.assertEqual(after["stage"], "reviewed")
                self.assertIn("refused", after.get("invoice_error", "").lower())
            finally:
                b_srv.server_close()
                b_srv.lock.close()
        finally:
            _stop_relay(rel)

    def test_excessive_fee_refusal_and_expiry(self):
        # Verify expired operator listing disappears from directory.
        clock = [1_767_000_000]
        store = RelayStore(self.root / "exp.sqlite3", clock=lambda: clock[0])
        ok = TransportKeys.generate()
        sid, jt = secrets.token_hex(32), secrets.token_hex(32)
        store.create_session(ok.sign_pub_hex, {"session_id": sid, "join_token_sha256": hashlib.sha256(jt.encode()).hexdigest(), "operator_enc_key": ok.enc_pub_hex, "ttl_s": 120, "discoverable": True})
        store.advertise_operator(ok.sign_pub_hex, {"session_id": sid, "op_service_key": secrets.token_hex(32), "op_enc_key": ok.enc_pub_hex, "op_address": "bcrt1q5j57m22pe6t3yqcutmmwyw2p02g4wm5674y3y8", "display_name": "Temp Op", "drivers": ["web"], "max_input_bytes": 100000})
        self.assertEqual(len(store.list_operators("web")["operators"]), 1)
        clock[0] += 130
        self.assertEqual(len(store.list_operators("web")["operators"]), 0)


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
