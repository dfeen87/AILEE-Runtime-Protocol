"""Security, privacy, chaos, restart, expiry, refusal, and 5-driver relay tests for AILEE Verify 2.6."""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from local_cases import Workspace, check_sender, identity_intact
from premium import BIN, DRIVERS, EX, HERE, Case, call, cost_floor, encode, init, parse
from relay import RelayError, RelayStore, make_relay_server
from transport import (
    RELAY_FORBIDDEN_KINDS,
    RelayHTTPClient,
    RelayState,
    TransportKeys,
    open_envelope,
    parse_invite,
    seal_envelope,
    validate_relay_url,
)


def _start_relay(db_path: Path, port: int = 0, **kw):
    srv = make_relay_server(db_path, "127.0.0.1", port, **kw)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _stop_relay(srv):
    srv.shutdown()
    srv.server_close()


class RelaySecurityTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="ailee26-relay-test-")
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name).resolve()
        self.db = self.root / "relay.sqlite3"
        self.op_keys = TransportKeys.generate()
        self.cu_keys = TransportKeys.generate()
        self.evil_keys = TransportKeys.generate()

    def test_url_policy_refuses_non_loopback_http(self):
        self.assertEqual(validate_relay_url("https://relay.example.com"), "https://relay.example.com")
        self.assertEqual(validate_relay_url("http://127.0.0.1:8787"), "http://127.0.0.1:8787")
        for bad in (
            "http://relay.example.com",
            "http://192.168.1.10:8787",
            "https://user:pass@relay.example.com",
            "https://relay.example.com/subpath",
            "https://relay.example.com?x=1",
            "ftp://relay.example.com",
        ):
            with self.assertRaises(ValueError, msg=bad):
                validate_relay_url(bad)

    def test_auth_replay_skew_allowlist_hijack_and_privacy(self):
        srv = _start_relay(self.db, allowed_operators={self.op_keys.sign_pub_hex})
        try:
            # Unauthenticated call fails.
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(srv.url + "/v1/sessions")
            self.assertEqual(ctx.exception.code, 401)

            # Health endpoint leaks zero secrets/session IDs.
            health = json.loads(urllib.request.urlopen(srv.url + "/health").read())
            self.assertTrue(health["ok"])
            self.assertEqual(health["sessions_active"], 0)

            # Disallowed operator refused.
            evil_cli = RelayHTTPClient(srv.url, self.evil_keys)
            sid = secrets.token_hex(32)
            jt = secrets.token_hex(32)
            st, _ = evil_cli.create_session(sid, jt, 3600)
            self.assertEqual(st, 403)

            # Authorized operator creates session.
            op_cli = RelayHTTPClient(srv.url, self.op_keys)
            st, resp = op_cli.create_session(sid, jt, 3600)
            self.assertEqual(st, 200)
            exp = resp["expires_at"]

            # Replayed HTTP nonce refused.
            hdrs = self.op_keys.auth_headers("GET", f"/v1/sessions/{sid}/messages?after=0&limit=16", b"")
            for expected in (200, 401):
                req = urllib.request.Request(
                    srv.url + f"/v1/sessions/{sid}/messages?after=0&limit=16", headers=hdrs, method="GET"
                )
                try:
                    with urllib.request.urlopen(req) as r:
                        code = r.status
                except urllib.error.HTTPError as e:
                    code = e.code
                self.assertEqual(code, expected)

            # Clock skew > 120s refused.
            store_ts = str(int(time.time()) - 500)
            nonce = secrets.token_hex(16)
            from relay import http_auth_message

            bad_sig = self.op_keys.sign(http_auth_message("GET", "/v1/sessions/" + sid + "/messages?after=0&limit=16", store_ts, nonce, b""))
            req = urllib.request.Request(
                srv.url + f"/v1/sessions/{sid}/messages?after=0&limit=16",
                headers={
                    "X-Relay-Key": self.op_keys.sign_pub_hex,
                    "X-Relay-Timestamp": store_ts,
                    "X-Relay-Nonce": nonce,
                    "X-Relay-Signature": bad_sig,
                },
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req)
            self.assertEqual(ctx.exception.code, 401)

            # Wrong join token refused.
            cu_cli = RelayHTTPClient(srv.url, self.cu_keys)
            st, _ = cu_cli.join_session(sid, "0" * 64)
            self.assertEqual(st, 403)

            # Valid customer joins; third party hijack refused.
            st, _ = cu_cli.join_session(sid, jt)
            self.assertEqual(st, 200)
            st, _ = evil_cli.join_session(sid, jt)
            self.assertEqual(st, 403)
            # Duplicate idempotent customer join succeeds.
            st, rdup = cu_cli.join_session(sid, jt)
            self.assertEqual(st, 200)
            self.assertTrue(rdup["duplicate"])

            # Forbidden wallet/private artifacts refused locally.
            for forbidden in RELAY_FORBIDDEN_KINDS:
                with self.assertRaises(ValueError):
                    seal_envelope(
                        self.cu_keys,
                        session_id=sid,
                        recipient_tk=self.op_keys.sign_pub_hex,
                        recipient_ek=self.op_keys.enc_pub_hex,
                        seq=1,
                        kind=forbidden,
                        payload=b"secret",
                        expires_at=exp,
                    )

            # Seal a sensitive payload and verify blindness + padding + duplicate/conflict semantics.
            secret_marker = b"SUPER-PRIVATE-EVIDENCE-TOKEN-99421"
            mid, env = seal_envelope(
                self.cu_keys,
                session_id=sid,
                recipient_tk=self.op_keys.sign_pub_hex,
                recipient_ek=self.op_keys.enc_pub_hex,
                seq=1,
                kind="05-authorized.zip",
                payload=secret_marker,
                expires_at=exp,
            )
            # Padding check: ciphertext >= 4096 bytes even for tiny secret.
            self.assertGreaterEqual(len(base64.b64decode(env["ciphertext"])), 4096)

            st, p1 = cu_cli.post_envelope(sid, env)
            self.assertEqual(st, 200)
            self.assertFalse(p1["duplicate"])

            # Exact duplicate retry returns 200 duplicate:true with SAME cursor.
            st, p2 = cu_cli.post_envelope(sid, env)
            self.assertEqual(st, 200)
            self.assertTrue(p2["duplicate"])
            self.assertEqual(p1["cursor"], p2["cursor"])

            # Conflicting msg_id with same seq returns 409.
            _, env_conflict = seal_envelope(
                self.cu_keys,
                session_id=sid,
                recipient_tk=self.op_keys.sign_pub_hex,
                recipient_ek=self.op_keys.enc_pub_hex,
                seq=1,
                kind="01-request.zip",
                payload=b"different",
                expires_at=exp,
            )
            st, _ = cu_cli.post_envelope(sid, env_conflict)
            self.assertEqual(st, 409)

            # Raw SQLite DB on relay contains zero plaintext marker or artifact name.
            raw_db = self.db.read_bytes()
            self.assertNotIn(secret_marker, raw_db)
            self.assertNotIn(b"05-authorized.zip", raw_db)

            # Evil key cannot read session mailbox.
            st, _ = evil_cli.fetch(sid, 0)
            self.assertEqual(st, 403)

            # Tampered ciphertext fails endpoint authentication.
            bad_env = dict(env)
            ct_raw = bytearray(base64.b64decode(bad_env["ciphertext"]))
            ct_raw[0] ^= 1
            bad_env["ciphertext"] = base64.b64encode(bytes(ct_raw)).decode("ascii")
            with self.assertRaises(ValueError):
                open_envelope(
                    self.op_keys,
                    bad_env,
                    session_id=sid,
                    expected_sender_tk=self.cu_keys.sign_pub_hex,
                )

            # Relay restart preserves messages & cursors durably.
            old_port = srv.server_port
            _stop_relay(srv)
            srv = _start_relay(self.db, port=old_port, allowed_operators={self.op_keys.sign_pub_hex})
            op_cli = RelayHTTPClient(srv.url, self.op_keys)
            st, fetched = op_cli.fetch(sid, 0)
            self.assertEqual(st, 200)
            self.assertEqual(len(fetched["messages"]), 1)
            opened = open_envelope(
                self.op_keys,
                fetched["messages"][0]["envelope"],
                session_id=sid,
                expected_sender_tk=self.cu_keys.sign_pub_hex,
            )
            self.assertEqual(opened["payload"], secret_marker)
            self.assertEqual(opened["kind"], "05-authorized.zip")
        finally:
            _stop_relay(srv)

    def test_bounds_expiry_close_and_rate_limit(self):
        clock = [1_767_000_000]
        store = RelayStore(
            self.root / "bounds.sqlite3",
            max_sessions=1,
            max_session_messages=2,
            max_envelope_bytes=12000,
            rate_limit_per_min=50,
            clock=lambda: clock[0],
        )
        sid1, jt1 = secrets.token_hex(32), secrets.token_hex(32)
        store.create_session(self.op_keys.sign_pub_hex, {"session_id": sid1, "join_token_sha256": _sha(jt1), "operator_enc_key": self.op_keys.enc_pub_hex, "ttl_s": 120})
        # Session cap enforced.
        sid2, jt2 = secrets.token_hex(32), secrets.token_hex(32)
        with self.assertRaises(RelayError) as ctx:
            store.create_session(self.op_keys.sign_pub_hex, {"session_id": sid2, "join_token_sha256": _sha(jt2), "operator_enc_key": self.op_keys.enc_pub_hex, "ttl_s": 120})
        self.assertEqual(ctx.exception.status, 507)
        store.join_session(self.cu_keys.sign_pub_hex, sid1, {"join_token": jt1, "customer_enc_key": self.cu_keys.enc_pub_hex})
        # Session message cap (2) enforced.
        for seq in (1, 2):
            _, env = seal_envelope(
                self.cu_keys,
                session_id=sid1,
                recipient_tk=self.op_keys.sign_pub_hex,
                recipient_ek=self.op_keys.enc_pub_hex,
                seq=seq,
                kind="01-request.zip",
                payload=b"ok",
                expires_at=clock[0] + 100,
                sent_at=clock[0],
            )
            store.post_message(self.cu_keys.sign_pub_hex, sid1, encode(env), env)
        _, env3 = seal_envelope(
            self.cu_keys,
            session_id=sid1,
            recipient_tk=self.op_keys.sign_pub_hex,
            recipient_ek=self.op_keys.enc_pub_hex,
            seq=3,
            kind="01-request.zip",
            payload=b"too-many",
            expires_at=clock[0] + 100,
            sent_at=clock[0],
        )
        with self.assertRaises(RelayError) as ctx:
            store.post_message(self.cu_keys.sign_pub_hex, sid1, encode(env3), env3)
        self.assertEqual(ctx.exception.status, 429)
        # Advance past TTL -> session expires (404/410) and is pruned, freeing capacity for sid2.
        clock[0] += 130
        with self.assertRaises(RelayError) as ctx:
            store.fetch_messages(self.op_keys.sign_pub_hex, sid1, 0)
        self.assertIn(ctx.exception.status, (404, 410))
        res = store.create_session(self.op_keys.sign_pub_hex, {"session_id": sid2, "join_token_sha256": _sha(jt2), "operator_enc_key": self.op_keys.enc_pub_hex, "ttl_s": 120})
        self.assertEqual(res["session_id"], sid2)
        # Closed session refuses sends.
        store.close_session(self.op_keys.sign_pub_hex, sid2)
        store.join_session(self.cu_keys.sign_pub_hex, sid2, {"join_token": jt2, "customer_enc_key": self.cu_keys.enc_pub_hex}) if False else None
        with self.assertRaises(RelayError) as ctx:
            store.join_session(self.cu_keys.sign_pub_hex, sid2, {"join_token": jt2, "customer_enc_key": self.cu_keys.enc_pub_hex})
        self.assertEqual(ctx.exception.status, 410)

    def test_interruption_durable_restart_and_all_five_drivers(self):
        srv = _start_relay(self.db)
        try:
            catalog = parse((HERE / "catalog.json").read_bytes())
            for idx, driver in enumerate(DRIVERS):
                pair_dir = self.root / f"drv-{driver}"
                b_dir = pair_dir / "buyer"
                o_dir = pair_dir / "operator"
                init(b_dir, "buyer", "bcrt1qkdxkzy7s8n4y5fd0l7w9hq28s8q9uvxqyk4dk5", catalog[driver]["manifest"], HERE / "fixtures" / driver)
                init(o_dir, "operator", "bcrt1q5j57m22pe6t3yqcutmmwyw2p02g4wm5674y3y8")

                b_keys = TransportKeys.load_or_create(b_dir)
                o_keys = TransportKeys.load_or_create(o_dir)
                b_rs = RelayState(b_dir)
                o_rs = RelayState(o_dir)

                o_sess = o_rs.init_operator_session(
                    keys=o_keys,
                    relay_url=srv.url,
                    op_service_key=Case(o_dir).s["key"],
                    op_address=Case(o_dir).s["address"],
                )
                b_sess = b_rs.init_customer_session(
                    keys=b_keys,
                    invite_text=o_sess["invite_text"],
                    cu_service_key=Case(b_dir).s["key"],
                )
                b_rs.flush_outbox(b_keys)
                o_rs.poll_inbox(o_keys)
                o_sess = o_rs.confirm_operator_peer(o_keys, Case(o_dir).s["key"])
                o_rs.flush_outbox(o_keys)
                b_rs.poll_inbox(b_keys)
                b_rs.verify_and_apply_hello_ack(Case(b_dir).s["key"], b_keys)

                # Step pair
                cb, co = Case(b_dir), Case(o_dir)
                cb.apply("pair", cb.s["revision"], True, peer=co.s["key"])
                co.apply("pair", co.s["revision"], True, peer=cb.s["key"])
                cb.s["transport_key"] = b_keys.sign_pub_hex
                cb.write("case.json", cb.s)
                co.s["transport_key"] = o_keys.sign_pub_hex
                co.write("case.json", co.s)

                # Request -> Quote (test private cost floor refusal!) -> Proposal -> Agreement -> Authorize -> Deliver -> Verify -> Review -> Invoice
                draft = {
                    "kind": "request",
                    "entry": {
                        "request_id": secrets.token_hex(32),
                        "driver": driver,
                        "evidence_sha256": Case(b_dir).s["evidence_sha256"],
                        "max_quote_sat": 12000,
                        "expires_at": int(time.time()) + 3600,
                        "opt_in": True,
                    },
                }
                cb = Case(b_dir)
                cb.apply("draft", cb.s["revision"], True, file=encode(draft))
                cb.apply("request", cb.s["revision"], True)
                b_rs.enqueue(b_keys, "01-request.zip", (b_dir / "01-request.zip").read_bytes())
                b_rs.flush_outbox(b_keys)

                o_rs.poll_inbox(o_keys)
                m1 = o_rs.get_staged_for_kind("01-request.zip")
                co = Case(o_dir)
                co.apply("inquiry", co.s["revision"], True, file=m1["payload"])
                o_rs.mark_inbox(m1["msg_id"], "applied")

                # Operator cost floor refusal check (private costs.json floor is 100 sats, below 546 min, so test ceiling refusal & cost floor helper).
                self.assertEqual(cost_floor(o_dir), 100)
                # Replace costs temporarily to exceed 600 sats and confirm refusal.
                orig_costs = (o_dir / "costs.json").read_bytes()
                (o_dir / "costs.json").write_bytes(encode({**parse(orig_costs), "time_sat_per_job": 9000}))
                with self.assertRaises(ValueError):
                    co = Case(o_dir)
                    co.apply("quote", co.s["revision"], True, amount=8000)
                (o_dir / "costs.json").write_bytes(orig_costs)

                co = Case(o_dir)
                co.apply("quote", co.s["revision"], True, amount=10000 + idx * 100)
                o_rs.enqueue(o_keys, "02-quote.zip", (o_dir / "02-quote.zip").read_bytes())
                o_rs.flush_outbox(o_keys)

                b_rs.poll_inbox(b_keys)
                m2 = b_rs.get_staged_for_kind("02-quote.zip")
                cb = Case(b_dir)
                cb.apply("read_quote", cb.s["revision"], True, file=m2["payload"])
                b_rs.mark_inbox(m2["msg_id"], "applied")
                cb = Case(b_dir)
                cb.apply("propose", cb.s["revision"], True)
                pin = cb.s["pin"]
                b_rs.enqueue(b_keys, "03-proposal.zip", (b_dir / "03-proposal.zip").read_bytes())
                b_rs.flush_outbox(b_keys)

                o_rs.poll_inbox(o_keys)
                m3 = o_rs.get_staged_for_kind("03-proposal.zip")
                co = Case(o_dir)
                co.apply("proposal", co.s["revision"], True, file=m3["payload"], pin=pin)
                o_rs.mark_inbox(m3["msg_id"], "applied")
                co = Case(o_dir)
                co.apply("agree", co.s["revision"], True)
                o_rs.enqueue(o_keys, "04-agreement.zip", (o_dir / "04-agreement.zip").read_bytes())
                o_rs.flush_outbox(o_keys)

                b_rs.poll_inbox(b_keys)
                m4 = b_rs.get_staged_for_kind("04-agreement.zip")
                cb = Case(b_dir)
                cb.apply("agreement", cb.s["revision"], True, file=m4["payload"])
                b_rs.mark_inbox(m4["msg_id"], "applied")
                cb = Case(b_dir)
                cb.apply("approve", cb.s["revision"], True)
                cb = Case(b_dir)
                cb.apply("authorize", cb.s["revision"], True)
                b_rs.enqueue(b_keys, "05-authorized.zip", (b_dir / "05-authorized.zip").read_bytes())
                b_rs.flush_outbox(b_keys)

                # Simulate relay outage + operator process restart right after delivery!
                o_rs.poll_inbox(o_keys)
                m5 = o_rs.get_staged_for_kind("05-authorized.zip")
                co = Case(o_dir)
                co.apply("authorization", co.s["revision"], True, file=m5["payload"])
                o_rs.mark_inbox(m5["msg_id"], "applied")
                co = Case(o_dir)
                co.apply("deliver", co.s["revision"], True)
                if driver == "web":
                    # Stop relay so outbox send fails, simulate fresh operator handle reopening WAL DB.
                    old_port = srv.server_port
                    _stop_relay(srv)
                    queued = o_rs.enqueue(o_keys, "06-delivery.zip", (o_dir / "06-delivery.zip").read_bytes())
                    res_fail = o_rs.flush_outbox(o_keys, timeout=2.0)
                    self.assertEqual(res_fail["pending"], 1)
                    self.assertIsNotNone(res_fail["error"])
                    # Restart relay at same origin & reload operator state from disk.
                    srv = _start_relay(self.db, port=old_port)
                    o_keys2 = TransportKeys.load(o_dir)
                    o_rs2 = RelayState(o_dir)
                    res_ok = o_rs2.flush_outbox(o_keys2)
                    self.assertEqual(res_ok["sent"], 1)
                    self.assertEqual(res_ok["pending"], 0)
                    # Duplicate deliver attempt refused natively.
                    with self.assertRaises(ValueError):
                        Case(o_dir).apply("deliver", Case(o_dir).s["revision"], True)
                    self.assertEqual(o_rs2.summary()["outbox"][-1]["msg_id"], queued["msg_id"])
                else:
                    o_rs.enqueue(o_keys, "06-delivery.zip", (o_dir / "06-delivery.zip").read_bytes())
                    o_rs.flush_outbox(o_keys)

                # Customer replays delivery locally & sends review; operator issues invoice.
                b_rs.poll_inbox(b_keys)
                m6 = b_rs.get_staged_for_kind("06-delivery.zip")
                cb = Case(b_dir)
                cb.apply("verify", cb.s["revision"], True, file=m6["payload"])
                b_rs.mark_inbox(m6["msg_id"], "applied")
                cb = Case(b_dir)
                cb.apply("review", cb.s["revision"], True)
                b_rs.enqueue(b_keys, "07-review.zip", (b_dir / "07-review.zip").read_bytes())
                b_rs.flush_outbox(b_keys)

                o_rs.poll_inbox(o_keys)
                m7 = o_rs.get_staged_for_kind("07-review.zip")
                co = Case(o_dir)
                co.apply("receive_review", co.s["revision"], True, file=m7["payload"])
                o_rs.mark_inbox(m7["msg_id"], "applied")
                co = Case(o_dir)
                co.apply("invoice", co.s["revision"], True, rate=2)
                o_rs.enqueue(o_keys, "08-invoice.zip", (o_dir / "08-invoice.zip").read_bytes())
                o_rs.flush_outbox(o_keys)

                b_rs.poll_inbox(b_keys)
                m8 = b_rs.get_staged_for_kind("08-invoice.zip")
                cb = Case(b_dir)
                # Wrong payee refused!
                with self.assertRaises(ValueError):
                    cb.apply("inspect", cb.s["revision"], True, file=m8["payload"], payee="bcrt1qkdxkzy7s8n4y5fd0l7w9hq28s8q9uvxqyk4dk5")
                cb.apply("inspect", cb.s["revision"], True, file=m8["payload"], payee=Case(o_dir).s["address"])
                b_rs.mark_inbox(m8["msg_id"], "applied")

                # Verify transport-key tampering pauses case read-only.
                tk_path = b_dir / "transport-keys.json"
                orig_tk = tk_path.read_bytes()
                tk_path.unlink()
                self.assertFalse(identity_intact(Case(b_dir)))
                tk_path.write_bytes(orig_tk)
                self.assertTrue(identity_intact(Case(b_dir)))

                # Verify relay DB never stored raw evidence bytes from any of the 5 drivers.
                raw_relay = self.db.read_bytes()
                for ev_file in (HERE / "fixtures" / driver).iterdir():
                    sample = ev_file.read_bytes()[:64]
                    if len(sample) >= 32:
                        self.assertNotIn(sample, raw_relay)
                # Verify fresh case blocked on operator after invoicing.
                ws = Workspace(o_dir)
                self.assertFalse(ws.view(Case(o_dir))["fresh_allowed"])
        finally:
            _stop_relay(srv)


def _sha(s: str) -> str:
    import hashlib

    return hashlib.sha256(s.encode("ascii")).hexdigest()


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
