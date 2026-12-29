"""Separate-origin External Signer companion UI (disposable regtest wallets ONLY).

Security boundary:
- Runs as its own loopback HTTP server with its own origin and access token, modeling an
  external wallet app (Sparrow, Core GUI, or hardware wallet companion).
- Calintio (preview.py) NEVER receives wallet RPC credentials, wallet paths, or signing authority.
- This companion NEVER touches the relay, operator keys, or sendrawtransaction (never broadcasts).
- Every inspection runs read-only wallet_review.inspect() (native check-plan + Core decodepsbt/gettxout/
  getaddressinfo). Signing requires explicit full-txid confirmation + checkbox consent.
- Optional --lab-miner-* arguments enable a clearly separated disposable regtest block generator
  solely to replace the manual terminal 'mine' command during local preview testing.
"""

from __future__ import annotations

import argparse
import hashlib
import threading
import json
import os
import re
import secrets
import subprocess
import time
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from premium import HERE, atomic, encode, parse, require
from wallet_review import inspect, sats

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _make_rpc(cli: str, datadir: Path, port: str, wallet: str | None = None):
    def rpc(*parts):
        cmd = [
            cli,
            "-regtest",
            "-rpcconnect=127.0.0.1",
            "-datadir=" + str(datadir.resolve()),
            "-rpcport=" + str(port),
            "-rpcclienttimeout=8",
        ]
        if wallet:
            cmd.append("-rpcwallet=" + wallet)
        cmd.extend(map(str, parts))
        raw = subprocess.check_output(cmd, env={}, timeout=12).decode().strip()
        if not raw:
            return None
        if parts[0] in (
            "getbestblockhash",
            "getblockhash",
            "getnewaddress",
            "getrawchangeaddress",
        ):
            return raw
        return json.loads(raw, parse_float=Decimal)

    return rpc


def _list_funding(server):
    rpc = server.wallet_rpc
    info = rpc("getblockchaininfo")
    require(info["chain"] == "regtest", "Refusing non-regtest wallet")
    utxos = rpc("listunspent", 2, 9_999_999)
    eligible = []
    for u in utxos:
        addr = u.get("address", "")
        if not re.fullmatch(r"bcrt1q[a-z0-9]{38}", addr):
            continue
        detail = rpc("gettxout", u["txid"], u["vout"], "true")
        if not detail or detail.get("coinbase"):
            continue
        eligible.append(
            {
                "address": addr,
                "outpoint": f"{u['txid']}:{u['vout']}",
                "funding_sat": sats(u["amount"]),
                "confirmations": int(u["confirmations"]),
            }
        )
    # Reuse a stored fresh internal change address if already staged, else allocate once.
    change_path = server.handoff / "change-addr.txt"
    if change_path.is_file():
        change_addr = change_path.read_text(encoding="ascii").strip()
    else:
        change_addr = rpc("getrawchangeaddress", "bech32")
        server.handoff.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic(change_path, (change_addr + "\n").encode("ascii"))
    return {
        "chain": info["chain"],
        "height": info["blocks"],
        "tip": info["bestblockhash"],
        "utxos": eligible,
        "change_address": change_addr,
    }


def _pending_meta(server):
    p = server.handoff / "pending.json"
    z = server.handoff / "09-wallet.zip"
    if not (p.is_file() and z.is_file()):
        return None
    meta = parse(p.read_bytes())
    meta["signed_exists"] = (server.handoff / "signed.hex").is_file()
    if meta["signed_exists"]:
        meta["signed_sha256"] = hashlib.sha256((server.handoff / "signed.hex").read_bytes()).hexdigest()
    return meta


def _inspect_pending(server, max_fee: int | None = None, max_rate: int | None = None):
    meta = _pending_meta(server)
    require(meta is not None, "No pending 09-wallet.zip in handoff folder yet.")
    cap = int(max_fee if max_fee is not None else meta["max_fee"])
    rate = int(max_rate if max_rate is not None else meta["max_rate"])
    summary, psbt_b64 = inspect(
        server.handoff / "09-wallet.zip",
        meta["txid"],
        cap,
        rate,
        server.wallet_rpc,
        int(time.time()),
    )
    atomic(server.handoff / "reviewed.psbt", psbt_b64.encode("ascii"))
    return summary


def _sign_pending(server, approved_txid: str, max_fee: int | None = None, max_rate: int | None = None):
    require(HEX64_RE.fullmatch(approved_txid), "Enter the exact 64-char transaction ID")
    summary = _inspect_pending(server, max_fee, max_rate)
    require(summary["txid"] == approved_txid, "Approved transaction ID does not match inspected plan")
    psbt_b64 = (server.handoff / "reviewed.psbt").read_text(encoding="ascii").strip()
    actual_sha = hashlib.sha256(psbt_b64.encode("ascii")).hexdigest()
    require(actual_sha == summary["psbt_sha256"], "Reviewed PSBT digest changed")
    res = server.wallet_rpc("walletprocesspsbt", psbt_b64, "true", "ALL", "false", "true")
    require(res and res.get("complete") is True, "Bitcoin Core did not complete signing")
    hex_tx = res.get("hex")
    if not hex_tx:
        fin = server.wallet_rpc("finalizepsbt", res["psbt"])
        require(fin and fin.get("complete") is True, "Transaction finalization incomplete")
        hex_tx = fin["hex"]
    # Confirm finalized transaction txid matches approved txid via read-only decoderawtransaction.
    dec = server.wallet_rpc("decoderawtransaction", hex_tx)
    require(dec["txid"] == approved_txid, "Finalized transaction ID mismatch")
    atomic(server.handoff / "signed.hex", (hex_tx + "\n").encode("ascii"))
    return {
        "signed": True,
        "broadcast": False,
        "txid": approved_txid,
        "vsize": dec["vsize"],
        "signed_sha256": hashlib.sha256((hex_tx + "\n").encode("ascii")).hexdigest(),
    }


def _lab_mine(server, blocks: int = 2):
    require(server.lab_miner_rpc is not None and server.lab_miner_addr is not None, "Lab miner disabled")
    require(1 <= blocks <= 6, "Block count out of bounds")
    info = server.lab_miner_rpc("getblockchaininfo")
    require(info["chain"] == "regtest", "Refusing non-regtest mine")
    if server.pre_mine_fn:
        server.pre_mine_fn()
    mempool = server.lab_miner_rpc("getrawmempool")
    server.lab_miner_rpc("generatetoaddress", blocks, server.lab_miner_addr)
    if server.sync_fn:
        server.sync_fn()
    new_info = server.lab_miner_rpc("getblockchaininfo")
    return {"mined": blocks, "height": new_info["blocks"], "tip": new_info["bestblockhash"], "mempool": mempool}


class SignerHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def reply(self, body: bytes, status: int = 200, mime: str = "application/json"):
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
        self.end_headers()
        self.wfile.write(body)

    def valid(self):
        return self.headers.get("Host") == self.server.authority

    def authorized(self):
        return self.valid() and secrets.compare_digest(self.headers.get("X-Signer", ""), self.server.token)

    def do_GET(self):
        if not self.valid():
            return self.reply(b"{}", 403)
        pages = {
            "/": ("signer.html", "text/html; charset=utf-8"),
            "/signer.js": ("signer.js", "text/javascript"),
            "/app.css": ("app.css", "text/css"),
            "/common.js": ("common.js", "text/javascript"),
        }
        if self.path in pages:
            name, mime = pages[self.path]
            return self.reply((HERE / "ui" / name).read_bytes(), mime=mime)
        if self.path == "/favicon.ico":
            return self.reply(b"", 204)
        if not self.authorized():
            return self.reply(b"{}", 403)
        if self.path == "/state":
            try:
                from wallet_prefs import WALLET_COMPATIBILITY

                funding = _list_funding(self.server)
                # Read-only convenience: when exactly one confirmed non-coinbase output exists,
                # stage its public summary (never keys or signing authority) in the local 0700 handoff folder.
                fpath = self.server.handoff / "funding.json"
                if not fpath.exists() and len(funding["utxos"]) == 1:
                    u = funding["utxos"][0]
                    doc = {
                        "chain": "regtest",
                        "address": u["address"],
                        "outpoint": u["outpoint"],
                        "funding_sat": u["funding_sat"],
                        "confirmations": u["confirmations"],
                        "change_address": funding["change_address"],
                    }
                    self.server.handoff.mkdir(mode=0o700, parents=True, exist_ok=True)
                    atomic(fpath, encode(doc))
                pending = _pending_meta(self.server)
                # Read-only auto-inspection of pending 09-wallet.zip (never signs or broadcasts).
                if pending and not pending.get("signed_exists"):
                    if not self.server.last_inspection or self.server.last_inspection.get("txid") != pending["txid"]:
                        try:
                            self.server.last_inspection = _inspect_pending(self.server)
                        except Exception as exc:
                            self.server.last_inspection = {"error": str(exc)[:220]}
                return self.reply(
                    encode(
                        {
                            "network": "regtest",
                            "wallet_name": self.server.wallet_name,
                            "wallet_type": "core_regtest",
                            "wallet_compatibility": WALLET_COMPATIBILITY,
                            "funding": funding,
                            "pending": pending,
                            "last_inspection": self.server.last_inspection,
                            "last_signed": self.server.last_signed,
                            "lab_miner_enabled": self.server.lab_miner_rpc is not None,
                        }
                    )
                )
            except Exception as exc:
                return self.reply(encode({"error": str(exc)[:240]}), 500)
        return self.reply(b"{}", 404)

    def do_POST(self):
        if not (
            self.path == "/action"
            and self.authorized()
            and self.headers.get("Origin") == "http://" + self.server.authority
            and self.headers.get("Content-Type") == "application/json"
        ):
            return self.reply(b"{}", 403)
        try:
            size = int(self.headers["Content-Length"])
            require(0 < size <= 65536 and "Transfer-Encoding" not in self.headers, "Invalid length")
            data = parse(self.rfile.read(size))
            act = data.get("action")
            if act == "stage_funding":
                require(data.get("consent") is True, "Explicit consent required")
                funding = _list_funding(self.server)
                chosen = next((u for u in funding["utxos"] if u["outpoint"] == data.get("outpoint")), None)
                require(chosen is not None, "Selected output not available")
                doc = {
                    "chain": "regtest",
                    "address": chosen["address"],
                    "outpoint": chosen["outpoint"],
                    "funding_sat": chosen["funding_sat"],
                    "confirmations": chosen["confirmations"],
                    "change_address": funding["change_address"],
                }
                self.server.handoff.mkdir(mode=0o700, parents=True, exist_ok=True)
                atomic(self.server.handoff / "funding.json", encode(doc))
                return self.reply(encode({"ok": True, "staged_funding": doc}))
            if act == "inspect":
                summary = _inspect_pending(self.server)
                self.server.last_inspection = summary
                return self.reply(encode({"ok": True, "inspection": summary}))
            if act == "sign":
                require(data.get("consent") is True, "Explicit wallet approval required")
                with self.server.sign_lock:
                    require(not (self.server.handoff / "signed.hex").exists(), "Signed file already present. Review it first.")
                    res = _sign_pending(self.server, str(data.get("txid", "")).strip())
                    self.server.last_signed = res
                return self.reply(encode({"ok": True, "signed": res}))
            if act == "lab_mine":
                require(data.get("consent") is True, "Confirm disposable regtest mining")
                res = _lab_mine(self.server, int(data.get("blocks", 2)))
                return self.reply(encode({"ok": True, "mined": res}))
            raise ValueError("Unknown signer action")
        except Exception as exc:
            return self.reply(encode({"error": str(exc)[:280]}), 400)


def make_signer_server(
    *,
    handoff_dir: Path,
    cli: str,
    wallet_datadir: Path,
    wallet_port: str,
    wallet_name: str,
    lab_miner_datadir: Path | None = None,
    lab_miner_port: str | None = None,
    lab_miner_wallet: str | None = None,
    lab_miner_addr: str | None = None,
    pre_mine_fn=None,
    sync_fn=None,
) -> ThreadingHTTPServer:
    handoff_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), SignerHandler)
    server.authority = f"127.0.0.1:{server.server_port}"
    server.token = secrets.token_hex(32)
    server.url = f"http://{server.authority}/#{server.token}"
    server.handoff = handoff_dir.resolve()
    server.wallet_name = wallet_name
    server.wallet_rpc = _make_rpc(cli, wallet_datadir, wallet_port, wallet_name)
    server.lab_miner_rpc = (
        _make_rpc(cli, lab_miner_datadir, lab_miner_port, lab_miner_wallet)
        if lab_miner_datadir and lab_miner_port
        else None
    )
    server.lab_miner_addr = lab_miner_addr
    server.pre_mine_fn = pre_mine_fn
    server.sync_fn = sync_fn
    server.sign_lock = threading.Lock()
    server.last_inspection = None
    server.last_signed = None
    return server


if __name__ == "__main__":
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--handoff", type=Path, required=True)
    ap.add_argument("--cli", default="bitcoin-cli")
    ap.add_argument("--wallet-datadir", type=Path, required=True)
    ap.add_argument("--wallet-port", required=True)
    ap.add_argument("--wallet", default="customer")
    args = ap.parse_args()
    srv = make_signer_server(
        handoff_dir=args.handoff,
        cli=args.cli,
        wallet_datadir=args.wallet_datadir,
        wallet_port=args.wallet_port,
        wallet_name=args.wallet,
    )
    print("External Signer (regtest only, separate origin). Keep link private:", srv.url, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
