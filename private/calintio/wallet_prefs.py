"""Optional local wallet preferences & documented wallet compatibility matrix (no secrets, never authorizes payment)."""

from __future__ import annotations

import json
import os
import re
import secrets
from pathlib import Path

ADDR_RE = re.compile(r"^bcrt1q[a-z0-9]{38}$")
PREFS_FILE = "wallet-prefs.json"

# Grounded strictly in documented native Bitcoin signing capabilities (checked Dec 2026).
# Do NOT simulate support for wallets that cannot sign BIP-174 PSBT v0 + OP_RETURN without broadcast.
WALLET_COMPATIBILITY = [
    {
        "id": "core_regtest",
        "name": "Bitcoin Core 30.2.0 (Regtest)",
        "status": "qualified",
        "status_label": "Qualified · Local regtest only",
        "psbt_v0": True,
        "op_return_display": True,
        "sign_without_broadcast": True,
        "notes": "Verified with separate descriptor wallet, P2WPKH input, SIGHASH_ALL, exact payee, optional internal change, and zero-value 32-byte OP_RETURN via decodepsbt/gettxout/getaddressinfo/walletprocesspsbt/finalizepsbt.",
        "source": "https://github.com/bitcoin/bitcoin/blob/v30.2/doc/psbt.md",
    },
    {
        "id": "coinbase_wallet",
        "name": "Coinbase Wallet / Base App / CDP / Exchange",
        "status": "unsupported",
        "status_label": "Unsupported · No documented API",
        "psbt_v0": False,
        "op_return_display": False,
        "sign_without_broadcast": False,
        "notes": "No public API documentation on docs.cdp.coinbase.com or help.coinbase.com supports signing custom BIP-174 PSBTs with zero-value OP_RETURN outputs and returning unbroadcast raw tx hex. Custodial Exchange accounts cannot sign caller-constructed UTXO commitments. Not simulated.",
        "source": "https://docs.cdp.coinbase.com/",
    },
    {
        "id": "sparrow_coldcard_hw",
        "name": "Sparrow + Coldcard / Trezor / Ledger / Electrum / BlueWallet",
        "status": "documented_unqualified",
        "status_label": "Documented PSBT v0 · Not yet qualified",
        "psbt_v0": True,
        "op_return_display": True,
        "sign_without_broadcast": True,
        "notes": "BIP-174 PSBT v0 coordinators and hardware signers document OP_RETURN outputs and offline/non-broadcast export, but this candidate has not run hardware/GUI qualification for exact commitment display, internal change checks, or finalized hex export.",
        "source": "https://bips.dev/174/",
    },
    {
        "id": "xverse_sats_connect",
        "name": "Xverse (sats-connect signPsbt)",
        "status": "documented_unqualified",
        "status_label": "Documented signPsbt · Not yet qualified",
        "psbt_v0": True,
        "op_return_display": False,
        "sign_without_broadcast": True,
        "notes": "Documents signPsbt with broadcast: false, but exact SIGHASH_ALL, single-UTXO P2WPKH enforcement, clear OP_RETURN verification UI, and offline/regtest isolation remain unqualified.",
        "source": "https://docs.xverse.app/",
    },
]

QUALIFIED_WALLET_IDS = frozenset(w["id"] for w in WALLET_COMPATIBILITY if w["status"] == "qualified")


def _atomic_write(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(".tmp." + secrets.token_hex(6))
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _encode(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _defaults() -> dict:
    return {
        "saved": False,
        "opt_in": False,
        "wallet_type": "core_regtest",
        "public_address": "",
        "default_max_fee_sat": None,
        "default_max_rate_sat_vb": None,
        "authorizes_payment": False,
    }


def load_prefs(case_root: Path) -> dict:
    path = Path(case_root) / PREFS_FILE
    if not path.is_file() or path.is_symlink():
        return _defaults()
    try:
        raw = json.loads(path.read_bytes())
        if not isinstance(raw, dict) or raw.get("version") != "ailee-wallet-prefs/1":
            return _defaults()
        wtype = raw.get("wallet_type", "core_regtest")
        if wtype not in QUALIFIED_WALLET_IDS:
            return _defaults()
        addr = str(raw.get("public_address") or "")
        if addr and not ADDR_RE.fullmatch(addr):
            addr = ""
        mf = raw.get("default_max_fee_sat")
        mr = raw.get("default_max_rate_sat_vb")
        return {
            "saved": True,
            "opt_in": True,
            "wallet_type": wtype,
            "public_address": addr,
            "default_max_fee_sat": mf if type(mf) is int and 100 <= mf <= 1_000_000 else None,
            "default_max_rate_sat_vb": mr if type(mr) is int and 1 <= mr <= 1000 else None,
            # Hard invariant: remembered preferences NEVER authorize payment.
            "authorizes_payment": False,
        }
    except Exception:
        return _defaults()


def save_prefs(
    case_root: Path,
    *,
    opt_in: bool,
    wallet_type: str = "core_regtest",
    public_address: str = "",
    default_max_fee_sat=None,
    default_max_rate_sat_vb=None,
) -> dict:
    if opt_in is not True:
        raise ValueError("Explicit opt-in is required before saving wallet preferences locally.")
    if wallet_type not in QUALIFIED_WALLET_IDS:
        raise ValueError("Only qualified compatible wallets can be selected. Unsupported wallets are not simulated.")
    addr = str(public_address or "").strip()
    if addr and not ADDR_RE.fullmatch(addr):
        raise ValueError("Enter a valid public regtest native SegWit address (bcrt1q...) or leave blank.")
    mf = None
    if default_max_fee_sat not in (None, ""):
        s = str(default_max_fee_sat).strip()
        if not re.fullmatch(r"[0-9]{1,7}", s) or not (100 <= int(s) <= 1_000_000):
            raise ValueError("Default max fee must be 100 to 1,000,000 sats.")
        mf = int(s)
    mr = None
    if default_max_rate_sat_vb not in (None, ""):
        s = str(default_max_rate_sat_vb).strip()
        if not re.fullmatch(r"[0-9]{1,4}", s) or not (1 <= int(s) <= 1000):
            raise ValueError("Default max fee rate must be 1 to 1,000 sat/vB.")
        mr = int(s)
    doc = {
        "version": "ailee-wallet-prefs/1",
        "wallet_type": wallet_type,
        "public_address": addr,
        "default_max_fee_sat": mf,
        "default_max_rate_sat_vb": mr,
    }
    _atomic_write(Path(case_root) / PREFS_FILE, _encode(doc))
    return load_prefs(case_root)


def reset_prefs(case_root: Path) -> dict:
    doc = {
        "version": "ailee-wallet-prefs/1",
        "wallet_type": "core_regtest",
        "public_address": "",
        "default_max_fee_sat": None,
        "default_max_rate_sat_vb": None,
    }
    _atomic_write(Path(case_root) / PREFS_FILE, _encode(doc))
    return load_prefs(case_root)


def remove_prefs(case_root: Path) -> dict:
    path = Path(case_root) / PREFS_FILE
    if path.exists() or path.is_symlink():
        path.unlink()
    return _defaults()
