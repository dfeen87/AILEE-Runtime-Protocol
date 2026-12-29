#!/usr/bin/env python3
"""Private, opt-in two-host pilot handoff CLI wrapping unmodified AILEE Verify 2.5.0-rc.1.

Zero open network ports, zero daemon, zero wallet access, zero arbitrary execution.
Transfers ONLY bounded, checksummed ZIP bundles containing native AILEE Verify 2.5.0-rc.1
signed envelopes and manifest-pinned evidence bytes over any user-chosen private channel.

Every transition requires explicit `--consent` (nothing runs automatically on receipt).
Single-order exchanges are UNPAID and NEVER eligible as a paid settlement batch.
Same-host testing proves protocol reproducibility only — never independent administration.
"""

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

DEFAULT_BINARY = Path(__file__).resolve().parents[1] / "bin" / "ailee-verify"
MAX_MSG_BYTES = 16_384
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_ZIP_MEMBERS = 16
HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
NAME_RE = re.compile(r"^[a-z0-9-]{1,64}$")
SAFE_FILE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
DRIVERS = {
    "web": ("graph", "policies", "origin", "mirror"),
    "history": ("history", "trust"),
    "custody": ("chain",),
    "reuse": ("snapshot", "receipt"),
    "collective": ("plan", "package", "inclusion"),
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encode(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(msg)


def _check_consent(flag: bool, step: str) -> None:
    require(flag, f"Refused: pass --consent to explicitly approve {step}. Nothing runs automatically.")


def _read_bounded_file(path: Path, limit: int) -> bytes:
    require(not path.is_symlink() and path.is_file(), f"Unsafe or missing file: {path.name}")
    size = path.stat().st_size
    require(0 < size <= limit, f"File size out of bounds ({size} B, limit {limit} B): {path.name}")
    return path.read_bytes()


def _write_bundle(out_path: Path, files: dict[str, bytes]) -> dict:
    require(not out_path.exists(), f"Refusing to overwrite existing file: {out_path}")
    require(out_path.parent.is_dir(), f"Parent directory does not exist: {out_path.parent}")
    for name in files:
        parts = Path(name).parts
        require(parts and all(SAFE_FILE_RE.fullmatch(p) and p not in (".", "..") for p in parts), f"Unsafe bundle entry: {name}")
    checksums = "".join(f"{sha(v)}  {k}\n" for k, v in sorted(files.items())).encode("utf-8")
    all_files = {**files, "SHA256SUMS": checksums}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in sorted(all_files.items()):
            zi = zipfile.ZipInfo(name, date_time=(2026, 12, 29, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o600 << 16
            zf.writestr(zi, data)
    blob = buf.getvalue()
    tmp = out_path.with_suffix(out_path.suffix + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, blob)
    finally:
        os.close(fd)
    os.replace(tmp, out_path)
    return dict(bundle=str(out_path), bundle_sha256=sha(blob), bytes=len(blob), files=sorted(all_files))


def _read_bundle(bundle_path: Path, allowed_names: set[str], allow_evidence: bool = False, *, large: bool = False) -> dict[str, bytes]:
    require(not bundle_path.is_symlink() and bundle_path.is_file(), f"Missing or unsafe bundle: {bundle_path}")
    require(bundle_path.stat().st_size <= MAX_TOTAL_BYTES + 262_144, "Bundle exceeds max size")
    extracted: dict[str, bytes] = {}
    total = 0
    with zipfile.ZipFile(bundle_path) as zf:
        infos = zf.infolist()
        require(0 < len(infos) <= MAX_ZIP_MEMBERS, "Unexpected bundle member count")
        for info in infos:
            require(not info.filename.endswith("/"), "Directories disallowed in bundle")
            mode = info.external_attr >> 16
            require((mode & 0o170000) != 0o120000, "Symlink entry disallowed in bundle")
            parts = Path(info.filename).parts
            require(parts and all(SAFE_FILE_RE.fullmatch(p) and p not in (".", "..") for p in parts), f"Unsafe path in bundle: {info.filename}")
            if allow_evidence and len(parts) == 2 and parts[0] == "evidence":
                cap = MAX_FILE_BYTES
            elif len(parts) == 1 and parts[0] in (allowed_names | {"SHA256SUMS", "README.txt"}):
                cap = 4 * 1024 * 1024 if large and parts[0] in ("review.json", "receipt.json") else MAX_MSG_BYTES if parts[0] != "README.txt" else 8192
            else:
                raise ValueError(f"Unexpected bundle entry: {info.filename}")
            require(info.file_size <= cap, f"Member exceeds limit: {info.filename}")
            data = zf.read(info)
            require(len(data) <= cap, f"Member expanded beyond limit: {info.filename}")
            require(info.filename not in extracted, f"Duplicate bundle member: {info.filename}")
            total += len(data)
            require(total <= MAX_TOTAL_BYTES + 65_536, "Aggregate bundle size exceeded")
            extracted[info.filename] = data
    require("SHA256SUMS" in extracted, "Bundle missing SHA256SUMS")
    listed = {}
    for line in extracted.pop("SHA256SUMS").decode("utf-8").splitlines():
        h, name = line.split("  ", 1)
        require(HEX64_RE.fullmatch(h) and name not in listed, "Malformed SHA256SUMS")
        listed[name] = h
    actual = {k: sha(v) for k, v in extracted.items()}
    require(actual == listed, "Bundle checksum verification failed")
    return extracted


def _run_cli(binary: Path, home: Path | None, args: list, cwd: Path, allow_seatbelt: bool = True) -> dict:
    require(binary.is_file() and os.access(binary, os.X_OK), f"Verifier binary not executable: {binary}")
    tmp = cwd / "_tmp"
    tmp.mkdir(mode=0o700, exist_ok=True)
    env = {"PATH": "", "LANG": "C", "HOME": str(cwd), "TMPDIR": str(tmp)}
    if home is not None:
        resolved = home.resolve()
        env["HOME"] = str(resolved.parent)
        env["AILEE_HOME"] = str(resolved)
    cmd = [str(binary.resolve()), "service", *map(str, args)]
    sb_path = None
    sandbox_exec = Path("/usr/bin/sandbox-exec")
    if allow_seatbelt and sandbox_exec.is_file():
        # Deny-by-default macOS Seatbelt: zero network, reads limited to binary/cwd/home, writes to home/tmp.
        rw_dirs = [str(tmp.resolve())]
        if home is not None and home.exists():
            rw_dirs.append(str(home.resolve()))
        elif home is not None:
            rw_dirs.append(str(home.parent.resolve()))
        ro_dirs = [str(cwd.resolve())]
        all_paths = [str(binary.resolve()), *rw_dirs, *ro_dirs]
        if all(re.fullmatch(r"[A-Za-z0-9 ._/\-]+", p) for p in all_paths):
            ancestors = set()
            for base in (*ro_dirs, *rw_dirs, str(binary.resolve())):
                cur = Path(base).parent
                while str(cur) != "/":
                    ancestors.add(str(cur))
                    if str(cur) == "/Users":
                        break
                    cur = cur.parent
            anc = " ".join(f'(literal "{a}")' for a in sorted(ancestors))
            rw_rules = " ".join(f'(subpath "{d}")' for d in rw_dirs)
            ro_rules = " ".join(f'(subpath "{d}")' for d in ro_dirs)
            profile = "\n".join([
                "(version 1)",
                "(deny default)",
                f'(allow process-exec (literal "{binary.resolve()}"))',
                "(allow file-map-executable)",
                "(allow sysctl-read)",
                "(allow file-read-metadata)",
                '(allow file-read-data (literal "/") (subpath "/System") (subpath "/usr/lib") (literal "/dev/urandom") (literal "/dev/random"))',
                f'(allow file-read-data (literal "{binary.resolve()}") {ro_rules} {rw_rules} {anc})',
                f"(allow file-read* file-write* {rw_rules})",
                '(allow file-write-data (literal "/dev/null"))',
            ])
            sb_path = cwd / "_sandbox.sb"
            sb_path.write_text(profile, encoding="ascii")
            os.chmod(sb_path, 0o400)
            cmd = [str(sandbox_exec), "-f", str(sb_path), *cmd]
    try:
        proc = subprocess.run(cmd, env=env, cwd=str(cwd), capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
    finally:
        if sb_path:
            sb_path.unlink(missing_ok=True)
    if proc.returncode != 0:
        raise ValueError("AILEE Verify refused: " + proc.stderr[:280].decode(errors="replace").strip())
    return json.loads(proc.stdout)


def _check_trust(trust_path: Path) -> dict:
    raw = _read_bounded_file(trust_path, MAX_MSG_BYTES)
    t = json.loads(raw)
    require(
        t.get("version") == "ailee-discovery-trust/1"
        and t.get("network") == "regtest"
        and isinstance(t.get("requesters"), list)
        and isinstance(t.get("providers"), list),
        "Invalid regtest role trust file",
    )
    req_s = set(t["requesters"])
    pro_s = set(t["providers"])
    require(req_s and pro_s and req_s.isdisjoint(pro_s), "Trust roles must be nonempty and disjoint")
    require(all(HEX64_RE.fullmatch(k) for k in (req_s | pro_s)), "Invalid public key in trust file")
    return t


def _stage_evidence(ev_dir: Path, manifest: dict, dest: Path) -> int:
    driver = manifest.get("driver")
    require(driver in DRIVERS, f"Unsupported driver: {driver}")
    expected_files = manifest.get("files", {})
    require(set(expected_files) == set(DRIVERS[driver]), "Manifest file keys mismatch driver contract")
    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
    total = 0
    for name, pin in expected_files.items():
        require(HEX64_RE.fullmatch(pin), f"Invalid pin for {name}")
        data = _read_bounded_file(ev_dir / name, MAX_FILE_BYTES)
        require(sha(data) == pin, f"Evidence digest mismatch for {name}")
        total += len(data)
        require(total <= MAX_TOTAL_BYTES, "Aggregate evidence bytes exceed 64 MiB")
        out = dest / name
        out.write_bytes(data)
        os.chmod(out, 0o400)
    return total


def _common_envelope(extra: dict) -> dict:
    return {
        "network": "regtest",
        "scope": "unpaid-offline-rehearsal",
        "paid_batch_eligible": False,
        "funding_verified": False,
        "settlement_verified": False,
        "independent_administration_verified": False,
        "earned_sat": 0,
        **extra,
    }


def _now(at: int | None) -> int:
    return int(time.time()) if at is None else int(at)


def cmd_init(args):
    require(NAME_RE.fullmatch(args.principal), "Principal must match [a-z0-9-]{1,64}")
    home = Path(args.home).resolve()
    require(not home.exists(), f"Refusing to overwrite existing identity home: {home}")
    home.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="pilot-init-") as td:
        out = _run_cli(Path(args.binary), home, ["init", args.principal, "--network", "regtest"], Path(td))
    print(json.dumps(_common_envelope(dict(role=args.role, principal=args.principal, public_key=out["key"], note="Share ONLY public_key out-of-band. Never share AILEE_HOME or operator file.")), indent=2))


def cmd_trust(args):
    require(HEX64_RE.fullmatch(args.buyer_key) and HEX64_RE.fullmatch(args.worker_key), "Keys must be 64-char lowercase hex")
    require(args.buyer_key != args.worker_key, "Requester and operator keys must be disjoint")
    out = Path(args.out).resolve()
    require(not out.exists(), f"Refusing to overwrite existing trust file: {out}")
    doc = dict(version="ailee-discovery-trust/1", network="regtest", requesters=[args.buyer_key], providers=[args.worker_key])
    out.write_bytes(encode(doc))
    os.chmod(out, 0o600)
    print(json.dumps(dict(trust_file=str(out), trust_sha256=sha(encode(doc)), requesters=1, providers=1, note="Keep this host's trust file local; authenticate peer key out-of-band."), indent=2))


def cmd_customer_request(args):
    _check_consent(args.consent, "signing and exporting a pilot quote request")
    home = Path(args.home).resolve()
    trust = _check_trust(Path(args.trust).resolve())
    manifest_raw = _read_bounded_file(Path(args.manifest).resolve(), MAX_MSG_BYTES)
    manifest = json.loads(manifest_raw)
    require(manifest.get("driver") == args.driver, "Manifest driver does not match --driver")
    require(1 <= args.max_quote_sat <= 1_000_000_000, "Quote ceiling out of pilot bounds")
    require(1 <= args.ttl_minutes <= 10_080, "TTL must be 1..10080 minutes (<= 7 days)")
    at = _now(args.at)
    exp = at + args.ttl_minutes * 60
    with tempfile.TemporaryDirectory(prefix="pilot-req-") as td:
        t = Path(td).resolve()
        total = _stage_evidence(Path(args.evidence).resolve(), manifest, t / "evidence")
        mp = t / "manifest.json"
        mp.write_bytes(encode(manifest))
        m_res = _run_cli(Path(args.binary), None, ["exchange", "manifest", str(mp)], t)
        ev_sha = m_res["evidence_sha256"]
        req_id = sha(os.urandom(32))
        req_in = t / "req-in.json"
        req_in.write_bytes(encode(dict(kind="request", entry=dict(request_id=req_id, opt_in=True, driver=args.driver, evidence_sha256=ev_sha, max_quote_sat=args.max_quote_sat, expires_at=exp))))
        signed_req = _run_cli(Path(args.binary), home, ["sign-listing", str(req_in), "--issued-at", at], t)
        require(signed_req["body"]["issuer_key"] in trust["requesters"], "Signing identity not in local trust requesters")
    readme = (
        f"AILEE Verify 2.5.0-rc.1 unpaid pilot request ({args.driver})\n"
        f"Request ID: {req_id}\nManifest SHA-256: {ev_sha}\nDeclared evidence bytes: {total}\n"
        f"Illustrative ceiling: {args.max_quote_sat} sat | Expires at Unix {exp}\n"
        "Raw evidence is NOT included in this quote inquiry. Operator decides whether to quote.\n"
        "No payment, deposit, wallet credential, or automatic execution is requested.\n"
    ).encode()
    meta = _write_bundle(Path(args.out).resolve(), {"request.json": encode(signed_req), "manifest.json": encode(manifest), "meta.json": encode(dict(declared_input_bytes=total, issued_at=at, expires_at=exp)), "README.txt": readme})
    print(json.dumps(_common_envelope(dict(step="step1_request_ready", request_id=req_id, driver=args.driver, manifest_sha256=ev_sha, declared_input_bytes=total, issued_at=at, expires_at=exp, max_quote_sat=args.max_quote_sat, **meta)), indent=2))


def cmd_operator_quote(args):
    _check_consent(args.consent, "evaluating private cost policy and signing a pilot quote")
    home = Path(args.home).resolve()
    trust_raw = _read_bounded_file(Path(args.trust).resolve(), MAX_MSG_BYTES)
    trust = _check_trust(Path(args.trust).resolve())
    cost_raw = _read_bounded_file(Path(args.cost_policy).resolve(), 4096)
    req_bundle = _read_bundle(Path(args.request_zip).resolve(), {"request.json", "manifest.json", "meta.json"})
    signed_req = json.loads(req_bundle["request.json"])
    meta = json.loads(req_bundle["meta.json"])
    entry = signed_req["body"]["listing"]["entry"]
    exp = entry["expires_at"]
    at = _now(args.at)
    require(signed_req["body"]["issued_at"] <= at < exp, "Request is expired or not yet valid at current time")
    require(0 <= args.quote_sat <= entry["max_quote_sat"], "Quote exceeds customer ceiling")
    require(1 <= meta["declared_input_bytes"] <= args.max_input_bytes <= MAX_TOTAL_BYTES, "Declared bytes exceed operator limit")
    with tempfile.TemporaryDirectory(prefix="pilot-quote-") as td:
        t = Path(td).resolve()
        mp = t / "manifest.json"; mp.write_bytes(req_bundle["manifest.json"])
        m_res = _run_cli(Path(args.binary), None, ["exchange", "manifest", str(mp)], t)
        require(m_res["evidence_sha256"] == entry["evidence_sha256"], "Manifest digest mismatch")
        tp = t / "trust.json"; tp.write_bytes(trust_raw)
        # Identify local operator key from trust-matched signed listing.
        ad_in = t / "ad-in.json"
        # First query local inbox to get own public key safely (never reads operator private file).
        inbox = _run_cli(Path(args.binary), home, ["exchange", "inbox"], t)
        worker_key = inbox["operator"]
        require(worker_key in trust["providers"], "Operator identity not in local trust providers")
        ad_in.write_bytes(encode(dict(kind="provider", entry=dict(provider_id=worker_key, opt_in=True, capacity=1, expires_at=exp, offers=[dict(driver=entry["driver"], quote_sat=args.quote_sat)]))))
        signed_ad = _run_cli(Path(args.binary), home, ["sign-listing", str(ad_in), "--issued-at", at], t)
        feed_p = t / "feed.json"; feed_p.write_bytes(encode([signed_req, signed_ad]))
        # Compute cost floor strictly locally via ailee-local-costs/1 formula (matching src/economy/discovery/standing/costs.rs).
        # Never exported into step2-quote.zip.
        cp = json.loads(cost_raw)
        require(cp.get("version") == "ailee-local-costs/1", "Invalid cost policy version")
        variable = sum(int(cp[k]) for k in ("time_sat_per_job", "compute_sat_per_job", "support_sat_per_job", "allocated_overhead_sat_per_job", "operator_network_sat_per_job"))
        required = variable + int(cp["fixed_batch_sat"]) + int(cp["min_margin_sat_per_job"])
        if args.quote_sat < required:
            raise ValueError(f"Operator-private cost floor refused quote ({args.quote_sat} < {required} sat). Zero quote exported.")
        plan = _run_cli(Path(args.binary), None, ["discover-signed", "--feed", str(feed_p), "--trust", str(tp), "--at", at], t)
        require(plan["authenticated_listing_count"] == 2 and len(plan["matches"]) == 1, "Listing pair did not match")
    # Export ONLY the signed provider ad (zero private cost figures!).
    out_meta = _write_bundle(Path(args.out).resolve(), {"ad.json": encode(signed_ad)})
    print(json.dumps(_common_envelope(dict(step="step2_quote_exported", request_id=entry["request_id"], quote_sat=args.quote_sat, operator_private_cost_check="meets_floor (kept local, not exported)", **out_meta)), indent=2))


def cmd_operator_decline(args):
    req_bundle = _read_bundle(Path(args.request_zip).resolve(), {"request.json", "manifest.json", "meta.json"})
    entry = json.loads(req_bundle["request.json"])["body"]["listing"]["entry"]
    doc = _common_envelope(dict(step="declined", request_id=entry["request_id"], driver=entry["driver"], reason=args.reason[:200], quote_issued=False, work_started=False))
    if args.out:
        out = Path(args.out).resolve()
        require(not out.exists(), f"Refusing to overwrite: {out}")
        out.write_bytes(encode(doc))
        os.chmod(out, 0o600)
    print(json.dumps(doc, indent=2))


def cmd_customer_propose(args):
    _check_consent(args.consent, "signing the unpaid pilot proposal")
    home = Path(args.home).resolve()
    trust_raw = _read_bounded_file(Path(args.trust).resolve(), MAX_MSG_BYTES)
    _check_trust(Path(args.trust).resolve())
    req_b = _read_bundle(Path(args.request_zip).resolve(), {"request.json", "manifest.json", "meta.json"})
    ad_b = _read_bundle(Path(args.quote_zip).resolve(), {"ad.json"})
    at = _now(args.at)
    with tempfile.TemporaryDirectory(prefix="pilot-prop-") as td:
        t = Path(td).resolve()
        tp = t / "trust.json"; tp.write_bytes(trust_raw)
        mp = t / "manifest.json"; mp.write_bytes(req_b["manifest.json"])
        feed_p = t / "feed.json"; feed_p.write_bytes(encode([json.loads(req_b["request.json"]), json.loads(ad_b["ad.json"])]))
        prop = _run_cli(Path(args.binary), home, ["exchange", "propose", "--feed", str(feed_p), "--manifest", str(mp), "--trust", str(tp), "--at", at], t)
    pin = prop["pin"]
    if args.save_pin:
        pfile = Path(args.save_pin).resolve()
        require(not pfile.exists(), f"Refusing to overwrite retained pin file: {pfile}")
        pfile.write_text(pin + "\n", encoding="ascii")
        os.chmod(pfile, 0o600)
    out_meta = _write_bundle(Path(args.out).resolve(), {"feed.json": encode([json.loads(req_b["request.json"]), json.loads(ad_b["ad.json"])]), "proposal.json": encode(prop), "manifest.json": req_b["manifest.json"]})
    print(json.dumps(_common_envelope(dict(step="step3_proposal_ready", order_pin=pin, quote_sat=prop["order"]["quote_sat"], expires_at=prop["order"]["expires_at"], note="Confirm order_pin with the operator out-of-band before they agree.", **out_meta)), indent=2))


def cmd_operator_agree(args):
    _check_consent(args.consent, "admitting and countersigning the pinned proposal")
    require(HEX64_RE.fullmatch(args.pin), "Invalid out-of-band --pin")
    home = Path(args.home).resolve()
    trust_raw = _read_bounded_file(Path(args.trust).resolve(), MAX_MSG_BYTES)
    _check_trust(Path(args.trust).resolve())
    prop_b = _read_bundle(Path(args.proposal_zip).resolve(), {"feed.json", "proposal.json", "manifest.json"})
    at = _now(args.at)
    with tempfile.TemporaryDirectory(prefix="pilot-agree-") as td:
        t = Path(td).resolve()
        tp = t / "trust.json"; tp.write_bytes(trust_raw)
        pp = t / "proposal.json"; pp.write_bytes(prop_b["proposal.json"])
        seen = _run_cli(Path(args.binary), home, ["exchange", "inspect", str(pp), "--trust", str(tp), "--at", at], t)
        require(seen["pin"] == args.pin and seen["work_authorized"] is False, "Proposal pin mismatch")
        _run_cli(Path(args.binary), home, ["exchange", "import", str(pp), "--trust", str(tp), "--pin", args.pin, "--at", at, "--min-quote-sat", args.min_quote_sat, "--max-input-bytes", args.max_input_bytes], t)
        agr = _run_cli(Path(args.binary), home, ["exchange", "agree", "--pin", args.pin, "--trust", str(tp), "--at", at], t)
    out_meta = _write_bundle(Path(args.out).resolve(), {"agreement.json": encode(agr)})
    print(json.dumps(_common_envelope(dict(step="step4_agreement_ready", order_pin=args.pin, **out_meta)), indent=2))


def cmd_customer_authorize(args):
    _check_consent(args.consent, "authorizing one unpaid check and transferring approved evidence")
    require(HEX64_RE.fullmatch(args.pin), "Invalid --pin")
    home = Path(args.home).resolve()
    trust_raw = _read_bounded_file(Path(args.trust).resolve(), MAX_MSG_BYTES)
    _check_trust(Path(args.trust).resolve())
    agr_b = _read_bundle(Path(args.agreement_zip).resolve(), {"agreement.json"})
    agr = json.loads(agr_b["agreement.json"])
    require(agr["pin"] == args.pin, "Agreement pin mismatch")
    at = _now(args.at)
    with tempfile.TemporaryDirectory(prefix="pilot-auth-") as td:
        t = Path(td).resolve()
        tp = t / "trust.json"; tp.write_bytes(trust_raw)
        ap = t / "agreement.json"; ap.write_bytes(agr_b["agreement.json"])
        _stage_evidence(Path(args.evidence).resolve(), agr["order"]["manifest"], t / "evidence")
        auth = _run_cli(Path(args.binary), home, ["exchange", "authorize", str(ap), "--pin", args.pin, "--trust", str(tp), "--at", at], t)
        bundle_files = {"authorization.json": encode(auth)}
        for fpath in sorted((t / "evidence").iterdir()):
            bundle_files["evidence/" + fpath.name] = fpath.read_bytes()
    out_meta = _write_bundle(Path(args.out).resolve(), bundle_files)
    print(json.dumps(_common_envelope(dict(step="step5_authorized_ready", order_pin=args.pin, **out_meta)), indent=2))


def cmd_operator_deliver(args):
    _check_consent(args.consent, "accepting and executing this exact bounded job once")
    require(HEX64_RE.fullmatch(args.pin), "Invalid --pin")
    home = Path(args.home).resolve()
    trust_raw = _read_bounded_file(Path(args.trust).resolve(), MAX_MSG_BYTES)
    _check_trust(Path(args.trust).resolve())
    auth_b = _read_bundle(Path(args.authorized_zip).resolve(), {"authorization.json"}, allow_evidence=True)
    auth = json.loads(auth_b["authorization.json"])
    require(auth["pin"] == args.pin, "Authorization pin mismatch")
    at = _now(args.at)
    with tempfile.TemporaryDirectory(prefix="pilot-deliv-") as td:
        t = Path(td).resolve()
        tp = t / "trust.json"; tp.write_bytes(trust_raw)
        zp = t / "authorization.json"; zp.write_bytes(auth_b["authorization.json"])
        ev = t / "evidence"; ev.mkdir(mode=0o700)
        expected = auth["order"]["manifest"]["files"]
        ev_entries = {k.removeprefix("evidence/"): v for k, v in auth_b.items() if k.startswith("evidence/")}
        require(set(ev_entries) == set(expected), "Evidence files mismatch manifest")
        for name, data in ev_entries.items():
            require(sha(data) == expected[name], f"Evidence checksum mismatch: {name}")
            p = ev / name; p.write_bytes(data); os.chmod(p, 0o400)
        _run_cli(Path(args.binary), home, ["exchange", "accept", str(zp), "--pin", args.pin, "--trust", str(tp), "--at", at], t)
        _run_cli(Path(args.binary), home, ["exchange", "deliver", "--pin", args.pin, "--trust", str(tp), "--at", at, "--evidence", str(ev)], t)
        # Always recover the committed receipt via native export (same path as lost-stdout recovery).
        receipt = _run_cli(Path(args.binary), home, ["exchange", "export", "--pin", args.pin], t)
    readme = (
        "AILEE Verify 2.5.0-rc.1 unpaid pilot delivery.\n"
        "Replay independently WITHOUT AILEE_HOME using your PRIOR retained order.pin, trust.json, and evidence.\n"
        "No payment, settlement, or independent administration is claimed.\n"
    ).encode()
    out_meta = _write_bundle(Path(args.out).resolve(), {"delivery.json": encode(receipt), "README.txt": readme})
    print(json.dumps(_common_envelope(dict(step="step6_delivery_ready", order_pin=args.pin, report_commitment=receipt["delivery"]["claim"]["report"], **out_meta)), indent=2))


def cmd_operator_recover(args):
    require(HEX64_RE.fullmatch(args.pin), "Invalid --pin")
    home = Path(args.home).resolve()
    with tempfile.TemporaryDirectory(prefix="pilot-rec-") as td:
        t = Path(td).resolve()
        inbox = _run_cli(Path(args.binary), home, ["exchange", "inbox"], t)
        hits = [o for o in inbox.get("orders", []) if o.get("pin") == args.pin]
        require(hits, "Order pin not found in local worker inbox")
        state = hits[0]["state"]
        if state == "indeterminate":
            raise ValueError("Worker order is INDETERMINATE. Preserve journal. Never retry dispatch.")
        if state != "completed":
            print(json.dumps(_common_envelope(dict(step="recovery_status", order_pin=args.pin, worker_native_state=state, exported=False, redispatched=False)), indent=2))
            return
        receipt = _run_cli(Path(args.binary), home, ["exchange", "export", "--pin", args.pin], t)
    out_meta = _write_bundle(Path(args.out).resolve(), {"delivery.json": encode(receipt)})
    print(json.dumps(_common_envelope(dict(step="recovery_exported", order_pin=args.pin, worker_native_state="completed", exported=True, redispatched=False, **out_meta)), indent=2))


def cmd_operator_audit(args):
    require(HEX64_RE.fullmatch(args.pin), "Invalid --pin")
    home = Path(args.home).resolve()
    del_b = _read_bundle(Path(args.delivery_zip).resolve(), {"delivery.json"})
    deliv = json.loads(del_b["delivery.json"])
    claim = deliv["delivery"]["claim"]
    with tempfile.TemporaryDirectory(prefix="pilot-audit-") as td:
        t = Path(td).resolve()
        inbox = _run_cli(Path(args.binary), home, ["exchange", "inbox"], t)
        journal = _run_cli(Path(args.binary), home, ["journal"], t)
        jp = t / "journal.json"; jp.write_bytes(encode(journal))
        jv = _run_cli(Path(args.binary), None, ["verify-journal", str(jp), "--key", inbox["operator"], "--head", inbox["head"]], t)
        marker = journal[claim["attempt_tick"] - 1]
        linked = sha(encode(["ailee-service/2", "link", marker])) == claim["attempt_head"]
        require(jv["verified"] and linked, "Attempt link mismatch")
    print(json.dumps(_common_envelope(dict(step="operator_journal_audit", order_pin=args.pin, journal_verified=True, events=jv["events"], head=inbox["head"], attempt_tick=claim["attempt_tick"], attempt_link_verified=True, global_non_equivocation=False)), indent=2))


def cmd_verify(args):
    require(HEX64_RE.fullmatch(args.pin), "Invalid independently retained --pin")
    trust_raw = _read_bounded_file(Path(args.trust).resolve(), MAX_MSG_BYTES)
    _check_trust(Path(args.trust).resolve())
    del_b = _read_bundle(Path(args.delivery_zip).resolve(), {"delivery.json"})
    deliv = json.loads(del_b["delivery.json"])
    at = _now(args.at)
    with tempfile.TemporaryDirectory(prefix="pilot-verify-") as td:
        t = Path(td).resolve()
        tp = t / "trust.json"; tp.write_bytes(trust_raw)
        dp = t / "delivery.json"; dp.write_bytes(del_b["delivery.json"])
        _stage_evidence(Path(args.evidence).resolve(), deliv["order"]["manifest"], t / "evidence")
        # Identity-free replay (home=None unsets AILEE_HOME).
        rep = _run_cli(Path(args.binary), None, ["exchange", "verify", str(dp), "--pin", args.pin, "--trust", str(tp), "--at", at, "--evidence", str(t / "evidence")], t)
        require(rep["recipient_replay_verified"] is True and rep["earned_sat"] == 0 and rep["funding_verified"] is False and rep["settlement_verified"] is False, "Unexpected verify report")
    print(json.dumps(_common_envelope(dict(step="independent_recipient_replay", **rep)), indent=2))


def cmd_customer_review(args):
    _check_consent(args.consent, "signing a local customer review in buyer journal")
    require(HEX64_RE.fullmatch(args.pin), "Invalid --pin")
    home = Path(args.home).resolve()
    trust_raw = _read_bounded_file(Path(args.trust).resolve(), MAX_MSG_BYTES)
    _check_trust(Path(args.trust).resolve())
    del_b = _read_bundle(Path(args.delivery_zip).resolve(), {"delivery.json"})
    deliv = json.loads(del_b["delivery.json"])
    at = _now(args.at)
    with tempfile.TemporaryDirectory(prefix="pilot-rev-") as td:
        t = Path(td).resolve()
        tp = t / "trust.json"; tp.write_bytes(trust_raw)
        dp = t / "delivery.json"; dp.write_bytes(del_b["delivery.json"])
        _stage_evidence(Path(args.evidence).resolve(), deliv["order"]["manifest"], t / "evidence")
        rev = _run_cli(Path(args.binary), home, ["exchange", "review", str(dp), "--pin", args.pin, "--trust", str(tp), "--at", at, "--evidence", str(t / "evidence")], t)
    print(json.dumps(_common_envelope(dict(step="customer_local_review", **rev)), indent=2))


def cmd_cancel(args):
    _check_consent(args.consent, "closing this local order via native cancel/expire")
    require(HEX64_RE.fullmatch(args.pin), "Invalid --pin")
    home = Path(args.home).resolve()
    action = "expire" if args.expire else "cancel"
    at = _now(args.at)
    with tempfile.TemporaryDirectory(prefix="pilot-close-") as td:
        res = _run_cli(Path(args.binary), home, ["exchange", action, "--pin", args.pin, "--at", at], Path(td))
    print(json.dumps(_common_envelope(dict(step=f"native_{action}", **res)), indent=2))


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", default=str(DEFAULT_BINARY))
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init"); s.add_argument("--role", choices=["buyer", "worker"], required=True); s.add_argument("--principal", required=True); s.add_argument("--home", required=True); s.set_defaults(fn=cmd_init)
    s = sub.add_parser("trust"); s.add_argument("--buyer-key", required=True); s.add_argument("--worker-key", required=True); s.add_argument("--out", required=True); s.set_defaults(fn=cmd_trust)

    s = sub.add_parser("customer-request"); s.add_argument("--home", required=True); s.add_argument("--trust", required=True); s.add_argument("--evidence", required=True); s.add_argument("--manifest", required=True); s.add_argument("--driver", choices=sorted(DRIVERS), default="web"); s.add_argument("--max-quote-sat", type=int, default=140); s.add_argument("--ttl-minutes", type=int, default=60); s.add_argument("--at", type=int); s.add_argument("--out", required=True); s.add_argument("--consent", action="store_true"); s.set_defaults(fn=cmd_customer_request)
    s = sub.add_parser("operator-quote"); s.add_argument("--home", required=True); s.add_argument("--trust", required=True); s.add_argument("--request-zip", required=True); s.add_argument("--quote-sat", type=int, required=True); s.add_argument("--cost-policy", required=True); s.add_argument("--max-input-bytes", type=int, default=1_048_576); s.add_argument("--at", type=int); s.add_argument("--out", required=True); s.add_argument("--consent", action="store_true"); s.set_defaults(fn=cmd_operator_quote)
    s = sub.add_parser("operator-decline"); s.add_argument("--request-zip", required=True); s.add_argument("--reason", default="Declined by operator"); s.add_argument("--out"); s.set_defaults(fn=cmd_operator_decline)
    s = sub.add_parser("customer-propose"); s.add_argument("--home", required=True); s.add_argument("--trust", required=True); s.add_argument("--request-zip", required=True); s.add_argument("--quote-zip", required=True); s.add_argument("--at", type=int); s.add_argument("--save-pin"); s.add_argument("--out", required=True); s.add_argument("--consent", action="store_true"); s.set_defaults(fn=cmd_customer_propose)
    s = sub.add_parser("operator-agree"); s.add_argument("--home", required=True); s.add_argument("--trust", required=True); s.add_argument("--pin", required=True); s.add_argument("--proposal-zip", required=True); s.add_argument("--min-quote-sat", type=int, default=100); s.add_argument("--max-input-bytes", type=int, default=1_048_576); s.add_argument("--at", type=int); s.add_argument("--out", required=True); s.add_argument("--consent", action="store_true"); s.set_defaults(fn=cmd_operator_agree)
    s = sub.add_parser("customer-authorize"); s.add_argument("--home", required=True); s.add_argument("--trust", required=True); s.add_argument("--pin", required=True); s.add_argument("--agreement-zip", required=True); s.add_argument("--evidence", required=True); s.add_argument("--at", type=int); s.add_argument("--out", required=True); s.add_argument("--consent", action="store_true"); s.set_defaults(fn=cmd_customer_authorize)
    s = sub.add_parser("operator-deliver"); s.add_argument("--home", required=True); s.add_argument("--trust", required=True); s.add_argument("--pin", required=True); s.add_argument("--authorized-zip", required=True); s.add_argument("--at", type=int); s.add_argument("--out", required=True); s.add_argument("--consent", action="store_true"); s.set_defaults(fn=cmd_operator_deliver)
    s = sub.add_parser("operator-recover"); s.add_argument("--home", required=True); s.add_argument("--pin", required=True); s.add_argument("--out", required=True); s.set_defaults(fn=cmd_operator_recover)
    s = sub.add_parser("operator-audit"); s.add_argument("--home", required=True); s.add_argument("--pin", required=True); s.add_argument("--delivery-zip", required=True); s.set_defaults(fn=cmd_operator_audit)
    s = sub.add_parser("verify"); s.add_argument("--delivery-zip", required=True); s.add_argument("--pin", required=True); s.add_argument("--trust", required=True); s.add_argument("--evidence", required=True); s.add_argument("--at", type=int); s.set_defaults(fn=cmd_verify)
    s = sub.add_parser("customer-review"); s.add_argument("--home", required=True); s.add_argument("--trust", required=True); s.add_argument("--pin", required=True); s.add_argument("--delivery-zip", required=True); s.add_argument("--evidence", required=True); s.add_argument("--at", type=int); s.add_argument("--consent", action="store_true"); s.set_defaults(fn=cmd_customer_review)
    s = sub.add_parser("cancel"); s.add_argument("--home", required=True); s.add_argument("--pin", required=True); s.add_argument("--at", type=int); s.add_argument("--expire", action="store_true"); s.add_argument("--consent", action="store_true"); s.set_defaults(fn=cmd_cancel)

    args = p.parse_args()
    try:
        args.fn(args)
    except Exception as exc:
        print(json.dumps({"error": str(exc), "failed_closed": True}), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
