"""Installed SDK/container smoke: no checkout imports and no network use."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def run_smoke():
    exe = shutil.which("ailee-interop")
    assert exe, "installed console entrypoint required"
    verifier = os.environ["AILEE_VERIFY_BIN"]
    assert Path(verifier).is_absolute() and Path(verifier).is_file()
    with tempfile.TemporaryDirectory(prefix="interop-wheel-smoke-") as tmp:
        work = Path(tmp)
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)

        def command(args, expected=0):
            result = subprocess.run([exe, *map(str, args)], cwd=work, env=env,
                                    text=True, capture_output=True, timeout=30)
            assert result.returncode == expected, (args, result.stderr, result.stdout)
            return result

        def history(*args):
            return json.loads(command(["history", *args]).stdout)

        assert command(["--version"]).stdout.strip() == "ailee-interop 1.1.0"
        assert "pin-peer" in command(["history", "--help"]).stdout
        a, b = work / "a", work / "b"
        aid, bid = "12" * 16, "34" * 16
        ap = history("operator-provision", "--directory", a, "--history-id", aid)
        bp = history("operator-provision", "--directory", b, "--history-id", bid)
        assert ap["independence_proven"] is False and bp["independence_proven"] is False
        for src, dst, sid, info in ((a,b,aid,ap),(b,a,bid,bp)):
            trust = src / "roles/trust.cbor"
            pin = info["trust_sha256"]
            bundle, witness = work / (src.name+".bundle"), work / (src.name+".sig")
            package, fetched = work / (src.name+".package"), work / (src.name+".fetched")
            history("operator-run", "--directory", src, "--trust-sha256", pin,
                    "--nonce", "56"*16, "--input-hex", "0200000003000000",
                    "--module", "mul", "--bundle-out", bundle, "--witness-out", witness)
            exp = history("export", "--trust", trust, "--trust-sha256", pin,
                          "--bundle", bundle, "--witness", witness,
                          "--witness-key", info["witness_key"], "--out", package)
            digest = exp["package_sha256"]
            history("transport-stage", "--outbox-dir", src/"outbox", "--package", package)
            transport = history("transport-fetch-file", "--source-dir", src/"outbox",
                                "--package-sha256", digest, "--out", fetched)
            assert transport["evidence_verified"] is False
            store = dst / "peer_store"
            history("pin-peer", "--directory", store, "--trust", trust, "--trust-sha256", pin,
                    "--witness-key", info["witness_key"], "--require-witness")
            before = (dst/"local_state.db").read_bytes(), (dst/"roles/trust.cbor").read_bytes()
            params = ("import", "--directory", store, "--package", fetched,
                      "--peer-trust-sha256", pin, "--history-id", sid, "--verifier-bin", verifier)
            first, duplicate = history(*params), history(*params)
            assert first["verdict"]["local_execution_authorized"] is False
            assert first["verdict"]["independence_proven"] is False
            assert duplicate["delivery"] == "duplicate" and duplicate["verdict"] == first["verdict"]
            after = (dst/"local_state.db").read_bytes(), (dst/"roles/trust.cbor").read_bytes()
            assert before == after
            print(f"PASS: installed SDK {src.name} -> {dst.name}, independent replay, duplicate, no authority", flush=True)
        bad = work / "malformed.cbor"
        bad.write_bytes(b"not CBOR")
        result = command(["history","import","--directory",b/"peer_store","--package",bad,
                          "--peer-trust-sha256",ap["trust_sha256"],"--history-id",aid,
                          "--verifier-bin",verifier],expected=1)
        assert json.loads(result.stderr)["local_execution_authorized"] is False
        print("PASS: malformed package rejected", flush=True)


if __name__ == "__main__":
    run_smoke()
