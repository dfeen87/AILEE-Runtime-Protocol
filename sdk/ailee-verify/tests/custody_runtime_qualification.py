"""Optional cross-language qualification using real disposable v48 custodian records.

Run from the repository root with the installed 1.1.0 SDK, Node, pinned
ailee-verify 1.2.0 via AILEE_VERIFY_BIN, and a separately built candidate.
No external endpoints, operational keys, or publisher credentials are used.
"""
from pathlib import Path
import argparse
import json
import secrets
import subprocess
import tempfile

import pytest

from pilots.network import custodian as c, sync, _sync_io as io
from pilots.network.tests.test_custody_48d import base_source, CustodyLab, bins


class Factory:
    def __init__(self, root):
        self.root = root

    def mktemp(self, name):
        return Path(tempfile.mkdtemp(prefix=name, dir=self.root))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    args = parser.parse_args()
    verifier = args.candidate.resolve(strict=True)
    version = subprocess.run([str(verifier), "--version"], env={"PATH": ""},
                             capture_output=True, text=True, check=True, timeout=10)
    print("CANDIDATE", version.stdout.strip())
    with tempfile.TemporaryDirectory(prefix="verify-custody-real-") as work:
        w = Path(work).resolve()
        source = base_source.__wrapped__(Factory(w), bins.__wrapped__())
        lab = CustodyLab(w / "lab", source)
        with pytest.MonkeyPatch.context() as m:
            m.setattr(sync, "time", lab.clock)
            m.setattr(io, "fetch", lab.get)
            run = lab.open(create=True)
            result = run.step("a")
            assert result["status"] == "new", result
            b2, w2, _ = source["bundles"]["a2"]
            lab.client.record_signed(lab.peers["a"], w2, bundle_raw=b2)
            result = lab.advance_w("a2")
            assert result["status"] == "new", result
        for peer, expected_count in (("a", 2), ("b", 0)):
            anchor = lab.pin.initial_receipts[peer]
            challenge = secrets.token_hex(32)
            response = lab.custodian.fresh_read_extended(
                run_id=lab.run_id, peer_id=peer, challenge=challenge,
                from_seq=1, from_record_digest=anchor["record_digest"],
            )
            expected = c.verify_extended_read(
                response, expected_pub_hex=lab.pin.custodian_pub_hex,
                expected_run_id=lab.run_id, expected_peer_id=peer,
                expected_enrollment_digest=lab.pin.enrollment_digest,
                expected_challenge=challenge, from_seq=1,
                from_record_digest=anchor["record_digest"],
            )
            receipts = [anchor] + response["extension_receipts"]
            path = w / f"{peer}-chain.json"
            path.write_text(json.dumps(receipts))
            command = [
                str(verifier), "verify-custody-chain", "--receipts", str(path),
                "--custodian-key", lab.pin.custodian_pub_hex,
                "--custodian-id", lab.pin.custodian_id, "--run-id", lab.run_id,
                "--peer-id", peer, "--enrollment-digest", lab.pin.enrollment_digest,
                "--retained-seq", "1", "--retained-digest", anchor["record_digest"],
                "--expected-head-seq", str(response["head_seq"]),
                "--expected-head-digest", response["head_record_digest"],
            ]
            p = subprocess.run(command, env={"PATH": ""}, capture_output=True,
                               text=True, check=False, timeout=20)
            assert p.returncode == 0, p.stderr
            report = json.loads(p.stdout)
            assert report["custody_chain_verified"] is True
            assert report["expected_head_matched"] is True
            assert report["head_seq"] == expected["seq"]
            assert report["accepted_head"] == expected["new_accepted_head"]
            assert report["accepted_head"]["count"] == expected_count
            assert report["local_execution_authorized"] is False
            assert report["live_freshness_verified"] is False
            assert report["transition_semantics_verified"] is False
            print("REAL_CUSTODY_CHAIN_PASS", peer, report["receipts_verified"],
                  report["accepted_head"]["count"],
                  [r["record"]["transition"] for r in receipts])


if __name__ == "__main__":
    main()
