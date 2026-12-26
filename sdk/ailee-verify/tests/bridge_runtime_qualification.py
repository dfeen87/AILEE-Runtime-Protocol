"""Compare the standalone candidate with fresh, already-qualified v49 Core evidence.

Only public attachment/tip bytes are passed to the binary. This harness's
pins come from the qualified lab report; real users must obtain independent pins.
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def qualify(binary, root):
    evidence = json.loads((root / "trajectory.json").read_bytes())
    commitments = evidence["commitments"]
    assert commitments["a"] != commitments["b"]
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)

        def materialize(index):
            objects = {p: json.loads((root / f"views/{p}/{index:02}.json").read_bytes()) for p in ("a", "b")}
            tip = objects["a"]["observation"]["tip"]
            assert tip == objects["b"]["observation"]["tip"]
            tip_sha = objects["a"]["observation"]["tip_sha256"]
            assert tip_sha == objects["b"]["observation"]["tip_sha256"]
            tip_path = base / f"tip-{index}.json"
            tip_path.write_bytes(compact(tip))
            paths = {}
            for p, obj in objects.items():
                if obj["attachment"] is not None:
                    path = base / f"{p}-{index}.json"
                    path.write_bytes(compact(obj["attachment"]))
                    paths[p] = path
            return paths, ["--tip", str(tip_path), "--tip-sha256", tip_sha, "--minimum-confirmations", "3"]

        def run(args, good=True):
            result = subprocess.run([str(binary), *map(str, args)], env={}, capture_output=True, timeout=15)
            assert (result.returncode == 0) == good, result.stderr.decode()
            if good:
                return json.loads(result.stdout)
            assert not result.stdout

        def pair(paths, args, good=True):
            return run(["verify-bridge-pair-anchors", "--a-attachment", paths["a"], "--a-commitment", commitments["a"],
                        "--b-attachment", paths["b"], "--b-commitment", commitments["b"], *args], good)

        old, old_args = materialize(2)
        fork, fork_args = materialize(5)
        final, final_args = materialize(7)
        for step, paths, args in [(2, old, old_args), (7, final, final_args)]:
            native = pair(paths, args)
            expected = evidence["observations"][step - 1]
            assert native["pair_confirmation_qualified"] and native["anchor_order"] == expected["anchor_order"]
            assert not native["execution_order_verified"] and not native["mainnet_anchored"]
            for p in ("a", "b"):
                for field in ("commitment", "tip_hash", "tip_height", "anchor_block_hash", "anchor_height", "confirmations", "txid"):
                    assert native[p][field] == expected["views"][p][field], (step, p, field)
        survived = run(["verify-bridge-anchor", "--attachment", fork["a"], "--commitment", commitments["a"], *fork_args])
        assert survived["confirmation_qualified"]
        assert survived["anchor_block_hash"] == evidence["observations"][4]["views"]["a"]["anchor_block_hash"]
        run(["verify-bridge-anchor", "--attachment", old["b"], "--commitment", commitments["b"], *fork_args], False)
        pair({"a": fork["a"], "b": old["b"]}, fork_args, False)
    print("NATIVE_V49_ANCHOR_GATE_PASS: original pair, surviving A, rejected stale B, requalified pair")


if __name__ == "__main__":
    qualify(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
