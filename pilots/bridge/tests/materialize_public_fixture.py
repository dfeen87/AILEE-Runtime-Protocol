"""Materialize the exact, public synthetic Bridge/1 fixture in a NEW private tree."""
from hashlib import sha256
from pathlib import Path
import sys

from pilots.interchange.contract import decode_strict_cbor

ROOT = Path(__file__).with_name("regtest_v1") / "bridge"
FILES = {
    "pins/a.cbor": "2c207ec0efe3f615097bb3849bcd4f9b58731591365bd390863ea5c775342924",
    "pins/b.cbor": "4b159b32bef031e1e3ed6a3b43ebd33b5d362c013c0427ef288ec1ec95c0691c",
    "pins/enrollment.json": "f656734fef80571bfaa696402e4833e904f56036cb043efee2abc628b461bc13",
    "pins/approval.json": "fdc6f03340abda1fe76aec5f3fe085d1aac789926bfdca3f584a316169e38848",
    "store/" + "d" * 64 + "-a-e1.cbor": "dd0c9b301155926b81ae0f6752bfc8c6946b27720b817097996dae693f4df887",
}


def materialize(destination):
    destination = Path(destination)
    # Only the five pinned public files are allowed. Never copy a signing lab.
    found = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*") if p.is_file()}
    assert found == set(FILES), "fixture inventory mismatch"
    for name, digest in FILES.items():
        path = ROOT / name
        assert not path.is_symlink() and sha256(path.read_bytes()).hexdigest() == digest, name
    # Reproduce the exact public source sidecars from the hash-pinned stage
    # for 49D's before/after source inventory. No duplicate copies in Git.
    stage_path = "store/" + "d" * 64 + "-a-e1.cbor"
    stage = decode_strict_cbor((ROOT / stage_path).read_bytes(), max_bytes=409_600,
                               max_array_items=0, max_map_entries=6)
    assert stage["commitment"] == "74c8b4feeac268683ea90b5687768801b9768146c36ac97c4c898c6533d2e337"
    sources = {"clock.json": (stage["clock"], "8657297f58d469a59a79bd92b2e3ee68f96e9a69376b1ee311f61fce4e62546d"),
               "package.cbor": (stage["package"], "b751a46c9bc796a10abb392c6c7de9aa55a6da63ce722e1aeaf285b43fa8fa62"),
               "receipts.json": (stage["chain"], "ae966777fcd9ef82ede595c45e2f07dcbb8b41ac4a79eba61b5be382f0d58c55")}
    for name, (raw, digest) in sources.items():
        assert type(raw) is bytes and sha256(raw).hexdigest() == digest, name
    destination.mkdir(mode=0o700, exist_ok=False)
    for child in ("pins", "store", "sources"):
        (destination / child).mkdir(mode=0o700)
    for name in FILES:
        p = destination / name
        with p.open("xb") as out:
            out.write((ROOT / name).read_bytes())
        p.chmod(0o400)
    for name, (raw, _) in sources.items():
        p = destination / "sources" / name
        with p.open("xb") as out:
            out.write(raw)
        p.chmod(0o400)
    print("BRIDGE_PUBLIC_FIXTURE_MATERIALIZED", len(FILES), "DERIVED_PUBLIC_SOURCES", len(sources))


if __name__ == "__main__":
    materialize(sys.argv[1])
