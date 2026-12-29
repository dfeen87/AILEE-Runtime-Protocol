"""Identify the two exact local archives before extracting or running anything."""
import argparse
import hashlib
import json
from pathlib import Path
import tarfile
import tomllib

PUBLISHED = "b67092857acf341bef0d14eeae09bd8181e99de2617b042842de92e5342ded77"
CANDIDATE = "a0f0f01cf197469be9b9699f5702378d1dab87a6844a8a08dc1b69ffdc3bf4e0"
BASE = "25067a683addd471aea2882561316d90bd150b30"
HEAD = "eeeef10c602bd24c12a76a9fc63f5871e8589527"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def package(file, digest, commit):
    with file.open("rb") as stream:
        raw = stream.read(1_000_001)
    require(sha(raw) == digest, "archive hash mismatch")
    import io
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as t:
        for m in t:
            prefix = "ailee-verify-2.2.0/"
            require(m.isfile() and m.name.startswith(prefix), "unexpected archive member")
            name = m.name.removeprefix(prefix)
            require(name not in files and not name.startswith("/") and ".." not in name.split("/"),
                    "duplicate or non-relative member")
            files[name] = t.extractfile(m).read()
    info = json.loads(files[".cargo_vcs_info.json"])
    require(info == dict(git=dict(sha1=commit), path_in_vcs="sdk/ailee-verify"), "archive provenance")
    manifest = tomllib.loads(files["Cargo.toml.orig"].decode())
    require(manifest["package"]["version"] == "2.2.0", "version")
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("published", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    a = package(args.published, PUBLISHED, BASE)
    b = package(args.candidate, CANDIDATE, HEAD)
    require(len(a) == 428 and len(b) == 435 and a.keys() <= b.keys(), "file inventory")
    require(a["Cargo.lock"] == b["Cargo.lock"] and a["Cargo.toml.orig"] == b["Cargo.toml.orig"],
            "dependency input drift")
    item = b'[[test]]\nname = "continuity"\npath = "tests/continuity.rs"\n\n'
    require(b["Cargo.toml"].count(item) == 1 and b["Cargo.toml"].replace(item, b"") == a["Cargo.toml"],
            "generated manifest drift")
    changes = sorted(k for k in b if b[k] != a.get(k) and k not in (".cargo_vcs_info.json", "Cargo.toml"))
    require(all(a[n] == b[n] for n in a if n.startswith("tests/")), "changed original test or fixture")
    require(len(changes) == 14, "candidate scope")
    data = dict(baseline=dict(archive=PUBLISHED, commit=BASE, files=len(a)),
                candidate=dict(archive=CANDIDATE, commit=HEAD, files=len(b)),
                original_tests_and_fixtures_identical=True, version="2.2.0",
                normalized_manifest_delta="continuity integration test only",
                lock_sha256=sha(a["Cargo.lock"]), source_manifest_sha256=sha(a["Cargo.toml.orig"]),
                candidate_changes={n: sha(b[n]) for n in changes})
    print(json.dumps(data, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
