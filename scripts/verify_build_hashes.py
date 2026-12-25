import argparse
import hashlib
import json
import os
import sys

def hash_file(path):
    if not os.path.exists(path):
        return None
    hasher = hashlib.sha256()
    with open(path, 'rb') as f:
        while chunk := f.read(8192):
            hasher.update(chunk)
    return hasher.hexdigest()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--metadata', required=True)
    parser.add_argument('--node')
    parser.add_argument('--service')
    parser.add_argument('--rust-prover')
    args = parser.parse_args()

    with open(args.metadata, "r") as f:
        metadata = json.load(f)

    errors = []

    for label, path, key in (
        ("Node", args.node, "node_hash"),
        ("Service", args.service, "service_hash"),
        ("Rust compatibility FFI archive", args.rust_prover, "rust_prover_hash"),
    ):
        if path is None:
            continue
        actual = hash_file(path)
        expected = metadata.get(key, "")
        if actual is None:
            errors.append(f"{label} missing: {path}")
        elif actual != expected:
            errors.append(f"{label} hash mismatch: expected {expected}, got {actual}")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        sys.exit(1)

    print("Build hashes verified successfully.")

if __name__ == "__main__":
    main()
