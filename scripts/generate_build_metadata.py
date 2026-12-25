import argparse
import hashlib
import json
import os

def hash_file(path):
    hasher = hashlib.sha256()
    with open(path, 'rb') as f:
        while chunk := f.read(8192):
            hasher.update(chunk)
    return hasher.hexdigest()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out-json', required=True)
    parser.add_argument('--out-hpp', required=True)
    parser.add_argument('--node-bin')
    parser.add_argument('--service-bin')
    parser.add_argument('--rust-prover-lib')
    parser.add_argument('--proof-ffi-provider', choices=('rust', 'cpp-fallback'), required=True)
    args = parser.parse_args()
    if (args.proof_ffi_provider == "rust") != bool(args.rust_prover_lib):
        parser.error("the Rust compatibility FFI requires its archive path")

    metadata = {
        "build_id": os.environ.get("BUILD_ID", "local"),
        "proof_ffi_provider": args.proof_ffi_provider,
        "zk_proof_status": "unavailable",
        "l2_transition_status": "unavailable",
    }

    if args.node_bin:
        metadata["node_hash"] = hash_file(args.node_bin)
    if args.service_bin:
        metadata["service_hash"] = hash_file(args.service_bin)
    if args.rust_prover_lib:
        metadata["rust_prover_hash"] = hash_file(args.rust_prover_lib)

    with open(args.out_json, "w") as f:
        json.dump(metadata, f, indent=4)

    with open(args.out_hpp, "w") as f:
        f.write("#pragma once\n\n")
        f.write(f'#define AILEE_BUILD_ID "{metadata.get("build_id", "")}"\n')
        f.write(f'#define AILEE_PROOF_FFI_PROVIDER "{metadata["proof_ffi_provider"]}"\n')
        f.write(f'#define AILEE_ZK_PROOF_STATUS "{metadata["zk_proof_status"]}"\n')
        f.write(f'#define AILEE_L2_TRANSITION_STATUS "{metadata["l2_transition_status"]}"\n')
        f.write(f'#define AILEE_RUST_PROVER_HASH "{metadata.get("rust_prover_hash", "")}"\n')

if __name__ == "__main__":
    main()
