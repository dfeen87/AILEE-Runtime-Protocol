"""Verify Phase 42F public evidence using only a manifest and public bundle."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'phase42e'))
import dual_verifier  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument('--public-only', action='store_true', required=True)
    parser.add_argument('--bundle-dir', type=Path, default=Path.cwd())
    args = parser.parse_args()

    bundle_dir = args.bundle_dir.resolve()
    manifest = json.loads((bundle_dir / 'PILOT_MANIFEST.json').read_text())
    graph_path = bundle_dir / 'public_evidence_bundle' / 'public_graph.json'
    context_path = bundle_dir / 'public_evidence_bundle' / 'public_context.json'
    graph_bytes = graph_path.read_bytes()
    context_bytes = context_path.read_bytes()
    expected = manifest['file_sha256']
    if hashlib.sha256(graph_bytes).hexdigest() != expected['public_evidence_bundle/public_graph.json']:
        raise ValueError('public_graph sha256 mismatch')
    if hashlib.sha256(context_bytes).hexdigest() != expected['public_evidence_bundle/public_context.json']:
        raise ValueError('public_context sha256 mismatch')

    public_graph = json.loads(graph_bytes)
    public_context = json.loads(context_bytes)
    result = dual_verifier.verify_public_graph(public_graph, public_context)
    if result.get('public_relationships_valid') is not True:
        raise ValueError('public relationships failed verification')
    if result.get('private_workload_verified') is not False:
        raise ValueError('public-only verification claimed private workload verification')
    if result.get('independence_proven') is not False:
        raise ValueError('public-only verification claimed independence')
    result['mode'] = 'public-only'
    sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
