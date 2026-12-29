#!/usr/bin/env python3
"""Build a static opt-in feed from maintainer-approved signed metadata only."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

MAX_RECORDS = 256
MAX_BYTES = 16 * 1024
MAX_FEED = 1024 * 1024


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON field')
        result[key] = value
    return result


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode()


def read_records(directory):
    if directory.is_symlink():
        raise ValueError("listing directory must not be a symlink")
    if not directory.exists():
        return []
    paths = sorted(directory.iterdir())
    if len(paths) > MAX_RECORDS:
        raise ValueError('too many listing files')
    records = []
    for path in paths:
        if path.suffix != '.json' or path.is_symlink() or not path.is_file():
            raise ValueError('expected regular JSON listing files')
        with path.open('rb') as stream:
            data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError('listing too large')
        value = json.loads(data, object_pairs_hook=unique_pairs)
        if not isinstance(value, dict) or set(value) != {'body', 'signature'}:
            raise ValueError('invalid listing envelope')
        body = value['body']
        if not isinstance(body, dict) or set(body) != {'version', 'network', 'issuer_key', 'issued_at', 'listing'}:
            raise ValueError('invalid listing body')
        if body['version'] != 'ailee-service-listing/1' or body['network'] != 'mainnet':
            raise ValueError('expected a mainnet discovery listing')
        if not isinstance(body['issuer_key'], str) or not re.fullmatch('[0-9a-f]{64}', body['issuer_key']):
            raise ValueError('invalid service public key')
        if not isinstance(value['signature'], str) or not re.fullmatch('[0-9a-f]{128}', value['signature']):
            raise ValueError('invalid signature encoding')
        listing = body['listing']
        if not isinstance(listing, dict) or set(listing) != {'kind', 'entry'} or listing['kind'] not in ('provider', 'request'):
            raise ValueError('invalid listing type')
        entry = listing['entry']
        if not isinstance(entry, dict) or type(entry.get('expires_at')) is not int or type(entry.get('opt_in')) is not bool:
            raise ValueError('invalid listing timing or consent')
        records.append(value)
    return sorted(records, key=encode)


def verify_records(records, verify, now):
    providers = sorted({r['body']['issuer_key'] for r in records if r['body']['listing']['kind'] == 'provider'})
    requesters = sorted({r['body']['issuer_key'] for r in records if r['body']['listing']['kind'] == 'request'})
    payload = encode(records)
    if len(payload) > MAX_FEED:
        raise ValueError('feed exceeds observation bound')
    # This temporary catalog only checks signatures and native semantics of
    # maintainer-approved submissions, not independent recipient trust.
    trust = {'version': 'ailee-discovery-trust/1', 'network': 'mainnet', 'providers': providers, 'requesters': requesters}
    with tempfile.TemporaryDirectory() as raw:
        base = Path(raw)
        (base/'feed.json').write_bytes(payload)
        (base/'trust.json').write_bytes(encode(trust))
        env = dict(os.environ, AILEE_HOME=str(base/'unused-identity'))
        answer = subprocess.run([str(verify), 'service', 'discover-signed', '--feed', str(base/'feed.json'), '--trust', str(base/'trust.json'), '--at', str(now)], check=True, capture_output=True, timeout=45, env=env)
        report = json.loads(answer.stdout)
    if report.get('authenticated_listing_count') != len(records) or report.get('catalog_authenticity_verified') is not True or report.get('earned_sat') != 0 or report.get('work_authorized') is not False:
        raise ValueError('unexpected verifier result')


def active_records(records, now):
    return [r for r in records if r['body']['listing']['entry']['opt_in'] and r['body']['listing']['entry']['expires_at'] > now]


def build(root, output, verify, now, commit):
    if not re.fullmatch('[0-9a-f]{40}', commit):
        raise ValueError('expected full source commit')
    if output.exists():
        raise ValueError('output must not already exist')
    records = read_records(root/'listings')
    verify_records(records, verify, now)
    active = active_records(records, now)
    payload = encode(active)
    groups = {}
    for record in active:
        groups.setdefault(record['body']['issuer_key'], []).append(record)
    # Rebuild from a clean staging folder: removed or expired records do not
    # leave old per-issuer files in the next complete deployment.
    output.mkdir(parents=True)
    (output/'issuers').mkdir()
    (output/'feed.json').write_bytes(payload)
    for key, group in sorted(groups.items()):
        (output/'issuers'/f'{key}.json').write_bytes(encode(group))
    status = {'version':'ailee-directory-status/1','generated_at':now,'source_commit':commit,'public_feed_sha256':hashlib.sha256(payload).hexdigest(),'active_provider_listings':sum(r['body']['listing']['kind']=='provider' for r in active),'active_request_listings':sum(r['body']['listing']['kind']=='request' for r in active),'expired_or_opted_out':len(records)-len(active),'funding_verified':False,'work_authorized':False,'independent_administration_verified':False}
    (output/'status.json').write_bytes(encode(status))
    for name in ('index.html', 'status.js', '.nojekyll'):
        (output/name).write_bytes((root/name).read_bytes())
    return status


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--verify', type=Path, required=True)
    parser.add_argument('--at', type=int, default=int(time.time()))
    parser.add_argument('--commit', required=True)
    args = parser.parse_args()
    print(json.dumps(build(Path(__file__).resolve().parents[1], args.output, args.verify.resolve(), args.at, args.commit), sort_keys=True))
