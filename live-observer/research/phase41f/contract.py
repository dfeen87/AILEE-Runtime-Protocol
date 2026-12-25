"""Combined 41A/41D contract, key-role validation, and cryptographic bridge."""
import functools
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'phase41d'))
sys.path.insert(0, str(HERE))
from supervisor import raw, digest, need, FIXTURES  # noqa: E402

_SPEC_40H = importlib.util.spec_from_file_location('ref40h_41f', HERE.parent / 'phase40h' / 'verify.py')
_REF40H = importlib.util.module_from_spec(_SPEC_40H)
_SPEC_40H.loader.exec_module(_REF40H)
cbor_decode, cbor_encode = _REF40H.decode, _REF40H.encode

VCP_COMMIT = '3a194bb34ab5f3aa2e2a36e6d30b1ff919594047'
SOURCE_PIN = '4950452707d6fba51f1f0c91bd5e427d5dda2b52c59ecd01cbd1b1c6047acc34'
SUB = 'urn:ailee:41f:combined-continuity-lab'
TARGET = 'urn:ambient-vcp:41f:loopback-fixture'
SCOPE = 'OFFLINE_COMBINED_41A_41D_CONTINUITY_QUALIFICATION_ONLY'
BOUNDARY = {
    'external_execution_authorized': False,
    'public_service': False,
    'bitcoin_settlement': False,
    'production_identity_provisioned': False,
    'physical_execution_attested': False,
    'production_vcp_authorized': False,
}
ED_ALG, PQ_ALG = -19, -49
AILEE_ROLES = ('epoch1-producer', 'recovery-authority', 'replacement-producer', 'transparency-service')
ALL_ACTIVE_ROLES = AILEE_ROLES + ('vcp-operator', 'vcp-executor')
HEX64 = re.compile(r'^[0-9a-f]{64}$')
HEX32 = re.compile(r'^[0-9a-f]{32}$')

REUSED_PINS = {
    'phase40h/scitt.mjs': '74c31e22cee0464c054cac629e850bdc1801b45e4b52fad04974f8f5fbff27a5',
    'phase40h/verify.py': 'e0257f29bf06d99da2ce5cfd332075a83f05194f1595230d6f14b992ead93998',
    'phase40j/hybrid.mjs': '1e40396fd9632c1796553ba5a1b930f31da197b3517c1fd2079bba8cb4c553ce',
    'phase40j/verify.py': '9d5007ed9b6fbbf96f255e9ead8ca2ee6029370caa8dd9d29a35c4309df544ed',
    'phase41b/qualification.json': '4950452707d6fba51f1f0c91bd5e427d5dda2b52c59ecd01cbd1b1c6047acc34',
    'phase41b/audit.py': '86228069c5f1535761fb0e29117bc85fbb0401089acb91717edc1ae4bb0840b9',
    'phase41d/supervisor.py': '89c3b511d600cfe06e2052168b7bdfc140559d5ea0d3267b92097e46ca401df1',
    'phase41d/vcp_native_auth.rs': '428ebfb976737bfe7a8e490f826f1cdd3cc3f587ac562720f50dce7912c278f6',
    'phase41d/vcp_worker_exec.rs': '405d523e15c5b21bc6ee95483d63f767761f4da2eecb6ff73607be794507d263',
    'phase41d/build_native.sh': 'a58501a0666c7693636820219835fe714559761ae8f3ebf6ad5547f84f273e6e',
}


def verify_reused_pins():
    """Confirm no prior-phase source or fixture was modified."""
    for rel, expected in REUSED_PINS.items():
        need(digest((HERE.parent / rel).read_bytes()) == expected, f'prior phase pin mismatch: {rel}')


def hexbytes(s, limit=32768):
    need(type(s) is str and len(s) <= 2 * limit and re.fullmatch(r'(?:[0-9a-f]{2})*', s) is not None, 'invalid hex bytes')
    return bytes.fromhex(s)


def exact_keys(obj, fields):
    return type(obj) is dict and set(obj) == set(fields.split())


def checked_json(b):
    obj = json.loads(b)
    need(raw(obj) == b, 'noncanonical raw JSON')
    return obj


def grant_digest(body):
    return digest(b'ailee-vcp-grant-v1\0' + body)


def pair_digest(pair):
    need(type(pair) is list and len(pair) == 2, 'ordered COSE pair required')
    a, b = map(hexbytes, pair)
    return digest(b'ailee-vcp-cose-pair-v1\0' + struct.pack('>I', len(a)) + a + struct.pack('>I', len(b)) + b)


def tool(cmd, payload):
    p = subprocess.run(cmd, input=raw(payload), capture_output=True, timeout=30)
    need(p.returncode == 0, 'crypto tool rejected: ' + p.stderr.decode()[-400:])
    return json.loads(p.stdout)


def roles_tool(mode, **kw):
    return tool(['node', str(HERE / 'roles.mjs')], dict(mode=mode, **kw))


def native_tool(mode, role, **kw):
    return tool([os.environ['AILEE_41D_AUTH']], dict(mode=mode, role=role, **kw))


def native_bundle(mode, role, payload, **kw):
    return native_tool(mode, role, payload=list(payload), **kw)


def native_payload(body, pair):
    g = checked_json(body)
    return raw({
        'schema': 'ailee-vcp-native-grant-binding-v1',
        'grant_digest': grant_digest(body),
        'ailee_grant_pair_digest': pair_digest(pair),
        'subject': g['subject'],
        'target': g['target'],
        'epoch': g['epoch'],
    })


def decode_cose_raw_keys(key_meta):
    """Decode CBOR COSE_Key envelopes and verify thumbprints and raw key lengths."""
    need(
        exact_keys(key_meta, 'ed pq ed_raw_hex pq_raw_sha256 ed_kid pq_kid thumbprint'),
        'AILEE role key shape mismatch',
    )
    ed_cose = cbor_decode(hexbytes(key_meta['ed'], 256))
    pq_cose = cbor_decode(hexbytes(key_meta['pq'], 4096))
    need(type(ed_cose) is dict and type(pq_cose) is dict, 'COSE_Key must be CBOR map')
    ed_pub = ed_cose.get(-2)
    pq_pub = pq_cose.get(-1)
    need(type(ed_pub) is bytes and len(ed_pub) == 32, 'invalid raw Ed25519 key length')
    need(type(pq_pub) is bytes and len(pq_pub) == 1952, 'invalid raw ML-DSA-65 key length')
    ed_kid = bytes.fromhex(digest(cbor_encode({1: 1, -1: 6, -2: ed_pub})))
    pq_kid = bytes.fromhex(digest(cbor_encode({1: 7, 3: PQ_ALG, -1: pq_pub})))
    need(ed_cose == {1: 1, 2: ed_kid, 3: ED_ALG, -1: 6, -2: ed_pub}, 'Ed25519 COSE_Key fields mismatch')
    need(pq_cose == {1: 7, 2: pq_kid, 3: PQ_ALG, -1: pq_pub}, 'ML-DSA-65 COSE_Key fields mismatch')
    need(ed_pub.hex() == key_meta['ed_raw_hex'] and digest(pq_pub) == key_meta['pq_raw_sha256'], 'raw key digest mismatch')
    need(ed_kid.hex() == key_meta['ed_kid'] and pq_kid.hex() == key_meta['pq_kid'], 'key kid mismatch')
    need(digest(cbor_encode([ed_kid, pq_kid])) == key_meta['thumbprint'], 'combined thumbprint mismatch')
    return ed_pub, pq_pub


def keygen(keydir, campaign):
    """Generate role keys in disposable keydir and collect VCP native fixture keys."""
    keydir = Path(keydir)
    keydir.mkdir(mode=0o700, exist_ok=True)
    ailee = roles_tool('keygen', keydir=str(keydir), campaign=campaign)
    vop = native_tool('keys', 'vcp-operator')
    vex = native_tool('keys', 'vcp-executor')
    competing = ailee.pop('competing-producer')
    keys = {
        **ailee,
        'vcp-operator': {
            'ed25519_public_key': bytes(vop['ed25519_public_key']).hex(),
            'mldsa65_public_key': bytes(vop['mldsa65_public_key']).hex(),
        },
        'vcp-executor': {
            'ed25519_public_key': bytes(vex['ed25519_public_key']).hex(),
            'mldsa65_public_key': bytes(vex['mldsa65_public_key']).hex(),
        },
    }
    validate_role_keys(keys, extra_keys={'competing-producer': competing})
    return keys, competing


def validate_role_keys(keys, extra_keys=None):
    """Verify decoded raw Ed25519 and ML-DSA-65 keys are pairwise distinct across all roles."""
    need(type(keys) is dict and set(keys) == set(ALL_ACTIVE_ROLES), 'incomplete trusted key role set')
    eds, pqs = [], []
    for role in AILEE_ROLES:
        ed_pub, pq_pub = decode_cose_raw_keys(keys[role])
        eds.append(ed_pub)
        pqs.append(pq_pub)
    for role in ('vcp-operator', 'vcp-executor'):
        meta = keys[role]
        need(exact_keys(meta, 'ed25519_public_key mldsa65_public_key'), 'VCP key shape')
        ed_pub = hexbytes(meta['ed25519_public_key'], 64)
        pq_pub = hexbytes(meta['mldsa65_public_key'], 4096)
        need(len(ed_pub) == 32 and len(pq_pub) == 1952, 'VCP raw key lengths')
        eds.append(ed_pub)
        pqs.append(pq_pub)
    for role, meta in (extra_keys or {}).items():
        ed_pub, pq_pub = decode_cose_raw_keys(meta)
        eds.append(ed_pub)
        pqs.append(pq_pub)
    need(len(set(eds)) == len(eds), 'duplicate raw Ed25519 public key across roles')
    need(len(set(pqs)) == len(pqs), 'duplicate raw ML-DSA-65 public key across roles')
    return True


def sign_cose(keydir, role, kind, body_obj, epoch):
    return roles_tool('sign', keydir=str(keydir), role=role, kind=kind, body=body_obj, epoch=epoch)


def verify_cose(pub_meta, role, kind, pair, body_obj, epoch):
    res = roles_tool('verify', public_key=pub_meta, role=role, kind=kind, pair=pair, body=body_obj, epoch=epoch)
    return bool(res.get('hybrid_admitted') and not res.get('authorization_granted'))


@functools.lru_cache(maxsize=1)
def source():
    sourcepath = HERE.parent / 'phase41b' / 'qualification.json'
    b = sourcepath.read_bytes()
    need(digest(b) == SOURCE_PIN, 'phase41b source pin mismatch')
    spec = importlib.util.spec_from_file_location('phase41f_source_oracle', HERE.parent / 'phase41b' / 'audit.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    q = json.loads(b)
    return {r['sequence']: r for r in m.gate(q)}


def grant_body(grant_id, function, epoch, sequence, expires):
    need(function in FIXTURES, 'unsupported fixture function')
    need(type(epoch) is int and epoch in (1, 2), 'unsupported epoch')
    inputs = bytes.fromhex('1100000019000000') if function == 'add' else b''
    r = source()[sequence]
    return {
        'schema': 'ailee-vcp-grant-v1',
        'scope': SCOPE,
        'grant_id': grant_id,
        'subject': SUB,
        'target': TARGET,
        'epoch': epoch,
        'source_bundle_sha256': SOURCE_PIN,
        'source_sequence': sequence,
        'source_checkpoint_sha256': r['checkpoint_sha256'],
        'source_entry_sha256': r['entry_sha256'],
        'operation': 'EXECUTE_PINNED_LOCAL_FIXTURE_ONLY',
        'function': function,
        'module_sha256': digest(FIXTURES[function]),
        'input_hex': inputs.hex(),
        'input_sha256': digest(inputs),
        'instruction_limit': 1000000000 if function == 'spin' else 500,
        'memory_limit_bytes': 1048576,
        'timeout_ms': 1400 if function == 'spin' else 4000,
        'expires_at': expires,
        'boundary': BOUNDARY,
    }


def issue_grant(keydir, producer_role, grant_id, function, epoch, sequence, expires):
    g = grant_body(grant_id, function, epoch, sequence, expires)
    b = raw(g)
    p = sign_cose(keydir, producer_role, 'ailee-vcp-grant-v1', g, epoch)
    n = native_bundle('sign', 'vcp-operator', native_payload(b, p), epoch=epoch, nonce=grant_id, expires_at=expires)
    return {'grant_bytes': b.hex(), 'ailee_pair': p, 'vcp_grant_bundle': n}


def check_grant(envelope, keys, expected_epoch, active_producer_role, now, *, policy=True):
    need(exact_keys(envelope, 'grant_bytes ailee_pair vcp_grant_bundle'), 'grant envelope shape')
    b = hexbytes(envelope['grant_bytes'], 8192)
    g = checked_json(b)
    need(type(g.get('grant_id')) is str and HEX32.fullmatch(g['grant_id']) is not None and type(g.get('expires_at')) is int, 'grant id/expiry')
    need(g.get('epoch') == expected_epoch, f'grant epoch {g.get("epoch")} != active epoch {expected_epoch}')
    need(type(g.get('source_sequence')) is int and g['source_sequence'] in source() and g.get('function') in FIXTURES, 'source/fixture selection')
    expected = grant_body(g['grant_id'], g['function'], expected_epoch, g['source_sequence'], g['expires_at'])
    need(b == raw(expected), 'grant violates pinned field context')
    pair = envelope['ailee_pair']
    pd = pair_digest(pair)
    need(verify_cose(keys[active_producer_role], active_producer_role, 'ailee-vcp-grant-v1', pair, g, expected_epoch),
         'AILEE producer COSE pair invalid or retired key used')
    v = envelope['vcp_grant_bundle']
    need(exact_keys(v, 'algorithm signer_key_id epoch nonce expires_at ed25519_sig mldsa65_sig'), 'VCP native grant shape')
    need(v['nonce'] == g['grant_id'] and v['epoch'] == expected_epoch and v['expires_at'] == g['expires_at'], 'VCP grant metadata mismatch')
    n = native_bundle('verify', 'vcp-operator', native_payload(b, pair), epoch=expected_epoch, now=now, bundle=v)
    need(n['valid'], 'VCP native grant invalid or expired')
    if policy:
        need(now < g['expires_at'] <= now + 300, 'grant outside current local window')
        need(source()[g['source_sequence']]['verdict'] == 'LOCAL_EVIDENCE_PUBLICATION_ELIGIBLE', 'source evidence hold')
    return g, grant_digest(b), pd


def make_receipt(grant, gid, pd, outcome, checked_at, observed_at=None):
    obs = int(time.time()) if observed_at is None else observed_at
    body = {
        'schema': 'vcp-exec-receipt-v1',
        'scope': SCOPE,
        'subject': SUB,
        'target': TARGET,
        'epoch': grant['epoch'],
        'grant_id': grant['grant_id'],
        'grant_digest': gid,
        'ailee_grant_pair_digest': pd,
        'source_checkpoint_sha256': grant['source_checkpoint_sha256'],
        'wasm_module_sha256': grant['module_sha256'],
        'input_digest': grant['input_sha256'],
        'function': grant['function'],
        'instruction_limit': grant['instruction_limit'],
        'memory_limit_bytes': grant['memory_limit_bytes'],
        'timeout_ms': grant['timeout_ms'],
        'checked_at': checked_at,
        'observed_at': obs,
        'outcome': outcome['outcome'],
        'reason': outcome['reason'],
        'process': outcome['process'],
        'gas_used': outcome['gas_used'],
        'output_hex': outcome['output_hex'],
        'output_digest': digest(bytes.fromhex(outcome['output_hex'])) if outcome['output_hex'] is not None else None,
        'boundary': BOUNDARY,
    }
    return sign_receipt(body)


def sign_receipt(body, role='vcp-executor'):
    payload = raw(body)
    return {
        'body_bytes': payload.hex(),
        'bundle': native_bundle('sign', role, payload, epoch=body['epoch'], nonce=body['grant_digest'], expires_at=body['observed_at'] + 3600),
    }


def check_receipt(envelope, receipt, keys, expected_epoch, active_producer_role):
    g, gid, pd = check_grant(envelope, keys, expected_epoch, active_producer_role, checked_json(hexbytes(receipt['body_bytes']))['checked_at'])
    need(exact_keys(receipt, 'body_bytes bundle'), 'receipt shape')
    b = hexbytes(receipt['body_bytes'])
    x = checked_json(b)
    v = receipt['bundle']
    need(v['nonce'] == gid and v['epoch'] == expected_epoch and v['expires_at'] == x['observed_at'] + 3600, 'receipt metadata mismatch')
    need(native_bundle('verify', 'vcp-executor', b, epoch=expected_epoch, now=x['observed_at'], bundle=v)['valid'], 'native executor signature invalid')
    need(
        x['grant_digest'] == gid
        and x['ailee_grant_pair_digest'] == pd
        and x['grant_id'] == g['grant_id']
        and x['source_checkpoint_sha256'] == g['source_checkpoint_sha256']
        and x['wasm_module_sha256'] == g['module_sha256']
        and x['input_digest'] == g['input_sha256']
        and all(x[k] == g[k] for k in ('function', 'instruction_limit', 'memory_limit_bytes', 'timeout_ms', 'subject', 'target', 'epoch'))
        and x['boundary'] == BOUNDARY,
        'signed receipt context splice',
    )
    need(x['schema'] == 'vcp-exec-receipt-v1' and x['scope'] == SCOPE and type(x['observed_at']) is int and x['observed_at'] >= x['checked_at'], 'receipt schema/time')
    need(x['outcome'] in ('verified_success', 'verified_execution_failure', 'indeterminate_termination'), 'outcome shape')
    p = x['process']
    if x['outcome'] == 'verified_success':
        need(
            x['function'] == 'add'
            and x['reason'] == 'completed'
            and x['output_hex'] == '2a000000'
            and x['output_digest'] == digest(bytes.fromhex('2a000000'))
            and type(x['gas_used']) is int
            and 0 <= x['gas_used'] <= g['instruction_limit']
            and p['exit_status'] == 0
            and p['reaped']
            and p['group_absent']
            and p['active_owned_after_reap'] == 0
            and not p['watchdog_kill']
            and p['deadline_met']
            and p['go_sent']
            and p['elapsed_ms'] <= g['timeout_ms'],
            'false verified success',
        )
    else:
        need(x['output_hex'] is None and x['output_digest'] is None, 'failure includes output')
        if x['outcome'] == 'verified_execution_failure':
            need(p['reaped'] and p['group_absent'] and p['active_owned_after_reap'] == 0, 'unconfirmed failure termination')
            if x['reason'] == 'killed_timeout':
                need(p['watchdog_kill'] and p['signal'] == 9 and p['exit_status'] is None and x['gas_used'] is None and not p['deadline_met'] and p['elapsed_ms'] >= g['timeout_ms'], 'false deadline kill')
            elif x['reason'] == 'native_trap':
                need(not p['watchdog_kill'] and p['exit_status'] == 0 and p['deadline_met'] and type(x['gas_used']) is int and 0 <= x['gas_used'] <= g['instruction_limit'], 'false native trap')
            else:
                need(x['reason'] == 'late_exit' and not p['deadline_met'] and x['gas_used'] is None, 'unclassified failure')
        else:
            need(x['gas_used'] is None, 'indeterminate contains gas assertion')
    return x
