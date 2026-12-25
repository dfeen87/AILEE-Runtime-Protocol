"""Combined 41A/41D VCP store, governed quarantine-exit recovery, and HTTP daemon."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'phase41d'))
sys.path.insert(0, str(HERE))
from supervisor import (  # noqa: E402
    atomic,
    bounded_file,
    digest,
    identity,
    jsonfile,
    need,
    probe,
    raw,
    read_json,
    run_worker,
    syncdir,
    wait_gone,
)
from contract import (  # noqa: E402
    BOUNDARY,
    HEX64,
    SCOPE,
    SUB,
    check_grant,
    check_receipt,
    make_receipt,
    pair_digest,
    sign_cose,
    source,
    validate_role_keys,
    verify_cose,
)

MAX_HTTP = 262144


def atomic_replace(path, data):
    """Atomically write or replace a durable state file with fsync and dir sync."""
    path = Path(path)
    need(not path.is_symlink(), 'refusing symlink state target')
    tmp = path.with_name(f'.tmp-{path.name}.{os.getpid()}')
    if tmp.exists() or tmp.is_symlink():
        tmp.unlink()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        syncdir(path.parent)
    except BaseException:
        if tmp.exists():
            tmp.unlink()
        raise


def json_replace(path, obj):
    atomic_replace(path, raw(obj))


def maybe_crash(crash_seam, target):
    """Inject an authentic OS SIGKILL (-9) at the exact recovery transition seam."""
    if crash_seam == target:
        os.kill(os.getpid(), signal.SIGKILL)


def producer_for_epoch(epoch):
    if epoch == 1:
        return 'epoch1-producer'
    if epoch == 2:
        return 'replacement-producer'
    raise ValueError(f'unsupported epoch {epoch}')


class CombinedStore:
    """Thread-safe, flock-protected combined 41A/41D store and recovery engine."""

    def __init__(self, root, trust_keys, *, keydir=None, before_arm=False, drop_id=None):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.lockfile = (self.root / 'writer.lock').open('a+b')
        fcntl.flock(self.lockfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.keys = trust_keys
        validate_role_keys(self.keys)
        self.keydir = Path(keydir) if keydir else None
        self.before_arm = before_arm
        self.drop_id = drop_id
        self.guard = threading.Lock()
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.worker_digest = digest(Path(os.environ['AILEE_41D_WORKER']).read_bytes())
        source()

        self.grants = self.root / 'grants'
        self.continuity_dir = self.root / 'continuity'
        self.recovery_dir = self.root / 'recovery'
        self.receipts_dir = self.root / 'receipts'
        for d in (self.grants, self.continuity_dir, self.recovery_dir):
            d.mkdir(exist_ok=True)
            need(d.is_dir() and not d.is_symlink(), f'unsafe store directory: {d.name}')
        syncdir(self.root)

        self.quarantine_path = self.root / 'quarantine.json'
        self.epoch_state_path = self.root / 'epoch_state.json'
        self.exit_auth_path = self.recovery_dir / 'quarantine_exit_auth.json'
        self.pending_pop_path = self.recovery_dir / 'exit_pending_pop.json'
        self.pop_path = self.recovery_dir / 'pop.json'
        self.supersession_path = self.recovery_dir / 'supersession_history.json'

        self._init_or_validate_epoch_state()
        self.recover()

    def close(self):
        self.pool.shutdown(wait=True)
        fcntl.flock(self.lockfile, fcntl.LOCK_UN)
        self.lockfile.close()

    def _init_or_validate_epoch_state(self):
        if not self.epoch_state_path.exists():
            state = {
                'schema': 'ailee-41f-epoch-state-v1',
                'epoch': 1,
                'mode': 'active',
                'active_producer_role': 'epoch1-producer',
                'active_producer_thumbprint': self.keys['epoch1-producer']['thumbprint'],
                'retired_producer_thumbprints': [],
                'pending_candidate_thumbprint': None,
            }
            jsonfile(self.epoch_state_path, state)
        self.epoch_state = read_json(self.epoch_state_path)
        st = self.epoch_state
        need(st.get('schema') == 'ailee-41f-epoch-state-v1', 'invalid epoch_state schema')
        ep = st['epoch']
        expected_role = producer_for_epoch(ep)
        need(st['active_producer_role'] == expected_role, 'active producer role mismatch')
        need(st['active_producer_thumbprint'] == self.keys[expected_role]['thumbprint'], 'active producer key mismatch')
        if ep == 1:
            need(st['retired_producer_thumbprints'] == [], 'unexpected retired keys in epoch 1')
        else:
            need(st['retired_producer_thumbprints'] == [self.keys['epoch1-producer']['thumbprint']], 'missing retired epoch1 key')

    def _save_epoch_state(self, **updates):
        st = dict(self.epoch_state, **updates)
        json_replace(self.epoch_state_path, st)
        self.epoch_state = st

    def trigger_quarantine(self, reason, trigger_grant_digest=None):
        if not self.quarantine_path.exists():
            marker = {
                'schema': 'ailee-41f-quarantine-v1',
                'reason': reason,
                'trigger_grant_digest': trigger_grant_digest,
                'epoch': self.epoch_state['epoch'],
                'external_execution_authorized': False,
            }
            jsonfile(self.quarantine_path, marker)
        if self.epoch_state['mode'] == 'active':
            self._save_epoch_state(mode='quarantined', pending_candidate_thumbprint=None)

    def is_blocked(self):
        return (
            self.quarantine_path.exists()
            or self.quarantine_path.is_symlink()
            or self.pending_pop_path.exists()
            or self.pending_pop_path.is_symlink()
            or self.epoch_state['mode'] != 'active'
        )

    def receipt_path(self, gid):
        need(HEX64.fullmatch(gid) is not None, 'invalid lookup digest')
        return self.grants / gid / 'receipt.json'

    def seal(self, d, intent, out):
        env = intent['envelope']
        checked = intent['checked_at']
        grant_obj = json.loads(bytes.fromhex(env['grant_bytes']))
        epoch = grant_obj['epoch']
        g, gid, pd = check_grant(env, self.keys, epoch, producer_for_epoch(epoch), checked)
        receipt = make_receipt(g, gid, pd, out, checked)
        check_receipt(env, receipt, self.keys, epoch, producer_for_epoch(epoch))
        jsonfile(d / 'receipt.json', receipt)
        return receipt

    def recover(self):
        """Reconcile in-flight grants after process restart without signaling recovered PIDs."""
        for d in sorted(self.grants.iterdir()):
            try:
                need(d.is_dir() and not d.is_symlink() and HEX64.fullmatch(d.name) is not None, 'bad spent dir')
                intent = read_json(d / 'intent.json')
                grant_obj = json.loads(bytes.fromhex(intent['envelope']['grant_bytes']))
                epoch = grant_obj['epoch']
                g, gid, _ = check_grant(intent['envelope'], self.keys, epoch, producer_for_epoch(epoch), intent['checked_at'])
                need(gid == d.name and intent['worker_sha256'] == self.worker_digest, 'intent/binary drift')
                armed = read_json(d / 'armed.json') if (d / 'armed.json').exists() else None
                if armed is not None:
                    need(set(armed) == {'identity', 'intent_sha256'} and armed['intent_sha256'] == digest(raw(intent)), 'armed mismatch')
                if (d / 'receipt.json').exists():
                    r = check_receipt(intent['envelope'], read_json(d / 'receipt.json'), self.keys, epoch, producer_for_epoch(epoch))
                    if r['process'].get('identity') is not None:
                        need(armed is not None and r['process']['identity'] == armed['identity'], 'receipt/armed identity mismatch')
                    continue
                if armed is not None:
                    ident = armed['identity']
                    pr = wait_gone(ident)
                    if pr != 'CONFIRMED_GONE':
                        self.trigger_quarantine('armed_process_containment_unestablished', gid)
                    reason = 'supervisor_crash_unreaped' if pr == 'CONFIRMED_GONE' else 'supervisor_crash_containment_unestablished'
                    proc = {'identity': ident, 'recovery_probe': pr, 'reaped': False, 'active_owned_after_reap': None}
                else:
                    reason = 'supervisor_crash_before_armed'
                    proc = {'identity': None, 'recovery_probe': 'NOT_ARMED_NO_GO', 'reaped': False, 'active_owned_after_reap': None}
                self.seal(d, intent, {'outcome': 'indeterminate_termination', 'reason': reason, 'process': proc, 'gas_used': None, 'output_hex': None})
            except (ValueError, OSError, KeyError, TypeError, RuntimeError):
                self.trigger_quarantine('journal_integrity_or_recovery_unestablished', d.name)

    def spent_and_hold_snapshot(self):
        """Return deterministic sorted lists of all spent grant digests and terminal_hold grant digests."""
        spent, holds = [], []
        for d in sorted(self.grants.iterdir()):
            if not d.is_dir() or HEX64.fullmatch(d.name) is None:
                continue
            spent.append(d.name)
            rpath = d / 'receipt.json'
            if rpath.exists():
                r = read_json(rpath)
                body = json.loads(bytes.fromhex(r['body_bytes']))
                if body['outcome'] == 'indeterminate_termination':
                    holds.append(d.name)
        return sorted(spent), sorted(holds)

    def continuity_entries(self):
        """Load and verify all bare COSE_Sign1 continuity pairs on disk without mutation."""
        files = sorted(p for p in self.continuity_dir.iterdir() if not p.name.startswith('.tmp-'))
        ed_files = [p for p in files if p.name.endswith('-ed.cbor')]
        pq_files = [p for p in files if p.name.endswith('-pq.cbor')]
        need(len(ed_files) == len(pq_files) and len(ed_files) + len(pq_files) == len(files), 'unexpected continuity artifact')
        entries = []
        prev = None
        for idx, (ep, pp) in enumerate(zip(ed_files, pq_files), 1):
            need(ep.name == f'{idx:04d}-ed.cbor' and pp.name == f'{idx:04d}-pq.cbor', 'continuity filename sequence mismatch')
            need(ep.is_file() and not ep.is_symlink() and pp.is_file() and not pp.is_symlink(), 'nonregular continuity file')
            pair_hex = [bounded_file(ep, 65536).hex(), bounded_file(pp, 65536).hex()]
            # Extract JSON payload from bare Ed25519 COSE_Sign1 via contract cbor decoder
            from contract import cbor_decode  # local import avoids top-level cycle
            ed_tag = cbor_decode(bytes.fromhex(pair_hex[0]))
            pq_tag = cbor_decode(bytes.fromhex(pair_hex[1]))
            need(type(ed_tag) is tuple and ed_tag[0] == 18 and ed_tag[1][1] == {}, 'non-bare Ed continuity entry')
            need(type(pq_tag) is tuple and pq_tag[0] == 18 and pq_tag[1][1] == {}, 'non-bare PQ continuity entry')
            payload = ed_tag[1][2]
            need(type(payload) is bytes and pq_tag[1][2] == payload, 'paired payload mismatch')
            body = json.loads(payload)
            need(raw(body) == payload, 'noncanonical continuity payload')
            need(body['sequence'] == idx and body['prev_event'] == prev, 'broken continuity prev_event chain')
            role = producer_for_epoch(body['key_epoch'])
            need(verify_cose(self.keys[role], role, 'ailee-41f-continuity-v1', pair_hex, body, body['key_epoch']),
                 'continuity COSE signature verification failed')
            ev_digest = pair_digest(pair_hex)
            entries.append({'sequence': idx, 'pair': pair_hex, 'body': body, 'event_digest': ev_digest})
            prev = ev_digest
        return entries

    def append_continuity_event(self, body, keydir=None):
        """Append a signed bare COSE pair to continuity/ using active epoch producer."""
        with self.guard:
            kd = Path(keydir) if keydir else self.keydir
            need(kd is not None, 'keydir required for signing continuity')
            entries = self.continuity_entries()
            seq = len(entries) + 1
            prev = entries[-1]['event_digest'] if entries else None
            need(body['sequence'] == seq and body['prev_event'] == prev, 'continuity sequence/prev mismatch')
            epoch = self.epoch_state['epoch']
            role = self.epoch_state['active_producer_role']
            need(body['key_epoch'] == epoch and body['issuer_thumbprint'] == self.keys[role]['thumbprint'], 'continuity epoch/key mismatch')
            pair_hex = sign_cose(kd, role, 'ailee-41f-continuity-v1', body, epoch)
            need(verify_cose(self.keys[role], role, 'ailee-41f-continuity-v1', pair_hex, body, epoch), 'self-verify continuity failed')
            atomic(self.continuity_dir / f'{seq:04d}-ed.cbor', bytes.fromhex(pair_hex[0]))
            atomic(self.continuity_dir / f'{seq:04d}-pq.cbor', bytes.fromhex(pair_hex[1]))
            return {'sequence': seq, 'pair': pair_hex, 'body': body, 'event_digest': pair_digest(pair_hex)}

    def accept_continuity_pair(self, pair_hex):
        """Verify and commit a signed bare COSE continuity pair sent over local HTTP."""
        with self.guard:
            if self.pending_pop_path.exists() or self.pending_pop_path.is_symlink():
                return 423, {'error': 'GOVERNED_RECOVERY_PENDING'}
            try:
                from contract import cbor_decode
                need(type(pair_hex) is list and len(pair_hex) == 2, 'pair shape')
                ed_raw, pq_raw = bytes.fromhex(pair_hex[0]), bytes.fromhex(pair_hex[1])
                ed_tag, pq_tag = cbor_decode(ed_raw), cbor_decode(pq_raw)
                need(type(ed_tag) is tuple and ed_tag[0] == 18 and ed_tag[1][1] == {}, 'non-bare Ed COSE')
                need(type(pq_tag) is tuple and pq_tag[0] == 18 and pq_tag[1][1] == {}, 'non-bare PQ COSE')
                payload = ed_tag[1][2]
                need(type(payload) is bytes and pq_tag[1][2] == payload, 'paired payload mismatch')
                body = json.loads(payload)
                need(raw(body) == payload, 'noncanonical payload')
            except (ValueError, TypeError, KeyError, IndexError):
                return 400, {'error': 'MALFORMED_CONTINUITY'}

            epoch = self.epoch_state['epoch']
            role = self.epoch_state['active_producer_role']
            if (
                body.get('key_epoch') != epoch
                or body.get('issuer_thumbprint') != self.keys[role]['thumbprint']
                or not verify_cose(self.keys[role], role, 'ailee-41f-continuity-v1', pair_hex, body, epoch)
            ):
                return 403, {'error': 'RETIRED_OR_INVALID_PRODUCER_KEY'}

            mode = self.epoch_state['mode']
            kind = body.get('event_kind')
            if mode == 'quarantined':
                if kind not in ('vcp_execution', 'quarantine_escalation'):
                    return 423, {'error': 'GOVERNED_QUARANTINE'}
            elif mode != 'active':
                return 423, {'error': 'GOVERNED_QUARANTINE'}

            entries = self.continuity_entries()
            seq = len(entries) + 1
            prev = entries[-1]['event_digest'] if entries else None
            if body.get('sequence') != seq or body.get('prev_event') != prev:
                return 409, {'error': 'CONTINUITY_SEQUENCE_OR_PREV_MISMATCH'}

            spent, holds = self.spent_and_hold_snapshot()
            if body.get('spent_grants') != spent or body.get('terminal_hold_grants') != holds:
                return 409, {'error': 'CONTINUITY_SPENT_OR_HOLD_MISMATCH'}

            gid = body.get('grant_digest')
            if gid is not None:
                rpath = self.grants / gid / 'receipt.json'
                if not rpath.exists():
                    return 409, {'error': 'UNKNOWN_OR_UNSEALED_GRANT'}
                r = read_json(rpath)
                rx = json.loads(bytes.fromhex(r['body_bytes']))
                if rx['outcome'] != body.get('outcome') or digest(raw(r)) != body.get('receipt_digest'):
                    return 409, {'error': 'CONTINUITY_OUTCOME_MISMATCH'}
                if rx['outcome'] == 'indeterminate_termination' and body.get('promotion') != 'TERMINAL_HOLD':
                    return 409, {'error': 'TERMINAL_HOLD_IMMUTABLE'}

            atomic(self.continuity_dir / f'{seq:04d}-ed.cbor', ed_raw)
            atomic(self.continuity_dir / f'{seq:04d}-pq.cbor', pq_raw)
            return 200, {'sequence': seq, 'event_digest': pair_digest(pair_hex)}

    def submit(self, envelope):
        now = int(time.time())
        with self.guard:
            if self.is_blocked():
                return 423, {'error': 'GOVERNED_QUARANTINE'}, None
            epoch = self.epoch_state['epoch']
            role = self.epoch_state['active_producer_role']
            try:
                from contract import exact_keys, hexbytes, grant_digest
                need(exact_keys(envelope, 'grant_bytes ailee_pair vcp_grant_bundle'), 'envelope shape')
                raw_grant = hexbytes(envelope['grant_bytes'], 8192)
                gid = grant_digest(raw_grant)
                d_existing = self.grants / gid
                if d_existing.exists():
                    prior = read_json(d_existing / 'intent.json')
                    if prior['envelope'] == envelope:
                        return 409, {'error': 'SPENT_GRANT', 'grant_digest': gid}, None
            except (ValueError, KeyError, TypeError, OSError):
                return 403, {'error': 'GRANT_REJECTED_BEFORE_SPEND'}, None
            try:
                g, gid, _ = check_grant(envelope, self.keys, epoch, role, now)
            except (ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
                return 403, {'error': 'GRANT_REJECTED_BEFORE_SPEND'}, None
            d = self.grants / gid
            if d.exists():
                return 409, {'error': 'SPENT_GRANT', 'grant_digest': gid}, None
            for entry in self.grants.iterdir():
                if not entry.is_dir():
                    continue
                try:
                    prior = read_json(entry / 'intent.json')
                    old_g = json.loads(bytes.fromhex(prior['envelope']['grant_bytes']))
                    if old_g['grant_id'] == g['grant_id']:
                        return 409, {'error': 'SPENT_GRANT_ID'}, None
                except (ValueError, OSError, KeyError):
                    self.trigger_quarantine('journal_integrity', entry.name)
                    return 423, {'error': 'GOVERNED_QUARANTINE'}, None
            d.mkdir(mode=0o700)
            syncdir(self.grants)
            intent = {'envelope': envelope, 'checked_at': now, 'worker_sha256': self.worker_digest}
            jsonfile(d / 'intent.json', intent)
            future = self.pool.submit(self.work, d, intent, g)
        return 200, None, future

    def work(self, d, intent, g):
        try:
            out = run_worker(d, g, self.worker_digest, before_arm=self.before_arm)
        except BaseException:
            self.trigger_quarantine('worker_or_continuity_integrity_unestablished', d.name)
            out = {
                'outcome': 'indeterminate_termination',
                'reason': 'worker_or_continuity_integrity_unestablished',
                'process': {'reaped': False, 'active_owned_after_reap': None},
                'output_hex': None,
                'gas_used': None,
            }
        if out['reason'] == 'group_containment_unestablished':
            self.trigger_quarantine(out['reason'], d.name)
        return self.seal(d, intent, out)

    # --- Governed 41A Quarantine Exit & Rotation State Machine ---

    def _validate_exit_request(self, req, entries):
        tail = entries[-1]
        need(tail['body']['outcome'] == 'quarantined' and tail['body']['quarantined'] is True, 'head is not quarantined event')
        qmarker = read_json(self.quarantine_path)
        spent, holds = self.spent_and_hold_snapshot()
        expected = {
            'schema': 'ailee-41f-exit-request-v1',
            'scope': SCOPE,
            'subject': SUB,
            'tx_id': req['tx_id'],
            'quarantine_event_digest': tail['event_digest'],
            'quarantine_marker_sha256': digest(raw(qmarker)),
            'retained_head': tail['event_digest'],
            'retained_count': len(entries),
            'old_epoch': 1,
            'new_epoch': 2,
            'old_producer_thumbprint': self.keys['epoch1-producer']['thumbprint'],
            'candidate_producer_thumbprint': req['candidate_producer_thumbprint'],
            'candidate_ed_raw_hex': req['candidate_ed_raw_hex'],
            'candidate_pq_raw_sha256': req['candidate_pq_raw_sha256'],
            'recovery_authority_thumbprint': self.keys['recovery-authority']['thumbprint'],
            'spent_grants_snapshot': spent,
            'terminal_hold_grants': holds,
            'supersedes_exit_auth_sha256': req.get('supersedes_exit_auth_sha256'),
            'logical_not_before_ms': req['logical_not_before_ms'],
            'logical_expires_ms': req['logical_expires_ms'],
            'boundary': BOUNDARY,
        }
        need(raw(req) == raw(expected), 'exit request context mismatch')
        need(req['logical_expires_ms'] > req['logical_not_before_ms'], 'expired exit request window')
        # Candidate must NOT match retired epoch1, recovery-authority, transparency-service, or VCP keys.
        rep = self.keys['replacement-producer']
        if req['candidate_producer_thumbprint'] == rep['thumbprint']:
            need(
                req['candidate_ed_raw_hex'] == rep['ed_raw_hex']
                and req['candidate_pq_raw_sha256'] == rep['pq_raw_sha256'],
                'candidate raw key mismatch',
            )
        else:
            raise ValueError('unauthorized candidate producer key')

    def begin_exit_auth(self, auth_bundle, *, candidate_meta=None, allow_supersession=False, crash_seam=None):
        """Step 1: Persist recovery-authority exit authorization and enter exit_pending_pop."""
        with self.guard:
            need(set(auth_bundle) == {'request', 'authority_pair'}, 'exit auth bundle shape')
            req = auth_bundle['request']
            need(
                verify_cose(
                    self.keys['recovery-authority'],
                    'recovery-authority',
                    'quarantine-exit-auth',
                    auth_bundle['authority_pair'],
                    req,
                    1,
                ),
                'invalid recovery-authority signature',
            )
            need(self.quarantine_path.exists(), 'runtime is not quarantined')
            entries = self.continuity_entries()
            auth_sha = digest(raw(auth_bundle))

            # Handle open exit_pending_pop (Seam 2 successive attempt or supersession)
            if self.pending_pop_path.exists():
                pending = read_json(self.pending_pop_path)
                existing_auth = read_json(self.exit_auth_path)
                existing_sha = digest(raw(existing_auth))
                if auth_sha == existing_sha:
                    # Deterministic resumption of the single persisted pending authorization.
                    need(pending['exit_auth_sha256'] == existing_sha, 'pending auth digest drift')
                    pending['attempt_count'] = pending.get('attempt_count', 1) + 1
                    json_replace(self.pending_pop_path, pending)
                    maybe_crash(crash_seam, 'AFTER_SECOND_ATTEMPT_RESUME')
                    maybe_crash(crash_seam, 'AFTER_EXIT_AUTH')
                    return {'status': 'RESUMED_EXISTING_EXIT_AUTH', 'exit_auth_sha256': existing_sha}
                supersedes = req.get('supersedes_exit_auth_sha256')
                if not allow_supersession or supersedes != existing_sha or self.pop_path.exists():
                    raise ValueError('COMPETING_CANDIDATE_WITHOUT_SUPERSESSION')
                # Explicit recovery-authority-signed supersession before PoP commit.
                need(candidate_meta is not None, 'candidate meta required for supersession')
                validate_role_keys({**self.keys, 'replacement-producer': candidate_meta})
                self.keys = {**self.keys, 'replacement-producer': candidate_meta}
                self._validate_exit_request(req, entries)
                history = read_json(self.supersession_path) if self.supersession_path.exists() else []
                history.append({'superseded_exit_auth_sha256': existing_sha, 'new_exit_auth_sha256': auth_sha})
                json_replace(self.supersession_path, history)
                json_replace(self.exit_auth_path, auth_bundle)
                json_replace(
                    self.pending_pop_path,
                    {
                        'schema': 'ailee-41f-exit-pending-pop-v1',
                        'state': 'exit_pending_pop',
                        'exit_auth_sha256': auth_sha,
                        'candidate_producer_thumbprint': req['candidate_producer_thumbprint'],
                        'old_epoch': 1,
                        'new_epoch': 2,
                        'attempt_count': 1,
                    },
                )
                self._save_epoch_state(mode='exit_pending_pop', pending_candidate_thumbprint=req['candidate_producer_thumbprint'])
                maybe_crash(crash_seam, 'AFTER_EXIT_AUTH')
                return {'status': 'SUPERSEDED_EXIT_AUTH', 'exit_auth_sha256': auth_sha}

            need(self.epoch_state['mode'] == 'quarantined', 'runtime not in quarantined mode')
            need(not self.exit_auth_path.exists() and not self.pop_path.exists(), 'stale recovery files present')
            self._validate_exit_request(req, entries)
            atomic(self.exit_auth_path, raw(auth_bundle))
            atomic(
                self.pending_pop_path,
                raw({
                    'schema': 'ailee-41f-exit-pending-pop-v1',
                    'state': 'exit_pending_pop',
                    'exit_auth_sha256': auth_sha,
                    'candidate_producer_thumbprint': req['candidate_producer_thumbprint'],
                    'old_epoch': 1,
                    'new_epoch': 2,
                    'attempt_count': 1,
                }),
            )
            self._save_epoch_state(mode='exit_pending_pop', pending_candidate_thumbprint=req['candidate_producer_thumbprint'])
            maybe_crash(crash_seam, 'AFTER_EXIT_AUTH')
            return {'status': 'EXIT_AUTH_PERSISTED', 'exit_auth_sha256': auth_sha}

    def commit_pop(self, pop_bundle, *, signer_role='replacement-producer', crash_seam=None):
        """Step 2: Verify replacement producer proof-of-possession and persist handoff_ready."""
        with self.guard:
            need(self.pending_pop_path.exists() and self.exit_auth_path.exists(), 'no open exit_pending_pop')
            pending = read_json(self.pending_pop_path)
            auth_bundle = read_json(self.exit_auth_path)
            auth_sha = digest(raw(auth_bundle))
            req = auth_bundle['request']
            need(pending['exit_auth_sha256'] == auth_sha, 'pending/auth digest mismatch')
            need(set(pop_bundle) == {'payload', 'possession_pair'}, 'PoP bundle shape')
            payload = pop_bundle['payload']
            expected_pop = {
                'schema': 'ailee-41f-replacement-pop-v1',
                'scope': SCOPE,
                'subject': SUB,
                'exit_auth_sha256': auth_sha,
                'quarantine_event_digest': req['quarantine_event_digest'],
                'quarantine_marker_sha256': req['quarantine_marker_sha256'],
                'retained_head': req['retained_head'],
                'retained_count': req['retained_count'],
                'old_epoch': req['old_epoch'],
                'new_epoch': req['new_epoch'],
                'old_producer_thumbprint': req['old_producer_thumbprint'],
                'candidate_producer_thumbprint': req['candidate_producer_thumbprint'],
                'candidate_ed_raw_hex': req['candidate_ed_raw_hex'],
                'candidate_pq_raw_sha256': req['candidate_pq_raw_sha256'],
                'raw_key_distinctness_verified': True,
                'boundary': BOUNDARY,
            }
            need(raw(payload) == raw(expected_pop), 'PoP payload context mismatch')
            # Must verify ONLY against the single authorized candidate key (never competing or retired keys).
            need(signer_role == 'replacement-producer', 'COMPETING_CANDIDATE_WITHOUT_SUPERSESSION')
            need(
                verify_cose(
                    self.keys['replacement-producer'],
                    'replacement-producer',
                    'proof-of-possession',
                    pop_bundle['possession_pair'],
                    payload,
                    2,
                ),
                'COMPETING_CANDIDATE_OR_INVALID_POP',
            )
            if self.pop_path.exists():
                existing_pop = read_json(self.pop_path)
                need(raw(existing_pop) == raw(pop_bundle), 'competing PoP cannot replace committed PoP')
                status = 'POP_ALREADY_COMMITTED'
            else:
                atomic(self.pop_path, raw(pop_bundle))
                pending['state'] = 'handoff_ready'
                json_replace(self.pending_pop_path, pending)
                self._save_epoch_state(mode='handoff_ready')
                status = 'POP_COMMITTED'
            maybe_crash(crash_seam, 'SECOND_ATTEMPT_BEFORE_ACTIVE')
            maybe_crash(crash_seam, 'AFTER_POP_BEFORE_ACTIVE_SWITCH')
            return {'status': status, 'pop_sha256': digest(raw(pop_bundle))}

    def finalize_activation(self, keydir=None, *, crash_seam=None):
        """Step 3: Switch active epoch 2 pointer, commit signed exit continuity, clear quarantine, clear pending."""
        with self.guard:
            need(self.pending_pop_path.exists() and self.pop_path.exists() and self.exit_auth_path.exists(), 'incomplete recovery prerequisites')
            auth_bundle = read_json(self.exit_auth_path)
            pop_bundle = read_json(self.pop_path)
            auth_sha = digest(raw(auth_bundle))
            pop_sha = digest(raw(pop_bundle))
            req = auth_bundle['request']
            entries = self.continuity_entries()
            spent, holds = self.spent_and_hold_snapshot()
            need(spent == req['spent_grants_snapshot'] and holds == req['terminal_hold_grants'], 'grant finality altered during recovery')

            exit_seq = req['retained_count'] + 1
            exit_body = {
                'schema': 'ailee-41f-continuity-v1',
                'scope': SCOPE,
                'subject': SUB,
                'sequence': exit_seq,
                'prev_event': req['retained_head'],
                'key_epoch': 2,
                'issuer_thumbprint': self.keys['replacement-producer']['thumbprint'],
                'prior_key_thumbprint': self.keys['epoch1-producer']['thumbprint'],
                'event_kind': 'quarantine_exit',
                'mode': 'active',
                'grant_digest': None,
                'receipt_digest': None,
                'outcome': 'quarantine_exit',
                'promotion': 'EPOCH_2_ACTIVATED',
                'quarantined': False,
                'quarantine_marker_sha256': req['quarantine_marker_sha256'],
                'exit_auth_sha256': auth_sha,
                'pop_sha256': pop_sha,
                'spent_grants': spent,
                'terminal_hold_grants': holds,
                'scitt_transparency_status': 'unregistered',
                'boundary': BOUNDARY,
            }

            # Substep 3a: Active-pointer / epoch state switch (still guarded by pending_pop_path!)
            if self.epoch_state['epoch'] != 2 or self.epoch_state['mode'] != 'active':
                self._save_epoch_state(
                    epoch=2,
                    mode='active',
                    active_producer_role='replacement-producer',
                    active_producer_thumbprint=self.keys['replacement-producer']['thumbprint'],
                    retired_producer_thumbprints=[self.keys['epoch1-producer']['thumbprint']],
                    pending_candidate_thumbprint=None,
                )

            # Substep 3b: Commit bare COSE quarantine-exit continuity event idempotently
            ed_file = self.continuity_dir / f'{exit_seq:04d}-ed.cbor'
            pq_file = self.continuity_dir / f'{exit_seq:04d}-pq.cbor'
            already_signed = ed_file.exists() and pq_file.exists()
            if already_signed:
                need(len(entries) == exit_seq, 'incomplete exit continuity entry')
                need(raw(entries[-1]['body']) == raw(exit_body), 'existing signed exit body mismatch')
            else:
                need(not ed_file.exists() and not pq_file.exists(), 'partial exit continuity files')
                kd = Path(keydir) if keydir else self.keydir
                need(kd is not None, 'keydir required to sign quarantine-exit')
                pair_hex = sign_cose(kd, 'replacement-producer', 'ailee-41f-continuity-v1', exit_body, 2)
                need(verify_cose(self.keys['replacement-producer'], 'replacement-producer', 'ailee-41f-continuity-v1', pair_hex, exit_body, 2),
                     'exit continuity signature failed')
                atomic(ed_file, bytes.fromhex(pair_hex[0]))
                atomic(pq_file, bytes.fromhex(pair_hex[1]))

            # Substep 3c: Clear quarantine.json
            quarantine_cleared_before = not self.quarantine_path.exists()
            if self.quarantine_path.exists():
                self.quarantine_path.unlink()
                syncdir(self.root)
            maybe_crash(crash_seam, 'AFTER_QUARANTINE_CLEAR_BEFORE_PENDING_CLEAR')

            # Substep 3d: Clear pending-journal marker
            self.pending_pop_path.unlink()
            syncdir(self.recovery_dir)
            if already_signed and quarantine_cleared_before:
                return {'status': 'ALREADY_COMMITTED_PENDING_CLEARED', 'epoch': 2}
            return {'status': 'ACTIVATED_EPOCH_2', 'epoch': 2}

    def resume_recovery(self, keydir=None, *, pop_bundle=None):
        """Fresh-process idempotent recovery entrypoint."""
        if not self.pending_pop_path.exists() and not self.quarantine_path.exists() and self.epoch_state['mode'] == 'active':
            self.continuity_entries()
            return {'status': 'NO_PENDING', 'epoch': self.epoch_state['epoch']}
        if self.quarantine_path.exists() and not self.pending_pop_path.exists():
            return {'status': 'QUARANTINED_AWAITING_EXIT_AUTH', 'epoch': self.epoch_state['epoch']}
        if not self.pop_path.exists():
            if pop_bundle is None:
                return {'status': 'AWAITING_POP', 'epoch': self.epoch_state['epoch']}
            self.commit_pop(pop_bundle)
        return self.finalize_activation(keydir)


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'

    def log_message(self, *args):
        pass

    def send_json(self, status, obj):
        data = raw(obj)
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == '/status':
            st = self.server.store
            self.send_json(200, {
                'epoch_state': st.epoch_state,
                'quarantined': st.quarantine_path.exists(),
                'exit_pending_pop': st.pending_pop_path.exists(),
                'blocked': st.is_blocked(),
            })
            return
        m = re.fullmatch(r'/receipts/([0-9a-f]{64})', self.path)
        if not m:
            self.send_json(404, {'error': 'NOT_FOUND'})
            return
        p = self.server.store.receipt_path(m[1])
        if p.exists():
            self.send_json(200, read_json(p))
        elif p.parent.exists():
            self.send_json(202, {'status': 'DISPATCH_PENDING_RECEIPT'})
        else:
            self.send_json(404, {'error': 'NOT_FOUND'})

    def do_POST(self):
        if self.path not in ('/grants', '/continuity'):
            self.send_json(404, {'error': 'NOT_FOUND'})
            return
        try:
            n = int(self.headers.get('Content-Length', '-1'))
            need(0 < n <= MAX_HTTP and self.headers.get('Content-Type') == 'application/json', 'request bound')
            b = self.rfile.read(n)
            env = json.loads(b)
            need(raw(env) == b, 'noncanonical request')
        except (ValueError, TypeError):
            self.send_json(400, {'error': 'MALFORMED'})
            return
        if self.path == '/continuity':
            code, reply = self.server.store.accept_continuity_pair(env.get('pair'))
            self.send_json(code, reply)
            return
        code, reply, fut = self.server.store.submit(env)
        if fut is None:
            self.send_json(code, reply)
            return
        receipt = fut.result(timeout=30)
        body = json.loads(bytes.fromhex(receipt['body_bytes']))
        if body['grant_id'] == self.server.store.drop_id:
            import socket
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            return
        self.send_json(200, receipt)


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest='cmd', required=True)

    s_serve = sub.add_parser('serve')
    s_serve.add_argument('root')
    s_serve.add_argument('trust_json')
    s_serve.add_argument('--before-arm', action='store_true')
    s_serve.add_argument('--drop-id')

    s_rec = sub.add_parser('recover-step')
    s_rec.add_argument('root')
    s_rec.add_argument('trust_json')
    s_rec.add_argument('keydir')
    s_rec.add_argument('step', choices=['exit-auth', 'pop-activate', 'full-to-seam'])
    s_rec.add_argument('--auth-file')
    s_rec.add_argument('--pop-file')
    s_rec.add_argument('--crash-seam')

    s_res = sub.add_parser('resume')
    s_res.add_argument('root')
    s_res.add_argument('trust_json')
    s_res.add_argument('keydir')
    s_res.add_argument('--pop-file')

    args = p.parse_args()
    trust_keys = read_json(Path(args.trust_json))['keys']

    if args.cmd == 'serve':
        store = CombinedStore(args.root, trust_keys, before_arm=args.before_arm, drop_id=args.drop_id)
        try:
            with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as srv:
                srv.store = store
                print(json.dumps({'port': srv.server_address[1], 'pid': os.getpid()}), flush=True)
                srv.serve_forever()
        finally:
            store.close()
    elif args.cmd == 'recover-step':
        store = CombinedStore(args.root, trust_keys, keydir=args.keydir)
        try:
            if args.step == 'exit-auth':
                res = store.begin_exit_auth(read_json(Path(args.auth_file)), crash_seam=args.crash_seam)
            elif args.step == 'pop-activate':
                store.commit_pop(read_json(Path(args.pop_file)), crash_seam=args.crash_seam)
                res = store.finalize_activation(args.keydir, crash_seam=args.crash_seam)
            else:
                store.begin_exit_auth(read_json(Path(args.auth_file)), crash_seam=args.crash_seam)
                store.commit_pop(read_json(Path(args.pop_file)), crash_seam=args.crash_seam)
                res = store.finalize_activation(args.keydir, crash_seam=args.crash_seam)
            print(json.dumps(res), flush=True)
        finally:
            store.close()
    elif args.cmd == 'resume':
        store = CombinedStore(args.root, trust_keys, keydir=args.keydir)
        try:
            pop = read_json(Path(args.pop_file)) if args.pop_file else None
            res = store.resume_recovery(args.keydir, pop_bundle=pop)
            print(json.dumps(res), flush=True)
        finally:
            store.close()


if __name__ == '__main__':
    main()
