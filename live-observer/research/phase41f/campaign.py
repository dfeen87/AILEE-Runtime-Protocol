"""Phase 41F live combined 41A/41D recovery, SIGKILL crash matrix, and backfill qualification."""
import argparse
import concurrent.futures
import copy
from http.client import HTTPConnection, RemoteDisconnected
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'phase41d'))
sys.path.insert(0, str(HERE))
from supervisor import digest, identity, jsonfile, need, probe, raw, read_json, syncdir, wait_gone  # noqa: E402
from contract import (  # noqa: E402
    BOUNDARY,
    SCOPE,
    SUB,
    VCP_COMMIT,
    check_receipt,
    grant_digest,
    issue_grant,
    keygen,
    pair_digest,
    roles_tool,
    sign_cose,
    validate_role_keys,
    verify_cose,
    verify_reused_pins,
)
from store import CombinedStore  # noqa: E402


def make_id(n):
    return f'{n:032x}'


class Daemon:
    def __init__(self, root, trust_json, *extra_args):
        self.p = subprocess.Popen(
            [sys.executable, str(HERE / 'store.py'), 'serve', str(root), str(trust_json), *extra_args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(self.p.stdout, selectors.EVENT_READ)
                need(sel.select(timeout=30), '41F store daemon startup timeout')
                line = self.p.stdout.readline()
            need(bool(line), '41F store daemon produced no startup line')
            meta = json.loads(line)
            need(meta['pid'] == self.p.pid and 0 < meta['port'] < 65536, 'bad daemon metadata')
            self.port = meta['port']
        except BaseException:
            self.stop()
            raise

    def stop(self, sig=signal.SIGTERM):
        if self.p.poll() is None:
            self.p.send_signal(sig)
        try:
            self.p.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.communicate(timeout=5)
        return self.p.returncode


def rpc(daemon, method, path, body=None):
    req = raw(body) if body is not None else None
    conn = HTTPConnection('127.0.0.1', daemon.port, timeout=30)
    start = time.monotonic_ns()
    sent = int(time.time())
    try:
        conn.request(method, path, req, {'Content-Type': 'application/json'} if req else {})
        resp = conn.getresponse()
        b = resp.read(262145)
        need(len(b) <= 262144, 'HTTP response exceeded bound')
        result = {'status': resp.status, 'response_hex': b.hex()}
    except (RemoteDisconnected, ConnectionResetError, BrokenPipeError, ConnectionRefusedError):
        result = {'status': 'SOCKET_LOST', 'response_hex': None}
    finally:
        conn.close()
    return {
        'method': method,
        'path': path,
        'request_hex': req.hex() if req is not None else None,
        'sent_unix_s': sent,
        'completed_unix_s': int(time.time()),
        'elapsed_ms': (time.monotonic_ns() - start) // 1_000_000,
        **result,
    }


def rb(exchange):
    return json.loads(bytes.fromhex(exchange['response_hex']))


def gid(env):
    return grant_digest(bytes.fromhex(env['grant_bytes']))


def submit_grant(daemon, env, expect_status):
    r = rpc(daemon, 'POST', '/grants', env)
    need(r['status'] == expect_status, f'expected POST /grants {expect_status}, got {r["status"]}')
    return r


def lookup_receipt(daemon, env, expect_status=200):
    r = rpc(daemon, 'GET', '/receipts/' + gid(env))
    need(r['status'] == expect_status, f'expected GET /receipts {expect_status}, got {r["status"]}')
    return r


def wait_file(path, deadline=10):
    t = time.monotonic() + deadline
    while not path.exists() and time.monotonic() < t:
        time.sleep(0.01)
    need(path.exists(), f'expected marker not observed: {path}')


def run_child(*args, expect=0, timeout=40):
    p = subprocess.run([sys.executable, str(HERE / 'store.py'), *map(str, args)], capture_output=True, timeout=timeout)
    need(p.returncode == expect, f'child status {p.returncode} != {expect}: ' + p.stderr.decode()[-1000:])
    return p.stdout


def denied(fn):
    try:
        fn()
    except (ValueError, TypeError, KeyError, OSError, IndexError, AssertionError, RuntimeError):
        return True
    raise AssertionError('expected rejection but operation succeeded')


class ClientLedger:
    """AILEE client-side grant ledger enforcing permanent spent and terminal_hold finality."""

    def __init__(self, root, keydir, keys):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.keydir = Path(keydir)
        self.keys = keys
        self.issued = {}
        self.terminal = {}
        self.spent = []
        self.holds = []
        self.chain = []  # [{'sequence', 'pair', 'body', 'event_digest'}]

    def issue(self, env):
        g = gid(env)
        need(g not in self.issued, 'duplicate client grant issue')
        jsonfile(self.root / f'{g}.issued.json', env)
        jsonfile(self.root / f'{g}.pending.json', {'grant_digest': g, 'state': 'DISPATCH_PENDING_RECEIPT'})
        self.issued[g] = env
        self.spent = sorted(set(self.spent) | {g})
        return g

    def seal_terminal(self, env, receipt, epoch, producer_role):
        g = gid(env)
        need(self.issued.get(g) == env, 'unissued grant')
        need(g not in self.terminal, 'TERMINAL_GRANT_IMMUTABLE')
        x = check_receipt(env, receipt, self.keys, epoch, producer_role)
        promotion = 'LOCAL_EXECUTION_EVIDENCE_ONLY' if x['outcome'] == 'verified_success' else 'TERMINAL_HOLD'
        if x['outcome'] == 'indeterminate_termination':
            self.holds = sorted(set(self.holds) | {g})
        rec = {
            'grant_digest': g,
            'epoch': epoch,
            'receipt_digest': digest(raw(receipt)),
            'outcome': x['outcome'],
            'promotion': promotion,
        }
        jsonfile(self.root / f'{g}.terminal.json', rec)
        self.terminal[g] = rec
        return x, rec

    def promote_terminal_hold(self, env):
        g = gid(env)
        rec = self.terminal.get(g)
        if rec and rec['promotion'] == 'TERMINAL_HOLD':
            raise ValueError('TERMINAL_HOLD_IMMUTABLE')
        raise ValueError('GRANT_NOT_ELIGIBLE')

    def build_continuity(self, *, keydir_role, epoch, event_kind, mode, outcome, promotion,
                         grant_digest_val=None, receipt_digest_val=None, quarantined=False,
                         quarantine_marker_sha256=None, exit_auth_sha256=None, pop_sha256=None,
                         prior_key_thumbprint=None, override_prev=None):
        seq = len(self.chain) + 1
        prev = self.chain[-1]['event_digest'] if override_prev is None and self.chain else override_prev
        body = {
            'schema': 'ailee-41f-continuity-v1',
            'scope': SCOPE,
            'subject': SUB,
            'sequence': seq,
            'prev_event': prev,
            'key_epoch': epoch,
            'issuer_thumbprint': self.keys[keydir_role]['thumbprint'],
            'prior_key_thumbprint': prior_key_thumbprint,
            'event_kind': event_kind,
            'mode': mode,
            'grant_digest': grant_digest_val,
            'receipt_digest': receipt_digest_val,
            'outcome': outcome,
            'promotion': promotion,
            'quarantined': quarantined,
            'quarantine_marker_sha256': quarantine_marker_sha256,
            'exit_auth_sha256': exit_auth_sha256,
            'pop_sha256': pop_sha256,
            'spent_grants': list(self.spent),
            'terminal_hold_grants': list(self.holds),
            'scitt_transparency_status': 'unregistered',
            'boundary': BOUNDARY,
        }
        pair = sign_cose(self.keydir, keydir_role, 'ailee-41f-continuity-v1', body, epoch)
        ev = {'sequence': seq, 'pair': pair, 'body': body, 'event_digest': pair_digest(pair)}
        self.chain.append(ev)
        return ev


def build_auth_and_pop(keydir, keys, qmarker, q_event_digest, q_count, spent, holds, candidate_role='replacement-producer',
                       candidate_meta=None, tx_id='tx-41f-exit-1', supersedes=None, now_ms=1_766_600_000_000):
    cmeta = candidate_meta or keys[candidate_role]
    req = {
        'schema': 'ailee-41f-exit-request-v1',
        'scope': SCOPE,
        'subject': SUB,
        'tx_id': tx_id,
        'quarantine_event_digest': q_event_digest,
        'quarantine_marker_sha256': digest(raw(qmarker)),
        'retained_head': q_event_digest,
        'retained_count': q_count,
        'old_epoch': 1,
        'new_epoch': 2,
        'old_producer_thumbprint': keys['epoch1-producer']['thumbprint'],
        'candidate_producer_thumbprint': cmeta['thumbprint'],
        'candidate_ed_raw_hex': cmeta['ed_raw_hex'],
        'candidate_pq_raw_sha256': cmeta['pq_raw_sha256'],
        'recovery_authority_thumbprint': keys['recovery-authority']['thumbprint'],
        'spent_grants_snapshot': sorted(spent),
        'terminal_hold_grants': sorted(holds),
        'supersedes_exit_auth_sha256': supersedes,
        'logical_not_before_ms': now_ms,
        'logical_expires_ms': now_ms + 60_000,
        'boundary': BOUNDARY,
    }
    auth = {'request': req, 'authority_pair': sign_cose(keydir, 'recovery-authority', 'quarantine-exit-auth', req, 1)}
    auth_sha = digest(raw(auth))
    pop_payload = {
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
    pop = {'payload': pop_payload, 'possession_pair': sign_cose(keydir, candidate_role, 'proof-of-possession', pop_payload, 2)}
    return auth, pop


def write_sidecar_receipts(root, backfill):
    side = Path(root) / 'receipts'
    side.mkdir(exist_ok=True)
    for idx, pair_hex in enumerate(backfill['wrapped'], 1):
        seq = (idx + 1) // 2
        alg = 'ed' if idx % 2 == 1 else 'pq'
        fname = f'{seq:04d}-{alg}-wrapped.cbor'
        (side / fname).write_bytes(bytes.fromhex(pair_hex))
    for leaf_idx, opair in enumerate(backfill['old_inclusions']):
        for alg, rhex in zip(('ed', 'pq'), opair):
            (side / f'old-leaf{leaf_idx}-{alg}-inclusion.cbor').write_bytes(bytes.fromhex(rhex))
    (side / 'consistency-ed.cbor').write_bytes(bytes.fromhex(backfill['consistency'][0]))
    (side / 'consistency-pq.cbor').write_bytes(bytes.fromhex(backfill['consistency'][1]))
    syncdir(side)


def run_crash_matrix(quarantined_snapshot, trust_json, keydir, keys, auth, pop, competing_pop, competing_meta, work):
    """Execute real OS SIGKILL (-9) crashes at Seams 1-4 plus superseding auth control."""
    seams = []
    auth_file = work / 'crash-auth.json'
    pop_file = work / 'crash-pop.json'
    auth_file.write_bytes(raw(auth))
    pop_file.write_bytes(raw(pop))

    # Seam 1: Crash immediately after durable quarantine_exit_auth (before PoP)
    s1_root = work / 'seam1'
    shutil.copytree(quarantined_snapshot, s1_root)
    run_child('recover-step', s1_root, trust_json, keydir, 'exit-auth', '--auth-file', auth_file, '--crash-seam', 'AFTER_EXIT_AUTH', expect=-9)
    need((s1_root / 'quarantine.json').exists() and (s1_root / 'recovery' / 'quarantine_exit_auth.json').exists(), 'seam1 missing durable auth')
    need((s1_root / 'recovery' / 'exit_pending_pop.json').exists() and not (s1_root / 'recovery' / 'pop.json').exists(), 'seam1 invalid pending state')
    d1 = Daemon(s1_root, trust_json)
    try:
        blocked = submit_grant(d1, issue_grant(keydir, 'epoch1-producer', make_id(901), 'add', 1, 10, int(time.time()) + 240), 423)
    finally:
        d1.stop()
    awaiting = json.loads(run_child('resume', s1_root, trust_json, keydir))
    need(awaiting['status'] == 'AWAITING_POP', 'seam1 did not hold in exit_pending_pop')
    res1 = json.loads(run_child('resume', s1_root, trust_json, keydir, '--pop-file', pop_file))
    need(res1['status'] == 'ACTIVATED_EPOCH_2', 'seam1 failed activation')
    idem1 = json.loads(run_child('resume', s1_root, trust_json, keydir))
    need(idem1['status'] == 'NO_PENDING', 'seam1 idempotent reopen failed')
    seams.append({
        'seam': 'SEAM_1_AFTER_EXIT_AUTH',
        'sigkill_count': 1,
        'child_returncodes': [-9],
        'blocked_http_status_while_pending': blocked['status'],
        'resumed_status': awaiting['status'],
        'final_recovery_status': res1['status'],
        'idempotent_reopen': idem1['status'],
    })

    # Seam 2: Successive recovery attempt while exit_pending_pop is open + competing key denial + second -9
    s2_root = work / 'seam2'
    shutil.copytree(quarantined_snapshot, s2_root)
    run_child('recover-step', s2_root, trust_json, keydir, 'exit-auth', '--auth-file', auth_file, '--crash-seam', 'AFTER_EXIT_AUTH', expect=-9)
    # Reject competing replacement key PoP without superseding quarantine_exit_auth
    st2 = CombinedStore(s2_root, keys, keydir=keydir)
    try:
        need(denied(lambda: st2.commit_pop(competing_pop, signer_role='competing-producer')), 'competing PoP accepted at Seam 2')
        pending_before = read_json(s2_root / 'recovery' / 'exit_pending_pop.json')
        need(pending_before['attempt_count'] == 1, 'competing PoP altered pending state')
        need(pending_before['candidate_producer_thumbprint'] == keys['replacement-producer']['thumbprint'],
             'seam2 pending recovery did not retain the authorized replacement key')
    finally:
        st2.close()
    # Second recovery attempt deterministically resumes single persisted auth, then second -9 before active switch
    run_child('recover-step', s2_root, trust_json, keydir, 'exit-auth', '--auth-file', auth_file, '--crash-seam', 'AFTER_SECOND_ATTEMPT_RESUME', expect=-9)
    pending_after = read_json(s2_root / 'recovery' / 'exit_pending_pop.json')
    need(pending_after['attempt_count'] == 2 and not (s2_root / 'recovery' / 'pop.json').exists(), 'seam2 deterministic resumption state wrong')
    need(pending_after['candidate_producer_thumbprint'] == pending_before['candidate_producer_thumbprint']
         == keys['replacement-producer']['thumbprint'],
         'seam2 successive recovery attempt changed the single candidate replacement key')
    d2 = Daemon(s2_root, trust_json)
    try:
        blocked2 = submit_grant(d2, issue_grant(keydir, 'replacement-producer', make_id(902), 'add', 2, 10, int(time.time()) + 240), 423)
    finally:
        d2.stop()
    res2 = json.loads(run_child('resume', s2_root, trust_json, keydir, '--pop-file', pop_file))
    need(res2['status'] == 'ACTIVATED_EPOCH_2', 'seam2 activation failed')
    idem2 = json.loads(run_child('resume', s2_root, trust_json, keydir))
    need(idem2['status'] == 'NO_PENDING', 'seam2 idempotent reopen failed')
    seams.append({
        'seam': 'SEAM_2_SUCCESSIVE_RECOVERY_AND_SECOND_SIGKILL',
        'sigkill_count': 2,
        'child_returncodes': [-9, -9],
        'deterministic_resumption_attempt_count': pending_after['attempt_count'],
        'candidate_producer_thumbprint': pending_after['candidate_producer_thumbprint'],
        'candidate_key_preserved_across_attempts': True,
        'competing_pop_rejected_while_open': True,
        'blocked_http_status_while_pending': blocked2['status'],
        'final_recovery_status': res2['status'],
        'idempotent_reopen': idem2['status'],
    })

    # Seam 3: Crash immediately after durable PoP commit, before active-pointer switch
    s3_root = work / 'seam3'
    shutil.copytree(quarantined_snapshot, s3_root)
    run_child('recover-step', s3_root, trust_json, keydir, 'full-to-seam', '--auth-file', auth_file, '--pop-file', pop_file, '--crash-seam', 'AFTER_POP_BEFORE_ACTIVE_SWITCH', expect=-9)
    st3_json = read_json(s3_root / 'epoch_state.json')
    need((s3_root / 'recovery' / 'pop.json').exists() and st3_json['mode'] == 'handoff_ready' and st3_json['epoch'] == 1, 'seam3 pre-switch state mismatch')
    need((s3_root / 'quarantine.json').exists() and not (s3_root / 'continuity' / '0005-ed.cbor').exists(), 'seam3 prematurely cleared quarantine or signed exit')
    d3 = Daemon(s3_root, trust_json)
    try:
        blocked3 = submit_grant(d3, issue_grant(keydir, 'replacement-producer', make_id(903), 'add', 2, 10, int(time.time()) + 240), 423)
    finally:
        d3.stop()
    res3 = json.loads(run_child('resume', s3_root, trust_json, keydir))
    need(res3['status'] == 'ACTIVATED_EPOCH_2', 'seam3 activation failed')
    idem3 = json.loads(run_child('resume', s3_root, trust_json, keydir))
    need(idem3['status'] == 'NO_PENDING', 'seam3 idempotent reopen failed')
    seams.append({
        'seam': 'SEAM_3_AFTER_POP_BEFORE_ACTIVE_SWITCH',
        'sigkill_count': 1,
        'child_returncodes': [-9],
        'blocked_http_status_while_pending': blocked3['status'],
        'final_recovery_status': res3['status'],
        'idempotent_reopen': idem3['status'],
    })

    # Seam 4: Crash immediately after quarantine clear, before pending-journal clear
    s4_root = work / 'seam4'
    shutil.copytree(quarantined_snapshot, s4_root)
    run_child('recover-step', s4_root, trust_json, keydir, 'full-to-seam', '--auth-file', auth_file, '--pop-file', pop_file, '--crash-seam', 'AFTER_QUARANTINE_CLEAR_BEFORE_PENDING_CLEAR', expect=-9)
    need(not (s4_root / 'quarantine.json').exists() and (s4_root / 'recovery' / 'exit_pending_pop.json').exists(), 'seam4 quarantine/pending state wrong')
    exit_ed_sha = digest((s4_root / 'continuity' / '0005-ed.cbor').read_bytes())
    exit_pq_sha = digest((s4_root / 'continuity' / '0005-pq.cbor').read_bytes())
    d4 = Daemon(s4_root, trust_json)
    try:
        blocked4 = submit_grant(d4, issue_grant(keydir, 'replacement-producer', make_id(904), 'add', 2, 10, int(time.time()) + 240), 423)
    finally:
        d4.stop()
    res4 = json.loads(run_child('resume', s4_root, trust_json, keydir))
    need(res4['status'] == 'ALREADY_COMMITTED_PENDING_CLEARED', 'seam4 re-signed instead of clearing pending')
    need(digest((s4_root / 'continuity' / '0005-ed.cbor').read_bytes()) == exit_ed_sha and
         digest((s4_root / 'continuity' / '0005-pq.cbor').read_bytes()) == exit_pq_sha, 'seam4 mutated bare exit bytes')
    idem4 = json.loads(run_child('resume', s4_root, trust_json, keydir))
    need(idem4['status'] == 'NO_PENDING', 'seam4 idempotent reopen failed')
    # Prove Seam-4 recovered store actually executes a fresh epoch-2 grant cleanly.
    d4_live = Daemon(s4_root, trust_json)
    try:
        g_s4 = issue_grant(keydir, 'replacement-producer', make_id(905), 'add', 2, 10, int(time.time()) + 240)
        r_s4 = rb(submit_grant(d4_live, g_s4, 200))
        x_s4 = check_receipt(g_s4, r_s4, keys, 2, 'replacement-producer')
        need(x_s4['outcome'] == 'verified_success' and x_s4['output_hex'] == '2a000000', 'seam4 post-recovery execution failed')
    finally:
        d4_live.stop()
    seams.append({
        'seam': 'SEAM_4_AFTER_QUARANTINE_CLEAR_BEFORE_PENDING_CLEAR',
        'sigkill_count': 1,
        'child_returncodes': [-9],
        'bare_exit_preserved_byte_for_byte': True,
        'blocked_http_status_while_pending': blocked4['status'],
        'final_recovery_status': res4['status'],
        'idempotent_reopen': idem4['status'],
        'post_recovery_epoch2_execution_verified': True,
    })

    # Superseding recovery-authority control (explicit invalidation before PoP)
    sup_root = work / 'supersede_control'
    shutil.copytree(quarantined_snapshot, sup_root)
    qmarker = read_json(sup_root / 'quarantine.json')
    sup_store = CombinedStore(sup_root, keys, keydir=keydir)
    try:
        entries4 = sup_store.continuity_entries()
        r1 = sup_store.begin_exit_auth(auth)
        need(r1['status'] == 'EXIT_AUTH_PERSISTED', 'supersede setup failed')
        spent, holds = sup_store.spent_and_hold_snapshot()
        sup_auth, sup_pop = build_auth_and_pop(
            keydir, keys, qmarker, entries4[-1]['event_digest'], len(entries4), spent, holds,
            candidate_role='competing-producer', candidate_meta=competing_meta,
            tx_id='tx-41f-exit-superseded', supersedes=r1['exit_auth_sha256'],
        )
        r2 = sup_store.begin_exit_auth(sup_auth, candidate_meta=competing_meta, allow_supersession=True)
        need(r2['status'] == 'SUPERSEDED_EXIT_AUTH', 'explicit supersession failed')
        # Old candidate PoP must now be rejected; single new candidate active
        need(denied(lambda: sup_store.commit_pop(pop)), 'superseded candidate PoP accepted')
        need(read_json(sup_root / 'epoch_state.json')['pending_candidate_thumbprint'] == competing_meta['thumbprint'], 'wrong pending candidate after supersession')
    finally:
        sup_store.close()

    return seams


def execute(campaign_mode):
    verify_reused_pins()
    daemons = []
    with tempfile.TemporaryDirectory(prefix='ailee-41f-') as tmp:
        work = Path(tmp)
        keydir = work / 'private-keys'
        keys, competing_meta = keygen(keydir, campaign_mode)
        trust_ctx = {
            'schema': 'ailee-41f-trust-context-v1',
            'scope': SCOPE,
            'campaign': campaign_mode,
            'vcp_commit': VCP_COMMIT,
            'keys': keys,
        }
        trust_json = work / 'trust-context.json'
        trust_json.write_bytes(raw(trust_ctx))

        root = work / 'primary'
        ledger = ClientLedger(work / 'ailee', keydir, keys)

        def start(*args):
            d = Daemon(root, trust_json, *args)
            daemons.append(d)
            return d

        def append_via_http(daemon, ev):
            resp = rpc(daemon, 'POST', '/continuity', {'pair': ev['pair']})
            need(resp['status'] == 200, f'continuity append failed: {resp}')
            body = rb(resp)
            need(body['sequence'] == ev['sequence'] and body['event_digest'] == ev['event_digest'], 'continuity response mismatch')
            return resp

        try:
            # --- EPOCH 1 ---
            d = start()
            now1 = int(time.time())
            g1 = issue_grant(keydir, 'epoch1-producer', make_id(1), 'add', 1, 10, now1 + 240)
            gid1 = ledger.issue(g1)
            p1_post = submit_grant(d, g1, 200)
            r1 = rb(p1_post)
            x1, _ = ledger.seal_terminal(g1, r1, 1, 'epoch1-producer')
            need(x1['outcome'] == 'verified_success' and x1['output_hex'] == '2a000000', 'g1 failed')
            ev1 = ledger.build_continuity(
                keydir_role='epoch1-producer', epoch=1, event_kind='vcp_execution', mode='active',
                outcome='verified_success', promotion='LOCAL_EXECUTION_EVIDENCE_ONLY',
                grant_digest_val=gid1, receipt_digest_val=digest(raw(r1)),
            )
            append_via_http(d, ev1)

            # Verify TS outage is non-blocking for local continuity and execution
            need(denied(lambda: roles_tool('backfill', keydir=str(keydir), online=False, entries=ev1['pair'], old_size=2, epoch=1)),
                 'offline TS succeeded')

            # Grant 2: real supervisor SIGKILL (-9) -> indeterminate_termination -> TERMINAL_HOLD
            g2 = issue_grant(keydir, 'epoch1-producer', make_id(2), 'spin', 1, 10, int(time.time()) + 240)
            gid2 = ledger.issue(g2)
            d2_dir = root / 'grants' / gid2
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                fut = pool.submit(rpc, d, 'POST', '/grants', g2)
                wait_file(d2_dir / 'scratch' / 'native-active.json')
                ident2 = read_json(d2_dir / 'armed.json')['identity']
                need(probe(ident2) == 'MATCHING_PROCESS', 'g2 worker not active before SIGKILL')
                sup_exit = d.stop(signal.SIGKILL)
                need(sup_exit == -9, f'expected supervisor SIGKILL -9, got {sup_exit}')
                p2_post = fut.result(timeout=10)
                need(p2_post['status'] == 'SOCKET_LOST', 'killed supervisor returned HTTP response')
                gone2 = wait_gone(ident2, 5)
                need(gone2 == 'CONFIRMED_GONE', 'g2 child did not exit cleanly')

            d = start()
            p2_lookup = lookup_receipt(d, g2, 200)
            r2 = rb(p2_lookup)
            x2, _ = ledger.seal_terminal(g2, r2, 1, 'epoch1-producer')
            need(x2['outcome'] == 'indeterminate_termination' and x2['reason'] == 'supervisor_crash_unreaped' and not (root / 'quarantine.json').exists(),
                 'g2 recovery misclassified')
            ev2 = ledger.build_continuity(
                keydir_role='epoch1-producer', epoch=1, event_kind='vcp_execution', mode='active',
                outcome='indeterminate_termination', promotion='TERMINAL_HOLD',
                grant_digest_val=gid2, receipt_digest_val=digest(raw(r2)),
            )
            append_via_http(d, ev2)
            d.stop()

            # Grant 3: real 41D matching-process probe -> TERMINAL_HOLD + governed quarantine escalation
            g3 = issue_grant(keydir, 'epoch1-producer', make_id(3), 'spin', 1, 10, int(time.time()) + 240)
            gid3 = ledger.issue(g3)
            d3_dir = root / 'grants' / gid3
            d3_dir.mkdir(parents=True)
            intent3 = {'envelope': g3, 'checked_at': int(time.time()), 'worker_sha256': digest(Path(os.environ['AILEE_41D_WORKER']).read_bytes())}
            jsonfile(d3_dir / 'intent.json', intent3)
            harmless = subprocess.Popen(
                [sys.executable, '-c', 'import time;time.sleep(60)'],
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                ident3 = identity(harmless.pid)
                jsonfile(d3_dir / 'armed.json', {'identity': ident3, 'intent_sha256': digest(raw(intent3))})
                d = start()
                p3_lookup = lookup_receipt(d, g3, 200)
                r3 = rb(p3_lookup)
                x3, _ = ledger.seal_terminal(g3, r3, 1, 'epoch1-producer')
                need(harmless.poll() is None and probe(ident3) == 'MATCHING_PROCESS', 'recovery signaled matching live process')
                need(x3['outcome'] == 'indeterminate_termination' and x3['reason'] == 'supervisor_crash_containment_unestablished',
                     'matching process misclassified')
                qmarker = read_json(root / 'quarantine.json')
                need(qmarker['reason'] == 'armed_process_containment_unestablished' and qmarker['trigger_grant_digest'] == gid3,
                     'quarantine marker mismatch')
                ev3 = ledger.build_continuity(
                    keydir_role='epoch1-producer', epoch=1, event_kind='vcp_execution', mode='active',
                    outcome='indeterminate_termination', promotion='TERMINAL_HOLD',
                    grant_digest_val=gid3, receipt_digest_val=digest(raw(r3)),
                )
                append_via_http(d, ev3)
                ev4 = ledger.build_continuity(
                    keydir_role='epoch1-producer', epoch=1, event_kind='quarantine_escalation', mode='quarantined',
                    outcome='quarantined', promotion='QUARANTINE_FROZEN', quarantined=True,
                    quarantine_marker_sha256=digest(raw(qmarker)),
                )
                append_via_http(d, ev4)
                g_quarantine_blocked = issue_grant(keydir, 'epoch1-producer', make_id(4), 'add', 1, 10, int(time.time()) + 240)
                q_blocked_resp = submit_grant(d, g_quarantine_blocked, 423)
                need(harmless.poll() is None, 'matching process died unexpectedly')
                d.stop()
            finally:
                if harmless.poll() is None:
                    harmless.terminate()
                    harmless.wait(timeout=5)

            # Separate 41D corrupt journal quarantine control
            corrupt_root = work / 'corrupt_control'
            (corrupt_root / 'grants' / ('f' * 64)).mkdir(parents=True)
            (corrupt_root / 'grants' / ('f' * 64) / 'intent.json').write_bytes(b'{truncated')
            dc = Daemon(corrupt_root, trust_json)
            daemons.append(dc)
            g_corrupt = issue_grant(keydir, 'epoch1-producer', make_id(5), 'add', 1, 10, int(time.time()) + 240)
            corrupt_blocked = submit_grant(dc, g_corrupt, 423)
            corrupt_q = read_json(corrupt_root / 'quarantine.json')
            need(corrupt_q['reason'] == 'journal_integrity_or_recovery_unestablished', 'corrupt journal quarantine reason wrong')
            dc.stop()

            # Snapshot quarantined primary store before recovery for exact 4-seam SIGKILL crash matrix
            quarantined_snapshot = work / 'quarantined_snapshot'
            shutil.copytree(root, quarantined_snapshot)
            auth, pop = build_auth_and_pop(keydir, keys, qmarker, ev4['event_digest'], len(ledger.chain), ledger.spent, ledger.holds)
            _, competing_pop = build_auth_and_pop(
                keydir, keys, qmarker, ev4['event_digest'], len(ledger.chain), ledger.spent, ledger.holds,
                candidate_role='competing-producer', candidate_meta=competing_meta,
            )
            crash_seams = run_crash_matrix(quarantined_snapshot, trust_json, keydir, keys, auth, pop, competing_pop, competing_meta, work)

            # --- GOVERNED RECOVERY ON PRIMARY STORE ---
            st = CombinedStore(root, keys, keydir=keydir)
            try:
                # Negative control: retired epoch1-producer cannot self-authorize exit
                bad_self_auth = {'request': auth['request'], 'authority_pair': sign_cose(keydir, 'epoch1-producer', 'quarantine-exit-auth', auth['request'], 1)}
                need(denied(lambda: st.begin_exit_auth(bad_self_auth)), 'old producer self-authorized exit')
                # Negative control: competing PoP without superseding auth rejected
                auth_res = st.begin_exit_auth(auth)
                need(auth_res['status'] == 'EXIT_AUTH_PERSISTED', 'primary exit auth failed')
                need(denied(lambda: st.commit_pop(competing_pop, signer_role='competing-producer')), 'competing PoP accepted')
                pop_res = st.commit_pop(pop)
                need(pop_res['status'] == 'POP_COMMITTED', 'primary PoP failed')
                act_res = st.finalize_activation(keydir)
                need(act_res['status'] == 'ACTIVATED_EPOCH_2', 'primary epoch-2 activation failed')
                # Sync client ledger with continuity event 5 written by finalize_activation
                ev5_disk = st.continuity_entries()[-1]
                ledger.chain.append(ev5_disk)
            finally:
                st.close()

            # --- EPOCH 2 EXECUTION & FINALITY CONTROLS ---
            d = start()
            g4 = issue_grant(keydir, 'replacement-producer', make_id(6), 'add', 2, 10, int(time.time()) + 240)
            gid4 = ledger.issue(g4)
            p4_post = submit_grant(d, g4, 200)
            r4 = rb(p4_post)
            x4, _ = ledger.seal_terminal(g4, r4, 2, 'replacement-producer')
            need(x4['outcome'] == 'verified_success' and x4['output_hex'] == '2a000000' and x4['gas_used'] == 4, 'epoch2 g4 failed')
            need(x4['process']['identity']['pid'] != x1['process']['identity']['pid'], 'g4 reused g1 PID')
            ev6 = ledger.build_continuity(
                keydir_role='replacement-producer', epoch=2, event_kind='vcp_execution', mode='active',
                outcome='verified_success', promotion='LOCAL_EXECUTION_EVIDENCE_ONLY',
                grant_digest_val=gid4, receipt_digest_val=digest(raw(r4)),
            )
            append_via_http(d, ev6)

            ev7 = ledger.build_continuity(
                keydir_role='replacement-producer', epoch=2, event_kind='active_checkpoint', mode='active',
                outcome='active_checkpoint', promotion='ACTIVE_CHECKPOINT_EVIDENCE',
            )
            append_via_http(d, ev7)

            # Post-recovery authority finality controls (all must fail closed)
            controls = []
            # 1. Replay pre-quarantine spent grant g1
            replay_g1 = submit_grant(d, g1, 409)
            need(rb(replay_g1)['error'] == 'SPENT_GRANT', 'replayed spent grant accepted')
            controls.append({'name': 'replay_pre_quarantine_spent_grant', 'http_status': replay_g1['status'], 'error': rb(replay_g1)['error']})

            # 2. Reuse g1's grant_id under epoch-2 signature
            reuse_g1 = issue_grant(keydir, 'replacement-producer', make_id(1), 'add', 2, 10, int(time.time()) + 240)
            reuse_g1_resp = submit_grant(d, reuse_g1, 409)
            need(rb(reuse_g1_resp)['error'] == 'SPENT_GRANT_ID', 'reused g1 grant_id accepted')
            controls.append({'name': 'reuse_spent_grant_id_epoch2', 'http_status': reuse_g1_resp['status'], 'error': rb(reuse_g1_resp)['error']})

            # 3. Attempt to revive/re-dispatch pre-quarantine terminal_hold grant g2 (SIGKILL) and g3 (matching process)
            revive_g2 = submit_grant(d, g2, 409)
            revive_g3 = submit_grant(d, g3, 409)
            reuse_g2_ep2 = issue_grant(keydir, 'replacement-producer', make_id(2), 'add', 2, 10, int(time.time()) + 240)
            reuse_g2_resp = submit_grant(d, reuse_g2_ep2, 409)
            need(rb(revive_g2)['error'] == 'SPENT_GRANT' and rb(revive_g3)['error'] == 'SPENT_GRANT' and rb(reuse_g2_resp)['error'] == 'SPENT_GRANT_ID',
                 'terminal_hold grant revived')
            need(denied(lambda: ledger.promote_terminal_hold(g2)), 'terminal_hold promoted in client ledger')
            controls.append({'name': 'revive_terminal_hold_sigkill_grant', 'http_status': revive_g2['status'], 'error': rb(revive_g2)['error']})
            controls.append({'name': 'revive_terminal_hold_quarantine_grant', 'http_status': revive_g3['status'], 'error': rb(revive_g3)['error']})
            controls.append({'name': 'redispatch_terminal_hold_grant_id_epoch2', 'http_status': reuse_g2_resp['status'], 'error': rb(reuse_g2_resp)['error']})
            controls.append({'name': 'promote_terminal_hold_in_ledger', 'rejected': True})

            # 4. Attempt to sign epoch-2 grant with retired epoch-1 producer key
            retired_ep2_grant = issue_grant(keydir, 'epoch1-producer', make_id(7), 'add', 2, 10, int(time.time()) + 240)
            # Positive control: signature IS valid under retired epoch-1 public key
            need(verify_cose(keys['epoch1-producer'], 'epoch1-producer', 'ailee-vcp-grant-v1',
                             retired_ep2_grant['ailee_pair'], json.loads(bytes.fromhex(retired_ep2_grant['grant_bytes'])), 2),
                 'retired key epoch-2 grant control invalid')
            retired_ep2_grant_resp = submit_grant(d, retired_ep2_grant, 403)
            need(rb(retired_ep2_grant_resp)['error'] == 'GRANT_REJECTED_BEFORE_SPEND', 'retired key signed epoch-2 grant')
            controls.append({'name': 'retired_key_epoch2_grant', 'http_status': retired_ep2_grant_resp['status'], 'error': rb(retired_ep2_grant_resp)['error']})

            # 5. Attempt to sign epoch-2 continuity checkpoint with retired epoch-1 producer key
            retired_cp_body = {
                'schema': 'ailee-41f-continuity-v1',
                'scope': SCOPE,
                'subject': SUB,
                'sequence': len(ledger.chain) + 1,
                'prev_event': ledger.chain[-1]['event_digest'],
                'key_epoch': 2,
                'issuer_thumbprint': keys['epoch1-producer']['thumbprint'],
                'prior_key_thumbprint': None,
                'event_kind': 'active_checkpoint',
                'mode': 'active',
                'grant_digest': None,
                'receipt_digest': None,
                'outcome': 'active_checkpoint',
                'promotion': 'ACTIVE_CHECKPOINT_EVIDENCE',
                'quarantined': False,
                'quarantine_marker_sha256': None,
                'exit_auth_sha256': None,
                'pop_sha256': None,
                'spent_grants': list(ledger.spent),
                'terminal_hold_grants': list(ledger.holds),
                'scitt_transparency_status': 'unregistered',
                'boundary': BOUNDARY,
            }
            retired_cp_pair = sign_cose(keydir, 'epoch1-producer', 'ailee-41f-continuity-v1', retired_cp_body, 2)
            need(verify_cose(keys['epoch1-producer'], 'epoch1-producer', 'ailee-41f-continuity-v1', retired_cp_pair, retired_cp_body, 2),
                 'retired key continuity control invalid')
            retired_cp_resp = rpc(d, 'POST', '/continuity', {'pair': retired_cp_pair})
            need(retired_cp_resp['status'] == 403, 'retired key appended epoch-2 continuity')
            controls.append({'name': 'retired_key_epoch2_continuity_checkpoint', 'http_status': retired_cp_resp['status'], 'error': rb(retired_cp_resp)['error']})

            # 6. Attempt competing replacement key PoP post-recovery without superseding auth
            d.stop()
            st_post = CombinedStore(root, keys, keydir=keydir)
            try:
                need(denied(lambda: st_post.commit_pop(competing_pop, signer_role='competing-producer')), 'post-recovery competing PoP accepted')
                controls.append({'name': 'competing_replacement_pop_without_supersession', 'rejected': True})
            finally:
                st_post.close()

            # --- ASYNC RFC 9942 BACKFILL & INDEPENDENT RETAINED CONTEXT ---
            bare_entries = [h for ev in ledger.chain for h in ev['pair']]
            retained_context = {
                'schema': 'ailee-41f-retained-context-v1',
                'scope': SCOPE,
                'campaign': campaign_mode,
                'head_digest': ledger.chain[-1]['event_digest'],
                'expected_count': len(ledger.chain),
                'quarantine_head': ev4['event_digest'],
                'quarantine_count': 4,
                'old_merkle_size': 2,
                'keys': keys,
                'vcp_commit': VCP_COMMIT,
            }
            ctx_path = work / 'retained-context.json'
            ctx_path.write_bytes(raw(retained_context))

            # Verify bare continuity bytes before backfill
            bare_before = {p.name: p.read_bytes() for p in sorted((root / 'continuity').iterdir())}
            backfill = roles_tool('backfill', keydir=str(keydir), online=True, entries=bare_entries, old_size=2, epoch=2, old_epoch=1)
            write_sidecar_receipts(root, backfill)
            bare_after = {p.name: p.read_bytes() for p in sorted((root / 'continuity').iterdir())}
            need(bare_before == bare_after, 'async backfill mutated bare COSE files on disk')

            # Build Merkle-omission negative controls (omitted quarantined event, and omitted terminal_hold event)
            omitted_q_entries = [h for ev in ledger.chain if ev['body']['outcome'] != 'quarantined' for h in ev['pair']]
            omitted_hold_entries = [h for ev in ledger.chain if ev['sequence'] != 2 for h in ev['pair']]
            merkle_omission_quarantined = roles_tool('omitted_backfill', keydir=str(keydir), entries=omitted_q_entries, old_size=2, epoch=2)
            merkle_omission_hold = roles_tool('omitted_backfill', keydir=str(keydir), entries=omitted_hold_entries, old_size=2, epoch=2)

            report = {
                'schema': 'ailee-41f-qualification-v1',
                'scope': SCOPE,
                'campaign': campaign_mode,
                'vcp_commit': VCP_COMMIT,
                'binaries': {
                    'worker_sha256': digest(Path(os.environ['AILEE_41D_WORKER']).read_bytes()),
                    'auth_sha256': digest(Path(os.environ['AILEE_41D_AUTH']).read_bytes()),
                },
                'grants': {'g1': g1, 'g2': g2, 'g3': g3, 'g4': g4},
                'executions': {
                    'g1': {'post': p1_post, 'receipt': r1},
                    'g2': {'post': p2_post, 'lookup': p2_lookup, 'receipt': r2, 'supervisor_exit': sup_exit, 'observed_probe': gone2},
                    'g3': {'lookup': p3_lookup, 'receipt': r3, 'quarantine_marker': qmarker, 'blocked_grant': g_quarantine_blocked, 'blocked_response': q_blocked_resp},
                    'g4': {'post': p4_post, 'receipt': r4},
                },
                'corrupt_journal_control': {
                    'corrupt_intent_hex': b'{truncated'.hex(),
                    'grant': g_corrupt,
                    'response': corrupt_blocked,
                    'quarantine': corrupt_q,
                },
                'recovery': {
                    'exit_auth': read_json(root / 'recovery' / 'quarantine_exit_auth.json'),
                    'pop': read_json(root / 'recovery' / 'pop.json'),
                    'epoch_state': read_json(root / 'epoch_state.json'),
                    'crash_seams': crash_seams,
                    'superseding_auth_control_passed': True,
                },
                'continuity_events': [
                    {'sequence': ev['sequence'], 'pair': ev['pair'], 'event_digest': ev['event_digest']}
                    for ev in ledger.chain
                ],
                'backfill': backfill,
                'merkle_omission_controls': {
                    'omitted_quarantined': {
                        'omitted_sequence': 4,
                        'omitted_outcome': 'quarantined',
                        'omitted_bare_digests': [digest(bytes.fromhex(h)) for h in ledger.chain[3]['pair']],
                        'log': merkle_omission_quarantined,
                    },
                    'omitted_terminal_hold': {
                        'omitted_sequence': 2,
                        'omitted_outcome': 'indeterminate_termination',
                        'omitted_bare_digests': [digest(bytes.fromhex(h)) for h in ledger.chain[1]['pair']],
                        'log': merkle_omission_hold,
                    },
                },
                'authority_finality_controls': controls,
                'retired_control_artifacts': {
                    'retired_ep2_grant': retired_ep2_grant,
                    'retired_ep2_continuity_body': retired_cp_body,
                    'retired_ep2_continuity_pair': retired_cp_pair,
                    'competing_pop': competing_pop,
                    'competing_meta': competing_meta,
                },
                'boundary': BOUNDARY,
            }

            report['live_disk_mutations_rejected'] = []
            report_path = work / 'report.json'
            report_path.write_bytes(raw(report))

            # Run independent auditor against actual disk store!
            aud_p = subprocess.run(
                [sys.executable, str(HERE / 'audit.py'), '--report', str(report_path), '--context', str(ctx_path), '--root', str(root)],
                capture_output=True,
                timeout=120,
            )
            need(aud_p.returncode == 0, 'independent live disk audit failed: ' + aud_p.stderr.decode()[-2000:])
            disk_verdict = json.loads(aud_p.stdout)
            need(disk_verdict['actual_disk_verified'] is True, 'disk not verified by independent auditor')

            # Live disk mutation controls against actual files on primary store!
            disk_mutations = []
            def expect_disk_reject(name, fn, ctx_override=None):
                cfile = ctx_override or ctx_path
                fn()
                p_mut = subprocess.run(
                    [sys.executable, str(HERE / 'audit.py'), '--report', str(report_path), '--context', str(cfile), '--root', str(root)],
                    capture_output=True,
                    timeout=30,
                )
                need(p_mut.returncode != 0, f'live disk mutation {name} unexpectedly passed independent auditor')
                disk_mutations.append(name)

            # 1. Tampered receipt on disk
            rcp_path = root / 'receipts' / '0001-ed-wrapped.cbor'
            orig_rcp = rcp_path.read_bytes()
            try:
                expect_disk_reject('disk_tampered_receipt', lambda: rcp_path.write_bytes(bytes([orig_rcp[0] ^ 1]) + orig_rcp[1:]))
            finally:
                rcp_path.write_bytes(orig_rcp)

            # 2. Dropped bare entry on disk
            ent_path = root / 'continuity' / '0002-ed.cbor'
            orig_ent = ent_path.read_bytes()
            try:
                expect_disk_reject('disk_dropped_bare_entry', lambda: ent_path.unlink())
            finally:
                ent_path.write_bytes(orig_ent)

            # 3. Altered terminal_hold status in grant store receipt on disk
            hold_rcp_path = root / 'grants' / gid2 / 'receipt.json'
            orig_hold = hold_rcp_path.read_bytes()
            try:
                bad_hold = json.loads(orig_hold)
                bobj = json.loads(bytes.fromhex(bad_hold['body_bytes']))
                bobj['outcome'] = 'verified_success'
                bad_hold['body_bytes'] = raw(bobj).hex()
                expect_disk_reject('disk_altered_terminal_hold_status', lambda: hold_rcp_path.write_bytes(raw(bad_hold)))
            finally:
                hold_rcp_path.write_bytes(orig_hold)

            # 4. Altered retained head in independent context
            bad_head_ctx = work / 'bad-head-ctx.json'
            bad_head_ctx.write_bytes(raw({**retained_context, 'head_digest': '0' * 64}))
            expect_disk_reject('disk_altered_retained_head', lambda: None, ctx_override=bad_head_ctx)

            # 5. Altered retained count in independent context
            bad_cnt_ctx = work / 'bad-cnt-ctx.json'
            bad_cnt_ctx.write_bytes(raw({**retained_context, 'expected_count': 6}))
            expect_disk_reject('disk_altered_retained_count', lambda: None, ctx_override=bad_cnt_ctx)

            # 6. Wrapped receipt inserted directly into bare continuity/ file
            bare1_path = root / 'continuity' / '0001-ed.cbor'
            orig_bare1 = bare1_path.read_bytes()
            try:
                expect_disk_reject('disk_bare_cose_mutated_with_receipt', lambda: bare1_path.write_bytes(orig_rcp))
            finally:
                bare1_path.write_bytes(orig_bare1)

            report['live_disk_mutations_rejected'] = disk_mutations
            report_path.write_bytes(raw(report))
            # Re-verify unmodified primary store after restoration (live disk + archive mutations)
            aud_disk = subprocess.run(
                [sys.executable, str(HERE / 'audit.py'), '--report', str(report_path), '--context', str(ctx_path), '--root', str(root)],
                capture_output=True,
                timeout=120,
            )
            need(aud_disk.returncode == 0 and json.loads(aud_disk.stdout)['actual_disk_verified'] is True, 'post-mutation restore disk check failed')
            aud_final = subprocess.run(
                [sys.executable, str(HERE / 'audit.py'), '--report', str(report_path), '--context', str(ctx_path), '--mutations'],
                capture_output=True,
                timeout=120,
            )
            need(aud_final.returncode == 0, 'archive independent verification failed: ' + aud_final.stderr.decode()[-2000:])
            final_verdict = json.loads(aud_final.stdout)
            return report, retained_context, final_verdict
        finally:
            for d in reversed(daemons):
                d.stop()


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--fresh', action='store_true')
    args = ap.parse_args()
    mode = 'fresh' if args.fresh else 'fixture'
    report, ctx, verdict = execute(mode)
    if args.fresh:
        fixed_ctx = json.loads((HERE / 'fixture-trust.json').read_bytes())
        need(ctx['keys']['epoch1-producer'] != fixed_ctx['keys']['epoch1-producer'], 'fresh keys matched fixed fixture')
        need(ctx['keys']['replacement-producer'] != fixed_ctx['keys']['replacement-producer'], 'fresh replacement matched fixture')
        print(raw(verdict).decode(), end='')
    elif args.check:
        expected = (HERE / 'independent-replay.json').read_bytes()
        need(expected == raw(verdict), 'normalized independent verdict drifted from independent-replay.json')
        print(raw(verdict).decode(), end='')
    else:
        (HERE / 'qualification.json').write_bytes(raw(report))
        (HERE / 'fixture-trust.json').write_bytes(raw(ctx))
        (HERE / 'independent-replay.json').write_bytes(raw(verdict))
        print(raw(verdict).decode(), end='')
