// Multi-host isolated Transparency Service OS process for Phase 42D.
// Reuses Phase 42C cryptographic and SCRAPI/RFC 9942/RFC 9162 primitives.
import http from 'node:http';
import { spawnSync } from 'node:child_process';
import { closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { createPublicKey, randomUUID, verify } from 'node:crypto';
import { H, M, canonical, enc, hex, root } from '../phase40h/scitt.mjs';
import { ED, PQ, parse } from '../phase40j/hybrid.mjs';
import {
  consistencyProofNodes,
  hydrateTrustBundle,
  makeScrapiReceipt,
  need,
  signedCheckpointNote,
} from '../phase42c/tp_wire.mjs';

function parseArgs(argv) {
  const args = { extraSigners: [] };
  for (let i = 2; i < argv.length; i++) {
    if (argv[i] === '--offline') args.offline = true;
    else if (argv[i].startsWith('--')) args[argv[i].slice(2)] = argv[++i];
  }
  return args;
}

const args = parseArgs(process.argv);
need(args.state && args.bundle, '--state and --bundle required');
const bindIp = args['bind-ip'] || '127.0.0.1';
const allowHostHeader = args['allow-host-header'] || '';
const statePath = args.state;
const offline = Boolean(args.offline);
const bundle = JSON.parse(readFileSync(args.bundle, 'utf8'));
const { tsRole, logKey, issuerRole, retiredRole } = hydrateTrustBundle(bundle);
const MAX_BODY = 131072;

// Optional epoch-2 or extra issuer verification keys passed via --allowlist JSON
const extraSigners = [];
if (args.allowlist && existsSync(args.allowlist)) {
  const al = JSON.parse(readFileSync(args.allowlist, 'utf8'));
  for (const epRec of Object.values(al.epoch_keys || {})) {
    if (epRec.ed25519_pub_hex && epRec.mldsa65_pub_hex) {
      extraSigners.push({
        edHex: epRec.ed25519_pub_hex,
        pqBuf: Buffer.from(epRec.mldsa65_pub_hex, 'hex'),
        edPubObj: null,
      });
    }
  }
}

function atomicSave(obj) {
  const tmp = `${statePath}.tmp-${randomUUID()}`;
  const fd = openSync(tmp, 'wx', 0o600);
  try {
    writeFileSync(fd, canonical(obj));
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try {
    renameSync(tmp, statePath);
    const d = openSync(dirname(statePath), 'r');
    try {
      fsyncSync(d);
    } finally {
      closeSync(d);
    }
  } finally {
    if (existsSync(tmp)) unlinkSync(tmp);
  }
}

function pqVerifyDirect(pub, msg, sig) {
  const r = spawnSync(process.env.AILEE_MLDSA_BIN, [], {
    input: ['verify', hex(pub), hex(msg), hex(sig), ''].join('\n'),
    encoding: 'utf8',
    timeout: 15000,
    maxBuffer: 100000,
  });
  return r.status === 0 && r.stdout.trim() === 'VALID';
}

for (const ex of extraSigners) {
  ex.edPubObj = createPublicKey({
    key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(ex.edHex, 'hex')]),
    format: 'der',
    type: 'spki',
  });
}

function verifyBareCoseEntry(raw) {
  const v = parse(raw);
  need(v.uh instanceof Map && v.uh.size === 0, 'POST /entries requires bare COSE_Sign1 (empty unprotected header)');
  const alg = v.h.get(1);
  need(alg === ED || alg === PQ, 'unsupported COSE alg');
  const preimage = enc(['Signature1', v.ph, Buffer.alloc(0), v.payload]);
  const signers = [
    { edPubObj: issuerRole.ed.publicKey, pqBuf: issuerRole.pq.pub },
    { edPubObj: retiredRole.ed.publicKey, pqBuf: retiredRole.pq.pub },
    ...extraSigners,
  ];
  const valid = signers.some((s) => {
    try {
      if (alg === ED) return verify(null, preimage, s.edPubObj, v.sig) === true;
      return pqVerifyDirect(s.pqBuf, preimage, v.sig) === true;
    } catch {
      return false;
    }
  });
  need(valid, 'invalid bare COSE_Sign1 signature');
}

const state = existsSync(statePath)
  ? JSON.parse(readFileSync(statePath, 'utf8'))
  : { entries: [], polled: {} };

need(Array.isArray(state.entries) && state.entries.length <= 128, 'corrupt ts state entries');
for (const eHex of state.entries) verifyBareCoseEntry(Buffer.from(eHex, 'hex'));

function send(res, status, body = Buffer.alloc(0), type = 'text/plain; charset=utf-8', hdrs = {}) {
  const buf = typeof body === 'string' ? Buffer.from(body, 'utf8') : body;
  if (res.destroyed) return;
  res.writeHead(status, {
    'Content-Type': type,
    'Content-Length': buf.length,
    'Cache-Control': 'no-store',
    ...hdrs,
  });
  res.end(buf);
}

function sendProblem(res, status, title) {
  send(res, status, enc(M([-1, title])), 'application/concise-problem-details+cbor');
}

async function readBody(req) {
  const chunks = [];
  let total = 0;
  for await (const c of req) {
    total += c.length;
    need(total <= MAX_BODY, 'payload exceeded ceiling');
    chunks.push(c);
  }
  return Buffer.concat(chunks);
}

const server = http.createServer(async (req, res) => {
  try {
    const port = server.address().port;
    const expectedHost = `${bindIp}:${port}`;
    need(
      req.headers.host === expectedHost || (allowHostHeader && req.headers.host === allowHostHeader),
      'pinned Host header required'
    );
    const activeHost = req.headers.host;
    const urlPath = req.url;

    if (offline) {
      sendProblem(res, 503, 'Service unavailable');
      return;
    }

    if (req.method === 'POST' && urlPath === '/entries') {
      if (req.headers['content-type'] !== 'application/cose') {
        sendProblem(res, 415, 'Unsupported media type');
        return;
      }
      const raw = await readBody(req);
      try {
        verifyBareCoseEntry(raw);
      } catch (e) {
        sendProblem(res, 400, e.message);
        return;
      }
      const id = hex(H(raw));
      const valHex = hex(raw);
      if (!state.entries.includes(valHex)) {
        if (state.entries.length >= 128) {
          sendProblem(res, 409, 'Bounded log full');
          return;
        }
        state.entries.push(valHex);
        state.polled[id] = false;
        atomicSave(state);
      }
      send(res, 202, Buffer.alloc(0), 'application/cose', {
        Location: `http://${activeHost}/entries/${id}`,
        'Retry-After': '0',
      });
      return;
    }

    const mEntry = /^\/entries\/([0-9a-f]{64})$/.exec(urlPath);
    if (req.method === 'GET' && mEntry) {
      const id = mEntry[1];
      const logBufs = state.entries.map((x) => Buffer.from(x, 'hex'));
      const idx = logBufs.findIndex((b) => hex(H(b)) === id);
      if (idx < 0) {
        sendProblem(res, 404, 'Receipt not found');
        return;
      }
      if (!state.polled[id] || logBufs.length < 2) {
        state.polled[id] = true;
        atomicSave(state);
        send(res, 204, Buffer.alloc(0), 'application/cose', { 'Retry-After': '0' });
        return;
      }
      const rc = makeScrapiReceipt(tsRole, logBufs, idx, 1);
      send(res, 200, rc.ed, 'application/cose', {
        Location: `http://${activeHost}${urlPath}`,
      });
      return;
    }

    const mPq = /^\/ailee\/pq-receipt\/([0-9a-f]{64})$/.exec(urlPath);
    if (req.method === 'GET' && mPq) {
      const id = mPq[1];
      const logBufs = state.entries.map((x) => Buffer.from(x, 'hex'));
      const idx = logBufs.findIndex((b) => hex(H(b)) === id);
      if (idx < 0 || logBufs.length < 2) {
        sendProblem(res, idx < 0 ? 404 : 409, 'PQ receipt unavailable');
        return;
      }
      const rc = makeScrapiReceipt(tsRole, logBufs, idx, 1);
      send(
        res,
        200,
        canonical({ entry_id: id, tree_size: rc.size, index: rc.index, root_hash: rc.root, pq_receipt_hex: hex(rc.pq) }),
        'application/json'
      );
      return;
    }

    if (req.method === 'GET' && urlPath === '/ailee/checkpoint') {
      const logBufs = state.entries.map((x) => Buffer.from(x, 'hex'));
      const note = signedCheckpointNote(logBufs.length, root(logBufs), logKey);
      send(res, 200, note, 'text/plain; charset=utf-8');
      return;
    }

    const mCons = /^\/ailee\/consistency\/(0|[1-9][0-9]*)$/.exec(urlPath);
    if (req.method === 'GET' && mCons) {
      const oldSize = Number(mCons[1]);
      const logBufs = state.entries.map((x) => Buffer.from(x, 'hex'));
      if (oldSize > logBufs.length) {
        sendProblem(res, 400, 'old size exceeds tree size');
        return;
      }
      send(
        res,
        200,
        canonical(consistencyProofNodes(logBufs, oldSize).map((b) => b.toString('base64'))),
        'application/json'
      );
      return;
    }

    sendProblem(res, 404, 'Resource not found');
  } catch {
    sendProblem(res, 400, 'Invalid bounded request');
  }
});

server.requestTimeout = 10000;
server.headersTimeout = 10000;
server.listen(0, bindIp, () => {
  const logBufs = state.entries.map((x) => Buffer.from(x, 'hex'));
  process.stdout.write(
    JSON.stringify({
      pid: process.pid,
      bind_ip: bindIp,
      port: server.address().port,
      mode: 'ts',
      offline,
      tree_size: logBufs.length,
      root_hex: hex(root(logBufs)),
    }) + '\n'
  );
});
