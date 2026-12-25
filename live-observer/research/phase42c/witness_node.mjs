// Isolated C2SP tlog-witness v1.1.0 + AILEE hybrid round-vote witness daemon (7 separate processes).
import http from 'node:http';
import { closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { randomUUID } from 'node:crypto';
import { H, canonical, hex } from '../phase40h/scitt.mjs';
import {
  ORIGIN,
  WITNESS_IDS,
  cosignCheckpoint,
  hydrateTrustBundle,
  need,
  parseAddCheckpointRequest,
  signRoundVote,
  validateCheckpointAdvance,
  verifyLogNote,
  verifyRetainedWitnessState,
} from './tp_wire.mjs';

function parseArgs(argv) {
  const args = {};
  for (let i = 2; i < argv.length; i++) {
    if (argv[i] === '--enable-barriers') args.barriers = true;
    else if (argv[i].startsWith('--')) args[argv[i].slice(2)] = argv[++i];
  }
  return args;
}

const args = parseArgs(process.argv);
need(WITNESS_IDS.includes(args.id) && args.state && args.bundle, '--id, --state, --bundle required');
const wid = args.id;
const statePath = args.state;
const enableBarriers = Boolean(args.barriers);
const delayCfg = args['delay-config'] ? JSON.parse(readFileSync(args['delay-config'], 'utf8')) : {};
const bundle = JSON.parse(readFileSync(args.bundle, 'utf8'));
const { logKey, witnesses } = hydrateTrustBundle(bundle);
const witnessRole = witnesses[wid];
const MAX_BODY = 131072;
const originHash = hex(H(Buffer.from(ORIGIN, 'utf8')));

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

let state = existsSync(statePath)
  ? JSON.parse(readFileSync(statePath, 'utf8'))
  : { latest: null, rejected: [] };

need(state && Array.isArray(state.rejected) && state.rejected.length <= 32, 'corrupt witness rejected array');
if (state.latest !== null) {
  verifyRetainedWitnessState(state.latest, witnessRole, wid, logKey);
}

function commitWitness(next) {
  try {
    atomicSave(next);
  } catch (e) {
    process.stderr.write(`witness ${wid} durable commit failed: ${e.message}\n`);
    process.exit(1);
  }
  state = next;
}

const barriers = new Map();
async function waitBarrier(name) {
  need(!barriers.has(name), 'barrier already active');
  let release;
  const gate = new Promise((r) => {
    release = r;
  });
  const t = setTimeout(() => release(false), 12000);
  barriers.set(name, { release });
  try {
    need(await gate, 'barrier timeout');
  } finally {
    clearTimeout(t);
    barriers.delete(name);
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function send(res, status, body = Buffer.alloc(0), type = 'text/plain; charset=utf-8') {
  const buf = typeof body === 'string' ? Buffer.from(body, 'utf8') : body;
  if (res.destroyed) return;
  res.writeHead(status, { 'Content-Type': type, 'Content-Length': buf.length, 'Cache-Control': 'no-store' });
  res.end(buf);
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
    need(req.headers.host === `127.0.0.1:${server.address().port}`, 'loopback Host header required');
    const urlPath = req.url;

    const mBar = /^\/ailee\/test\/barrier\/([A-Za-z0-9_-]{1,64})$/.exec(urlPath);
    if (enableBarriers && mBar) {
      const bid = mBar[1];
      const gate = barriers.get(bid);
      if (req.method === 'GET') {
        send(res, gate ? 200 : 404, gate ? 'waiting\n' : 'not waiting\n');
        return;
      }
      if (req.method === 'POST' && gate) {
        gate.release(true);
        send(res, 200, 'released\n');
        return;
      }
      send(res, 404, 'no active barrier\n');
      return;
    }

    if (req.method === 'POST' && urlPath === '/add-checkpoint') {
      const raw = await readBody(req);
      let r, p;
      try {
        r = parseAddCheckpointRequest(raw);
        p = verifyLogNote(r.note, logKey.publicKey, logKey.pub);
      } catch (e) {
        send(res, e.status || 400, `${e.message}\n`);
        return;
      }

      if (delayCfg.cosign_delay_ms && (!delayCfg.cosign_delay_size || delayCfg.cosign_delay_size === p.size)) {
        await sleep(Number(delayCfg.cosign_delay_ms));
      }

      if (enableBarriers && wid === 'w0' && r.old === delayCfg.race_old && p.size === delayCfg.race_size) {
        await waitBarrier('race');
      }

      const known = state.latest;
      const oldSize = known?.size ?? 0;
      const oldRoot = known ? Buffer.from(known.root, 'hex') : H(Buffer.alloc(0));

      if (r.old > p.size) {
        send(res, 400, 'old size exceeds proposed size\n');
        return;
      }
      if (r.old !== oldSize) {
        send(res, 409, `${oldSize}\n`, 'text/x.tlog.size');
        return;
      }
      if (!validateCheckpointAdvance(p, oldSize, oldRoot, r.proof)) {
        // Forensically preserve conflicting same-size roots or invalid consistency requests without cosigning.
        const rec = {
          request_sha256: hex(H(raw)),
          old: r.old,
          proposed_size: p.size,
          proposed_root: hex(p.hash),
          note: hex(r.note),
          old_note: known?.note ?? null,
        };
        if (state.rejected.length < 32) {
          commitWitness({ ...state, rejected: [...state.rejected, rec] });
        }
        send(res, 422, 'inconsistent checkpoint\n');
        return;
      }

      if (known && p.size === oldSize && p.hash.equals(oldRoot)) {
        send(res, 200, known.cosignature);
        return;
      }

      const line = cosignCheckpoint(p, witnessRole, wid);
      commitWitness({
        latest: { size: p.size, root: hex(p.hash), note: hex(r.note), cosignature: line },
        rejected: state.rejected,
      });
      send(res, 200, line);
      return;
    }

    if (req.method === 'GET' && urlPath === `/${originHash}/checkpoint`) {
      if (!state.latest) {
        send(res, 404, 'no checkpoint\n');
        return;
      }
      send(res, 200, Buffer.concat([Buffer.from(state.latest.note, 'hex'), Buffer.from(state.latest.cosignature, 'utf8')]));
      return;
    }

    if (req.method === 'POST' && urlPath === '/ailee/round-vote') {
      const raw = await readBody(req);
      const x = JSON.parse(raw.toString('utf8'));
      need(canonical(x).equals(raw), 'noncanonical round-vote JSON');
      const dms = delayCfg.round_delays?.[x.scenario];
      if (dms) await sleep(Number(dms));

      const current = state.latest ? verifyLogNote(Buffer.from(state.latest.note, 'hex'), logKey.publicKey, logKey.pub) : null;
      if (
        !current ||
        hex(H(current.body)) !== x.checkpoint ||
        current.size !== x.tree_size ||
        hex(current.hash) !== x.root_hash
      ) {
        send(res, 409, 'requested checkpoint does not match retained witness checkpoint\n');
        return;
      }
      const cfg = bundle.configs[x.config];
      need(cfg && cfg.roster.some((w) => w.id === wid && w.available), 'witness not eligible in config');
      const voteObj = signRoundVote(x, cfg, witnessRole, wid);
      send(res, 200, canonical(voteObj), 'application/json');
      return;
    }

    send(res, 404, 'unknown endpoint\n');
  } catch {
    send(res, 400, 'invalid bounded request\n');
  }
});

server.requestTimeout = 10000;
server.headersTimeout = 10000;
server.listen(0, '127.0.0.1', () => {
  process.stdout.write(
    JSON.stringify({
      pid: process.pid,
      port: server.address().port,
      mode: 'witness',
      id: wid,
      size: state.latest?.size ?? 0,
      root_hex: state.latest?.root ?? null,
    }) + '\n'
  );
});
