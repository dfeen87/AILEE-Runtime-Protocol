// Phase 42C Transparency Service, Witness, and CORC Trust-Root Wire Primitives.
// Reuses Phase 40H (SCITT/CBOR/Merkle), Phase 40J (hybrid Ed25519+ML-DSA-65),
// and Phase 40K (CORC D02/D14 strata topology) without altering prior phases.
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  H,
  M,
  canonical,
  consistency,
  dec,
  enc,
  fixture,
  hex,
  inclusion,
  root,
  verifyConsistency,
  verifyInclusion,
} from '../phase40h/scitt.mjs';
import { ED, PQ, cose, headers, makeRole, pair, parse, checkPair, publicPQ, rolePublic, transparencyEnvelope } from '../phase40j/hybrid.mjs';
import { BOUNDARY, STRATA, diversity, structural, validate } from '../phase40k/quorum.mjs';

export const ORIGIN = 'ailee.invalid/42c-log';
export const LOGNAME = ORIGIN;
export const TSNAME = 'urn:ailee:42c:ts';
export const WITNESS_IDS = ['w0', 'w1', 'w2', 'w3', 'w4', 'w5', 'w6'];
export const ROUND_BUDGET_MS = 900;

export const need = (cond, msg) => {
  if (!cond) throw Error(msg);
};

export const b64 = (buf) => buf.toString('base64');

export function un64(s, expectedLen) {
  need(typeof s === 'string' && s.length <= 256, 'base64 shape');
  const buf = Buffer.from(s, 'base64');
  need(b64(buf) === s && (expectedLen === undefined || buf.length === expectedLen), 'noncanonical base64');
  return buf;
}

export const wname = (id) => `ailee.invalid/witness/${id}`;

export function keyId(name, type, rawPub) {
  return H(Buffer.concat([Buffer.from(name + '\n'), Buffer.from([type]), rawPub])).subarray(0, 4);
}

export function noteLine(name, idBytes, sigBytes) {
  return `— ${name} ${b64(Buffer.concat([idBytes, sigBytes]))}\n`;
}

function hydrateNamedRole(roleLabel, edPkcs8Hex, pqSeedHex, fixed) {
  const edPriv = createPrivateKey({ key: Buffer.from(edPkcs8Hex, 'hex'), format: 'der', type: 'pkcs8' });
  const edPubObj = createPublicKey(edPriv);
  const edPub = edPubObj.export({ format: 'der', type: 'spki' }).subarray(-32);
  const pqSeed = Buffer.from(pqSeedHex, 'hex');
  const pqPub = publicPQ(pqSeed);
  const thumb = (alg, pub) => H(enc(alg === ED ? M([1, 1], [-1, 6], [-2, pub]) : M([1, 7], [3, PQ], [-1, pub])));
  return {
    role: roleLabel,
    ed: { privateKey: edPriv, publicKey: edPubObj, pub: edPub, kid: thumb(ED, edPub) },
    pq: { seed: pqSeed, pub: pqPub, kid: thumb(PQ, pqPub) },
    fixed: Boolean(fixed),
  };
}

function genNamedKeyJson(label, campaign) {
  const fixed = campaign === 'fixture';
  const edPair = fixed ? fixture(`42C-${label}`) : generateKeyPairSync('ed25519');
  const edDer = edPair.privateKey.export({ type: 'pkcs8', format: 'der' });
  const pqSeed = fixed ? H(Buffer.from(`AILEE-42C-PQ:${label}`)) : randomBytes(32);
  const roleObj = hydrateNamedRole(label, hex(edDer), hex(pqSeed), fixed);
  const pub = rolePublic(roleObj);
  return {
    role: roleObj,
    record: {
      label,
      fixed,
      ed_pkcs8_hex: hex(edDer),
      pq_seed_hex: hex(pqSeed),
      ed_raw_hex: hex(roleObj.ed.pub),
      pq_raw_hex: hex(roleObj.pq.pub),
      ed_cose_key_hex: hex(pub.ed),
      pq_cose_key_hex: hex(pub.pq),
      ed_kid_hex: hex(roleObj.ed.kid),
      pq_kid_hex: hex(roleObj.pq.kid),
    },
  };
}

function hydratePublicOnly(roleLabel, rec) {
  const edPubObj = createPublicKey({
    key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(rec.ed_raw_hex, 'hex')]),
    format: 'der',
    type: 'spki',
  });
  const edPub = Buffer.from(rec.ed_raw_hex, 'hex');
  const pqPub = Buffer.from(rec.pq_raw_hex, 'hex');
  const thumb = (alg, pub) => H(enc(alg === ED ? M([1, 1], [-1, 6], [-2, pub]) : M([1, 7], [3, PQ], [-1, pub])));
  return {
    role: roleLabel,
    ed: { privateKey: null, publicKey: edPubObj, pub: edPub, kid: thumb(ED, edPub) },
    pq: { seed: null, pub: pqPub, kid: thumb(PQ, pqPub) },
    fixed: Boolean(rec.fixed),
  };
}

export function hydrateTrustBundle(bundle) {
  const tsRole = bundle.ts_role?.ed_pkcs8_hex
    ? hydrateNamedRole('transparency', bundle.ts_role.ed_pkcs8_hex, bundle.ts_role.pq_seed_hex, bundle.ts_role.fixed)
    : hydratePublicOnly('transparency', bundle.ts_role);
  let logKey = null;
  if (bundle.log_key?.ed_pkcs8_hex) {
    const logPriv = createPrivateKey({ key: Buffer.from(bundle.log_key.ed_pkcs8_hex, 'hex'), format: 'der', type: 'pkcs8' });
    const logPubObj = createPublicKey(logPriv);
    const logPub = logPubObj.export({ format: 'der', type: 'spki' }).subarray(-32);
    logKey = { privateKey: logPriv, publicKey: logPubObj, pub: logPub };
  } else if (bundle.log_key?.ed_raw_hex) {
    const edPubObj = createPublicKey({
      key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(bundle.log_key.ed_raw_hex, 'hex')]),
      format: 'der',
      type: 'spki',
    });
    logKey = { privateKey: null, publicKey: edPubObj, pub: Buffer.from(bundle.log_key.ed_raw_hex, 'hex') };
  }
  const issuerRole = bundle.issuer?.ed_pkcs8_hex
    ? hydrateNamedRole('issuer', bundle.issuer.ed_pkcs8_hex, bundle.issuer.pq_seed_hex, bundle.issuer.fixed)
    : hydratePublicOnly('issuer', bundle.issuer);
  const retiredRole = bundle.retired_issuer?.ed_pkcs8_hex
    ? hydrateNamedRole('issuer', bundle.retired_issuer.ed_pkcs8_hex, bundle.retired_issuer.pq_seed_hex, bundle.retired_issuer.fixed)
    : hydratePublicOnly('issuer', bundle.retired_issuer);
  const witnesses = Object.fromEntries(
    WITNESS_IDS.map((wid) => {
      const rec = bundle.witnesses[wid];
      return [
        wid,
        rec.ed_pkcs8_hex
          ? hydrateNamedRole('witness', rec.ed_pkcs8_hex, rec.pq_seed_hex, rec.fixed)
          : hydratePublicOnly('witness', rec),
      ];
    })
  );
  return { tsRole, logKey, issuerRole, retiredRole, witnesses };
}

export function buildCorcConfig(bundle, topology) {
  const shareMap =
    topology === 'clean'
      ? {}
      : topology === 'targeted'
        ? { w1: { ADMINISTRATOR: 'w0' } }
        : topology === 'shared'
          ? { w1: { ADMINISTRATOR: 'w0' }, w2: { ADMINISTRATOR: 'w0' }, w3: { ADMINISTRATOR: 'w0' } }
          : (() => {
              throw Error(`unknown topology ${topology}`);
            })();

  const roots = [];
  const seenRoots = new Set();
  const addRoot = (id, s) => {
    if (!seenRoots.has(id)) {
      seenRoots.add(id);
      roots.push({ id, stratum: s, eligible: true });
    }
  };

  const roster = WITNESS_IDS.map((wid) => {
    const wrec = bundle.witnesses[wid];
    const wroots = [];
    for (const s of STRATA) {
      const target = shareMap[wid]?.[s] ?? wid;
      const rid = `${s}:${target}`;
      addRoot(rid, s);
      wroots.push(rid);
    }
    wroots.sort();
    return {
      id: wid,
      roots: wroots,
      available: true,
      unknown_dependencies: false,
      keys: { ed: wrec.ed_cose_key_hex, pq: wrec.pq_cose_key_hex },
    };
  });
  roots.sort((a, b) => a.id.localeCompare(b.id));
  const cfg = {
    schema: 'ailee-40k-config-v1',
    scope: 'OFFLINE_DECLARED_STRATA_HYBRID_WITNESS_QUORUM_ONLY',
    roster,
    roots,
    reductions: [],
    prior_roots: [],
    budget: 1,
    q: 5,
    min_independent_votes: 5,
    epoch: 1,
    now_ms: 1000,
    expires_ms: 5000,
  };
  validate(cfg);
  return cfg;
}

export function checkpointBody(size, hashBuf, origin = ORIGIN) {
  need(Number.isInteger(size) && size >= 0 && size <= 128 && Buffer.isBuffer(hashBuf) && hashBuf.length === 32, 'checkpoint bounds');
  return Buffer.from(`${origin}\n${size}\n${b64(hashBuf)}\n`, 'utf8');
}

export function signedCheckpointNote(size, hashBuf, logKey, origin = ORIGIN) {
  const bodyBuf = checkpointBody(size, hashBuf, origin);
  const sig = sign(null, bodyBuf, logKey.privateKey);
  return Buffer.concat([bodyBuf, Buffer.from('\n' + noteLine(LOGNAME, keyId(LOGNAME, 1, logKey.pub), sig), 'utf8')]);
}

export function parseCheckpointNote(rawBuf) {
  need(Buffer.isBuffer(rawBuf) && rawBuf.length <= 32768, 'note buffer bound');
  const str = new TextDecoder('utf-8', { fatal: true }).decode(rawBuf);
  // Reject CRLF (\r), ASCII control characters, or missing trailing LF.
  need(!/[\x00-\x09\x0b-\x1f\x7f]/.test(str) && str.endsWith('\n'), 'restricted C2SP LF encoding violation');
  const pivot = str.lastIndexOf('\n\n');
  need(pivot >= 0, 'missing C2SP note blank separator');
  const bodyBuf = Buffer.from(str.slice(0, pivot + 1), 'utf8');
  const lines = bodyBuf.toString('utf8').slice(0, -1).split('\n');
  // Restricted C2SP checkpoint profile accepts ONLY exact 3-line bodies (rejects extension lines!).
  need(lines.length === 3, `restricted profile rejects non-3-line/extension checkpoint (${lines.length} lines)`);
  need(/^(0|[1-9][0-9]*)$/.test(lines[1]), 'noncanonical checkpoint tree size');
  const size = Number(lines[1]);
  need(Number.isInteger(size) && size <= 128, 'checkpoint size bound');
  const hashBuf = un64(lines[2], 32);
  need(checkpointBody(size, hashBuf, lines[0]).equals(bodyBuf), 'noncanonical checkpoint body formatting');
  const sigLines = str.slice(pivot + 2).split('\n').slice(0, -1);
  need(sigLines.length >= 1 && sigLines.length <= 16, 'signature line count');
  return { body: bodyBuf, origin: lines[0], size, hash: hashBuf, signatures: sigLines };
}

export function verifyLogNote(rawBuf, logPubObj, logPubRaw) {
  const p = parseCheckpointNote(rawBuf);
  if (p.origin !== ORIGIN) throw Object.assign(Error('UNKNOWN_ORIGIN'), { status: 404 });
  const expectedKeyId = keyId(LOGNAME, 1, logPubRaw);
  let valid = false;
  for (const line of p.signatures) {
    const m = /^— ([^+\s]+) ([A-Za-z0-9+/=]+)$/.exec(line);
    need(m, 'malformed note signature line');
    const wire = un64(m[2]);
    need(wire.length >= 4, 'short signature line');
    if (m[1] === LOGNAME && wire.subarray(0, 4).equals(expectedKeyId)) {
      if (wire.length !== 68 || !verify(null, p.body, logPubObj, wire.subarray(4))) {
        throw Object.assign(Error('INVALID_LOG_SIGNATURE'), { status: 403 });
      }
      valid = true;
    }
  }
  if (!valid) throw Object.assign(Error('MISSING_TRUSTED_SIGNATURE'), { status: 403 });
  return p;
}

export function cosignCheckpoint(p, witnessRole, wid) {
  const tsSec = Math.floor(Date.now() / 1000);
  const stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(tsSec));
  const msg = Buffer.concat([Buffer.from(`cosignature/v1\ntime ${tsSec}\n`), p.body]);
  const sig = sign(null, msg, witnessRole.ed.privateKey);
  return noteLine(wname(wid), keyId(wname(wid), 4, witnessRole.ed.pub), Buffer.concat([stamp, sig]));
}

export function verifyCosignatureLine(cosigLineStr, p, witnessPubObj, witnessPubRaw, wid) {
  need(typeof cosigLineStr === 'string' && !/[\x00-\x09\x0b-\x1f\x7f]/.test(cosigLineStr), 'cosignature LF violation');
  const m = /^— ([^+\s]+) ([A-Za-z0-9+/=]+)\n$/.exec(cosigLineStr);
  need(m && m[1] === wname(wid), 'cosignature signer mismatch');
  const wire = un64(m[2], 76);
  need(noteLine(wname(wid), wire.subarray(0, 4), wire.subarray(4)) === cosigLineStr, 'noncanonical cosignature framing');
  need(wire.subarray(0, 4).equals(keyId(wname(wid), 4, witnessPubRaw)), 'cosignature key_id mismatch');
  const tsVal = wire.readBigUInt64BE(4);
  need(tsVal <= ((1n << 63n) - 1n), 'cosignature timestamp out of range');
  const msg = Buffer.concat([Buffer.from(`cosignature/v1\ntime ${tsVal}\n`), p.body]);
  need(verify(null, msg, witnessPubObj, wire.subarray(12)), 'invalid C2SP cosignature');
  return Number(tsVal);
}

export function verifyRetainedWitnessState(latest, witnessRole, wid, logKey) {
  need(
    latest &&
      Object.keys(latest).sort().join(',') === 'cosignature,note,root,size' &&
      typeof latest.note === 'string' &&
      /^(?:[0-9a-f]{2})+$/.test(latest.note),
    'retained witness state shape'
  );
  const p = verifyLogNote(Buffer.from(latest.note, 'hex'), logKey.publicKey, logKey.pub);
  need(p.size === latest.size && hex(p.hash) === latest.root, 'retained checkpoint metadata mismatch');
  verifyCosignatureLine(latest.cosignature, p, witnessRole.ed.publicKey, witnessRole.ed.pub, wid);
  return p;
}

export function parseAddCheckpointRequest(rawBuf) {
  const text = new TextDecoder('utf-8', { fatal: true }).decode(rawBuf);
  const pivot = text.indexOf('\n\n');
  need(pivot >= 0, 'add-checkpoint missing separator');
  const [line, ...proofs] = text.slice(0, pivot).split('\n');
  need(/^old (0|[1-9][0-9]*)$/.test(line) && proofs.length <= 63, 'invalid old size line');
  const oldSize = Number(line.slice(4));
  need(Number.isSafeInteger(oldSize) && oldSize <= 128, 'old size bound');
  return { old: oldSize, proof: proofs.map((x) => un64(x, 32)), note: Buffer.from(text.slice(pivot + 2), 'utf8') };
}

export function validateCheckpointAdvance(p, oldSize, oldRootBuf, proofBufs) {
  if (p.size === 0 && !p.hash.equals(H(Buffer.alloc(0)))) return false;
  if (oldSize === 0) return proofBufs.length === 0;
  if (oldSize === p.size) return proofBufs.length === 0 && p.hash.equals(oldRootBuf);
  try {
    return verifyConsistency(oldSize, p.size, oldRootBuf, p.hash, proofBufs);
  } catch {
    return false;
  }
}

function receiptProtectedHdr(tsRole, alg, entryBuf, merkleRoot, n, i, epoch) {
  const pub = rolePublic(tsRole);
  const ctx = canonical({
    kind: 'RFC9162_INCLUSION',
    entry_sha256: hex(H(entryBuf)),
    root: hex(merkleRoot),
    size: n,
    index: i,
  });
  return headers('transparency', pub, alg, ctx, epoch, 'inclusion', [
    [395, 1],
    ['ailee-tree-size', n],
    ['ailee-leaf-index', i],
  ]);
}

export function makeScrapiReceipt(tsRole, logBufs, idx, epoch = 1) {
  need(logBufs.length >= 2, 'restricted nonempty proof profile requires tree_size >= 2');
  const r = root(logBufs);
  const n = logBufs.length;
  const path = inclusion(logBufs, idx);
  const uh = M([396, M([-1, [enc([n, idx, path])]])]);
  const edR = cose(tsRole, ED, receiptProtectedHdr(tsRole, ED, logBufs[idx], r, n, idx, epoch), r, uh, true);
  const pqR = cose(tsRole, PQ, receiptProtectedHdr(tsRole, PQ, logBufs[idx], r, n, idx, epoch), r, uh, true);
  return { ed: edR, pq: pqR, root: hex(r), size: n, index: idx };
}

export function wrapReceiptHeader394(bareEntryBuf, edReceiptBuf) {
  return transparencyEnvelope(bareEntryBuf, [edReceiptBuf]);
}

export function consistencyProofNodes(logBufs, m) {
  if (m === 0 || m === logBufs.length) return [];
  return consistency(logBufs, m);
}

export function roundVotePayload(req, cfg, wid) {
  const chash = typeof req.checkpoint === 'string' ? req.checkpoint : '';
  return canonical({
    schema: 'ailee-42c-round-hybrid-vote-v1',
    operation: 'QUALIFY_LOCAL_CHECKPOINT_EVIDENCE_ONLY',
    config_sha256: hex(H(canonical(cfg))),
    checkpoint_sha256: chash,
    origin: ORIGIN,
    tree_size: req.tree_size,
    root_hash: req.root_hash,
    witness_id: wid,
    epoch: cfg.epoch,
    round_id: req.round_id,
    round_budget_ms: req.budget_ms,
    scenario: req.scenario,
    expires_ms: cfg.expires_ms,
    boundary: BOUNDARY,
  });
}

export function signRoundVote(req, cfg, witnessRole, wid) {
  const body = roundVotePayload(req, cfg, wid);
  return {
    witness_id: wid,
    pair: pair(witnessRole, 'witness', body, cfg.epoch, 'wire-round-vote-42c-v1').map(hex),
  };
}

export function evaluateRoundVotes(req, cfg, votes) {
  validate(cfg);
  const analysis = structural(cfg);
  const seen = new Set();
  const validVotes = [];
  for (const v of votes) {
    const wid = v.witness_id;
    const w = cfg.roster.find((x) => x.id === wid && x.available);
    if (!w || seen.has(wid)) continue;
    const p = { ed: Buffer.from(w.keys.ed, 'hex'), pq: Buffer.from(w.keys.pq, 'hex') };
    const r = checkPair(
      v.pair.map((h) => Buffer.from(h, 'hex')),
      p,
      'witness',
      roundVotePayload(req, cfg, wid),
      cfg.epoch,
      'wire-round-vote-42c-v1'
    );
    if (r.hybrid_admitted && !r.authorization_granted) {
      seen.add(wid);
      validVotes.push(v);
    }
  }
  const div = diversity(cfg, [...seen]);
  let verdict = 'QUALIFIED_TRANSPARENT_EVIDENCE';
  if (analysis.unknown_dependencies.length > 0) verdict = 'HOLD_UNKNOWN_DEPENDENCIES';
  else if (!analysis.structurally_eligible) verdict = 'HOLD_STRUCTURAL_THRESHOLD';
  else if (seen.size < cfg.q) verdict = 'HOLD_INSUFFICIENT_DISTINCT_VOTES';
  else if (div.eligible_blast_mis.size < cfg.min_independent_votes) verdict = 'HOLD_INSUFFICIENT_DIVERSE_VOTES';
  return {
    analysis,
    verified_distinct_hybrid_votes: seen.size,
    eligible_independent_roots: div.eligible_blast_mis.size,
    vote_diversity: div,
    verdict,
    qualified: verdict === 'QUALIFIED_TRANSPARENT_EVIDENCE',
    boundary: BOUNDARY,
  };
}

export function generateTrustBundle(input) {
  const { campaign, issuer_json_path, executor_keys, retired_issuer_json_path } = input;
  const fixed = campaign === 'fixture';
  const issSaved = JSON.parse(readFileSync(issuer_json_path, 'utf8'));
  const issRole = hydrateNamedRole('issuer', issSaved.ed_pkcs8_hex, issSaved.pq_seed_hex, issSaved.fixed);
  const issPub = rolePublic(issRole);

  const retSaved = JSON.parse(readFileSync(retired_issuer_json_path, 'utf8'));
  const retRole = hydrateNamedRole('issuer', retSaved.ed_pkcs8_hex, retSaved.pq_seed_hex, retSaved.fixed);
  const retPub = rolePublic(retRole);

  const tsGen = genNamedKeyJson('ts-role', campaign);
  const logEdPair = fixed ? fixture('42C-checkpoint-log') : generateKeyPairSync('ed25519');
  const logEdDer = logEdPair.privateKey.export({ type: 'pkcs8', format: 'der' });
  const logEdPub = logEdPair.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);

  const witnesses = {};
  for (const wid of WITNESS_IDS) {
    witnesses[wid] = genNamedKeyJson(`witness-${wid}`, campaign).record;
  }

  // Enforce global raw Ed25519 (32B) and ML-DSA-65 (1952B) distinctness across ALL roles!
  const allEd = new Set([
    hex(issRole.ed.pub),
    hex(Buffer.from(executor_keys.ed25519_pub_hex, 'hex')),
    tsGen.record.ed_raw_hex,
    hex(logEdPub),
    hex(retRole.ed.pub),
    ...WITNESS_IDS.map((w) => witnesses[w].ed_raw_hex),
  ]);
  const allPq = new Set([
    hex(issRole.pq.pub),
    hex(Buffer.from(executor_keys.mldsa65_pub_hex, 'hex')),
    tsGen.record.pq_raw_hex,
    hex(retRole.pq.pub),
    ...WITNESS_IDS.map((w) => witnesses[w].pq_raw_hex),
  ]);
  need(allEd.size === 12, `Ed25519 raw key role collision (${allEd.size} != 12)`);
  need(allPq.size === 11, `ML-DSA-65 raw key role collision (${allPq.size} != 11)`);

  const bundle = {
    schema: 'ailee-42c-trust-bundle-v1',
    origin: ORIGIN,
    logname: LOGNAME,
    campaign,
    issuer: {
      fixed: Boolean(issSaved.fixed),
      ed_pkcs8_hex: issSaved.ed_pkcs8_hex,
      pq_seed_hex: issSaved.pq_seed_hex,
      ed_raw_hex: hex(issRole.ed.pub),
      pq_raw_hex: hex(issRole.pq.pub),
      ed_cose_key_hex: hex(issPub.ed),
      pq_cose_key_hex: hex(issPub.pq),
      ed_kid_hex: hex(issRole.ed.kid),
      pq_kid_hex: hex(issRole.pq.kid),
    },
    retired_issuer: {
      fixed: Boolean(retSaved.fixed),
      ed_pkcs8_hex: retSaved.ed_pkcs8_hex,
      pq_seed_hex: retSaved.pq_seed_hex,
      ed_raw_hex: hex(retRole.ed.pub),
      pq_raw_hex: hex(retRole.pq.pub),
      ed_cose_key_hex: hex(retPub.ed),
      pq_cose_key_hex: hex(retPub.pq),
      ed_kid_hex: hex(retRole.ed.kid),
      pq_kid_hex: hex(retRole.pq.kid),
    },
    executor: executor_keys,
    ts_role: tsGen.record,
    log_key: {
      fixed,
      ed_pkcs8_hex: hex(logEdDer),
      ed_raw_hex: hex(logEdPub),
      key_id_hex: hex(keyId(LOGNAME, 1, logEdPub)),
    },
    witnesses,
  };
  bundle.configs = {
    clean: buildCorcConfig(bundle, 'clean'),
    targeted: buildCorcConfig(bundle, 'targeted'),
    shared: buildCorcConfig(bundle, 'shared'),
  };
  return bundle;
}

// CLI mode when invoked directly (`node tp_wire.mjs`) for Python bridge operations.
if (import.meta.url === `file://${process.argv[1]}`) {
  const input = JSON.parse(readFileSync(0, 'utf8'));
  if (input.mode === 'keygen') {
    process.stdout.write(JSON.stringify(generateTrustBundle(input)));
  } else if (input.mode === 'sign_bare') {
    const bundle = JSON.parse(readFileSync(input.bundle_path, 'utf8'));
    const roles = hydrateTrustBundle(bundle);
    const signer = input.signer === 'retired_issuer' ? roles.retiredRole : roles.issuerRole;
    const payload = canonical(input.payload);
    const p = pair(signer, 'issuer', payload, input.epoch ?? 1, input.kind ?? 'ailee-42c-bare-continuity-v1');
    // Verify strictly bare (empty unprotected header M()).
    for (const item of p) {
      const parsed = parse(item);
      need(parsed.uh.size === 0, 'expected bare COSE_Sign1');
    }
    process.stdout.write(JSON.stringify({ pair_hex: p.map(hex), payload_hex: hex(payload) }));
  } else if (input.mode === 'wrap_394') {
    const wrapped = wrapReceiptHeader394(Buffer.from(input.bare_hex, 'hex'), Buffer.from(input.receipt_hex, 'hex'));
    process.stdout.write(JSON.stringify({ wrapped_hex: hex(wrapped) }));
  } else if (input.mode === 'eval_round') {
    const bundle = JSON.parse(readFileSync(input.bundle_path, 'utf8'));
    const cfg = bundle.configs[input.req.config];
    const res = evaluateRoundVotes(input.req, cfg, input.votes);
    process.stdout.write(JSON.stringify(res));
  } else if (input.mode === 'custom_note') {
    // Helper for generating cryptographically validly signed adversarial notes (e.g., 4-line extension or fork root).
    const bundle = JSON.parse(readFileSync(input.bundle_path, 'utf8'));
    const { logKey } = hydrateTrustBundle(bundle);
    const rawBody = Buffer.from(input.body_utf8, 'utf8');
    const sig = sign(null, rawBody, logKey.privateKey);
    const full = Buffer.concat([rawBody, Buffer.from('\n' + noteLine(LOGNAME, keyId(LOGNAME, 1, logKey.pub), sig), 'utf8')]);
    process.stdout.write(JSON.stringify({ note_utf8: full.toString('utf8'), note_hex: hex(full) }));
  } else if (input.mode === 'sign_vote_for') {
    const bundle = JSON.parse(readFileSync(input.bundle_path, 'utf8'));
    const { witnesses } = hydrateTrustBundle(bundle);
    const cfg = bundle.configs[input.req.config];
    const res = signRoundVote(input.req, cfg, witnesses[input.wid], input.wid);
    process.stdout.write(JSON.stringify(res));
  } else {
    throw Error(`unknown tp_wire mode: ${input.mode}`);
  }
}
