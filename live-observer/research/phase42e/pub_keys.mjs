// Domain-separated keygen for Phase 42E public TS, public log key, and public witnesses.
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { H, hex, fixture } from '../phase40h/scitt.mjs';
import { WITNESS_IDS, buildCorcConfig, hydrateTrustBundle, keyId, LOGNAME, ORIGIN, need } from '../phase42c/tp_wire.mjs';

const input = JSON.parse(readFileSync(0, 'utf8'));
const fixed = input.campaign === 'fixture';

import { createPrivateKey, createPublicKey } from 'node:crypto';
import { enc, M } from '../phase40h/scitt.mjs';
import { ED, PQ, publicPQ, rolePublic } from '../phase40j/hybrid.mjs';

function genRole(label) {
  const edPair = fixed ? fixture(`42E-${label}`) : generateKeyPairSync('ed25519');
  const edDer = edPair.privateKey.export({ type: 'pkcs8', format: 'der' });
  const edPriv = createPrivateKey({ key: edDer, format: 'der', type: 'pkcs8' });
  const edPubObj = createPublicKey(edPriv);
  const edPub = edPubObj.export({ format: 'der', type: 'spki' }).subarray(-32);
  const pqSeed = fixed ? H(Buffer.from(`AILEE-42E-PQ:${label}`)) : randomBytes(32);
  const pqPub = publicPQ(pqSeed);
  const thumb = (alg, pub) => H(enc(alg === ED ? M([1, 1], [-1, 6], [-2, pub]) : M([1, 7], [3, PQ], [-1, pub])));
  const roleObj = {
    role: label,
    ed: { privateKey: edPriv, publicKey: edPubObj, pub: edPub, kid: thumb(ED, edPub) },
    pq: { seed: pqSeed, pub: pqPub, kid: thumb(PQ, pqPub) },
    fixed,
  };
  const pub = rolePublic(roleObj);
  return {
    label,
    fixed,
    ed_pkcs8_hex: hex(edDer),
    pq_seed_hex: hex(pqSeed),
    ed_raw_hex: hex(edPub),
    pq_raw_hex: hex(pqPub),
    ed_cose_key_hex: hex(pub.ed),
    pq_cose_key_hex: hex(pub.pq),
  };
}

const logEdPair = fixed ? fixture('42E-pub-log-key') : generateKeyPairSync('ed25519');
const logEdDer = logEdPair.privateKey.export({ type: 'pkcs8', format: 'der' });
const logEdPub = logEdPair.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);

const witnesses = {};
for (const wid of WITNESS_IDS) {
  witnesses[wid] = genRole(`pub-witness-${wid}`);
}

const issSaved = JSON.parse(readFileSync(input.issuer_json_path, 'utf8'));
const issDummy = genRole('pub-issuer-stub');
const retDummy = genRole('pub-ret-stub');
const bundle = {
  schema: 'ailee-42c-trust-bundle-v1',
  origin: ORIGIN,
  logname: LOGNAME,
  campaign: input.campaign,
  issuer: { ...issDummy, ed_pkcs8_hex: issSaved.ed_pkcs8_hex, pq_seed_hex: issSaved.pq_seed_hex },
  retired_issuer: retDummy,
  executor: input.executor_keys,
  ts_role: genRole('pub-ts-role'),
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
hydrateTrustBundle(bundle);
need(Object.keys(witnesses).length === 7, 'expected 7 witnesses');
process.stdout.write(JSON.stringify(bundle));
