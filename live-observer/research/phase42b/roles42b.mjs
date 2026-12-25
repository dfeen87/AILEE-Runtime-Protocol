// Deterministic/fresh named-role keygen helper for Phase 42B secondary peers (peer-b, retired-epoch1).
// Reuses Phase 40H/40J primitives without modifying prior phase modules.
import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { enc, M, H, hex, fixture } from '../phase40h/scitt.mjs';
import { ED, PQ, publicPQ, rolePublic } from '../phase40j/hybrid.mjs';

const input = JSON.parse(readFileSync(0, 'utf8'));
const fixed = input.campaign === 'fixture';
const label = String(input.label || 'peer-b');

const edPair = fixed ? fixture('42B-' + label) : generateKeyPairSync('ed25519');
const edDer = edPair.privateKey.export({ type: 'pkcs8', format: 'der' });
const pqSeed = fixed ? H(Buffer.from('AILEE-42B-PUBLIC-FIXTURE-PQ:' + label)) : H(Buffer.from('fresh-' + Math.random() + '-' + Date.now()));

const edPriv = createPrivateKey({ key: edDer, format: 'der', type: 'pkcs8' });
const edPubObj = createPublicKey(edPriv);
const edPub = edPubObj.export({ format: 'der', type: 'spki' }).subarray(-32);
const pqPub = publicPQ(pqSeed);

const thumb = (alg, pub) => H(enc(alg === ED ? M([1, 1], [-1, 6], [-2, pub]) : M([1, 7], [3, PQ], [-1, pub])));
const roleObj = {
  role: label,
  ed: { privateKey: edPriv, publicKey: edPubObj, pub: edPub, kid: thumb(ED, edPub) },
  pq: { seed: pqSeed, pub: pqPub, kid: thumb(PQ, pqPub) },
  fixed,
};
const pub = rolePublic(roleObj);

// Write as issuer.json inside keydir so phase42a/roles.mjs signs with this keypair directly.
writeFileSync(
  join(input.keydir, 'issuer.json'),
  JSON.stringify({ ed_pkcs8_hex: hex(edDer), pq_seed_hex: hex(pqSeed), fixed })
);

process.stdout.write(
  JSON.stringify({
    ed: hex(pub.ed),
    pq: hex(pub.pq),
    ed_raw_hex: hex(edPub),
    pq_raw_hex: hex(pqPub),
    pq_raw_sha256: hex(H(pqPub)),
  })
);
