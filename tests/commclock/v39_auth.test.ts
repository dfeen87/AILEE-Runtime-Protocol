import * as crypto from 'node:crypto';
import {
  AuthorizationEnvelope,
  GovernanceMirror,
  KeyRole,
  SignatureAlgorithm,
  SignedApproval,
  computeEnvelopeDigest,
  computePolicyDigest,
  canonicalEnvelopeBytes,
} from '../../src/index.js';

describe('Phase 39C TypeScript Context-Bound Cryptographic Authorization', () => {
  const VALID_ROOT = '0x' + '1'.repeat(64);
  const PAYLOAD_DIGEST = '0x' + 'a'.repeat(64);

  interface SignerBundle {
    keyId: string;
    signerId: string;
    role: KeyRole;
    alg: SignatureAlgorithm;
    priv: crypto.KeyObject;
    pubPem: string;
  }

  function makeEdSigner(mirror: GovernanceMirror, keyId: string, signerId: string, role: KeyRole, allowedOperations?: string[]): SignerBundle {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ format: 'pem', type: 'spki' }).toString();
    mirror.registerTrustedKey({
      keyId,
      signerId,
      role,
      algorithm: SignatureAlgorithm.ED25519,
      publicKeyPem: pubPem,
      allowedNetworkId: 'ailee-v39-sim',
      validFromEpoch: 1,
      validUntilEpoch: 0,
      allowedOperations,
    });
    return { keyId, signerId, role, alg: SignatureAlgorithm.ED25519, priv: privateKey, pubPem };
  }

  function makeSecpSigner(mirror: GovernanceMirror, keyId: string, signerId: string, role: KeyRole): SignerBundle {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
    const pubPem = publicKey.export({ format: 'pem', type: 'spki' }).toString();
    mirror.registerTrustedKey({
      keyId,
      signerId,
      role,
      algorithm: SignatureAlgorithm.SECP256K1_ECDSA_SHA256,
      publicKeyPem: pubPem,
      allowedNetworkId: 'ailee-v39-sim',
      validFromEpoch: 1,
      validUntilEpoch: 0,
    });
    return { keyId, signerId, role, alg: SignatureAlgorithm.SECP256K1_ECDSA_SHA256, priv: privateKey, pubPem };
  }

  function signEnvelope(s: SignerBundle, env: AuthorizationEnvelope, boundOverride?: string): SignedApproval {
    const msg = canonicalEnvelopeBytes(env);
    const sig =
      s.alg === SignatureAlgorithm.ED25519
        ? crypto.sign(null, msg, s.priv)
        : crypto.sign('sha256', msg, s.priv);
    return {
      keyId: s.keyId,
      signerId: s.signerId,
      algorithm: s.alg,
      signatureHex: sig.toString('hex'),
      boundEnvelopeDigest: boundOverride ?? computeEnvelopeDigest(env),
    };
  }

  function makeEnv(mirror: GovernanceMirror, overrides: Partial<AuthorizationEnvelope> = {}): AuthorizationEnvelope {
    const rules = mirror.getConstitution();
    return {
      principalId: 'operator:alice',
      operation: 'ANCHOR_EPOCH_COMMIT',
      payloadDigest: PAYLOAD_DIGEST,
      policyVersion: rules.policyVersion ?? 'v39.0.0',
      policyDigest: computePolicyDigest(rules),
      runtimeNetworkId: rules.runtimeNetworkId ?? 'ailee-v39-sim',
      keyEpoch: 1,
      expiryTick: 200,
      replayNonce: 'ts-nonce-1',
      ...overrides,
    };
  }

  test('legacy evaluateFactors always marks advisoryOnly=true and qualifiedAuthorization=false', () => {
    const mirror = new GovernanceMirror();
    const res = mirror.evaluateFactors({
      quorumCount: 4,
      totalValidators: 5,
      operatorSignatureValid: true,
      systemSignatureValid: true,
      zkStateConsistent: true,
      postureScore: 1.0,
      temporalCoherenceIndex: 0.95,
      zkRecursionRoot: VALID_ROOT,
    });
    expect(res.approved).toBe(true);
    expect(res.advisoryOnly).toBe(true);
    expect(res.qualifiedAuthorization).toBe(false);
  });

  test('valid context-bound approvals authorize and enforce failure matrix', () => {
    const mirror = new GovernanceMirror();
    const op = makeEdSigner(mirror, 'k-op', 'alice', KeyRole.OPERATOR);
    const sys = makeSecpSigner(mirror, 'k-sys', 'bob', KeyRole.SYSTEM);
    const val = makeEdSigner(mirror, 'k-val', 'carol', KeyRole.VALIDATOR);
    const opDup = makeEdSigner(mirror, 'k-op-b', 'alice', KeyRole.OPERATOR);
    const opScoped = makeEdSigner(mirror, 'k-op-scoped', 'dave', KeyRole.OPERATOR, ['READ_ONLY']);

    const baseCtx = {
      currentTick: 10,
      currentEpoch: 1,
      runtimeNetworkId: 'ailee-v39-sim',
      authoritativePostureScore: 1.0,
      authoritativeTemporalCoherence: 0.95,
      zkRecursionRoot: VALID_ROOT,
      zkStateConsistent: true,
      requirePostQuantum: false,
    };

    const env = makeEnv(mirror, { replayNonce: 'n-ok' });
    const ok = mirror.authorizeContextBound(
      env,
      [signEnvelope(op, env), signEnvelope(sys, env), signEnvelope(val, env)],
      baseCtx
    );
    expect(ok.approved).toBe(true);
    expect(ok.qualifiedAuthorization).toBe(true);
    expect(ok.advisoryOnly).toBe(false);
    expect(ok.distinctVerifiedSigners).toBe(3);

    // Replay blocked
    const replay = mirror.authorizeContextBound(
      env,
      [signEnvelope(op, env), signEnvelope(sys, env), signEnvelope(val, env)],
      baseCtx
    );
    expect(replay.approved).toBe(false);

    // Wrong action
    const envAction = makeEnv(mirror, { replayNonce: 'n-action' });
    expect(
      mirror.authorizeContextBound(
        envAction,
        [signEnvelope(opScoped, envAction), signEnvelope(sys, envAction), signEnvelope(val, envAction)],
        baseCtx
      ).approved
    ).toBe(false);

    // Wrong epoch
    const envEpoch = makeEnv(mirror, { keyEpoch: 2, replayNonce: 'n-epoch' });
    expect(
      mirror.authorizeContextBound(
        envEpoch,
        [signEnvelope(op, envEpoch), signEnvelope(sys, envEpoch), signEnvelope(val, envEpoch)],
        baseCtx
      ).approved
    ).toBe(false);

    // Duplicate signer identity cannot inflate quorum
    const envDup = makeEnv(mirror, { replayNonce: 'n-dup' });
    const dupRes = mirror.authorizeContextBound(
      envDup,
      [signEnvelope(op, envDup), signEnvelope(opDup, envDup), signEnvelope(sys, envDup)],
      baseCtx
    );
    expect(dupRes.approved).toBe(false);
    expect(dupRes.distinctVerifiedSigners).toBe(2);

    // Mixed context
    const envOther = makeEnv(mirror, { operation: 'OTHER_OP', replayNonce: 'n-mix' });
    const envMix = makeEnv(mirror, { replayNonce: 'n-mix' });
    expect(
      mirror.authorizeContextBound(
        envMix,
        [signEnvelope(op, envOther), signEnvelope(sys, envMix), signEnvelope(val, envMix)],
        baseCtx
      ).approved
    ).toBe(false);

    // Revoked key
    mirror.revokeKey('k-val');
    const envRev = makeEnv(mirror, { replayNonce: 'n-rev' });
    expect(
      mirror.authorizeContextBound(
        envRev,
        [signEnvelope(op, envRev), signEnvelope(sys, envRev), signEnvelope(val, envRev)],
        baseCtx
      ).approved
    ).toBe(false);

    // PQ explicitly fails closed without downgrade
    const envPq = makeEnv(mirror, { replayNonce: 'n-pq' });
    const pqRes = mirror.authorizeContextBound(
      envPq,
      [signEnvelope(op, envPq), signEnvelope(sys, envPq), signEnvelope(val, envPq)],
      { ...baseCtx, requirePostQuantum: true }
    );
    expect(pqRes.approved).toBe(false);
    expect(pqRes.capabilitySupported).toBe(false);
  });

  test('Phase 39I rejects sealed unauthenticated registration, bad PEM, RECOVERY_AUTHORITY misuse, and enforced ZK policy', () => {
    const mirror = new GovernanceMirror();
    const op = makeEdSigner(mirror, 'k-op', 'alice', KeyRole.OPERATOR);
    const sys = makeSecpSigner(mirror, 'k-sys', 'bob', KeyRole.SYSTEM);
    const val = makeEdSigner(mirror, 'k-val', 'carol', KeyRole.VALIDATOR);
    const rec = makeEdSigner(mirror, 'k-rec', 'rec1', KeyRole.RECOVERY_AUTHORITY);

    // 1. Bad PEM encoding throws / rejects at registration
    expect(() =>
      mirror.registerTrustedKey({
        keyId: 'k-bad-pem',
        signerId: 'mallory',
        role: KeyRole.OPERATOR,
        algorithm: SignatureAlgorithm.ED25519,
        publicKeyPem: 'NOT_A_VALID_PEM',
        allowedNetworkId: 'ailee-v39-sim',
        validFromEpoch: 1,
        validUntilEpoch: 0,
      })
    ).toThrow();

    // 2. Seal bootstrap locks unauthenticated registration
    mirror.sealBootstrap();
    expect(() => makeEdSigner(mirror, 'k-late', 'rogue', KeyRole.OPERATOR)).toThrow();

    const baseCtx = {
      currentTick: 10,
      currentEpoch: 1,
      runtimeNetworkId: 'ailee-v39-sim',
      authoritativePostureScore: 1.0,
      authoritativeTemporalCoherence: 0.95,
      zkRecursionRoot: VALID_ROOT,
      zkStateConsistent: true,
      requirePostQuantum: false,
    };

    // 3. RECOVERY_AUTHORITY key cannot sign standard operational commits
    const envRole = makeEnv(mirror, { replayNonce: 'ts-role-iso' });
    expect(
      mirror.authorizeContextBound(
        envRole,
        [signEnvelope(op, envRole), signEnvelope(sys, envRole), signEnvelope(rec, envRole)],
        baseCtx
      ).approved
    ).toBe(false);

    // 4. Caller proof assertion is explicitly ignored, and mandatory ZK proof fails closed
    const envOk = makeEnv(mirror, { replayNonce: 'ts-proof-flags' });
    const resOk = mirror.authorizeContextBound(
      envOk,
      [signEnvelope(op, envOk), signEnvelope(sys, envOk), signEnvelope(val, envOk)],
      baseCtx
    );
    expect(resOk.approved).toBe(true);
    expect(resOk.callerProofAssertionIgnored).toBe(true);
    expect(resOk.proofVerified).toBe(false);

    const envZk = makeEnv(mirror, { replayNonce: 'ts-zk-req' });
    const resZk = mirror.authorizeContextBound(
      envZk,
      [signEnvelope(op, envZk), signEnvelope(sys, envZk), signEnvelope(val, envZk)],
      { ...baseCtx, requireVerifiedZkProof: true }
    );
    expect(resZk.approved).toBe(false);
    expect(resZk.capabilitySupported).toBe(false);
    expect(resZk.rejectionReason).toContain('UNSUPPORTED_CAPABILITY');
  });
});
