/**
 * AILEE Trust Layer v41.0.0 - TypeScript Governance Mirror & Context-Bound Verifier
 */

import * as crypto from 'node:crypto';

export interface ConstitutionRules {
  minQuorumThreshold: number;
  minRecoveryQuorum?: number;
  minEpochDurationTicks?: number;
  maxEpochDurationTicks?: number;
  maxAllowablePostureScore: number;
  minPostureScore: number; // Backward compatibility alias
  minTemporalCoherence: number;
  requireOperatorSignature: boolean;
  requireSystemSignature: boolean;
  constitutionId: string;
  policyVersion?: string;
  runtimeNetworkId?: string;
  requirePostQuantumApproval?: boolean;
  requireVerifiedZkProof?: boolean;
}

export interface TelemetryEvaluationInput {
  currentFeeRate: number;
  highFeeBand: number;
  recentVolatility: number;
  blockIntervalAvg: number;
  timeSinceLastBlock: number;
  dailyChangePct: number;
  signalCoherence: number;
}

export interface ApprovalFactors {
  quorumCount: number;
  totalValidators: number;
  operatorSignatureValid: boolean;
  systemSignatureValid: boolean;
  zkStateConsistent: boolean;
  postureScore: number;
  temporalCoherenceIndex: number;
  zkRecursionRoot: string;
}

export interface GateDecision {
  approved: boolean;
  advisoryOnly: boolean;
  qualifiedAuthorization: boolean;
  quorumPassed: boolean;
  signaturesValid: boolean;
  zkValid: boolean;
  posturePassed: boolean;
  coherencePassed: boolean;
  rejectionReason?: string;
  evaluatedFactors: string[];
}

export enum SignatureAlgorithm {
  ED25519 = 'ED25519',
  SECP256K1_ECDSA_SHA256 = 'SECP256K1_ECDSA_SHA256',
  ML_DSA_65 = 'ML_DSA_65',
  UNSUPPORTED_PQ = 'UNSUPPORTED_PQ',
}

export enum KeyRole {
  OPERATOR = 'OPERATOR',
  VALIDATOR = 'VALIDATOR',
  SYSTEM = 'SYSTEM',
  RECOVERY_AUTHORITY = 'RECOVERY_AUTHORITY',
}

export interface TrustedKeyRecord {
  keyId: string;
  signerId: string;
  role: KeyRole;
  algorithm: SignatureAlgorithm;
  publicKeyPem: string;
  allowedNetworkId: string;
  validFromEpoch: number;
  validUntilEpoch?: number;
  revoked?: boolean;
  allowedOperations?: string[];
}

export interface AuthorizationEnvelope {
  principalId: string;
  operation: string;
  payloadDigest: string;
  policyVersion: string;
  policyDigest: string;
  runtimeNetworkId: string;
  keyEpoch: number;
  expiryTick: number;
  replayNonce: string;
}

export interface SignedApproval {
  keyId: string;
  signerId: string;
  algorithm: SignatureAlgorithm;
  signatureHex: string;
  boundEnvelopeDigest: string;
}

export interface ContextBoundAuthContext {
  currentTick: number;
  currentEpoch: number;
  runtimeNetworkId: string;
  telemetry?: TelemetryEvaluationInput;
  // Deprecated legacy fields: only fallback when `telemetry` omitted; never accepts zkStateConsistent as proof validity
  authoritativePostureScore?: number;
  authoritativeTemporalCoherence?: number;
  zkRecursionRoot?: string;
  zkStateConsistent?: boolean;
  requirePostQuantum?: boolean;
  requireVerifiedZkProof?: boolean;
}

export interface ContextBoundDecision extends GateDecision {
  capabilitySupported: boolean;
  callerProofAssertionIgnored: boolean;
  proofVerified: boolean;
  distinctVerifiedSigners: number;
  envelopeDigest: string;
  computedPostureScore: number;
  computedTemporalCoherence: number;
}

export function evaluatePostureFromTelemetry(t: TelemetryEvaluationInput): {
  riskScore: number;
  temporalCoherenceIndex: number;
  finite: boolean;
} {
  if (
    !Number.isFinite(t.currentFeeRate) ||
    !Number.isFinite(t.highFeeBand) ||
    !Number.isFinite(t.recentVolatility) ||
    !Number.isFinite(t.dailyChangePct) ||
    !Number.isFinite(t.signalCoherence)
  ) {
    return { riskScore: 10.0, temporalCoherenceIndex: 0.0, finite: false };
  }
  const fee = Math.max(0.0, t.currentFeeRate);
  const highBand = Math.max(1.0, t.highFeeBand);
  const vol = Math.max(0.0, Math.min(1.0, t.recentVolatility));
  const coh = Math.max(0.0, Math.min(1.0, t.signalCoherence));

  let score = 0.0;
  if (fee > highBand * 1.5) score += 3.0;
  else if (fee > highBand) score += 1.5;
  if (vol > 0.8) score += 3.0;
  else if (vol > 0.5) score += 1.5;
  if (Math.abs(t.blockIntervalAvg - 600) > 300) score += 2.0;
  if (t.timeSinceLastBlock > 1800) score += 2.0;
  score = Math.min(10.0, Math.max(0.0, score));
  return { riskScore: score, temporalCoherenceIndex: coh, finite: true };
}

export function computePolicyDigest(rules: ConstitutionRules): string {
  const version = rules.policyVersion ?? 'v39.0.0';
  const network = rules.runtimeNetworkId ?? 'ailee-v39-sim';
  const minRec = rules.minRecoveryQuorum ?? 2;
  const minDur = rules.minEpochDurationTicks ?? 1;
  const maxDur = rules.maxEpochDurationTicks ?? 10000;
  const pq = rules.requirePostQuantumApproval ? 1 : 0;
  const zk = rules.requireVerifiedZkProof ? 1 : 0;
  const raw =
    `AILEE_POLICY_V2|${rules.constitutionId}|${version}|${network}|` +
    `${rules.minQuorumThreshold}|${minRec}|${minDur}|${maxDur}|` +
    `${rules.maxAllowablePostureScore}|${rules.minTemporalCoherence}|` +
    `${rules.requireOperatorSignature ? 1 : 0}|${rules.requireSystemSignature ? 1 : 0}|${pq}|${zk}`;
  return '0x' + crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
}

export function canonicalKeyEnrollmentDigest(record: TrustedKeyRecord): string {
  const ops = [...(record.allowedOperations ?? [])].sort().join(',');
  const raw =
    `AILEE_KEY_ENROLL_V1|${record.keyId}|${record.signerId}|${record.role}|${record.algorithm}|` +
    `${record.publicKeyPem}|${record.allowedNetworkId}|${record.validFromEpoch}|${record.validUntilEpoch ?? 0}|${ops}`;
  return '0x' + crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
}

export function canonicalEnvelopeBytes(env: AuthorizationEnvelope): Buffer {
  const raw =
    `AILEE_AUTH_ENVELOPE_V1|${env.principalId}|${env.operation}|` +
    `${env.payloadDigest.toLowerCase()}|${env.policyVersion}|${env.policyDigest.toLowerCase()}|` +
    `${env.runtimeNetworkId}|${env.keyEpoch}|${env.expiryTick}|${env.replayNonce}`;
  return Buffer.from(raw, 'utf8');
}

export function computeEnvelopeDigest(env: AuthorizationEnvelope): string {
  return '0x' + crypto.createHash('sha256').update(canonicalEnvelopeBytes(env)).digest('hex');
}

export class GovernanceMirror {
  private constitution: ConstitutionRules;
  private bootstrapSealed = false;
  private readonly keys: Map<string, TrustedKeyRecord> = new Map();
  private readonly seenNonces: Set<string> = new Set();

  constructor(rules?: Partial<ConstitutionRules>) {
    const maxScore = rules?.maxAllowablePostureScore ?? rules?.minPostureScore ?? 2.5;
    this.constitution = {
      minQuorumThreshold: rules?.minQuorumThreshold ?? 3,
      minRecoveryQuorum: rules?.minRecoveryQuorum ?? 2,
      minEpochDurationTicks: rules?.minEpochDurationTicks ?? 1,
      maxEpochDurationTicks: rules?.maxEpochDurationTicks ?? 10000,
      maxAllowablePostureScore: maxScore,
      minPostureScore: maxScore,
      minTemporalCoherence: rules?.minTemporalCoherence ?? 0.70,
      requireOperatorSignature: rules?.requireOperatorSignature ?? true,
      requireSystemSignature: rules?.requireSystemSignature ?? true,
      constitutionId: rules?.constitutionId ?? 'v39.0.0-canonical-constitution',
      policyVersion: rules?.policyVersion ?? 'v39.0.0',
      runtimeNetworkId: rules?.runtimeNetworkId ?? 'ailee-v39-sim',
      requirePostQuantumApproval: rules?.requirePostQuantumApproval ?? false,
      requireVerifiedZkProof: rules?.requireVerifiedZkProof ?? false,
    };
  }

  public getConstitution(): ConstitutionRules {
    return { ...this.constitution };
  }

  public sealBootstrap(): void {
    this.bootstrapSealed = true;
  }

  public isBootstrapSealed(): boolean {
    return this.bootstrapSealed;
  }

  private validateKeyRecord(record: TrustedKeyRecord): void {
    if (!record.keyId || !record.signerId || !record.allowedNetworkId) {
      throw new Error('keyId, signerId, and allowedNetworkId must be non-empty');
    }
    if (this.keys.has(record.keyId)) {
      throw new Error(`Duplicate keyId: ${record.keyId}`);
    }
    if (
      record.algorithm === SignatureAlgorithm.ED25519 ||
      record.algorithm === SignatureAlgorithm.SECP256K1_ECDSA_SHA256
    ) {
      const keyObj = crypto.createPublicKey(record.publicKeyPem);
      const expectedType =
        record.algorithm === SignatureAlgorithm.ED25519 ? 'ed25519' : 'ec';
      if (keyObj.asymmetricKeyType !== expectedType) {
        throw new Error(`Public key type mismatch for ${record.algorithm}`);
      }
    }
  }

  public registerTrustedKey(record: TrustedKeyRecord): void {
    if (this.bootstrapSealed) {
      throw new Error('Bootstrap registry is sealed; unauthenticated key enrollment forbidden');
    }
    this.validateKeyRecord(record);
    this.keys.set(record.keyId, { ...record });
  }

  public enrollTrustedKeyGoverned(
    env: AuthorizationEnvelope,
    approvals: SignedApproval[],
    newKey: TrustedKeyRecord,
    ctx: ContextBoundAuthContext
  ): ContextBoundDecision {
    if (env.operation !== 'ENROLL_TRUSTED_KEY') {
      throw new Error('Key enrollment requires ENROLL_TRUSTED_KEY operation');
    }
    const expectedDigest = canonicalKeyEnrollmentDigest(newKey);
    if (env.payloadDigest.toLowerCase() !== expectedDigest.toLowerCase()) {
      throw new Error('Envelope payloadDigest does not bind enrolled key specification');
    }
    this.validateKeyRecord(newKey);
    const res = this.authorizeContextBound(env, approvals, ctx);
    if (res.approved && res.qualifiedAuthorization) {
      this.keys.set(newKey.keyId, { ...newKey });
    }
    return res;
  }

  public revokeKey(keyId: string): void {
    const k = this.keys.get(keyId);
    if (k) k.revoked = true;
  }

  // Legacy advisory compatibility path: never confers qualified authorization.
  public evaluateFactors(factors: ApprovalFactors): GateDecision {
    const quorumPassed =
      factors.quorumCount >= this.constitution.minQuorumThreshold &&
      factors.totalValidators >= this.constitution.minQuorumThreshold &&
      factors.quorumCount <= factors.totalValidators;

    const signaturesValid =
      (!this.constitution.requireOperatorSignature || factors.operatorSignatureValid) &&
      (!this.constitution.requireSystemSignature || factors.systemSignatureValid);

    const root = (factors.zkRecursionRoot || '').trim();
    const rootValid = !!root && root !== '0x0' && root !== '0x' + '0'.repeat(64);
    const zkValid = factors.zkStateConsistent && rootValid;

    const posturePassed = factors.postureScore <= this.constitution.maxAllowablePostureScore;
    const coherencePassed = factors.temporalCoherenceIndex >= this.constitution.minTemporalCoherence;

    const approved = quorumPassed && signaturesValid && zkValid && posturePassed && coherencePassed;

    let rejectionReason: string | undefined;
    if (!approved) {
      if (!quorumPassed) rejectionReason = 'Quorum threshold not met';
      else if (!signaturesValid) rejectionReason = 'Invalid operator or system signatures';
      else if (!zkValid) rejectionReason = 'ZK proof state inconsistent or stale recursion root';
      else if (!posturePassed) rejectionReason = 'Posture risk score exceeds safety thresholds';
      else if (!coherencePassed) rejectionReason = 'Temporal coherence index below threshold';
    }

    const evaluatedFactors = [
      `Quorum: ${factors.quorumCount}/${factors.totalValidators} (min: ${this.constitution.minQuorumThreshold}) -> ${quorumPassed ? 'PASS' : 'FAIL'}`,
      `Signatures (advisory): ${signaturesValid ? 'PASS' : 'FAIL'}`,
      `ZK State: ${zkValid ? 'PASS' : 'FAIL'}`,
      `Posture: ${factors.postureScore} <= ${this.constitution.maxAllowablePostureScore} -> ${posturePassed ? 'PASS' : 'FAIL'}`,
      `Coherence: ${factors.temporalCoherenceIndex} >= ${this.constitution.minTemporalCoherence} -> ${coherencePassed ? 'PASS' : 'FAIL'}`,
    ];

    return {
      approved,
      advisoryOnly: true,
      qualifiedAuthorization: false,
      quorumPassed,
      signaturesValid,
      zkValid,
      posturePassed,
      coherencePassed,
      rejectionReason,
      evaluatedFactors,
    };
  }

  public authorizeContextBound(
    env: AuthorizationEnvelope,
    approvals: SignedApproval[],
    ctx: ContextBoundAuthContext
  ): ContextBoundDecision {
    this.bootstrapSealed = true;
    const expectedDigest = computeEnvelopeDigest(env);
    const policyDigest = computePolicyDigest(this.constitution);
    const evaluated = ctx.telemetry
      ? evaluatePostureFromTelemetry(ctx.telemetry)
      : {
          riskScore: ctx.authoritativePostureScore ?? 10.0,
          temporalCoherenceIndex: ctx.authoritativeTemporalCoherence ?? 0.0,
          finite:
            ctx.telemetry === undefined &&
            Number.isFinite(ctx.authoritativePostureScore) &&
            Number.isFinite(ctx.authoritativeTemporalCoherence),
        };

    const reject = (reason: string, capSupported = true, distinctCount = 0): ContextBoundDecision => ({
      approved: false,
      advisoryOnly: false,
      qualifiedAuthorization: false,
      capabilitySupported: capSupported,
      callerProofAssertionIgnored: true,
      proofVerified: false,
      quorumPassed: distinctCount >= this.constitution.minQuorumThreshold,
      signaturesValid: false,
      zkValid: false,
      posturePassed: false,
      coherencePassed: false,
      distinctVerifiedSigners: distinctCount,
      envelopeDigest: expectedDigest,
      computedPostureScore: evaluated.riskScore,
      computedTemporalCoherence: evaluated.temporalCoherenceIndex,
      rejectionReason: reason,
      evaluatedFactors: [],
    });

    if (env.runtimeNetworkId !== ctx.runtimeNetworkId || env.runtimeNetworkId !== (this.constitution.runtimeNetworkId ?? 'ailee-v39-sim')) {
      return reject('Runtime network identity mismatch');
    }
    if (env.keyEpoch !== ctx.currentEpoch) {
      return reject('Wrong key epoch');
    }
    if (env.policyVersion !== (this.constitution.policyVersion ?? 'v39.0.0') ||
        env.policyDigest.toLowerCase() !== policyDigest.toLowerCase()) {
      return reject('Stale or mismatched policy version/digest');
    }
    if (env.expiryTick < ctx.currentTick) {
      return reject('Authorization envelope expired');
    }

    const nonceKey = `${env.runtimeNetworkId}|${env.keyEpoch}|${env.principalId}|${env.replayNonce}`;
    if (this.seenNonces.has(nonceKey)) {
      return reject('Replayed authorization nonce rejected');
    }

    const requirePq = Boolean(ctx.requirePostQuantum || this.constitution.requirePostQuantumApproval);
    if (requirePq) {
      return reject('UNSUPPORTED_CAPABILITY: No validated Node post-quantum verifier backend', false);
    }
    const requireZk = Boolean(ctx.requireVerifiedZkProof || this.constitution.requireVerifiedZkProof);
    if (requireZk) {
      return reject('UNSUPPORTED_CAPABILITY: Verified ZK SNARK backend unavailable; caller-asserted proof validity forbidden', false);
    }

    const msg = canonicalEnvelopeBytes(env);
    const distinctSigners = new Set<string>();
    let opOk = false;
    let sysOk = false;

    for (const app of approvals) {
      if (app.boundEnvelopeDigest.toLowerCase() !== expectedDigest.toLowerCase()) {
        continue;
      }
      const key = this.keys.get(app.keyId);
      if (!key || key.revoked) continue;
      if (key.role === KeyRole.RECOVERY_AUTHORITY && env.operation !== 'GOVERNED_EPOCH_RECOVERY') continue;
      if (key.signerId !== app.signerId || key.allowedNetworkId !== env.runtimeNetworkId) continue;
      if (env.keyEpoch < key.validFromEpoch || (key.validUntilEpoch && env.keyEpoch > key.validUntilEpoch)) continue;
      if (key.allowedOperations && key.allowedOperations.length > 0 && !key.allowedOperations.includes(env.operation)) {
        continue;
      }
      if (key.algorithm !== app.algorithm) continue;

      if (key.algorithm === SignatureAlgorithm.ML_DSA_65 || key.algorithm === SignatureAlgorithm.UNSUPPORTED_PQ) {
        return reject(`UNSUPPORTED_CAPABILITY: ${key.algorithm} unsupported in TypeScript verifier`, false, distinctSigners.size);
      }

      let verified = false;
      try {
        const sigBuf = Buffer.from(app.signatureHex.replace(/^0x/i, ''), 'hex');
        if (key.algorithm === SignatureAlgorithm.ED25519) {
          verified = crypto.verify(null, msg, key.publicKeyPem, sigBuf);
        } else if (key.algorithm === SignatureAlgorithm.SECP256K1_ECDSA_SHA256) {
          verified = crypto.verify('sha256', msg, key.publicKeyPem, sigBuf);
        }
      } catch {
        verified = false;
      }
      if (!verified) continue;

      distinctSigners.add(key.signerId);
      if (key.role === KeyRole.OPERATOR) opOk = true;
      if (key.role === KeyRole.SYSTEM) sysOk = true;
    }

    const quorumPassed = distinctSigners.size >= this.constitution.minQuorumThreshold;
    const signaturesValid =
      (!this.constitution.requireOperatorSignature || opOk) &&
      (!this.constitution.requireSystemSignature || sysOk);
    const posturePassed =
      evaluated.finite &&
      evaluated.riskScore >= 0 &&
      evaluated.riskScore <= this.constitution.maxAllowablePostureScore;
    const coherencePassed =
      evaluated.finite &&
      evaluated.temporalCoherenceIndex >= this.constitution.minTemporalCoherence &&
      evaluated.temporalCoherenceIndex <= 1.0;

    const approved = quorumPassed && signaturesValid && posturePassed && coherencePassed;
    if (!approved) {
      return {
        approved: false,
        advisoryOnly: false,
        qualifiedAuthorization: false,
        capabilitySupported: true,
        callerProofAssertionIgnored: true,
        proofVerified: false,
        quorumPassed,
        signaturesValid,
        zkValid: false,
        posturePassed,
        coherencePassed,
        distinctVerifiedSigners: distinctSigners.size,
        envelopeDigest: expectedDigest,
        computedPostureScore: evaluated.riskScore,
        computedTemporalCoherence: evaluated.temporalCoherenceIndex,
        rejectionReason: !quorumPassed
          ? 'Insufficient distinct verified signers'
          : !signaturesValid
          ? 'Missing required operator or system signature'
          : !posturePassed
          ? 'Posture score exceeds threshold'
          : 'Temporal coherence below threshold',
        evaluatedFactors: [],
      };
    }

    this.seenNonces.add(nonceKey);
    return {
      approved: true,
      advisoryOnly: false,
      qualifiedAuthorization: true,
      capabilitySupported: true,
      callerProofAssertionIgnored: true,
      proofVerified: false,
      quorumPassed,
      signaturesValid,
      zkValid: false,
      posturePassed,
      coherencePassed,
      distinctVerifiedSigners: distinctSigners.size,
      envelopeDigest: expectedDigest,
      computedPostureScore: evaluated.riskScore,
      computedTemporalCoherence: evaluated.temporalCoherenceIndex,
      evaluatedFactors: [],
    };
  }
}
