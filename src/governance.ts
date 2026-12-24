/**
 * AILEE Trust Layer v39.0.0 - TypeScript Governance Mirror & Context-Bound Verifier
 */

import * as crypto from 'node:crypto';

export interface ConstitutionRules {
  minQuorumThreshold: number;
  maxAllowablePostureScore: number;
  minPostureScore: number; // Backward compatibility alias
  minTemporalCoherence: number;
  requireOperatorSignature: boolean;
  requireSystemSignature: boolean;
  constitutionId: string;
  policyVersion?: string;
  runtimeNetworkId?: string;
  requirePostQuantumApproval?: boolean;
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
  authoritativePostureScore: number;
  authoritativeTemporalCoherence: number;
  zkRecursionRoot: string;
  zkStateConsistent: boolean;
  requirePostQuantum?: boolean;
}

export interface ContextBoundDecision extends GateDecision {
  capabilitySupported: boolean;
  distinctVerifiedSigners: number;
  envelopeDigest: string;
}

export function computePolicyDigest(rules: ConstitutionRules): string {
  const version = rules.policyVersion ?? 'v39.0.0';
  const network = rules.runtimeNetworkId ?? 'ailee-v39-sim';
  const pq = rules.requirePostQuantumApproval ? 1 : 0;
  const raw =
    `AILEE_POLICY_V1|${rules.constitutionId}|${version}|${network}|` +
    `${rules.minQuorumThreshold}|${rules.maxAllowablePostureScore}|${rules.minTemporalCoherence}|` +
    `${rules.requireOperatorSignature ? 1 : 0}|${rules.requireSystemSignature ? 1 : 0}|${pq}`;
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
  private readonly keys: Map<string, TrustedKeyRecord> = new Map();
  private readonly seenNonces: Set<string> = new Set();

  constructor(rules?: Partial<ConstitutionRules>) {
    const maxScore = rules?.maxAllowablePostureScore ?? rules?.minPostureScore ?? 2.5;
    this.constitution = {
      minQuorumThreshold: rules?.minQuorumThreshold ?? 3,
      maxAllowablePostureScore: maxScore,
      minPostureScore: maxScore,
      minTemporalCoherence: rules?.minTemporalCoherence ?? 0.70,
      requireOperatorSignature: rules?.requireOperatorSignature ?? true,
      requireSystemSignature: rules?.requireSystemSignature ?? true,
      constitutionId: rules?.constitutionId ?? 'v39.0.0-canonical-constitution',
      policyVersion: rules?.policyVersion ?? 'v39.0.0',
      runtimeNetworkId: rules?.runtimeNetworkId ?? 'ailee-v39-sim',
      requirePostQuantumApproval: rules?.requirePostQuantumApproval ?? false,
    };
  }

  public getConstitution(): ConstitutionRules {
    return { ...this.constitution };
  }

  public registerTrustedKey(record: TrustedKeyRecord): void {
    this.keys.set(record.keyId, { ...record });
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
    const expectedDigest = computeEnvelopeDigest(env);
    const policyDigest = computePolicyDigest(this.constitution);
    const reject = (reason: string, capSupported = true, distinctCount = 0): ContextBoundDecision => ({
      approved: false,
      advisoryOnly: false,
      qualifiedAuthorization: false,
      capabilitySupported: capSupported,
      quorumPassed: distinctCount >= this.constitution.minQuorumThreshold,
      signaturesValid: false,
      zkValid: false,
      posturePassed: false,
      coherencePassed: false,
      distinctVerifiedSigners: distinctCount,
      envelopeDigest: expectedDigest,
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
    const root = (ctx.zkRecursionRoot || '').trim();
    const zkValid = ctx.zkStateConsistent && /^0x[0-9a-fA-F]{64}$/.test(root) && root !== '0x' + '0'.repeat(64);
    const posturePassed =
      Number.isFinite(ctx.authoritativePostureScore) &&
      ctx.authoritativePostureScore >= 0 &&
      ctx.authoritativePostureScore <= this.constitution.maxAllowablePostureScore;
    const coherencePassed =
      Number.isFinite(ctx.authoritativeTemporalCoherence) &&
      ctx.authoritativeTemporalCoherence >= this.constitution.minTemporalCoherence &&
      ctx.authoritativeTemporalCoherence <= 1.0;

    const approved = quorumPassed && signaturesValid && zkValid && posturePassed && coherencePassed;
    if (!approved) {
      return {
        approved: false,
        advisoryOnly: false,
        qualifiedAuthorization: false,
        capabilitySupported: true,
        quorumPassed,
        signaturesValid,
        zkValid,
        posturePassed,
        coherencePassed,
        distinctVerifiedSigners: distinctSigners.size,
        envelopeDigest: expectedDigest,
        rejectionReason: !quorumPassed
          ? 'Insufficient distinct verified signers'
          : !signaturesValid
          ? 'Missing required operator or system signature'
          : !zkValid
          ? 'Invalid ZK state'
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
      quorumPassed,
      signaturesValid,
      zkValid,
      posturePassed,
      coherencePassed,
      distinctVerifiedSigners: distinctSigners.size,
      envelopeDigest: expectedDigest,
      evaluatedFactors: [],
    };
  }
}
