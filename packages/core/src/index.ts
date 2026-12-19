export type {
  AntiSpoofSignals,
  ChallengeId,
  Contribution,
  EvaluationResult,
  EvidenceKind,
  GeoHint,
  GeoPoint,
  Nonce,
  PresenceChallenge,
  PresenceDecision,
  PresenceEvidence,
  PresencePayload,
  ProviderId,
  SignedPresencePayload,
  TimestampMs,
} from './types';

export type { AvailabilityReport, PermissionReport, PresenceProvider } from './provider';
export { ProviderRegistry } from './provider';

export { PolicyEngine } from './policy';
export type {
  AllRule,
  AnyRule,
  EvaluateOptions,
  FallbackChain,
  Policy,
  ProviderRule,
  Rule,
  ThresholdRule,
  WeightedEntry,
  WeightedRule,
} from './policy';

export { PresenceVerifier } from './verifier';
export type { VerifyOptions } from './verifier';

export { createChallenge, createChallengeId, validateChallenge } from './challenge';
export type { ChallengeValidation, CreateChallengeOptions } from './challenge';

export { canonicalizePayload } from './payload';

export { HmacSha256Signer, signPayload } from './signer';
export type { PayloadSigner } from './signer';

export { base64UrlToBytes, bytesToBase64Url } from './util/base64url';
export { stableStringify } from './util/stable-json';
export { randomBytes, randomNonce } from './util/random';
