/**
 * Core domain types for the Omni Presence SDK.
 *
 * These types are deliberately platform-agnostic: they describe the *semantics*
 * of a presence verification (challenges, evidence, decisions, payloads) without
 * referencing any hardware, OS, or runtime-specific API. Provider plugins map
 * their concrete sensor readings onto these structures.
 */

/** A single-use, unpredictable value that binds a challenge to one verification. */
export type Nonce = string;

/** Stable identifier of a concrete challenge instance. */
export type ChallengeId = string;

/** Stable identifier of a presence provider plugin (e.g. `"gnss"`, `"qr"`). */
export type ProviderId = string;

/** Monotonic Unix timestamp in milliseconds. */
export type TimestampMs = number;

/** Semantic category of the evidence a provider produces. */
export type EvidenceKind = 'gnss' | 'ble' | 'wifi' | 'qr' | 'nfc' | 'cv' | 'custom';

/** Final decision produced by the policy engine. */
export type PresenceDecision = 'ACCEPTED' | 'REJECTED' | 'INSUFFICIENT';

/** A geographic point using WGS84 coordinates. */
export interface GeoPoint {
  /** Latitude in decimal degrees (WGS84). */
  latitude: number;
  /** Longitude in decimal degrees (WGS84). */
  longitude: number;
}

/** Optional spatial hint attached to a challenge (e.g. a geofence). */
export interface GeoHint {
  /** Center point of the expected presence area. */
  center?: GeoPoint;
  /** Radius in meters around `center`. */
  radiusMeters?: number;
  /** Optional polygon defining an irregular geofence (vertices in order). */
  polygon?: GeoPoint[];
}

/**
 * A challenge issued by the verifier (backend) to the prover (client device).
 *
 * The challenge is the anti-spoofing backbone of the SDK: the `nonce` and the
 * short time-to-live bind every verification to a specific, fresh request and
 * prevent replay of previously observed evidence.
 */
export interface PresenceChallenge {
  /** Unique identifier of the challenge (e.g. a UUIDv4). */
  id: ChallengeId;
  /** Cryptographically random, single-use nonce. */
  nonce: Nonce;
  /** Issuance time (Unix ms). */
  issuedAt: TimestampMs;
  /** Absolute expiry time (Unix ms) after which the challenge MUST be rejected. */
  expiresAt: TimestampMs;
  /** Intended verifier/audience (e.g. a backend URL or tenant id). */
  audience?: string;
  /** Optional spatial hint the providers may use to narrow their checks. */
  geo?: GeoHint;
  /** Free-form, provider-specific extension data. */
  metadata?: Record<string, unknown>;
}

/** Anti-spoofing signals a provider MAY attach to its evidence. */
export interface AntiSpoofSignals {
  /** Whether the OS reported a mocked/spoofed location source. */
  mockLocationDetected?: boolean;
  /** Whether an implausible movement/speed anomaly was detected. */
  velocityAnomaly?: boolean;
  /** Whether a replay of a previous challenge/response was detected. */
  replayDetected?: boolean;
  /** Absolute delta between observed and expected time, in milliseconds. */
  timestampDeltaMs?: number;
  /** Provider-specific signals. */
  [key: string]: unknown;
}

/**
 * A single provider's contribution to a verification.
 *
 * Providers return this from `PresenceProvider.verify`; the policy engine
 * aggregates several of them into a decision.
 */
export interface PresenceEvidence {
  /** Which provider produced this evidence. */
  providerId: ProviderId;
  /** Semantic category of the evidence. */
  kind: EvidenceKind;
  /** The challenge this evidence answers. */
  challengeId: ChallengeId;
  /** The challenge nonce echoed back by the provider. */
  nonce: Nonce;
  /** Collection time (Unix ms). */
  collectedAt: TimestampMs;
  /** Provider-local confidence in `[0, 1]`. */
  confidence: number;
  /** Provider-specific raw payload (sensor readings, flags, …). */
  raw?: Record<string, unknown>;
  /** Optional anti-spoofing signals. */
  antiSpoof?: AntiSpoofSignals;
}

/** A single weighted provider contribution inside an evaluation. */
export interface Contribution {
  providerId: ProviderId;
  /** Effective weight (already normalized by enclosing `weighted` nodes). */
  weight: number;
  /** Contributor confidence in `[0, 1]`. */
  confidence: number;
  /** Evidence that produced this contribution, if the provider ran. */
  evidence?: PresenceEvidence;
  /** Why the provider was skipped/ignored, if it was. */
  skippedReason?: string;
}

/** Aggregated outcome of a policy evaluation. */
export interface EvaluationResult {
  /** Policy that produced this result. */
  policyId: string;
  /** Final decision. */
  decision: PresenceDecision;
  /** Aggregated confidence in `[0, 1]`. */
  confidence: number;
  /** Accept threshold that was applied. */
  threshold: number;
  /** Per-provider contributions that fed into the result. */
  contributions: Contribution[];
  /** Whether a fallback provider was used (graceful degradation). */
  degraded: boolean;
  /** Human-readable reason, useful for auditing and debugging. */
  reason: string;
}

/**
 * The cryptographically-signable attestation produced by a verification.
 * The signature covers a canonical serialization of this object
 * (see `canonicalizePayload`).
 */
export interface PresencePayload {
  /** Schema identifier for forward-compatibility. */
  schema: 'omni-presence.attestation/v1';
  /** The challenge this payload answers. */
  challenge: PresenceChallenge;
  /** Aggregated outcome. */
  result: EvaluationResult;
  /** Attestation issuance time (Unix ms). */
  issuedAt: TimestampMs;
  /** Attestation expiry time (Unix ms). */
  expiresAt: TimestampMs;
}

/** A signed attestation, ready to transmit to a server verifier. */
export interface SignedPresencePayload {
  /** The unsigned payload. */
  payload: PresencePayload;
  /** Signature algorithm identifier (e.g. `"HMAC-SHA256"`). */
  algorithm: string;
  /** Optional key id / kid for key rotation. */
  keyId?: string;
  /** Signature over the canonical payload, base64url-encoded. */
  signature: string;
}
