import type { GeoHint, PresenceChallenge, TimestampMs } from './types';
import { randomNonce } from './util/random';

/** Allowed clock-skew tolerance for challenge validation. */
export const ALLOWED_CLOCK_SKEW_MS = 5_000;

/** Default challenge lifetime. */
export const DEFAULT_CHALLENGE_TTL_MS = 60_000;

export interface CreateChallengeOptions {
  /** Intended verifier/audience. */
  audience?: string;
  /** Optional spatial hint. */
  geo?: GeoHint;
  /** Challenge lifetime in milliseconds (default 60 000). */
  ttlMs?: number;
  /** Clock injection for deterministic tests. */
  now?: () => TimestampMs;
  /** Provider-specific extension data. */
  metadata?: Record<string, unknown>;
}

/** Build a fresh, single-use presence challenge. */
export function createChallenge(options: CreateChallengeOptions = {}): PresenceChallenge {
  const now = options.now ?? Date.now;
  const ttlMs = options.ttlMs ?? DEFAULT_CHALLENGE_TTL_MS;
  const issuedAt = now();
  return {
    id: createChallengeId(),
    nonce: randomNonce(16),
    issuedAt,
    expiresAt: issuedAt + ttlMs,
    audience: options.audience,
    geo: options.geo,
    metadata: options.metadata,
  };
}

/** Generate a unique challenge id. */
export function createChallengeId(): string {
  if (typeof globalThis.crypto.randomUUID === 'function') {
    return globalThis.crypto.randomUUID();
  }
  return `ch_${randomNonce(12)}`;
}

export interface ChallengeValidation {
  valid: boolean;
  reason?: string;
}

/** Validate the structural integrity and freshness of a challenge. */
export function validateChallenge(
  challenge: PresenceChallenge,
  now: TimestampMs = Date.now(),
): ChallengeValidation {
  if (!challenge) {
    return { valid: false, reason: 'challenge is missing' };
  }
  if (!challenge.nonce || challenge.nonce.length < 12) {
    return { valid: false, reason: 'challenge nonce is missing or too short' };
  }
  if (typeof challenge.issuedAt !== 'number' || typeof challenge.expiresAt !== 'number') {
    return { valid: false, reason: 'challenge timestamps are invalid' };
  }
  if (challenge.expiresAt <= challenge.issuedAt) {
    return { valid: false, reason: 'challenge expires before it is issued' };
  }
  if (now < challenge.issuedAt - ALLOWED_CLOCK_SKEW_MS) {
    return { valid: false, reason: 'challenge was issued in the future' };
  }
  if (now > challenge.expiresAt) {
    return { valid: false, reason: 'challenge has expired' };
  }
  return { valid: true };
}
