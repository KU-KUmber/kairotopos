import { describe, expect, it } from 'vitest';
import { createChallenge, validateChallenge } from '../src/challenge';

describe('challenge', () => {
  it('creates a fresh challenge with a nonce and expiry', () => {
    const challenge = createChallenge({ now: () => 5000, ttlMs: 30_000 });
    expect(challenge.nonce.length).toBeGreaterThanOrEqual(16);
    expect(challenge.issuedAt).toBe(5000);
    expect(challenge.expiresAt).toBe(35_000);
    expect(validateChallenge(challenge, 6000).valid).toBe(true);
  });

  it('rejects expired challenges', () => {
    const challenge = createChallenge({ now: () => 0, ttlMs: 1000 });
    expect(validateChallenge(challenge, 2000).valid).toBe(false);
  });

  it('rejects future-issued challenges beyond clock skew', () => {
    const challenge = createChallenge({ now: () => 100_000 });
    expect(validateChallenge(challenge, 0).valid).toBe(false);
  });

  it('rejects challenges with a too-short nonce', () => {
    const challenge = { ...createChallenge({ now: () => 0 }), nonce: 'short' };
    expect(validateChallenge(challenge, 1000).valid).toBe(false);
  });
});
