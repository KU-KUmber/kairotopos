import { describe, expect, it } from 'vitest';
import { HmacSha256Signer, createChallenge, signPayload } from '@omni-presence/core';
import type { PresencePayload } from '@omni-presence/core';
import { PresencePayloadVerifier } from '../src/payload-verifier';

const SECRET = 'test-secret';

function acceptedPayload(): PresencePayload {
  const challenge = createChallenge({ now: () => 0, ttlMs: 60_000 });
  return {
    schema: 'omni-presence.attestation/v1',
    challenge,
    result: {
      policyId: 'p',
      decision: 'ACCEPTED',
      confidence: 1,
      threshold: 0.5,
      contributions: [],
      degraded: false,
      reason: 'accepted',
    },
    issuedAt: 0,
    expiresAt: 30_000,
  };
}

describe('PresencePayloadVerifier', () => {
  it('accepts a valid signed payload', async () => {
    const signer = new HmacSha256Signer(SECRET);
    const envelope = await signPayload(signer, acceptedPayload());
    const verifier = new PresencePayloadVerifier(SECRET, { now: () => 1000 });

    await expect(verifier.verify(envelope)).resolves.toEqual({ valid: true });
  });

  it('rejects a payload signed with a different secret', async () => {
    const signer = new HmacSha256Signer('other-secret');
    const envelope = await signPayload(signer, acceptedPayload());
    const verifier = new PresencePayloadVerifier(SECRET, { now: () => 1000 });

    const result = await verifier.verify(envelope);
    expect(result.valid).toBe(false);
    expect(result.reason).toContain('signature');
  });

  it('rejects an expired payload', async () => {
    const signer = new HmacSha256Signer(SECRET);
    const envelope = await signPayload(signer, acceptedPayload());
    const verifier = new PresencePayloadVerifier(SECRET, { now: () => 40_000 });

    const result = await verifier.verify(envelope);
    expect(result.valid).toBe(false);
    expect(result.reason).toBe('payload expired');
  });

  it('rejects a payload whose decision is REJECTED', async () => {
    const base = acceptedPayload();
    const payload: PresencePayload = {
      ...base,
      result: { ...base.result, decision: 'REJECTED', confidence: 0.1 },
    };
    const signer = new HmacSha256Signer(SECRET);
    const envelope = await signPayload(signer, payload);
    const verifier = new PresencePayloadVerifier(SECRET, { now: () => 1000 });

    const result = await verifier.verify(envelope);
    expect(result.valid).toBe(false);
    expect(result.reason).toBe('decision is REJECTED');
  });
});
