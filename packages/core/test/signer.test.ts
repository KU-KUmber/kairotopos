import { describe, expect, it } from 'vitest';
import { HmacSha256Signer, signPayload } from '../src/signer';
import type { PresencePayload } from '../src/types';

function payload(): PresencePayload {
  return {
    schema: 'omni-presence.attestation/v1',
    challenge: { id: 'c', nonce: 'n', issuedAt: 1, expiresAt: 2 },
    result: {
      policyId: 'p',
      decision: 'ACCEPTED',
      confidence: 1,
      threshold: 0.5,
      contributions: [],
      degraded: false,
      reason: 'ok',
    },
    issuedAt: 1,
    expiresAt: 2,
  };
}

describe('HmacSha256Signer', () => {
  it('signs and verifies a payload', async () => {
    const signer = new HmacSha256Signer('secret');
    const envelope = await signPayload(signer, payload());
    expect(envelope.algorithm).toBe('HMAC-SHA256');
    expect(envelope.signature.length).toBeGreaterThan(0);
    await expect(signer.verify(envelope.payload, envelope.signature)).resolves.toBe(true);
  });

  it('rejects a tampered payload', async () => {
    const signer = new HmacSha256Signer('secret');
    const envelope = await signPayload(signer, payload());
    const tampered: PresencePayload = {
      ...envelope.payload,
      result: { ...envelope.payload.result, confidence: 0 },
    };
    await expect(signer.verify(tampered, envelope.signature)).resolves.toBe(false);
  });

  it('rejects a signature produced with a different key', async () => {
    const a = new HmacSha256Signer('secret-a');
    const b = new HmacSha256Signer('secret-b');
    const envelope = await signPayload(a, payload());
    await expect(b.verify(envelope.payload, envelope.signature)).resolves.toBe(false);
  });
});
