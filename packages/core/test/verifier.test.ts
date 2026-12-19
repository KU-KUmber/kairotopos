import { describe, expect, it } from 'vitest';
import { PresenceVerifier } from '../src/verifier';
import { ProviderRegistry } from '../src/provider';
import type { PresenceProvider } from '../src/provider';
import { createChallenge } from '../src/challenge';
import type { Policy } from '../src/policy';

function fakeProvider(id: string, available: boolean, confidence = 1): PresenceProvider {
  return {
    id,
    checkAvailability: () => ({ available }),
    requestPermissions: () => ({ granted: true }),
    verify: (challenge) => ({
      providerId: id,
      kind: 'custom',
      challengeId: challenge.id,
      nonce: challenge.nonce,
      collectedAt: Date.now(),
      confidence,
    }),
  };
}

describe('PresenceVerifier', () => {
  it('produces an accepted payload from a satisfied policy', async () => {
    const registry = new ProviderRegistry().register(fakeProvider('qr', true, 1));
    const verifier = new PresenceVerifier(registry);
    const challenge = createChallenge({ now: () => 1000 });
    const payload = await verifier.verify(
      { id: 'p', rule: { type: 'provider', providerId: 'qr' } },
      challenge,
      { now: 2000 },
    );
    expect(payload.schema).toBe('omni-presence.attestation/v1');
    expect(payload.result.decision).toBe('ACCEPTED');
    expect(payload.result.degraded).toBe(false);
  });

  it('degrades to a fallback provider when the primary is unavailable', async () => {
    const registry = new ProviderRegistry()
      .register(fakeProvider('gnss', false))
      .register(fakeProvider('ble', true, 0.8));
    const verifier = new PresenceVerifier(registry);
    const challenge = createChallenge({ now: () => 1000 });
    const policy: Policy = {
      id: 'p',
      rule: { type: 'provider', providerId: 'gnss' },
      fallbacks: ['ble'],
    };
    const payload = await verifier.verify(policy, challenge, { now: 2000 });
    expect(payload.result.decision).toBe('ACCEPTED');
    expect(payload.result.degraded).toBe(true);
    expect(payload.result.contributions.some((c) => c.providerId === 'ble')).toBe(true);
  });

  it('rejects an expired challenge before running providers', async () => {
    const registry = new ProviderRegistry().register(fakeProvider('qr', true, 1));
    const verifier = new PresenceVerifier(registry);
    const challenge = createChallenge({ now: () => 1000, ttlMs: 10_000 });
    await expect(
      verifier.verify({ id: 'p', rule: { type: 'provider', providerId: 'qr' } }, challenge, {
        now: 20_000,
      }),
    ).rejects.toThrow(/expired/);
  });

  it('marks a provider that throws as skipped rather than failing the run', async () => {
    const broken: PresenceProvider = {
      id: 'broken',
      checkAvailability: () => ({ available: true }),
      requestPermissions: () => ({ granted: true }),
      verify: () => {
        throw new Error('sensor exploded');
      },
    };
    const registry = new ProviderRegistry().register(broken);
    const verifier = new PresenceVerifier(registry);
    const challenge = createChallenge({ now: () => 1000 });
    const payload = await verifier.verify(
      { id: 'p', rule: { type: 'provider', providerId: 'broken' } },
      challenge,
      { now: 2000 },
    );
    expect(payload.result.decision).toBe('REJECTED');
    expect(payload.result.contributions[0].skippedReason).toBeDefined();
  });
});
