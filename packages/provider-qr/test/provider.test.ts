import { describe, expect, it } from 'vitest';
import { createChallenge } from '@omni-presence/core';
import type { PresenceChallenge } from '@omni-presence/core';
import { QrPresenceProvider } from '../src/provider';

// "Hello!" in base32.
const SECRET = 'JBSWY3DPEHPK3PXP';

function withScannedPayload(challenge: PresenceChallenge, qrPayload: string): PresenceChallenge {
  return { ...challenge, metadata: { ...challenge.metadata, qrPayload } };
}

describe('QrPresenceProvider', () => {
  it('accepts a fresh, correctly-scanned challenge payload', async () => {
    const now = () => 1_000_000;
    const provider = new QrPresenceProvider({ secret: SECRET, now });
    const challenge = createChallenge({ now });
    const qrPayload = await provider.createChallengePayload(challenge);

    const evidence = await provider.verify(withScannedPayload(challenge, qrPayload));

    expect(evidence.confidence).toBe(1);
    expect(evidence.antiSpoof?.replayDetected).toBe(false);
  });

  it('rejects a replayed payload bound to a different challenge', async () => {
    const now = () => 1_000_000;
    const provider = new QrPresenceProvider({ secret: SECRET, now });
    const first = createChallenge({ now });
    const second = createChallenge({ now });
    const qrPayload = await provider.createChallengePayload(first);

    const evidence = await provider.verify(withScannedPayload(second, qrPayload));

    expect(evidence.confidence).toBe(0);
    expect(evidence.antiSpoof?.replayDetected).toBe(true);
  });

  it('rejects a tampered TOTP token', async () => {
    const now = () => 1_000_000;
    const provider = new QrPresenceProvider({ secret: SECRET, now });
    const challenge = createChallenge({ now });
    const qrPayload = await provider.createChallengePayload(challenge);

    const tampered = JSON.parse(qrPayload) as { totp: string };
    tampered.totp = '';
    const evidence = await provider.verify(withScannedPayload(challenge, JSON.stringify(tampered)));

    expect(evidence.confidence).toBe(0);
  });

  it('returns zero confidence when nothing was scanned', async () => {
    const provider = new QrPresenceProvider({ secret: SECRET });
    const challenge = createChallenge({});
    const evidence = await provider.verify(challenge);
    expect(evidence.confidence).toBe(0);
  });
});
