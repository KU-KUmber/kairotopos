import { describe, expect, it } from 'vitest';
import { base32Decode, base32Encode, generateTotp, verifyTotp } from '../src/index';

// "12345678901234567890" in base32 (RFC 6238 appendix A).
const RFC_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

describe('TOTP (RFC 6238 vectors)', () => {
  it.each([
    [59, '94287082'],
    [1111111109, '07081804'],
    [1234567890, '89005924'],
    [2000000000, '69279037'],
  ])('matches the SHA-1 vector at T=%i', async (time, expected) => {
    await expect(generateTotp(RFC_SECRET, { digits: 8, stepSeconds: 30, time })).resolves.toBe(
      expected,
    );
  });
});

describe('verifyTotp', () => {
  it('accepts a token within the window', async () => {
    const token = await generateTotp(RFC_SECRET, { time: 1_000_000 });
    const result = await verifyTotp(token, RFC_SECRET, { time: 1_000_000 });
    expect(result.valid).toBe(true);
    expect(result.delta).toBe(0);
  });

  it('accepts a token one step in the past within the default window', async () => {
    const token = await generateTotp(RFC_SECRET, { time: 1_000_000 });
    const result = await verifyTotp(token, RFC_SECRET, { time: 1_000_030, window: 1 });
    expect(result.valid).toBe(true);
    expect(result.delta).toBe(-1);
  });

  it('rejects a token outside the window', async () => {
    const token = await generateTotp(RFC_SECRET, { time: 1_000_000 });
    const result = await verifyTotp(token, RFC_SECRET, { time: 1_000_090 });
    expect(result.valid).toBe(false);
  });
});

describe('base32', () => {
  it('round-trips bytes to the RFC vector encoding', () => {
    const bytes = new TextEncoder().encode('12345678901234567890');
    expect(base32Encode(bytes)).toBe(RFC_SECRET);
    expect(new TextDecoder().decode(base32Decode(RFC_SECRET))).toBe('12345678901234567890');
  });

  it('ignores padding and whitespace when decoding', () => {
    const decoded = new TextDecoder().decode(base32Decode('GEZDGNBV GY3TQOJQGEZDGNBVGY3TQOJQ='));
    expect(decoded).toBe('12345678901234567890');
  });
});
