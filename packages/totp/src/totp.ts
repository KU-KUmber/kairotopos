import { base32Decode } from './base32';

export type TotpAlgorithm = 'SHA-1' | 'SHA-256' | 'SHA-512';

export interface TotpOptions {
  /** Number of OTP digits (default 6). */
  digits?: number;
  /** Time-step length in seconds (default 30). */
  stepSeconds?: number;
  /** Unix epoch offset in seconds (default 0). */
  epochSeconds?: number;
  /** HMAC hash algorithm (default `"SHA-1"`). */
  algorithm?: TotpAlgorithm;
}

export interface GenerateOptions extends TotpOptions {
  /** Unix time in seconds (defaults to `Date.now() / 1000`). */
  time?: number;
}

function normalizeSecret(secret: Uint8Array | string): Uint8Array<ArrayBuffer> {
  if (typeof secret === 'string') return base32Decode(secret);
  return new Uint8Array(secret);
}

async function hmac(
  keyBytes: Uint8Array<ArrayBuffer>,
  data: Uint8Array<ArrayBuffer>,
  algorithm: TotpAlgorithm,
): Promise<Uint8Array> {
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: algorithm },
    false,
    ['sign'],
  );
  const signature = await globalThis.crypto.subtle.sign('HMAC', key, data);
  return new Uint8Array(signature);
}

/** RFC 4226 dynamic truncation of an HMAC digest to `digits` decimal digits. */
function dynamicTruncate(mac: Uint8Array, digits: number): string {
  const offset = mac[mac.length - 1] & 0x0f;
  const binary =
    ((mac[offset] & 0x7f) << 24) |
    (mac[offset + 1] << 16) |
    (mac[offset + 2] << 8) |
    mac[offset + 3];
  const modulo = 10 ** digits;
  return (binary % modulo).toString().padStart(digits, '0');
}

/** Generate a TOTP token (RFC 6238) for the given shared secret. */
export async function generateTotp(
  secret: Uint8Array | string,
  options: GenerateOptions = {},
): Promise<string> {
  const {
    digits = 6,
    stepSeconds = 30,
    epochSeconds = 0,
    algorithm = 'SHA-1',
    time = Math.floor(Date.now() / 1000),
  } = options;

  const counter = Math.floor((time - epochSeconds) / stepSeconds);
  const counterBytes = new Uint8Array(8);
  const view = new DataView(counterBytes.buffer);
  view.setUint32(0, Math.floor(counter / 0x100000000));
  view.setUint32(4, counter >>> 0);

  const mac = await hmac(normalizeSecret(secret), counterBytes, algorithm);
  return dynamicTruncate(mac, digits);
}

export interface VerifyOptions extends TotpOptions {
  /** Unix time in seconds (defaults to `Date.now() / 1000`). */
  time?: number;
  /** Allowed drift window in time-steps (default 1). */
  window?: number;
}

export interface TotpVerification {
  valid: boolean;
  /** Signed step offset of the match, when valid. */
  delta?: number;
}

/** Verify a TOTP token within the configured time-step window. */
export async function verifyTotp(
  token: string,
  secret: Uint8Array | string,
  options: VerifyOptions = {},
): Promise<TotpVerification> {
  const { window = 1, time = Math.floor(Date.now() / 1000), ...totpOptions } = options;
  const step = totpOptions.stepSeconds ?? 30;

  for (let delta = -window; delta <= window; delta += 1) {
    const candidate = await generateTotp(secret, { ...totpOptions, time: time + delta * step });
    if (timingSafeEqual(token, candidate)) {
      return { valid: true, delta };
    }
  }
  return { valid: false };
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i += 1) {
    difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return difference === 0;
}
