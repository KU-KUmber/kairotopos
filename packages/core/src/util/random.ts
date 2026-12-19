import { bytesToBase64Url } from './base64url';

/** Fill `length` bytes with cryptographically secure randomness. */
export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  if (!Number.isInteger(length) || length <= 0) {
    throw new Error(`randomBytes length must be a positive integer, got ${length}`);
  }
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

/** Generate a URL-safe, cryptographically random nonce. */
export function randomNonce(byteLength = 16): string {
  return bytesToBase64Url(randomBytes(byteLength));
}
