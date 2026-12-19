const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

const REVERSE_LOOKUP: Record<string, number | undefined> = {};
for (let i = 0; i < ALPHABET.length; i += 1) {
  REVERSE_LOOKUP[ALPHABET[i]] = i;
}

/** Encode bytes to unpadded base64url (RFC 4648 §5). */
export function bytesToBase64Url(bytes: Uint8Array): string {
  let output = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    output += ALPHABET[b0 >> 2];
    output += ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
    if (i + 1 < bytes.length) output += ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)];
    if (i + 2 < bytes.length) output += ALPHABET[b2 & 0x3f];
  }
  return output;
}

/** Decode unpadded base64url (RFC 4648 §5) into bytes. */
export function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> {
  const normalized = input.replace(/=+$/, '');
  const result: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < normalized.length; i += 1) {
    const value = REVERSE_LOOKUP[normalized[i]];
    if (value === undefined) {
      throw new Error(`Invalid base64url character at index ${i}: ${normalized[i]}`);
    }
    buffer = (buffer << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      result.push((buffer >> bits) & 0xff);
    }
  }
  return new Uint8Array(result);
}
