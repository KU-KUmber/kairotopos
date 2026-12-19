const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

const REVERSE_LOOKUP: Record<string, number | undefined> = {};
for (let i = 0; i < ALPHABET.length; i += 1) {
  REVERSE_LOOKUP[ALPHABET[i]] = i;
}

/** Encode bytes to RFC 4648 base32 (uppercase, unpadded). */
export function base32Encode(bytes: Uint8Array): string {
  let output = '';
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += ALPHABET[(buffer >> bits) & 0x1f];
    }
  }
  if (bits > 0) {
    output += ALPHABET[(buffer << (5 - bits)) & 0x1f];
  }
  return output;
}

/** Decode RFC 4648 base32 (padding and whitespace are tolerated). */
export function base32Decode(input: string): Uint8Array<ArrayBuffer> {
  const normalized = input.toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  const result: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < normalized.length; i += 1) {
    const value = REVERSE_LOOKUP[normalized[i]];
    if (value === undefined) {
      throw new Error(`Invalid base32 character at index ${i}: ${normalized[i]}`);
    }
    buffer = (buffer << 5) | value;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      result.push((buffer >> bits) & 0xff);
    }
  }
  return new Uint8Array(result);
}
