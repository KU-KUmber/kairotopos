/** The JSON document encoded into a dynamic QR code. */
export interface QrChallengePayload {
  /** Payload schema version. */
  v: 1;
  /** Challenge id the QR answers. */
  challengeId: string;
  /** Challenge nonce. */
  nonce: string;
  /** Fresh TOTP token. */
  totp: string;
  /** Issuance time in Unix milliseconds. */
  issuedAt: number;
  /** Optional issuer/label for display. */
  issuer?: string;
}

/** Serialize a QR challenge payload to a compact JSON string. */
export function encodeQrChallengePayload(payload: QrChallengePayload): string {
  return JSON.stringify(payload);
}

/** Parse and validate a scanned QR challenge payload. */
export function parseQrChallengePayload(raw: string): QrChallengePayload {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('QR challenge payload is not valid JSON');
  }
  if (!isQrChallengePayload(parsed)) {
    throw new Error('QR challenge payload is missing required fields');
  }
  return parsed;
}

function isQrChallengePayload(value: unknown): value is QrChallengePayload {
  if (value === null || typeof value !== 'object') return false;
  const candidate = value as Record<string, unknown>;
  return (
    candidate['v'] === 1 &&
    typeof candidate['challengeId'] === 'string' &&
    typeof candidate['nonce'] === 'string' &&
    typeof candidate['totp'] === 'string' &&
    typeof candidate['issuedAt'] === 'number'
  );
}
