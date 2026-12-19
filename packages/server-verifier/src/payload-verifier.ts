import { HmacSha256Signer } from '@omni-presence/core';
import type { SignedPresencePayload } from '@omni-presence/core';

export interface PayloadVerifierOptions {
  /** Clock injection for deterministic tests (Unix ms). */
  now?: () => number;
  /** Extra tolerance added to every expiry check, in milliseconds. */
  maxClockSkewMs?: number;
}

export interface PayloadVerificationResult {
  valid: boolean;
  reason?: string;
}

const SCHEMA = 'omni-presence.attestation/v1';

/**
 * Verifies a `SignedPresencePayload` produced by the client SDK.
 *
 * Checks, in order: the HMAC signature, the schema, the payload and challenge
 * freshness, and finally that the recorded decision is `ACCEPTED`.
 */
export class PresencePayloadVerifier {
  private readonly signer: HmacSha256Signer;
  private readonly options: PayloadVerifierOptions;

  constructor(secret: Uint8Array | string, options: PayloadVerifierOptions = {}) {
    this.signer = new HmacSha256Signer(secret);
    this.options = options;
  }

  async verify(envelope: SignedPresencePayload): Promise<PayloadVerificationResult> {
    const now = (this.options.now ?? Date.now)();
    const skew = this.options.maxClockSkewMs ?? 0;

    const signatureValid = await this.signer.verify(envelope.payload, envelope.signature);
    if (!signatureValid) {
      return { valid: false, reason: 'signature verification failed' };
    }

    const payload = envelope.payload;
    if (payload.schema !== SCHEMA) {
      return { valid: false, reason: `unsupported schema: ${payload.schema}` };
    }
    if (now > payload.expiresAt + skew) {
      return { valid: false, reason: 'payload expired' };
    }
    if (now > payload.challenge.expiresAt + skew) {
      return { valid: false, reason: 'challenge expired' };
    }
    if (payload.result.decision !== 'ACCEPTED') {
      return { valid: false, reason: `decision is ${payload.result.decision}` };
    }

    return { valid: true };
  }
}
