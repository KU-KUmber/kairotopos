import type { PresencePayload, SignedPresencePayload } from './types';
import { base64UrlToBytes, bytesToBase64Url } from './util/base64url';
import { canonicalizePayload } from './payload';

/** A strategy for signing and verifying `PresencePayload` attestations. */
export interface PayloadSigner {
  /** Signature algorithm identifier (e.g. `"HMAC-SHA256"`). */
  readonly algorithm: string;
  /** Optional key id / kid for key rotation. */
  readonly keyId?: string;
  /** Produce a signature over the canonical payload. */
  sign(payload: PresencePayload): Promise<string>;
  /** Verify a signature over the canonical payload. */
  verify(payload: PresencePayload, signature: string): Promise<boolean>;
}

function toKeyBytes(secret: Uint8Array | string): Uint8Array<ArrayBuffer> {
  if (typeof secret === 'string') return new TextEncoder().encode(secret);
  return new Uint8Array(secret);
}

/**
 * Default symmetric signer using HMAC-SHA256 over the canonical payload.
 *
 * The same shared secret must be configured on the client and on the
 * `@omni-presence/server-verifier` side. For asymmetric deployments, plug in a
 * custom `PayloadSigner` (e.g. Ed25519) — the core is signer-agnostic.
 */
export class HmacSha256Signer implements PayloadSigner {
  readonly algorithm = 'HMAC-SHA256';
  private readonly keyPromise: Promise<CryptoKey>;

  constructor(
    secret: Uint8Array | string,
    readonly keyId?: string,
  ) {
    this.keyPromise = globalThis.crypto.subtle.importKey(
      'raw',
      toKeyBytes(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign', 'verify'],
    );
  }

  async sign(payload: PresencePayload): Promise<string> {
    const key = await this.keyPromise;
    const data = new TextEncoder().encode(canonicalizePayload(payload));
    const signature = await globalThis.crypto.subtle.sign('HMAC', key, data);
    return bytesToBase64Url(new Uint8Array(signature));
  }

  async verify(payload: PresencePayload, signature: string): Promise<boolean> {
    const key = await this.keyPromise;
    const data = new TextEncoder().encode(canonicalizePayload(payload));
    const expected = base64UrlToBytes(signature);
    return globalThis.crypto.subtle.verify('HMAC', key, expected, data);
  }
}

/** Sign a payload and wrap it into a `SignedPresencePayload` envelope. */
export async function signPayload(
  signer: PayloadSigner,
  payload: PresencePayload,
): Promise<SignedPresencePayload> {
  return {
    payload,
    algorithm: signer.algorithm,
    keyId: signer.keyId,
    signature: await signer.sign(payload),
  };
}
