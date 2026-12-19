import { verifyTotp } from '@omni-presence/totp';
import type { VerifyOptions } from '@omni-presence/totp';

export interface ServerTotpVerifierOptions extends VerifyOptions {
  /** Clock injection for deterministic tests (Unix ms). */
  now?: () => number;
}

export interface ServerTotpVerification {
  valid: boolean;
  delta?: number;
}

/** Server-side TOTP token validator with clock injection support. */
export class ServerTotpVerifier {
  private readonly secret: Uint8Array | string;
  private readonly options: ServerTotpVerifierOptions;

  constructor(secret: Uint8Array | string, options: ServerTotpVerifierOptions = {}) {
    this.secret = secret;
    this.options = options;
  }

  async verify(token: string): Promise<ServerTotpVerification> {
    const time = Math.floor((this.options.now ?? Date.now)() / 1000);
    return verifyTotp(token, this.secret, {
      digits: this.options.digits,
      stepSeconds: this.options.stepSeconds,
      window: this.options.window,
      time,
    });
  }
}
