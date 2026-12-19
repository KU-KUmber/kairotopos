import type { PresenceChallenge, PresenceEvidence, ProviderId } from './types';

/** Result of `PresenceProvider.checkAvailability`. */
export interface AvailabilityReport {
  /** Whether the provider can currently run on this device. */
  available: boolean;
  /** Human-readable explanation when unavailable. */
  reason?: string;
  /** Whether the provider requires OS permissions to run. */
  requiresPermissions?: boolean;
}

/** Result of `PresenceProvider.requestPermissions`. */
export interface PermissionReport {
  /** Whether all required permissions are now granted. */
  granted: boolean;
  /** Permissions that are still missing. */
  missing?: string[];
  /** Whether the user (or OS) permanently denied a required permission. */
  permanentlyDenied?: boolean;
}

/**
 * The single abstraction every presence provider implements.
 *
 * Implementations live in separate packages (e.g. `@omni-presence/provider-qr`)
 * and are registered with a `ProviderRegistry` by their id. The interface is
 * intentionally small and hardware-agnostic so the core can be unit-tested
 * without any real sensors.
 */
export interface PresenceProvider {
  /** Stable, unique identifier (e.g. `"qr"`, `"gnss"`). */
  readonly id: ProviderId;

  /**
   * Report whether the underlying sensor is usable right now.
   * Returning `false` lets the engine degrade gracefully.
   */
  checkAvailability(): AvailabilityReport | Promise<AvailabilityReport>;

  /** Request the OS permissions required by this provider. */
  requestPermissions(): PermissionReport | Promise<PermissionReport>;

  /** Collect and return presence evidence for the given challenge. */
  verify(challenge: PresenceChallenge): PresenceEvidence | Promise<PresenceEvidence>;
}

/** A mutable registry of providers, keyed by provider id. */
export class ProviderRegistry {
  private readonly providers = new Map<ProviderId, PresenceProvider>();

  /** Register a provider and return the registry for fluent chaining. */
  register(provider: PresenceProvider): this {
    if (!provider.id) {
      throw new Error('Provider must declare a non-empty id');
    }
    this.providers.set(provider.id, provider);
    return this;
  }

  /** Look up a provider by id. */
  get(id: ProviderId): PresenceProvider | undefined {
    return this.providers.get(id);
  }

  /** Whether a provider with this id is registered. */
  has(id: ProviderId): boolean {
    return this.providers.has(id);
  }

  /** All registered providers. */
  list(): PresenceProvider[] {
    return [...this.providers.values()];
  }
}
