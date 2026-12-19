import type { PresenceChallenge, PresenceEvidence, PresencePayload, ProviderId } from './types';
import type { PresenceProvider } from './provider';
import { ProviderRegistry } from './provider';
import { PolicyEngine } from './policy';
import type { Policy, Rule } from './policy';
import { validateChallenge } from './challenge';

export interface VerifyOptions {
  /** Reference time for validation (defaults to `Date.now`). */
  now?: number;
  /** Attestation lifetime in ms (default 30 000). */
  attestationTtlMs?: number;
  /** Attempt `requestPermissions` for unavailable providers that require it. */
  autoRequestPermissions?: boolean;
}

const DEFAULT_ATTESTATION_TTL_MS = 30_000;

/**
 * High-level orchestrator.
 *
 * Runs every provider referenced by a policy, degrades gracefully to fallback
 * providers when a sensor is unavailable or blocked by the OS, aggregates the
 * collected evidence through the `PolicyEngine`, and returns a signable
 * `PresencePayload`.
 */
export class PresenceVerifier {
  constructor(
    private readonly registry: ProviderRegistry,
    private readonly engine: PolicyEngine = new PolicyEngine(),
  ) {}

  async verify(
    policy: Policy,
    challenge: PresenceChallenge,
    options: VerifyOptions = {},
  ): Promise<PresencePayload> {
    const now = options.now ?? Date.now();
    const challengeState = validateChallenge(challenge, now);
    if (!challengeState.valid) {
      throw new Error(`Invalid challenge: ${challengeState.reason}`);
    }

    const referenced = collectProviderIds(policy.rule);
    const evidence = new Map<ProviderId, PresenceEvidence>();
    const substitutions = new Map<ProviderId, ProviderId>();
    const used = new Set<ProviderId>();
    let degraded = false;

    for (const providerId of referenced) {
      const chosen = await this.selectProvider(providerId, policy, used, options);
      if (chosen === null) continue;
      if (chosen !== providerId) {
        substitutions.set(providerId, chosen);
        degraded = true;
      }
      used.add(chosen);
      const collected = await this.runProvider(chosen, challenge);
      if (collected) evidence.set(chosen, collected);
    }

    const effectivePolicy: Policy = degraded
      ? { ...policy, rule: substituteRule(policy.rule, substitutions) }
      : policy;

    const result = this.engine.evaluate(effectivePolicy, evidence, { now, degraded });

    const ttlMs = options.attestationTtlMs ?? DEFAULT_ATTESTATION_TTL_MS;
    return {
      schema: 'omni-presence.attestation/v1',
      challenge,
      result,
      issuedAt: now,
      expiresAt: Math.min(challenge.expiresAt, now + ttlMs),
    };
  }

  private async selectProvider(
    providerId: ProviderId,
    policy: Policy,
    used: ReadonlySet<ProviderId>,
    options: VerifyOptions,
  ): Promise<ProviderId | null> {
    const primary = this.registry.get(providerId);
    if (primary && (await this.isUsable(primary, options))) {
      return providerId;
    }
    for (const fallbackId of policy.fallbacks ?? []) {
      if (used.has(fallbackId)) continue;
      const fallback = this.registry.get(fallbackId);
      if (fallback && (await this.isUsable(fallback, options))) {
        return fallbackId;
      }
    }
    return null;
  }

  private async isUsable(provider: PresenceProvider, options: VerifyOptions): Promise<boolean> {
    const availability = await provider.checkAvailability();
    if (availability.available) return true;
    if (options.autoRequestPermissions && availability.requiresPermissions) {
      const permissions = await provider.requestPermissions();
      return permissions.granted;
    }
    return false;
  }

  private async runProvider(
    providerId: ProviderId,
    challenge: PresenceChallenge,
  ): Promise<PresenceEvidence | null> {
    const provider = this.registry.get(providerId);
    if (!provider) return null;
    try {
      return await provider.verify(challenge);
    } catch {
      // A provider that throws is treated as unavailable for this verification;
      // the policy engine records it as a skipped contribution.
      return null;
    }
  }
}

function collectProviderIds(rule: Rule): Set<ProviderId> {
  const ids = new Set<ProviderId>();
  walk(rule, (node) => {
    if (node.type === 'provider') ids.add(node.providerId);
  });
  return ids;
}

function walk(rule: Rule, visitor: (rule: Rule) => void): void {
  visitor(rule);
  switch (rule.type) {
    case 'all':
    case 'any':
      for (const child of rule.rules) walk(child, visitor);
      break;
    case 'weighted':
      for (const entry of rule.entries) walk(entry.rule, visitor);
      break;
    case 'threshold':
      walk(rule.rule, visitor);
      break;
    case 'provider':
      break;
  }
}

function substituteRule(rule: Rule, substitutions: ReadonlyMap<ProviderId, ProviderId>): Rule {
  switch (rule.type) {
    case 'provider': {
      const replacement = substitutions.get(rule.providerId);
      return replacement ? { ...rule, providerId: replacement } : rule;
    }
    case 'all':
      return { ...rule, rules: rule.rules.map((child) => substituteRule(child, substitutions)) };
    case 'any':
      return { ...rule, rules: rule.rules.map((child) => substituteRule(child, substitutions)) };
    case 'weighted':
      return {
        ...rule,
        entries: rule.entries.map((entry) => ({
          ...entry,
          rule: substituteRule(entry.rule, substitutions),
        })),
      };
    case 'threshold':
      return { ...rule, rule: substituteRule(rule.rule, substitutions) };
  }
}
