import type {
  Contribution,
  EvaluationResult,
  PresenceDecision,
  PresenceEvidence,
  ProviderId,
} from './types';

/** A leaf rule referencing a single provider. */
export interface ProviderRule {
  type: 'provider';
  providerId: ProviderId;
  /** Relative weight used inside a `weighted` node (default 1). */
  weight?: number;
}

/** AND node: every child must contribute. Confidence = minimum of children. */
export interface AllRule {
  type: 'all';
  rules: Rule[];
}

/** OR node: any child may contribute. Confidence = maximum of children. */
export interface AnyRule {
  type: 'any';
  rules: Rule[];
}

/** Weighted-average node. Confidence = weighted mean of children. */
export interface WeightedRule {
  type: 'weighted';
  entries: WeightedEntry[];
}

/** Hard gate: child confidence is kept only when it reaches `threshold`. */
export interface ThresholdRule {
  type: 'threshold';
  threshold: number;
  rule: Rule;
}

/** Recursive rule tree that composes providers with logic operators. */
export type Rule = ProviderRule | AllRule | AnyRule | WeightedRule | ThresholdRule;

export interface WeightedEntry {
  rule: Rule;
  weight?: number;
}

/** Ordered list of backup provider ids used by the verifier on degradation. */
export type FallbackChain = ProviderId[];

/** A named policy combining a rule tree with an accept threshold and fallbacks. */
export interface Policy {
  id: string;
  rule: Rule;
  /** Accept threshold in `[0, 1]` (default 0.5). */
  threshold?: number;
  /** Ordered backup providers substituted for any unavailable primary. */
  fallbacks?: FallbackChain;
  /** Minimum number of positively-contributing providers (optional). */
  minContributors?: number;
}

export interface EvaluateOptions {
  /** Reference time for validation (defaults to `Date.now`). */
  now?: number;
  /** Whether a fallback substitution happened upstream. */
  degraded?: boolean;
}

const DEFAULT_THRESHOLD = 0.5;

function clamp01(value: number): number {
  if (Number.isNaN(value)) return 0;
  return Math.min(1, Math.max(0, value));
}

/**
 * Pure policy evaluator.
 *
 * Combines per-provider evidence into a single confidence score using a
 * recursive rule tree (`all`, `any`, `weighted`, `threshold`, `provider`).
 * The engine has no I/O and no knowledge of hardware: it only sees the evidence
 * map produced upstream, which keeps it fully unit-testable.
 */
export class PolicyEngine {
  evaluate(
    policy: Policy,
    evidence: ReadonlyMap<ProviderId, PresenceEvidence>,
    options: EvaluateOptions = {},
  ): EvaluationResult {
    const contributions: Contribution[] = [];
    const confidence = clamp01(this.evaluateRule(policy.rule, evidence, 1, contributions));
    const threshold = policy.threshold ?? DEFAULT_THRESHOLD;
    const active = contributions.filter((c) => c.evidence && c.confidence > 0).length;
    const meetsMinimum = policy.minContributors == null || active >= policy.minContributors;

    let decision: PresenceDecision;
    if (!meetsMinimum) {
      decision = 'INSUFFICIENT';
    } else if (confidence >= threshold) {
      decision = 'ACCEPTED';
    } else {
      decision = 'REJECTED';
    }

    return {
      policyId: policy.id,
      decision,
      confidence,
      threshold,
      contributions,
      degraded: options.degraded ?? false,
      reason: describeDecision(decision, confidence, threshold, active, policy.minContributors),
    };
  }

  private evaluateRule(
    rule: Rule,
    evidence: ReadonlyMap<ProviderId, PresenceEvidence>,
    weight: number,
    contributions: Contribution[],
  ): number {
    switch (rule.type) {
      case 'provider': {
        const ev = evidence.get(rule.providerId);
        const localWeight = rule.weight ?? 1;
        if (ev) {
          const confidence = clamp01(ev.confidence);
          contributions.push({
            providerId: rule.providerId,
            weight: localWeight * weight,
            confidence,
            evidence: ev,
          });
          return confidence;
        }
        contributions.push({
          providerId: rule.providerId,
          weight: localWeight * weight,
          confidence: 0,
          skippedReason: 'no evidence available',
        });
        return 0;
      }
      case 'all': {
        const scores = rule.rules.map((child) =>
          this.evaluateRule(child, evidence, weight, contributions),
        );
        return scores.length === 0 ? 0 : Math.min(...scores);
      }
      case 'any': {
        const scores = rule.rules.map((child) =>
          this.evaluateRule(child, evidence, weight, contributions),
        );
        return scores.length === 0 ? 0 : Math.max(...scores);
      }
      case 'weighted': {
        const total = rule.entries.reduce((sum, entry) => sum + (entry.weight ?? 1), 0);
        if (total <= 0) return 0;
        let weighted = 0;
        for (const entry of rule.entries) {
          const entryWeight = entry.weight ?? 1;
          const score = this.evaluateRule(
            entry.rule,
            evidence,
            (entryWeight / total) * weight,
            contributions,
          );
          weighted += entryWeight * score;
        }
        return weighted / total;
      }
      case 'threshold': {
        const score = this.evaluateRule(rule.rule, evidence, weight, contributions);
        return score >= rule.threshold ? score : 0;
      }
    }
  }
}

function describeDecision(
  decision: PresenceDecision,
  confidence: number,
  threshold: number,
  active: number,
  minContributors: number | undefined,
): string {
  switch (decision) {
    case 'ACCEPTED':
      return `accepted with confidence ${confidence.toFixed(3)} >= ${threshold} using ${active} provider(s)`;
    case 'REJECTED':
      return `rejected: confidence ${confidence.toFixed(3)} < ${threshold}`;
    case 'INSUFFICIENT':
      return `insufficient: only ${active} provider(s) contributed (minimum ${minContributors ?? 0})`;
  }
}
