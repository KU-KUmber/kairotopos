import { describe, expect, it } from 'vitest';
import { PolicyEngine } from '../src/policy';
import type { PresenceEvidence, ProviderId } from '../src/types';

function evidence(providerId: ProviderId, confidence: number): PresenceEvidence {
  return {
    providerId,
    kind: 'custom',
    challengeId: 'c1',
    nonce: 'n1',
    collectedAt: 0,
    confidence,
  };
}

const engine = new PolicyEngine();

describe('PolicyEngine', () => {
  it('AND takes the weakest link', () => {
    const result = engine.evaluate(
      {
        id: 'p',
        rule: {
          type: 'all',
          rules: [
            { type: 'provider', providerId: 'a' },
            { type: 'provider', providerId: 'b' },
          ],
        },
      },
      new Map([
        ['a', evidence('a', 1)],
        ['b', evidence('b', 0.4)],
      ]),
    );
    expect(result.confidence).toBeCloseTo(0.4);
    expect(result.decision).toBe('REJECTED');
  });

  it('OR takes the strongest contributor', () => {
    const result = engine.evaluate(
      {
        id: 'p',
        rule: {
          type: 'any',
          rules: [
            { type: 'provider', providerId: 'a' },
            { type: 'provider', providerId: 'b' },
          ],
        },
      },
      new Map([
        ['a', evidence('a', 0.2)],
        ['b', evidence('b', 0.9)],
      ]),
    );
    expect(result.confidence).toBeCloseTo(0.9);
    expect(result.decision).toBe('ACCEPTED');
  });

  it('weighted node computes the weighted mean', () => {
    const result = engine.evaluate(
      {
        id: 'p',
        rule: {
          type: 'weighted',
          entries: [
            { rule: { type: 'provider', providerId: 'a' }, weight: 3 },
            { rule: { type: 'provider', providerId: 'b' }, weight: 1 },
          ],
        },
      },
      new Map([
        ['a', evidence('a', 1)],
        ['b', evidence('b', 0)],
      ]),
    );
    expect(result.confidence).toBeCloseTo(0.75);
  });

  it('threshold gate zeroes out insufficient children', () => {
    const result = engine.evaluate(
      {
        id: 'p',
        rule: { type: 'threshold', threshold: 0.8, rule: { type: 'provider', providerId: 'a' } },
      },
      new Map([['a', evidence('a', 0.7)]]),
    );
    expect(result.confidence).toBe(0);
    expect(result.decision).toBe('REJECTED');
  });

  it('missing provider contributes zero and is marked skipped', () => {
    const result = engine.evaluate(
      { id: 'p', rule: { type: 'provider', providerId: 'missing' } },
      new Map(),
    );
    expect(result.confidence).toBe(0);
    expect(result.contributions[0].skippedReason).toBeDefined();
    expect(result.decision).toBe('REJECTED');
  });

  it('minContributors forces INSUFFICIENT when too few providers contribute', () => {
    const result = engine.evaluate(
      {
        id: 'p',
        rule: {
          type: 'all',
          rules: [
            { type: 'provider', providerId: 'a' },
            { type: 'provider', providerId: 'b' },
          ],
        },
        minContributors: 2,
      },
      new Map([
        ['a', evidence('a', 1)],
        ['b', evidence('b', 0)],
      ]),
    );
    expect(result.decision).toBe('INSUFFICIENT');
  });
});
