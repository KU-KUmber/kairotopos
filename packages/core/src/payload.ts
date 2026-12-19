import type { PresencePayload } from './types';
import { stableStringify } from './util/stable-json';

/** Canonical, deterministic JSON serialization used as the signing input. */
export function canonicalizePayload(payload: PresencePayload): string {
  return stableStringify(payload);
}
