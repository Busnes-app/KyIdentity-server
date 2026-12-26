import { describe, expect, it } from 'vitest';
import { pairedSince } from './pairing';
import type { NativeDevice } from './types';

const phone = (over: Partial<NativeDevice>) => ({
  id: 'd1', pushToken: 'set', createdAt: '2026-12-01T10:00:00Z', lastSeenAt: '2026-12-01T10:00:00Z', ...over,
}) as NativeDevice;
const now = Date.parse('2026-12-26T10:00:00Z');

describe('pairedSince', () => {
  it('counts a phone that was not there before', () => {
    expect(pairedSince([phone({})], new Set(), now)).toBe(true);
  });
  it('counts a known phone only when it was seen again since pairing began', () => {
    expect(pairedSince([phone({})], new Set(['d1']), now)).toBe(false);
    expect(pairedSince([phone({ lastSeenAt: '2026-12-26T10:00:05Z' })], new Set(['d1']), now)).toBe(true);
  });
  it('does not count a phone that cannot be sent a request', () => {
    expect(pairedSince([phone({ pushToken: '' })], new Set(), now)).toBe(false);
  });
});
