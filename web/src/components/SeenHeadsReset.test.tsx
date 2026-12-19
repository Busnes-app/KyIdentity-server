import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { ApiError } from '../api';
import { SEEN_RESET_PATH, SeenResetView, captureSeenReset, forgetSeenReset, parseSeenReset, seenResetBody, seenResetError, storedSeenReset } from './SeenHeadsReset';

class MemoryStorage implements Storage {
  private m = new Map<string, string>();
  get length() { return this.m.size; }
  clear() { this.m.clear(); }
  getItem(k: string) { return this.m.get(k) ?? null; }
  key(i: number) { return [...this.m.keys()][i] ?? null; }
  removeItem(k: string) { this.m.delete(k); }
  setItem(k: string, v: string) { this.m.set(k, v); }
}

describe('record reset page', () => {
  it('reads only a well-formed key and signature from the fragment', () => {
    expect(parseSeenReset('#key=A-_b&sig=c_-D')).toEqual({ key: 'A-_b', sig: 'c_-D' });
    for (const bad of ['', '#key=abc', '#key=a+b&sig=c', '#key=a&sig=b&keep_key=false', '#key=&sig=b', '#key=a=&sig=b']) expect(parseSeenReset(bad)).toBeNull();
  });

  it('moves the reset out of the address bar before anything renders, for this tab only', () => {
    const store = new MemoryStorage();
    const urls: string[] = [];
    const history = { replaceState: (_: unknown, __: string, url?: string | URL | null) => { urls.push(String(url)); } };
    captureSeenReset({ pathname: '/', hash: '#key=a&sig=b' }, store, history);
    expect(urls).toEqual([]);
    captureSeenReset({ pathname: SEEN_RESET_PATH, hash: '#key=a&sig=b' }, store, history);
    expect(urls).toEqual([SEEN_RESET_PATH]);
    expect(storedSeenReset(store)).toEqual({ key: 'a', sig: 'b' });
    // A malformed fragment drops what an earlier one kept.
    captureSeenReset({ pathname: SEEN_RESET_PATH, hash: '#key=a+b&sig=c' }, store, history);
    expect(storedSeenReset(store)).toBeNull();
    store.setItem('kyidentity-seen-heads-reset', '{"key":"a","sig":"b"}');
    forgetSeenReset(store);
    expect(storedSeenReset(store)).toBeNull();
  });

  it('always asks to keep the pinned key, in standard base64', () => {
    expect(JSON.parse(seenResetBody({ key: 'A-_b', sig: 'c_-D9w' }))).toEqual({ new_key: 'A+/b', signature: 'c/+D9w==', keep_key: true });
  });

  it('says what it costs before the owner confirms, and nothing to confirm without a reset', () => {
    const view = (step: 'confirm' | 'done' | 'cancelled', op = { key: 'a', sig: 'b' } as { key: string; sig: string } | null) =>
      renderToStaticMarkup(createElement(SeenResetView, { user: { username: 'alice' }, op, step, busy: false, onReset: () => {}, onCancel: () => {} }));
    const confirm = view('confirm');
    expect(confirm).toContain('alice');
    expect(confirm).toContain('Nothing earlier to compare with');
    expect(confirm).toContain('Every device must re-check');
    expect(confirm).toContain('Reset record');
    expect(view('confirm', null)).not.toContain('Reset record');
    expect(view('done')).toContain('Re-check this device');
    expect(view('cancelled')).toContain('Nothing was changed');
  });

  it('explains a refused reset without claiming anything changed', () => {
    expect(seenResetError(new ApiError(400, { error: 'invalid_request' }))).toMatch(/signed for another key, or the record changed/);
    expect(seenResetError(new Error('offline'))).toBe('offline');
  });
});
