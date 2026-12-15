import { describe, expect, it, vi } from 'vitest';
import { ApiError } from './api';
import { fakeLocks } from './fakeLocks';
import type { ListedTransfer } from './keyringAPI';
import { watchInterval, watchTransfers } from './transferWatch';

const flush = async () => { for (let i = 0; i < 20; i += 1) await Promise.resolve(); };

/** One "tab": its own visibility, list calls and sleeps, sharing the locks. */
function tab(locks: ReturnType<typeof fakeLocks>, list: () => Promise<ListedTransfer[]> = async () => []) {
  let visible = true;
  const listeners = new Set<() => void>();
  const sleeps: { ms: number; resolve: () => void }[] = [];
  const t = {
    list: vi.fn(list),
    seen: vi.fn(async () => undefined),
    sleeps,
    setVisible(v: boolean) { visible = v; for (const l of listeners) l(); },
    wake() { sleeps.splice(0).forEach(s => s.resolve()); },
    stop: () => {},
  };
  t.stop = watchTransfers({
    locks, lockName: 'watch', list: t.list, seen: t.seen, random: () => 0.5,
    visible: () => visible,
    onVisibilityChange: l => { listeners.add(l); return () => listeners.delete(l); },
    sleep: (ms, signal) => new Promise<void>((resolve, reject) => {
      sleeps.push({ ms, resolve });
      signal.addEventListener('abort', () => reject(signal.reason), { once: true });
    }),
  });
  return t;
}

describe('approval popup poller', () => {
  it('polls from one tab only, and hands over when that tab is hidden', async () => {
    const locks = fakeLocks();
    const a = tab(locks), b = tab(locks);
    await flush();
    for (let i = 0; i < 3; i += 1) {
      a.wake();
      b.wake();
      await flush();
    }
    expect(a.list.mock.calls.length).toBe(4);
    expect(b.list).not.toHaveBeenCalled();
    a.setVisible(false);
    await flush();
    expect(b.list).toHaveBeenCalledOnce();
    a.wake();
    await flush();
    expect(a.list.mock.calls.length).toBe(4);
    b.setVisible(false);
    await flush();
    expect(locks.held.size).toBe(0);
    a.stop();
    b.stop();
  });

  it('a hidden tab never polls or queues', async () => {
    const locks = fakeLocks();
    const a = tab(locks);
    a.setVisible(false);
    await flush();
    const before = a.list.mock.calls.length;
    a.wake();
    await flush();
    expect(a.list.mock.calls.length).toBe(before);
    expect(locks.held.size).toBe(0);
    a.setVisible(true);
    await flush();
    expect(a.list.mock.calls.length).toBe(before + 1);
    a.stop();
  });

  it('polls every 5 s with ±20% jitter and backs off exponentially on errors', async () => {
    const locks = fakeLocks();
    let fail = true;
    const a = tab(locks, async () => { if (fail) throw new Error('offline'); return []; });
    await flush();
    const delays: number[] = [];
    for (let i = 0; i < 4; i += 1) {
      delays.push(a.sleeps[0].ms);
      a.wake();
      await flush();
    }
    expect(delays).toEqual([2, 4, 8, 16].map(f => f * watchInterval));
    fail = false;
    a.wake();
    await flush();
    expect(a.sleeps[0].ms).toBe(watchInterval);
    a.stop();
  });

  it('stops for good when the device or session is refused', async () => {
    const locks = fakeLocks();
    const a = tab(locks, async () => { throw new ApiError(403, {}); });
    await flush();
    expect(a.list).toHaveBeenCalledOnce();
    a.setVisible(false);
    a.setVisible(true);
    await flush();
    expect(a.list).toHaveBeenCalledOnce();
    expect(locks.held.size).toBe(0);
  });
});
