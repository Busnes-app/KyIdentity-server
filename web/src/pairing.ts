import type { NativeDevice } from './types';

/** Whether a phone that can be sent sign-in requests was paired, new or again, since startedAt. */
export function pairedSince(devices: NativeDevice[], before: Set<string>, startedAt: number): boolean {
  return devices.some((dev) => {
    if (!dev.pushToken) return false;
    if (!before.has(dev.id)) return true;
    const seenAt = new Date(dev.lastSeenAt || dev.createdAt).getTime();
    return Number.isFinite(seenAt) && seenAt >= startedAt - 2000;
  });
}
