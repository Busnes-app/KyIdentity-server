// An in-memory exclusive Web Locks manager shared by "tabs" in a test.
type Callback = (lock: Lock | null) => unknown;

export function fakeLocks() {
  const held = new Set<string>();
  const queues = new Map<string, (() => void)[]>();
  const release = (name: string) => {
    held.delete(name);
    queues.get(name)?.shift()?.();
  };
  const request = (name: string, a: LockOptions | Callback, b?: Callback): Promise<unknown> => {
    const [options, callback] = typeof a === 'function' ? [{} as LockOptions, a] : [a, b!];
    if (options.ifAvailable && held.has(name)) return Promise.resolve(callback(null));
    return new Promise((resolve, reject) => {
      const grant = () => {
        held.add(name);
        Promise.resolve().then(() => callback({ name, mode: 'exclusive' } as Lock)).then(resolve, reject).finally(() => release(name));
      };
      if (!held.has(name)) return grant();
      const queue = queues.get(name) ?? [];
      queue.push(grant);
      queues.set(name, queue);
      options.signal?.addEventListener('abort', () => {
        const i = queue.indexOf(grant);
        if (i >= 0) {
          queue.splice(i, 1);
          reject(options.signal?.reason);
        }
      }, { once: true });
    });
  };
  return { held, request: request as LockManager['request'] };
}
