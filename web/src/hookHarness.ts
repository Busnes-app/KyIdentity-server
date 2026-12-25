// A small stand-in for React's hooks, so a test in Vitest's Node environment (no jsdom) runs a
// component's real body, including useState, useRef, useEffect cleanups and fake timers.
// Hand its hooks to vi.mock('react') and call the component between beginRender and commitEffects.
type EffectRecord = { deps: unknown[] | undefined; cleanup?: () => void };

export function hookHarness() {
  let states: unknown[] = [];
  let refs: { current: unknown }[] = [];
  let effects: (EffectRecord | undefined)[] = [];
  let pendingEffects: { idx: number; fn: () => void | (() => void); deps: unknown[] | undefined }[] = [];
  let stateCursor = 0;
  let refCursor = 0;
  let effectCursor = 0;
  let rerender: (() => void) | null = null;
  let scheduled = false;

  const depsChanged = (prev: unknown[] | undefined, next: unknown[] | undefined) => {
    if (!prev || !next || prev.length !== next.length) return true;
    return next.some((v, i) => !Object.is(v, prev[i]));
  };

  return {
    reset() {
      for (const e of effects) e?.cleanup?.();
      states = [];
      refs = [];
      effects = [];
      pendingEffects = [];
      stateCursor = 0;
      refCursor = 0;
      effectCursor = 0;
      rerender = null;
      scheduled = false;
    },
    /** What the component keeps now, for a test that something is gone. */
    state: () => [...states],
    /** Runs the effects' clean-ups as React does when the component goes. */
    unmount() {
      for (const e of effects) e?.cleanup?.();
      effects = [];
    },
    setRerender(fn: () => void) {
      rerender = fn;
    },
    beginRender() {
      stateCursor = 0;
      refCursor = 0;
      effectCursor = 0;
      pendingEffects = [];
    },
    commitEffects() {
      const toRun = pendingEffects;
      pendingEffects = [];
      for (const eff of toRun) {
        effects[eff.idx]?.cleanup?.();
        const cleanup = eff.fn();
        effects[eff.idx] = { deps: eff.deps, cleanup: typeof cleanup === 'function' ? cleanup : undefined };
      }
    },
    useState<T>(initial: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = stateCursor++;
      if (!(idx in states)) {
        states[idx] = typeof initial === 'function' ? (initial as () => T)() : initial;
      }
      const setState = (next: T | ((prev: T) => T)) => {
        const prev = states[idx] as T;
        const resolved = typeof next === 'function' ? (next as (p: T) => T)(prev) : next;
        if (Object.is(prev, resolved)) return;
        states[idx] = resolved;
        if (!scheduled && rerender) {
          scheduled = true;
          queueMicrotask(() => {
            scheduled = false;
            rerender?.();
          });
        }
      };
      return [states[idx] as T, setState];
    },
    useRef<T>(initial: T): { current: T } {
      const idx = refCursor++;
      if (!(idx in refs)) refs[idx] = { current: initial };
      return refs[idx] as { current: T };
    },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const idx = effectCursor++;
      const prev = effects[idx];
      if (!prev || depsChanged(prev.deps, deps)) {
        pendingEffects.push({ idx, fn, deps });
      }
    },
  };
}
