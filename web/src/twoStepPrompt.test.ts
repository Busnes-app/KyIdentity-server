import { describe, expect, it } from 'vitest';
import { dismissTwoStepPrompt, showTwoStepPrompt, twoStepPromptAgainMs } from './twoStepPrompt';

function memory() {
  const m = new Map<string, string>();
  return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v) };
}

describe('two-step prompt', () => {
  it('shows only when the server asks', () => {
    expect(showTwoStepPrompt('u1', undefined, 0, memory())).toBe(false);
    expect(showTwoStepPrompt('u1', false, 0, memory())).toBe(false);
    expect(showTwoStepPrompt('u1', true, 0, memory())).toBe(true);
  });

  it('comes back a week after it is dismissed', () => {
    const s = memory();
    const t = 1_800_000_000_000;
    dismissTwoStepPrompt('u1', t, s);
    expect(showTwoStepPrompt('u1', true, t + 1, s)).toBe(false);
    expect(showTwoStepPrompt('u1', true, t + twoStepPromptAgainMs - 1, s)).toBe(false);
    expect(showTwoStepPrompt('u1', true, t + twoStepPromptAgainMs, s)).toBe(true);
    // Another user on this browser is still prompted, and a clock moved back does not hide it.
    expect(showTwoStepPrompt('u2', true, t + 1, s)).toBe(true);
    expect(showTwoStepPrompt('u1', true, t - 1, s)).toBe(true);
  });
});
