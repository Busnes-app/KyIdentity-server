// The hosted two-step prompt (Personal, Couple and Family plans): dismissible, back a week
// later. The server decides who is prompted (/me twoStepPrompt); this browser remembers
// only when its user last said "Not now".
export const twoStepPromptAgainMs = 7 * 24 * 60 * 60 * 1000;

type Store = Pick<Storage, 'getItem' | 'setItem'>;
const key = (userId: string) => `kyidentity.twoStepDismissed.${userId}`;

function storage(): Store | undefined {
  try {
    return globalThis.localStorage;
  } catch {
    return undefined;
  }
}

/** Whether to show the prompt now: the server asks for it and no dismissal from the last week. */
export function showTwoStepPrompt(userId: string, serverPrompt: boolean | undefined, now = Date.now(), s = storage()): boolean {
  if (!serverPrompt) return false;
  const at = Number(s?.getItem(key(userId)));
  return !(at > 0 && at <= now && now - at < twoStepPromptAgainMs);
}

export function dismissTwoStepPrompt(userId: string, now = Date.now(), s = storage()): void {
  try {
    s?.setItem(key(userId), String(now));
  } catch {
    // Storage full or blocked: the prompt simply shows again next time.
  }
}
