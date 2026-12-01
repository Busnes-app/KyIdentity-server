// Solves one proof-of-work challenge off the page's thread (see pow.ts): the number n in
// [0, maxnumber] with SHA-256(salt + n) === challenge. Ported from ky_server_base's
// CaptchaWidget loop, which ran on the main thread. Posts {progress} now and then (the share
// of the range searched), then {number}: -1 when there is none.
import { sha256Hex } from './sha256';

interface Job { salt: string; challenge: string; maxnumber: number }

const scope = self as unknown as { onmessage: ((e: MessageEvent<Job>) => void) | null; postMessage(m: unknown): void };

scope.onmessage = (e) => {
  // A dedicated worker hears only the page that made it; anything else is not ours.
  if (e.origin && e.origin !== self.location.origin) return;
  const { salt, challenge, maxnumber } = e.data;
  if (typeof salt !== 'string' || typeof challenge !== 'string' || !Number.isInteger(maxnumber)) return;
  for (let n = 0; n <= maxnumber; n++) {
    if (sha256Hex(salt + n) === challenge) {
      scope.postMessage({ number: n });
      return;
    }
    if ((n & 0x1fff) === 0x1fff) scope.postMessage({ progress: n / maxnumber });
  }
  scope.postMessage({ number: -1 });
};
