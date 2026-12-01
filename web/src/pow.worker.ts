// Solves one proof-of-work challenge off the page's thread (see pow.ts): the number n in
// [0, maxnumber] with SHA-256(salt + n) === challenge. Ported from ky_server_base's
// CaptchaWidget loop, which ran on the main thread.
import { sha256Hex } from './sha256';

interface Job { salt: string; challenge: string; maxnumber: number }

const scope = self as unknown as { onmessage: ((e: MessageEvent<Job>) => void) | null; postMessage(n: number): void };

scope.onmessage = (e) => {
  const { salt, challenge, maxnumber } = e.data;
  for (let n = 0; n <= maxnumber; n++) {
    if (sha256Hex(salt + n) === challenge) {
      scope.postMessage(n);
      return;
    }
  }
  scope.postMessage(-1);
};
