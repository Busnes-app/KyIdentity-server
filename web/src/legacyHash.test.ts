import { describe, expect, it } from 'vitest';
import { legacyHash } from './legacyHash';
import { parseLegacySalt } from './opaque';

// The same vector internal/store/legacy_passwords_test.go pins: a PHC string as the server
// stored it before OPAQUE. If the browser's H and the server's stored hash ever disagree,
// no legacy account can upgrade.
// $argon2id$v=19$m=65536,t=3,p=4$a3lpZGVudGl0eS1zYWx0IQ$kZPlnVd8WYSZ74MIMu4/7By+1k+rQ07BWx3dfBnMp7w
describe('legacy upgrade hash', () => {
  it('matches the server-side Argon2id hash for the same salt and parameters', async () => {
    const h = await legacyHash('correct horse battery staple', { salt: 'a3lpZGVudGl0eS1zYWx0IQ', memoryKiB: 65536, time: 3, threads: 4 });
    expect(h).toBe('kZPlnVd8WYSZ74MIMu4_7By-1k-rQ07BWx3dfBnMp7w');
  });

  it('refuses an unreadable legacy answer', () => {
    expect(() => parseLegacySalt({ salt: 'x', memoryKiB: '65536', time: 3, threads: 4 })).toThrow();
    expect(parseLegacySalt({ salt: 'x', memoryKiB: 65536, time: 3, threads: 4 }).threads).toBe(4);
  });
});
