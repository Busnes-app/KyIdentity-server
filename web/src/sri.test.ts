import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

// The committed bundles are the real artifact: every script and stylesheet carries the hash of its file.
describe.each(['dist', 'hosted/dist'])('%s index.html subresource integrity', dir => {
  const root = new URL(`../${dir}/`, import.meta.url);
  const html = readFileSync(new URL('index.html', root), 'utf8');
  const tags = [...html.matchAll(/<(?:script|link)\b[^>]*(?:src|href)="\/(assets\/[^"]+)"[^>]*>/g)];

  it('covers the app script and stylesheet', () => {
    expect(tags.map(t => t[1]).some(f => f.endsWith('.js'))).toBe(true);
    expect(tags.map(t => t[1]).some(f => f.endsWith('.css'))).toBe(true);
  });

  it.each(tags.map(t => [t[1], t[0]]))('%s matches its hash', (file, tag) => {
    const want = 'sha384-' + createHash('sha384').update(readFileSync(new URL(file, root))).digest('base64');
    expect(tag).toContain(`integrity="${want}"`);
    expect(tag).toContain('crossorigin');
  });
});
