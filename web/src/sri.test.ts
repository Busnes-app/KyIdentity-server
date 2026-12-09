import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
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

// The WASM runtime script is injected at run time with a build-time hash (__PQ_RUNTIME_SRI__):
// the committed bundle must carry the SHA-384 of the committed wasm_exec file.
describe.each(['dist', 'hosted/dist'])('%s WASM runtime integrity', dir => {
  it('embeds the hash of wasm_exec-*.js', () => {
    const assets = new URL(`../${dir}/assets/`, import.meta.url);
    const runtime = readdirSync(assets).filter(f => /^wasm_exec-.*\.js$/.test(f));
    expect(runtime).toHaveLength(1);
    const want = 'sha384-' + createHash('sha384').update(readFileSync(new URL(runtime[0], assets))).digest('base64');
    const bundles = readdirSync(assets).filter(f => /^index-.*\.js$/.test(f));
    expect(bundles.some(f => readFileSync(new URL(f, assets), 'utf8').includes(`"${want}"`))).toBe(true);
  });
});
