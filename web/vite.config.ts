import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { cpSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

// Only KY_BRAND=krotri (our private hosted build) selects Krotri; anything else is Ky (ky-ui
// README "Brand"). The alias swaps every import of ky-ui's brand.json for the Krotri profile,
// so a build ships one profile only. The page names the build's product.
const profile = process.env.KY_BRAND === 'krotri' ? 'krotri' : 'ky';
const suffix = profile === 'krotri' ? '-krotri' : '';
const name = JSON.parse(readFileSync(new URL(`./src/ky-ui/brand-build${suffix}.json`, import.meta.url), 'utf8')).products.kyidentity.title;

// Subresource Integrity for every script, module preload and stylesheet in index.html. With the
// server's Integrity-Policy header the browser refuses a script whose bytes changed.
// The WASM runtime is injected as a script at run time, so its hash is a build constant.
const runtimeSRI = (() => {
  try { return 'sha384-' + createHash('sha384').update(readFileSync(new URL('./.pq/wasm_exec.js', import.meta.url))).digest('base64'); } catch (e) { if (process.argv.includes('build')) throw new Error('web/.pq/wasm_exec.js is missing: run build-pq.mjs first', { cause: e }); return ''; }
})();

const sri = {
  name: 'ky-sri',
  apply: 'build' as const,
  transformIndexHtml: {
    order: 'post' as const,
    handler(html: string, ctx: { bundle?: Record<string, { type: string; code?: string; source?: string | Uint8Array }> }) {
      const bundle = ctx.bundle ?? {};
      return html.replace(/<(script|link)\b([^>]*?)(src|href)="\/([^"]+)"([^>]*)>/g, (tag, name, before, attr, file, after) => {
        const out = bundle[file];
        if (!out || /\bintegrity=/.test(tag) || (name === 'link' && !/rel="(stylesheet|modulepreload)"/.test(tag))) return tag;
        const hash = createHash('sha384').update(out.type === 'chunk' ? (out.code ?? '') : (out.source ?? '')).digest('base64');
        const cross = /\bcrossorigin\b/.test(tag) ? '' : ' crossorigin';
        return `<${name}${before}${attr}="/${file}"${after} integrity="sha384-${hash}"${cross}>`;
      });
    },
  },
};

export default defineConfig({
  plugins: [
    react(),
    sri,
    { name: 'ky-brand', transformIndexHtml: html => html.replaceAll(/\bKyIdentity\b/g, name) },
    // Krotri overlays hosted/public on the shared public dir: its suite icons are the Krotri set.
    { name: 'ky-brand-public', apply: 'build', closeBundle: () => { if (suffix) cpSync(new URL('./hosted/public', import.meta.url), new URL('./hosted/dist', import.meta.url), { recursive: true }); } },
  ],
  define: { __KY_BRAND__: JSON.stringify(profile), __PQ_RUNTIME_SRI__: JSON.stringify(runtimeSRI) },
  resolve: { alias: suffix ? [{ find: /^(.*\/ky-ui\/brand(?:-build)?)\.json$/, replacement: `$1${suffix}.json` }] : [] },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://localhost:5867',
      '/oauth': 'http://localhost:5867',
      '/.well-known': 'http://localhost:5867',
      '/css': 'http://localhost:5867',
      '/fonts': 'http://localhost:5867',
    },
  },
  // The Krotri build is the hosted binary's web app (web/embed_hosted.go); `npm run build` makes both.
  build: {
    // The shared UI and authentication flows measure 720 kB after minification.
    // Keep warnings actionable above that baseline; the worker remains separate.
    chunkSizeWarningLimit: 750,
    outDir: suffix ? 'hosted/dist' : 'dist',
    emptyOutDir: true,
  },
});
