import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { cpSync, readFileSync } from 'node:fs';

// Only KY_BRAND=krotri (our private hosted build) selects Krotri; anything else is Ky (ky-ui
// README "Brand"). The alias swaps every import of ky-ui's brand.json for the Krotri profile,
// so a build ships one profile only. The page names the build's product.
const profile = process.env.KY_BRAND === 'krotri' ? 'krotri' : 'ky';
const suffix = profile === 'krotri' ? '-krotri' : '';
const name = JSON.parse(readFileSync(new URL(`./src/ky-ui/brand-build${suffix}.json`, import.meta.url), 'utf8')).products.kyidentity.title;

export default defineConfig({
  plugins: [
    react(),
    { name: 'ky-brand', transformIndexHtml: html => html.replaceAll(/\bKyIdentity\b/g, name) },
    // Krotri overlays hosted/public on the shared public dir: its suite icons are the Krotri set.
    { name: 'ky-brand-public', apply: 'build', closeBundle: () => { if (suffix) cpSync(new URL('./hosted/public', import.meta.url), new URL('./hosted/dist', import.meta.url), { recursive: true }); } },
  ],
  define: { __KY_BRAND__: JSON.stringify(profile) },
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
    outDir: suffix ? 'hosted/dist' : 'dist',
    emptyOutDir: true,
  },
});
