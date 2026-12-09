/// <reference types="vite/client" />

/** The build's brand profile, from KY_BRAND in vite.config.ts. */
declare const __KY_BRAND__: 'ky' | 'krotri';

/** SRI hash of the Go WASM runtime script, injected at build time. */
declare const __PQ_RUNTIME_SRI__: string;
