import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { resolve } from 'node:path';

// One build per variant, so each variant's bundle size is measured alone.
// SPIKE_VARIANT=antd vite build  ->  dist/antd/
const variant = process.env.SPIKE_VARIANT ?? 'antd';

export default defineConfig({
  plugins: [react()],
  base: `/${variant}/`,
  define: { __VARIANT__: JSON.stringify(variant) },
  build: {
    outDir: `dist/${variant}`,
    emptyOutDir: true,
    // The polyfill is the only thing Vite would otherwise inline in the HTML.
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    chunkSizeWarningLimit: 4000,
    rollupOptions: { input: resolve(import.meta.dirname, `${variant}.html`) },
  },
});
