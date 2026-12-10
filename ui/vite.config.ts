/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The bundle the web process embeds (internal/web/ui). scripts/build.mjs runs this, then copies the
// output there with compressed copies and the build record. Names carry a hex content hash with a
// dot before it, which is what the web process caches for a year (bundle.go, hashedName).
export default defineConfig({
  plugins: [react()],
  base: '/',
  build: {
    outDir: 'build/dist',
    emptyOutDir: true,
    // The polyfill is the only thing Vite would otherwise write inline into the page, which the policy refuses.
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    sourcemap: false,
    chunkSizeWarningLimit: 2000,
    rollupOptions: {
      output: {
        hashCharacters: 'hex',
        entryFileNames: 'assets/[name].[hash].js',
        chunkFileNames: 'assets/[name].[hash].js',
        assetFileNames: 'assets/[name].[hash][extname]',
      },
    },
  },
  test: {
    include: ['src/**/*.test.ts', 'src/**/*.test.tsx'],
    environment: 'node',
  },
});
