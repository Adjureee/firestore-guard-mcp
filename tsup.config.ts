import { defineConfig } from 'tsup';

export default defineConfig([
  {
    entry: { index: 'src/index.ts' },
    format: ['esm'],
    dts: true,
    clean: true,
    target: 'node20',
    sourcemap: false,
  },
  {
    entry: { 'cli/index': 'src/cli/index.ts' },
    format: ['esm'],
    dts: false,
    clean: false,
    target: 'node20',
    sourcemap: false,
    banner: {
      js: '#!/usr/bin/env node',
    },
  },
  {
    entry: { 'guard-browser': 'src/browser.ts' },
    outDir: 'site',
    format: ['esm'],
    dts: false,
    clean: false,
    minify: true,
    target: 'es2022',
    platform: 'browser',
    sourcemap: false,
  },
]);
