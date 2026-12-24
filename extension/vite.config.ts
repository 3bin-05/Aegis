import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { resolve } from 'path';
import { build as esbuild } from 'esbuild';

function bundleContentScriptsStandalone() {
  return {
    name: 'bundle-content-scripts-standalone',
    async closeBundle() {
      const scripts = [
        { entry: 'src/content/navigation-guard.ts', out: 'dist/navigation-guard.js' },
        { entry: 'src/content/search-guard.ts', out: 'dist/search-guard.js' },
        { entry: 'src/content/gmail-guard.ts', out: 'dist/gmail-guard.js' },
      ];

      for (const s of scripts) {
        await esbuild({
          entryPoints: [resolve(__dirname, s.entry)],
          outfile: resolve(__dirname, s.out),
          bundle: true,
          format: 'iife',
          minify: true,
          target: 'es2022',
          platform: 'browser',
        });
      }
    },
  };
}

export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
    bundleContentScriptsStandalone(),
  ],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    rollupOptions: {
      input: {
        popup: resolve(__dirname, 'popup.html'),
        interstitial: resolve(__dirname, 'interstitial.html'),
        background: resolve(__dirname, 'src/background/service-worker.ts'),
      },
      output: {
        entryFileNames: (chunkInfo) => {
          if (chunkInfo.name === 'background') {
            return '[name].js';
          }
          return 'assets/[name]-[hash].js';
        },
        chunkFileNames: 'assets/[name]-[hash].js',
        assetFileNames: 'assets/[name]-[hash].[ext]',
      },
    },
  },
});
