import { defineConfig } from 'vite';
import { viteSingleFile } from 'vite-plugin-singlefile';

// Everything (including the base64 wasm) ends up inline in docs/index.html so the
// built page has zero subresource requests and therefore works from file://.
export default defineConfig({
  plugins: [viteSingleFile()],
  build: { outDir: 'docs', target: 'esnext', assetsInlineLimit: 100000000, cssCodeSplit: false },
});
