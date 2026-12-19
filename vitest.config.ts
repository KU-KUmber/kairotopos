import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: {
    alias: {
      '@omni-presence/core': fileURLToPath(
        new URL('./packages/core/src/index.ts', import.meta.url),
      ),
      '@omni-presence/totp': fileURLToPath(
        new URL('./packages/totp/src/index.ts', import.meta.url),
      ),
      '@omni-presence/provider-qr': fileURLToPath(
        new URL('./packages/provider-qr/src/index.ts', import.meta.url),
      ),
      '@omni-presence/server-verifier': fileURLToPath(
        new URL('./packages/server-verifier/src/index.ts', import.meta.url),
      ),
    },
  },
  test: {
    environment: 'node',
    include: ['packages/*/test/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      include: ['packages/*/src/**/*.ts'],
    },
  },
});
