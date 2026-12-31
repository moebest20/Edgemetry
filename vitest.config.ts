import { cloudflareTest } from '@cloudflare/vitest-pool-workers';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: './wrangler.jsonc' },
      // The test runtime is not behind the CDN edges, so the origin guard
      // would reject every request, and the captcha service is not something
      // a unit test should depend on. Both are switched off here; the
      // production values stay in wrangler.jsonc.
      miniflare: {
        bindings: {
          GUARD_MODE: 'log',
          WICKETKEEPER_VERIFY_URL: '',
        },
      },
    }),
  ],
});
