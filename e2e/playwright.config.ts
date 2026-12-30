import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './tests',
  workers: 2,
  timeout: 30000,
  use: { headless: true, trace: 'off', video: 'off', screenshot: 'off' },
});
