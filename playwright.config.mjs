import { defineConfig } from '@playwright/test';
export default defineConfig({
  testDir: './tests/uat',
  timeout: 60000,
  fullyParallel: true,
  use: { headless: true, screenshot: 'only-on-failure', trace: 'retain-on-failure' },
});
