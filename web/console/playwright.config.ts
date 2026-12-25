// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { defineConfig } from "@playwright/test";

const apiPort = process.env.KARST_API_MOCK_PORT ?? "4010";
const webPort = process.env.KARST_CONSOLE_TEST_PORT ?? "4173";
const previewPort = process.env.KARST_CONSOLE_PREVIEW_PORT ?? "4174";

export default defineConfig({
  testDir: "./e2e",
  // A failed test keeps a screenshot beside its error-context.md, which CI
  // uploads, so a flaky failure shows what the page had on screen.
  use: { baseURL: `http://127.0.0.1:${webPort}`, screenshot: "only-on-failure" },
  webServer: [
    { command: "node ../tools/karst-api-mock.mjs", url: `http://127.0.0.1:${apiPort}/api/karst/v1/nodes`, reuseExistingServer: !process.env.CI },
    { command: `corepack pnpm dev --host 127.0.0.1 --port ${webPort}`, url: `http://127.0.0.1:${webPort}`, reuseExistingServer: !process.env.CI },
    // A production build, for e2e/security-headers.spec.ts: the dev server
    // injects an inline script no strict CSP allows. `vite preview` reuses
    // the dev server's /api proxy to the mock.
    { command: `corepack pnpm exec vite build && corepack pnpm exec vite preview --host 127.0.0.1 --port ${previewPort} --strictPort`, url: `http://127.0.0.1:${previewPort}`, reuseExistingServer: !process.env.CI, timeout: 180_000 },
  ],
});
