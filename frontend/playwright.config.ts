import { defineConfig } from "@playwright/test";

const baseURL = "http://127.0.0.1:4178";

export default defineConfig({
  testDir: "./tests",
  testIgnore: "**/*.unit.spec.ts",
  outputDir: "./test-results/e2e",
  fullyParallel: true,
  use: {
    baseURL,
    browserName: "chromium",
    trace: "retain-on-failure",
  },
  webServer: {
    command: "npm run build && npm run preview -- --host 127.0.0.1 --port 4178 --strictPort",
    url: baseURL,
  },
});
