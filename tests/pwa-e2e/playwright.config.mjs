import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, devices } from "@playwright/test";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const externalBaseUrl = process.env.CAPIBA_E2E_BASE_URL;
const baseURL = externalBaseUrl || "http://127.0.0.1:18080";

export default defineConfig({
  testDir: path.join(THIS_DIR, "specs"),
  timeout: 45_000,
  expect: {
    timeout: 10_000,
  },
  fullyParallel: false,
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  use: {
    baseURL,
    trace: "on-first-retry",
    screenshot: "only-on-failure",
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
  ...(externalBaseUrl
    ? {}
    : {
        webServer: {
          command: `bash "${path.join(THIS_DIR, "start-test-server.sh")}"`,
          url: `${baseURL}/readyz`,
          reuseExistingServer: !process.env.CI,
          timeout: 90_000,
        },
      }),
});
