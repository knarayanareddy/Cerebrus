import { defineConfig, devices } from "@playwright/test";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..", "..");
const baseURL = process.env.AEGIS_E2E_BASE_URL || "http://127.0.0.1:4173";

/**
 * Console E2E configuration. The web server is the loopback fake control plane
 * (tests/e2e/fake_controlplane.py) serving the built console from console/dist.
 * Build the console first: `npm ci && npm run build` in console/.
 *
 * Workers are serial because the fake control plane holds one shared fixture
 * state; specs reset it through POST /api/v1/__test/reset.
 */
export default defineConfig({
  testDir: "./specs",
  timeout: 45_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    video: "off",
  },
  projects: [
    {
      name: "desktop-chromium",
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 } },
    },
    {
      name: "mobile-chromium",
      use: { ...devices["Pixel 7"], viewport: { width: 390, height: 844 } },
    },
  ],
  webServer: {
    command: `python3 ${path.join(here, "fake_controlplane.py")} --port 4173 --dist ${path.join(repoRoot, "console", "dist")}`,
    url: `${baseURL}/healthz`,
    cwd: here,
    reuseExistingServer: !process.env.CI,
    timeout: 30_000,
  },
});
