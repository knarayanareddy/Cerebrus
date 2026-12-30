import { expect, test } from "@playwright/test";
import { apiToken, login, openRoute, resetState } from "./helpers";

test.describe("RBAC denial", () => {
  test.beforeEach(async ({ request }) => {
    await resetState(request);
  });

  test("viewer navigation hides admin and admin route shows the denial message", async ({ page }) => {
    await login(page, "viewer");
    await expect(page.getByRole("link", { name: "Users & tokens" })).toHaveCount(0);
    await page.goto("/#/admin");
    await expect(page.getByRole("heading", { name: "Users and tokens", level: 1 })).toBeVisible();
    await expect(
      page.getByText("Your role can read the console but cannot list users or manage API tokens. Ask an admin."),
    ).toBeVisible();
    await expect(page.getByRole("heading", { name: "Users", level: 2 })).toHaveCount(0);
  });

  test("approver cannot start runs or remediate", async ({ page }) => {
    await login(page, "approver");
    await openRoute(page, "#/findings/fnd_validated", "Reflected XSS in lab search");
    await expect(page.getByRole("button", { name: "Queue remediation" })).toHaveCount(0);
    // Approvers can still request human lifecycle transitions.
    await expect(page.getByRole("button", { name: "Move to RETEST_REQUIRED" })).toBeVisible();
  });

  test("control plane denies viewer write calls with 403", async ({ request }) => {
    const token = await apiToken(request, "viewer");
    const headers = { Authorization: `Bearer ${token}` };
    const run = await request.post("/api/v1/runs", {
      headers,
      data: { roe: { engagement_id: "eng_lab" } },
    });
    expect(run.status()).toBe(403);
    const finding = await request.post("/api/v1/findings/fnd_validated/remediate", {
      headers,
      data: { source_asset: "repo:local/vulnlab", source_root: "labs/vulnerable_app" },
    });
    expect(finding.status()).toBe(403);
    const approve = await request.post("/api/v1/actions/act_pending/approve", {
      headers,
      data: { strength: "standard", ttl_seconds: 900 },
    });
    expect(approve.status()).toBe(403);
    const read = await request.get("/api/v1/engagements", { headers });
    expect(read.status()).toBe(200);
  });

  test("unauthenticated API access is rejected with 401", async ({ request }) => {
    const response = await request.get("/api/v1/runs");
    expect(response.status()).toBe(401);
  });

  test("layout and navigation stay usable at the current viewport", async ({ page }) => {
    await login(page, "operator");
    await expect(page.getByRole("navigation", { name: "Main navigation" })).toBeVisible();
    await page.getByRole("link", { name: "Findings" }).click();
    await expect(page.getByRole("heading", { name: "Findings", level: 1 })).toBeVisible();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(overflow).toBeLessThanOrEqual(24);
  });
});
