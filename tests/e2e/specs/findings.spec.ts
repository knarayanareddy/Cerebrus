import { expect, test } from "@playwright/test";
import { login, openRoute, resetState } from "./helpers";

test.describe("findings, remediation and retest", () => {
  test.beforeEach(async ({ request }) => {
    await resetState(request);
  });

  test("operator queues remediation from a VALIDATED finding", async ({ page }) => {
    await login(page, "operator");
    await openRoute(page, "#/findings/fnd_validated", "Reflected XSS in lab search");
    const form = page.locator("form").filter({ hasText: "Queue remediation" });
    await form.getByLabel("Source root on the worker host").fill("labs/vulnerable_app");
    await form.getByRole("button", { name: "Queue remediation" }).click();
    await expect(page.getByRole("status").first()).toContainText("Remediation job");
  });

  test("operator queues retest from a RETEST_REQUIRED finding", async ({ page }) => {
    await login(page, "operator");
    await openRoute(page, "#/findings/fnd_retest", "Missing security header (CSP)");
    const form = page.locator("form").filter({ hasText: "Queue retest" });
    await form.getByLabel("Clean source root on the worker host").fill("labs/vulnerable_app");
    await form.getByRole("button", { name: "Queue retest" }).click();
    await expect(page.getByRole("status").first()).toContainText("Retest job");
  });

  test("finding list filters and remediation details render", async ({ page }) => {
    await login(page, "operator");
    await openRoute(page, "#/findings", "Findings");
    await expect(page.getByRole("cell", { name: /Reflected XSS in lab search/ })).toBeVisible();
    await openRoute(page, "#/remediations", "Remediations");
    await expect(page.getByRole("heading", { name: "Records" })).toBeVisible();
    await page.getByRole("button", { name: /rem_1/ }).click();
    await expect(page.getByRole("heading", { name: "Detail" })).toBeVisible();
    await expect(page.getByText("AEGIS never merges, deploys, or changes review status.")).toBeVisible();
  });

  test("viewer can read a finding but cannot remediate or transition", async ({ page }) => {
    await login(page, "viewer");
    await openRoute(page, "#/findings/fnd_validated", "Reflected XSS in lab search");
    await expect(page.getByRole("button", { name: "Queue remediation" })).toHaveCount(0);
    await expect(page.getByText("Remediation needs the operator or admin role.")).toBeVisible();
    await expect(page.getByText("Your role can read findings but not change their status.")).toBeVisible();
  });
});
