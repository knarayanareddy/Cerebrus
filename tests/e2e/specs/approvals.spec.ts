import { expect, test } from "@playwright/test";
import { login, openRoute, resetState } from "./helpers";

test.describe("approvals", () => {
  test.beforeEach(async ({ request }) => {
    await resetState(request);
  });

  test("approver approves a pending action and queues a worker job", async ({ page }) => {
    await login(page, "approver");
    await openRoute(page, "#/approvals", "Approvals and actions");
    const card = page.locator(".sub-card").filter({ hasText: "act_pending" });
    await expect(card).toBeVisible();
    await expect(page.getByRole("cell", { name: "standard" })).toBeVisible();
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow).toBeLessThanOrEqual(1);
    await card.getByRole("button", { name: "Approve (queue job)" }).click();
    await expect(page.getByRole("status").first()).toContainText("Approval job");
    await expect(page.getByRole("heading", { name: "Signed approvals" })).toBeVisible();
    await expect(page.getByRole("cell", { name: "standard" })).toBeVisible();
  });

  test("operator cannot approve stored actions", async ({ page }) => {
    await login(page, "operator");
    await openRoute(page, "#/approvals", "Approvals and actions");
    await expect(page.getByRole("button", { name: "Approve (queue job)" })).toHaveCount(0);
    await expect(
      page.getByText("Your role can read actions and approvals but cannot approve them. Approver or admin role is required."),
    ).toBeVisible();
  });
});
