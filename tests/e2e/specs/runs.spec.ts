import { expect, test } from "@playwright/test";
import { login, openRoute, resetState } from "./helpers";

const ROE_JSON = JSON.stringify({
  engagement_id: "eng_lab",
  assets_include: ["repo:local/vulnlab"],
  status: "APPROVED",
});

test.describe("runs", () => {
  test.beforeEach(async ({ request }) => {
    await resetState(request);
  });

  test("operator queues a run and sees the job message", async ({ page }) => {
    await login(page, "operator");
    await openRoute(page, "#/runs", "Runs");
    await page.getByRole("button", { name: "New run" }).click();
    await page.getByLabel("Approved RoE JSON").fill(ROE_JSON);
    await page.getByLabel("Source asset (optional)").fill("repo:local/vulnlab");
    await page.getByLabel("Source root on the worker host (optional)").fill("labs/vulnerable_app");
    await page.getByRole("button", { name: "Queue run" }).click();
    await expect(page.getByRole("status").first()).toContainText("queued as job");
  });

  test("operator pauses, resumes and cancels a running run", async ({ page }) => {
    await login(page, "operator");
    await openRoute(page, "#/runs/run_lab", /^Run /);
    for (const action of ["pause", "resume", "cancel"] as const) {
      const button = page.getByRole("button", { name: new RegExp(`^${action}$`, "i") });
      await expect(button).toBeVisible();
      await button.click();
      await expect(page.getByRole("status").first()).toContainText(`${action} requested.`);
    }
    await expect(page.getByText("CANCELLED").first()).toBeVisible();
  });

  test("viewer cannot queue or control runs", async ({ page }) => {
    await login(page, "viewer");
    await openRoute(page, "#/runs", "Runs");
    await expect(page.getByRole("button", { name: "New run" })).toHaveCount(0);
    await expect(
      page.getByText("Starting, pausing, resuming, or cancelling runs needs the operator or admin role."),
    ).toBeVisible();
    await openRoute(page, "#/runs/run_lab", /^Run /);
    await expect(page.getByRole("button", { name: "Pause" })).toHaveCount(0);
    await expect(page.getByText("Pause, resume, and cancel need the operator or admin role.")).toBeVisible();
  });
});
