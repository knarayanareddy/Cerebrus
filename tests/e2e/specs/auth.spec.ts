import { expect, test } from "@playwright/test";
import { USERS, login, openRoute, resetState } from "./helpers";

test.describe("authentication", () => {
  test.beforeEach(async ({ request }) => {
    await resetState(request);
  });

  test("rejects a wrong password and shows an alert", async ({ page }) => {
    await page.goto("/");
    await page.getByLabel("Username").fill(USERS.admin.username);
    await page.getByLabel("Password").fill("wrong-password-000");
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByRole("alert")).toContainText("invalid username or password");
    await expect(page.getByRole("heading", { name: "Cerebrus — AEGIS Console" })).toBeVisible();
  });

  test("login shows the dashboard, role badge and logout returns to login", async ({ page }) => {
    await login(page, "operator");
    await expect(page.locator(".role-badge")).toHaveText("Operator");
    await expect(page.getByRole("link", { name: "Users & tokens" })).toHaveCount(0);
    await page.getByRole("button", { name: "Log out" }).click();
    await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  });

  test("session persists across reload and route hash survives", async ({ page }) => {
    await login(page, "operator");
    await openRoute(page, "#/runs/run_lab", /^Run /);
    await page.reload();
    await expect(page.getByRole("heading", { name: /^Run /, level: 1 })).toBeVisible();
    await expect(page.locator(".user-name")).toHaveText("operator");
    expect(new URL(page.url()).hash).toBe("#/runs/run_lab");
  });

  test("admin sees the Users & tokens navigation entry", async ({ page }) => {
    await login(page, "admin");
    await expect(page.getByRole("link", { name: "Users & tokens" })).toBeVisible();
    await page.getByRole("link", { name: "Users & tokens" }).click();
    await expect(page.getByRole("heading", { name: "Users and tokens", level: 1 })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Users", level: 2 })).toBeVisible();
  });
});
