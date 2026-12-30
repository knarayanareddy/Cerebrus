import { expect, type APIRequestContext, type Page } from "@playwright/test";

export const USERS = {
  admin: { username: "admin", password: "admin-password-123" },
  operator: { username: "operator", password: "operator-password-123" },
  approver: { username: "approver", password: "approver-password-123" },
  viewer: { username: "viewer", password: "viewer-password-123" },
} as const;

export type RoleName = keyof typeof USERS;

/** Reset the fake control plane fixture state (events, runs, findings, jobs, tokens). */
export async function resetState(request: APIRequestContext): Promise<void> {
  const response = await request.post("/api/v1/__test/reset");
  expect(response.ok()).toBeTruthy();
}

/** Sign in through the console login form and wait for the dashboard. */
export async function login(page: Page, role: RoleName): Promise<void> {
  await page.goto("/");
  await page.getByLabel("Username").fill(USERS[role].username);
  await page.getByLabel("Password").fill(USERS[role].password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard", level: 1 })).toBeVisible();
}

/** Return a session token for direct API assertions. */
export async function apiToken(request: APIRequestContext, role: RoleName): Promise<string> {
  const response = await request.post("/api/v1/auth/login", { data: USERS[role] });
  expect(response.status()).toBe(200);
  const payload = await response.json();
  return String(payload.token);
}

/** Open a console hash route and wait for the given page heading. */
export async function openRoute(page: Page, hash: string, heading: string | RegExp): Promise<void> {
  await page.goto(`/${hash}`);
  await expect(page.getByRole("heading", { name: heading, level: 1 })).toBeVisible();
}
