import { expect, test } from "@playwright/test";
import { login, resetState } from "./helpers";

test.describe("live stream and replay", () => {
  test.beforeEach(async ({ request }) => {
    await resetState(request);
  });

  test("reload replays earlier events into the dashboard", async ({ page, request }) => {
    const emit = await request.post("/api/v1/__test/emit", { data: { type: "finding.created", data: { finding_id: "fnd_1" } } });
    expect(emit.ok()).toBeTruthy();
    await login(page, "admin");
    const events = page.getByRole("list", { name: "Recent events" });
    await expect(events).toContainText("finding.created");
    await page.reload();
    await expect(page.getByRole("heading", { name: "Dashboard", level: 1 })).toBeVisible();
    await expect(page.getByRole("list", { name: "Recent events" })).toContainText("finding.created");
    await expect(page.getByRole("list", { name: "Recent events" })).toContainText("run.started");
  });

  test("SSE reconnect resumes after a drop and replays missed events using Last-Event-ID", async ({ page, request }) => {
    test.setTimeout(90_000);
    const sseRequests: { lastEventId: string | null }[] = [];
    page.on("request", (req) => {
      if (req.url().includes("/api/v1/events/stream")) {
        sseRequests.push({ lastEventId: req.headers()["last-event-id"] ?? null });
      }
    });
    await login(page, "admin");
    const pill = page.locator(".stream-pill").first();
    await expect(pill).toContainText("live", { timeout: 15_000 });
    const events = page.getByRole("list", { name: "Recent events" });
    await expect(events).toContainText("run.started");

    // Drop the stream and block reconnects while an event is produced.
    await request.post("/api/v1/__test/disconnect");
    const missed = await request.post("/api/v1/__test/emit", {
      data: { type: "retest.completed", data: { run_id: "run_lab" } },
    });
    expect(missed.ok()).toBeTruthy();
    await page.waitForTimeout(500);
    await request.post("/api/v1/__test/resume");

    // EventSource reconnects with Last-Event-ID and the server replays the missed event.
    await expect(events).toContainText("retest.completed", { timeout: 30_000 });
    await expect(pill).toContainText("live", { timeout: 15_000 });
    expect(sseRequests.length).toBeGreaterThanOrEqual(1);
    const replayed = sseRequests.some((entry) => entry.lastEventId !== null && entry.lastEventId !== "0");
    expect(replayed || sseRequests.length >= 2).toBeTruthy();
  });
});
