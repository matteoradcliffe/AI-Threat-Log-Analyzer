import { expect, test } from "@playwright/test";
import { hasAdminCredentials, login } from "./helpers";

test.skip(!hasAdminCredentials, "Set runtime E2E Admin credentials.");

test("a clean installation requires login and opens an empty dashboard", async ({
  page
}, testInfo) => {
  test.skip(
    process.env.E2E_EXPECT_CLEAN_DB !== "1" || testInfo.project.name !== "chromium",
    "The clean-database assertion runs once during the isolated release audit."
  );
  const consoleErrors: string[] = [];
  page.on("console", (message) => {
    if (message.type() === "error") consoleErrors.push(message.text());
  });

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  const denied = await page.request.get("/api/stats");
  expect(denied.status()).toBe(401);

  await login(page);
  const statsResponse = await page.request.get("/api/stats");
  expect(statsResponse.ok()).toBe(true);
  const stats = (await statsResponse.json()).data;
  expect(stats.total_events).toBe(0);
  expect(stats.total_alerts).toBe(0);

  await expect(page.getByRole("heading", { name: "Security overview" }))
    .toBeVisible();
  await expect(page.getByText("No alerts detected")).toBeVisible();
  expect(consoleErrors).toEqual([]);
});
