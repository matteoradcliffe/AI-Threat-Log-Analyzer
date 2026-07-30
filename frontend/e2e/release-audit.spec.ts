import { expect, test, type Page } from "@playwright/test";
import { hasAdminCredentials, login } from "./helpers";

test.skip(!hasAdminCredentials, "Set runtime E2E Admin credentials.");

function observePageErrors(page: Page) {
  const errors: string[] = [];
  page.on("console", (message: { type(): string; text(): string }) => {
    if (message.type() === "error") errors.push(message.text());
  });
  page.on("pageerror", (error: Error) => errors.push(error.message));
  return errors;
}

test("direct routes and responsive layouts remain usable", async ({ page }) => {
  const pageErrors = observePageErrors(page);
  const routes = [
    ["/", "Security overview", "Dashboard"],
    ["/events", "Authentication events", "Events"],
    ["/alerts", "Alert investigation", "Alerts"],
    ["/imports", "Import SSH logs", "Import Logs"]
  ] as const;

  for (const [path, heading, navigation] of routes) {
    if (path === "/") {
      await login(page);
    } else {
      await page.goto(path);
    }
    await expect(page.getByRole("heading", { name: heading, level: 1 }))
      .toBeVisible();
    await expect(page.getByRole("button", { name: navigation }))
      .toHaveAttribute("aria-current", "page");
  }

  for (const viewport of [
    { width: 1366, height: 768 },
    { width: 1024, height: 768 },
    { width: 390, height: 844 }
  ]) {
    await page.setViewportSize(viewport);
    await page.goto("/imports");
    await expect(page.getByRole("button", { name: "Import Logs" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Upload and import" }))
      .toBeVisible();
    const pageOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > document.documentElement.clientWidth
    );
    expect(pageOverflow).toBe(false);
  }
  expect(pageErrors).toEqual([]);
});

test("invalid filters, missing records, and missing AI configuration are safe", async ({
  page
}) => {
  const pageErrors = observePageErrors(page);
  await login(page);
  const missing = await page.request.get("/api/alerts/999999999");
  expect(missing.status()).toBe(404);
  expect(await missing.json()).toEqual({
    success: false,
    error: "Alert not found"
  });

  await page.goto("/events");
  const limit = page.getByRole("spinbutton", { name: "Limit" });
  await limit.fill("0");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(
    page.getByText("Limit must be a whole number between 1 and 1000.")
  ).toBeVisible();

  const alertsResponse = await page.request.get("/api/alerts?limit=1");
  const alerts = (await alertsResponse.json()).data;
  test.skip(alerts.length === 0, "An alert is required after the import journey.");
  await page.goto("/alerts");
  await page.getByRole("row", { name: new RegExp(`Open alert ${alerts[0].id}`) })
    .click();
  await page.getByRole("button", { name: "Generate AI summary" }).click();
  await expect(page.getByRole("alert").first())
    .toContainText(/Missing AI configuration|AI configuration is missing/);
  const unexpectedErrors = pageErrors.filter(
    (message) =>
      !message.includes(
        "Failed to load resource: the server responded with a status of 400"
      )
  );
  expect(unexpectedErrors).toEqual([]);
});
