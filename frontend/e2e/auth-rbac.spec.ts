import { randomBytes } from "node:crypto";

import { expect, test, type Page } from "@playwright/test";

import {
  adminPassword,
  adminUsername,
  hasAdminCredentials,
  login,
  logout
} from "./helpers";

test.skip(!hasAdminCredentials, "Set runtime E2E Admin credentials.");

function runtimeIdentity(prefix: string, projectName: string) {
  const suffix = `${projectName}-${Date.now()}-${randomBytes(3).toString("hex")}`
    .replace(/[^a-zA-Z0-9]/g, "")
    .slice(-30);
  return {
    username: `${prefix}${suffix}`.slice(0, 60),
    password: `${prefix}-${randomBytes(24).toString("base64url")}`
  };
}

async function createUser(
  page: Page,
  identity: { username: string; password: string },
  role: "viewer" | "analyst"
) {
  await page.getByRole("button", { name: "Users" }).click();
  await expect(page.getByRole("heading", { name: "Users" })).toBeVisible();
  await page.getByLabel("Username").fill(identity.username);
  await page.getByLabel("Display name").fill(`${role} ${identity.username}`);
  await page.getByLabel("Initial password").fill(identity.password);
  await page.getByLabel("Role").first().selectOption(role);
  await page.getByRole("button", { name: "Create user" }).click();
  await expect(page.getByText("User created.")).toBeVisible();
}

test("unauthenticated direct routes return to login and logout revokes access", async ({
  page
}) => {
  await page.goto("/alerts");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await login(page, adminUsername, adminPassword, "/alerts");
  await expect(page.getByRole("heading", { name: "Alerts" })).toBeVisible();
  await logout(page);
  expect((await page.request.get("/api/stats")).status()).toBe(401);
  await page.goto("/events");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
});

test("Viewer has read-only access and cannot open Admin pages", async ({
  page
}, testInfo) => {
  const viewer = runtimeIdentity("viewer", testInfo.project.name);
  await login(page);
  await createUser(page, viewer, "viewer");
  await logout(page);
  await login(page, viewer.username, viewer.password);

  await expect(page.getByRole("button", { name: "Run detections" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Users" })).toHaveCount(0);
  await page.getByRole("button", { name: "Import Logs" }).click();
  await expect(page.getByRole("button", { name: "Upload and import" }))
    .toHaveCount(0);
  await page.goto("/admin/users");
  await expect(page.getByRole("heading", { name: "Access denied" })).toBeVisible();
  expect((await page.request.get("/api/audit-events")).status()).toBe(403);
});

test("Analyst can import, detect, summarize, and enrich but not administer", async ({
  page
}, testInfo) => {
  const analyst = runtimeIdentity("analyst", testInfo.project.name);
  await login(page);
  await createUser(page, analyst, "analyst");
  await logout(page);
  await login(page, analyst.username, analyst.password);
  await expect(page.getByRole("button", { name: "Users" })).toHaveCount(0);

  const csrfResponse = await page.request.get("/api/auth/csrf");
  const csrf = (await csrfResponse.json()).data.csrf_token;
  const ingestion = await page.request.post("/api/knowledge/ingest", {
    headers: { "X-CSRF-Token": csrf }
  });
  expect(ingestion.ok()).toBe(true);
  await page.reload();

  const sourceIp = `203.0.113.${20 + Math.floor(Math.random() * 180)}`;
  const pid = Date.now() % 800000;
  const log = [
    `Jul 29 18:00:01 host sshd[${pid}]: Failed password for ${analyst.username} from ${sourceIp} port 22 ssh2`,
    `Jul 29 18:01:01 host sshd[${pid + 1}]: Failed password for ${analyst.username} from ${sourceIp} port 22 ssh2`,
    `Jul 29 18:02:01 host sshd[${pid + 2}]: Failed password for ${analyst.username} from ${sourceIp} port 22 ssh2`,
    `Jul 29 18:03:01 host sshd[${pid + 3}]: Accepted password for ${analyst.username} from ${sourceIp} port 22 ssh2`
  ].join("\n");
  await page.getByRole("button", { name: "Import Logs" }).click();
  await page.getByLabel("Authentication log file").setInputFiles({
    name: `analyst-${pid}.log`,
    mimeType: "text/plain",
    buffer: Buffer.from(log)
  });
  await page.getByRole("button", { name: "Upload and import" }).click();
  await expect(page.getByText(/Import complete: 4 new events/)).toBeVisible();
  await page.getByRole("button", { name: "Run detections" }).click();
  await expect(page.getByText(/Detection run complete/)).toBeVisible();

  await page.getByRole("button", { name: "Alerts", exact: true }).click();
  await page.getByRole("textbox", { name: "Source IP" }).fill(sourceIp);
  await page.getByRole("button", { name: "Apply filters" }).click();
  await page.getByRole("row", { name: /Open alert/ }).first().click();
  await page.getByRole("button", { name: "Generate local summary" }).click();
  await expect(page.getByText(/\[Rule-based summary\]/)).toBeVisible();
  await page.getByRole("button", { name: "Generate local enrichment" }).click();
  await expect(page.getByText("Retrieved sources")).toBeVisible();
});

test("Admin management is audited and missing CSRF is rejected", async ({
  page
}, testInfo) => {
  const managed = runtimeIdentity("managed", testInfo.project.name);
  await login(page);
  const rejected = await page.request.post("/api/detections/run");
  expect(rejected.status()).toBe(403);
  expect(await rejected.json()).toEqual({
    success: false,
    error: "CSRF validation failed"
  });

  await createUser(page, managed, "viewer");
  await page.getByRole("button", { name: "Audit Log" }).click();
  await page.getByLabel("Action").fill("user_creation");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page.getByText("User Creation").first()).toBeVisible();
  await expect(page.getByText(managed.username)).toHaveCount(0);
});

test("temporary lockout remains generic", async ({ page }, testInfo) => {
  const locked = runtimeIdentity("locked", testInfo.project.name);
  await login(page);
  await createUser(page, locked, "viewer");
  await logout(page);

  for (let attempt = 0; attempt < 5; attempt += 1) {
    await page.getByLabel("Username").fill(locked.username);
    await page.getByLabel("Password").fill(`${randomBytes(18).toString("hex")}`);
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByRole("alert")).toHaveText(
      "Invalid username or password"
    );
  }
  await page.getByLabel("Username").fill(locked.username);
  await page.getByLabel("Password").fill(locked.password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toHaveText(
    "Invalid username or password"
  );
});

test("password change revokes every existing session", async ({
  browser,
  page
}, testInfo) => {
  const analyst = runtimeIdentity("rotate", testInfo.project.name);
  const nextPassword = `next-${randomBytes(24).toString("base64url")}`;
  await login(page);
  await createUser(page, analyst, "analyst");
  await logout(page);
  await login(page, analyst.username, analyst.password);

  const secondContext = await browser.newContext();
  const secondPage = await secondContext.newPage();
  await login(secondPage, analyst.username, analyst.password);
  expect((await secondPage.request.get("/api/stats")).ok()).toBe(true);

  await page.locator(".user-button").click();
  await page.getByLabel("Current password").fill(analyst.password);
  await page.getByLabel("New password", { exact: true }).fill(nextPassword);
  await page.getByLabel("Confirm new password").fill(nextPassword);
  await page.getByRole("button", { name: "Change password" }).click();
  await expect(page.getByText(/Password changed/)).toBeVisible();
  expect((await secondPage.request.get("/api/stats")).status()).toBe(401);

  await secondPage.goto("/");
  await secondPage.getByLabel("Username").fill(analyst.username);
  await secondPage.getByLabel("Password").fill(analyst.password);
  await secondPage.getByRole("button", { name: "Sign in" }).click();
  await expect(secondPage.getByRole("alert")).toHaveText(
    "Invalid username or password"
  );
  await secondPage.getByLabel("Password").fill(nextPassword);
  await secondPage.getByRole("button", { name: "Sign in" }).click();
  await expect(secondPage.getByText("API connected")).toBeVisible();
  await secondContext.close();
});

test("protected UI remains responsive without horizontal overflow", async ({
  page
}) => {
  await login(page);
  for (const viewport of [
    { width: 1366, height: 768 },
    { width: 768, height: 1024 },
    { width: 390, height: 844 }
  ]) {
    await page.setViewportSize(viewport);
    await page.goto("/account");
    await expect(
      page.getByRole("heading", { name: "Account security", level: 1 })
    )
      .toBeVisible();
    expect(
      await page.evaluate(
        () =>
          document.documentElement.scrollWidth >
          document.documentElement.clientWidth
      )
    ).toBe(false);
  }
});
