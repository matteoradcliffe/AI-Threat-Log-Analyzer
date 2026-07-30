import { expect, test } from "@playwright/test";

import {
  adminUsername,
  hasAdminCredentials,
  login
} from "./helpers";

test.skip(!hasAdminCredentials, "Set runtime E2E Admin credentials.");

function uniqueTriageLog(projectName: string) {
  const projectOffset = { chromium: 0, firefox: 1, webkit: 2 }[projectName] ?? 3;
  const seed = Date.now() + projectOffset * 1000;
  const sourceIp = `198.51.100.${20 + (seed % 210)}`;
  const minute = 10 + (Math.floor(seed / 1000) % 35);
  const pid = seed % 800000;
  const timestamp = (offset: number) =>
    `Jul 30 21:${String(minute + offset).padStart(2, "0")}:01`;
  return {
    sourceIp,
    note: `E2E evidence note ${projectName}-${seed}`,
    content: [0, 1, 2]
      .map(
        (offset) =>
          `${timestamp(offset)} host sshd[${pid + offset}]: Failed password for triage-user from ${sourceIp} port 22 ssh2`
      )
      .join("\n")
  };
}

test("alert triage, assignment, notes, bulk actions, export, and persistence", async ({
  page
}, testInfo) => {
  const log = uniqueTriageLog(testInfo.project.name);
  await login(page);

  await page.getByRole("button", { name: "Import Logs" }).click();
  await page.getByLabel("Authentication log file").setInputFiles({
    name: `triage-${testInfo.project.name}.log`,
    mimeType: "text/plain",
    buffer: Buffer.from(log.content)
  });
  await page.getByRole("button", { name: "Upload and import" }).click();
  await expect(page.getByText(/Import complete: 3 new events/)).toBeVisible();

  await page.getByRole("button", { name: "Alerts", exact: true }).click();
  await page.getByRole("textbox", { name: "Source IP" }).fill(log.sourceIp);
  await page.getByRole("button", { name: "Apply filters" }).click();
  const row = page.getByRole("row", { name: /Open alert/ }).first();
  await expect(row).toBeVisible();
  await row.click();

  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Status").selectOption("investigating");
  await dialog.getByLabel("Disposition").selectOption("true_positive");
  await dialog.getByLabel("Assign to username").fill(adminUsername);
  await dialog.getByRole("button", { name: "Save workflow" }).click();
  await expect(page.getByText(/workflow updated/)).toBeVisible();

  await dialog.getByLabel("Add an immutable note").fill(log.note);
  await dialog.getByRole("button", { name: "Add note" }).click();
  await expect(dialog.getByText(log.note)).toBeVisible();
  await dialog.getByRole("button", { name: "Close alert details" }).click();

  await page.getByLabel("Workflow status").selectOption("investigating");
  await page.getByLabel("Assigned analyst").fill(adminUsername);
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page.getByRole("row", { name: /Open alert/ }).first()).toBeVisible();

  await page.getByLabel(/Select alert/).first().check();
  await page.getByLabel("Bulk status").selectOption("resolved");
  await page.getByLabel("Bulk disposition").selectOption("true_positive");
  await page.getByLabel("Bulk assignee").fill(adminUsername);
  await page.getByRole("button", { name: "Apply triage" }).click();
  await expect(page.getByText(/1 alert updated/)).toBeVisible();

  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: "Export CSV" }).click()
  ]);
  expect(download.suggestedFilename()).toBe("alerts.csv");

  await page.reload();
  await page.getByRole("textbox", { name: "Source IP" }).fill(log.sourceIp);
  await page.getByLabel("Workflow status").selectOption("resolved");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await page.getByRole("row", { name: /Open alert/ }).first().click();
  await expect(page.getByRole("dialog").getByText(log.note)).toBeVisible();
  await expect(page.getByRole("dialog").getByText("Resolved").first())
    .toBeVisible();
});
