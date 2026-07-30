import { expect, test } from "@playwright/test";
import {
  apiMutation,
  hasAdminCredentials,
  login
} from "./helpers";

test.skip(!hasAdminCredentials, "Set runtime E2E Admin credentials.");

function uniqueLog(): {
  content: string;
  sourceIp: string;
  startFilter: string;
  endFilter: string;
} {
  const octet = 10 + Math.floor(Math.random() * 230);
  const sourceIp = `192.0.2.${octet}`;
  const pid = Date.now() % 900000;
  const slot = Math.floor(Date.now() / 1000) % (27 * 24 * 50);
  const day = 1 + Math.floor(slot / (24 * 50));
  const hour = Math.floor(slot / 50) % 24;
  const minute = slot % 50;
  const timestamp = (offset: number) =>
    `Jul ${String(day).padStart(2, "0")} ${String(hour).padStart(2, "0")}:${String(minute + offset).padStart(2, "0")}:01`;
  return {
    sourceIp,
    startFilter: `2026-07-${String(day).padStart(2, "0")}T${String(hour).padStart(2, "0")}:${String(minute).padStart(2, "0")}`,
    endFilter: `2026-07-${String(day).padStart(2, "0")}T${String(hour).padStart(2, "0")}:${String(minute + 3).padStart(2, "0")}`,
    content: [
      `${timestamp(0)} host sshd[${pid}]: Failed password for analyst from ${sourceIp} port 22 ssh2`,
      `${timestamp(1)} host sshd[${pid + 1}]: Failed password for analyst from ${sourceIp} port 22 ssh2`,
      `${timestamp(2)} host sshd[${pid + 2}]: Failed password for analyst from ${sourceIp} port 22 ssh2`,
      `${timestamp(3)} host sshd[${pid + 3}]: Accepted password for analyst from ${sourceIp} port 22 ssh2`
    ].join("\n")
  };
}

test("complete import-to-investigation journey persists and deduplicates", async ({
  page
}) => {
  const consoleErrors: string[] = [];
  page.on("console", (message) => {
    if (message.type() === "error") consoleErrors.push(message.text());
  });
  await login(page);
  const ingestion = await apiMutation(page, "/api/knowledge/ingest");
  expect(ingestion.ok()).toBe(true);
  await page.reload();
  const baselineResponse = await page.request.get("/api/stats");
  const baseline = (await baselineResponse.json()).data;
  const log = uniqueLog();

  await expect(page.getByText("API connected")).toBeVisible();
  await expect(
    page.getByRole("article").filter({ hasText: "Total events" }).getByRole("strong")
  ).toHaveText(String(baseline.total_events));

  await page.getByRole("button", { name: "Import Logs" }).click();
  await page.getByLabel("Authentication log file").setInputFiles({
    name: "e2e-auth.log",
    mimeType: "text/plain",
    buffer: Buffer.from(log.content)
  });
  await page.getByRole("button", { name: "Upload and import" }).click();
  await expect(page.getByText(/Import complete: 4 new events/)).toBeVisible();
  await expect(page.getByText("New alerts")).toBeVisible();

  await page.getByRole("button", { name: "Dashboard" }).click();
  await expect(
    page.getByRole("article").filter({ hasText: "Total events" }).getByRole("strong")
  ).toHaveText(String(baseline.total_events + 4));

  await page.getByRole("button", { name: "Events" }).click();
  await page.getByRole("textbox", { name: "Source IP" }).fill(log.sourceIp);
  await page.getByRole("textbox", { name: "Username" }).fill("analyst");
  await page.getByLabel("Event type").selectOption("failed_password");
  await page.getByLabel("Start time").fill(log.startFilter);
  await page.getByLabel("End time").fill(log.endFilter);
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page.getByText("3 shown")).toBeVisible();
  await expect(page.getByText(log.sourceIp).first()).toBeVisible();
  await page.getByRole("button", { name: "Reset" }).click();
  await expect(page.getByRole("textbox", { name: "Source IP" })).toHaveValue("");

  await page.getByRole("button", { name: "Alerts" }).click();
  await page.getByRole("textbox", { name: "Source IP" }).fill(log.sourceIp);
  await page.getByLabel("Severity").selectOption("high");
  await page.getByLabel("Start time").fill(log.startFilter);
  await page.getByLabel("End time").fill(log.endFilter);
  await page.getByRole("button", { name: "Apply filters" }).click();
  const alertRow = page.getByRole("row", { name: /Open alert/ }).first();
  await expect(alertRow).toBeVisible();
  await alertRow.click();
  await expect(page.getByRole("dialog")).toContainText(log.sourceIp);
  await page.getByRole("button", { name: "Generate local summary" }).click();
  await expect(page.getByText(/\[Rule-based summary\]/)).toBeVisible();
  await page.getByRole("button", { name: "Generate local enrichment" }).click();
  await expect(page.getByRole("heading", { name: /Related MITRE ATT&CK/ }))
    .toBeVisible();
  await expect(page.getByText(/Retrieved sources/)).toBeVisible();
  await expect(page.getByText(/MITRE ATT&CK/).last()).toBeVisible();
  const sourceLinks = page.getByRole("link", { name: "Open official source" });
  for (let index = 0; index < await sourceLinks.count(); index += 1) {
    await expect(sourceLinks.nth(index)).toHaveAttribute("href", /^https?:\/\//);
  }
  await page.getByRole("button", { name: "Close alert details" }).click();
  await page.reload();
  await page.getByRole("textbox", { name: "Source IP" }).fill(log.sourceIp);
  await page.getByLabel("Severity").selectOption("high");
  await page.getByLabel("Start time").fill(log.startFilter);
  await page.getByLabel("End time").fill(log.endFilter);
  await page.getByRole("button", { name: "Apply filters" }).click();
  await page.getByRole("row", { name: /Open alert/ }).first().click();
  await expect(page.getByText(/\[Rule-based summary\]/)).toBeVisible();
  await expect(page.getByRole("heading", { name: /Related MITRE ATT&CK/ }))
    .toBeVisible();
  await page.getByRole("button", { name: "Close alert details" }).click();
  const statsBeforeDuplicate = (
    await (await page.request.get("/api/stats")).json()
  ).data;

  await page.getByRole("button", { name: "Import Logs" }).click();
  await page.getByLabel("Authentication log file").setInputFiles({
    name: "e2e-auth.log",
    mimeType: "text/plain",
    buffer: Buffer.from(log.content)
  });
  await page.getByRole("button", { name: "Upload and import" }).click();
  await expect(
    page.getByText("Import complete: 0 new events, 4 duplicates.")
  ).toBeVisible();
  await expect(
    page.locator(".import-result-grid div").filter({ hasText: "New alerts" })
  ).toContainText("0");
  const statsAfterDuplicate = (
    await (await page.request.get("/api/stats")).json()
  ).data;
  expect(statsAfterDuplicate.total_alerts).toBe(statsBeforeDuplicate.total_alerts);

  await page.reload();
  await expect(page.getByText("API connected")).toBeVisible();
  await page.getByRole("button", { name: "Import Logs" }).click();
  await expect(page.getByText("e2e-auth.log").first()).toBeVisible();
  const persisted = await page.request.get("/api/stats");
  expect((await persisted.json()).data.total_events).toBe(
    baseline.total_events + 4
  );
  expect(consoleErrors).toEqual([]);
});

test("invalid, empty, oversized, mixed, and unavailable states are safe", async ({
  page
}) => {
  await login(page);
  await page.getByRole("button", { name: "Import Logs" }).click();
  await page.getByLabel("Authentication log file").setInputFiles({
    name: "invalid.csv",
    mimeType: "text/csv",
    buffer: Buffer.from("not a log")
  });
  await expect(page.getByText(/Choose a .log or .txt/)).toBeVisible();

  await page.getByLabel("Authentication log file").setInputFiles({
    name: "empty.log",
    mimeType: "text/plain",
    buffer: Buffer.alloc(0)
  });
  await expect(page.getByText("The selected file is empty.")).toBeVisible();

  const oversized = await apiMutation(page, "/api/imports", {
    multipart: {
      file: {
        name: "oversized.log",
        mimeType: "text/plain",
        buffer: Buffer.alloc(10 * 1024 * 1024 + 1, "x")
      }
    }
  });
  expect(oversized.status()).toBe(413);
  await page.reload();

  const mixedPid = Date.now() % 900000;
  const mixed = [
    `Jul 30 15:00:01 host sshd[${mixedPid}]: Failed password for user from 203.0.113.240 port 22 ssh2`,
    "<b>unsupported content</b>"
  ].join("\n");
  await page.getByLabel("Authentication log file").setInputFiles({
    name: "mixed-e2e.log",
    mimeType: "text/plain",
    buffer: Buffer.from(mixed)
  });
  await page.getByRole("button", { name: "Upload and import" }).click();
  await expect(page.getByText(/Import complete: 1 new events/)).toBeVisible();
  const historyRow = page.getByRole("row", { name: /Open import/ }).first();
  await historyRow.click();
  await expect(page.getByText(/Unsupported SSH authentication log format/))
    .toBeVisible();
  await expect(page.getByText("<b>unsupported content</b>")).toBeVisible();

  await page.route("**/api/**", (route) => route.abort());
  await page.reload();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await expect(page.getByText(/API unavailable/).first()).toBeVisible();
});
