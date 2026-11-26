import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { chromium } from "@playwright/test";

const baseUrl = process.env.DEMO_BASE_URL ?? "http://127.0.0.1:8080";
const username = process.env.DEMO_USERNAME;
const password = process.env.DEMO_PASSWORD;

if (!username || !password) {
  throw new Error("Set DEMO_USERNAME and DEMO_PASSWORD before capturing screenshots.");
}

const outputDirectory = resolve(import.meta.dirname, "../../docs/screenshots");
await mkdir(outputDirectory, { recursive: true });

const browser = await chromium.launch();
const page = await browser.newPage({
  viewport: { width: 1440, height: 1000 },
  deviceScaleFactor: 1,
});

try {
  await page.goto(baseUrl, { waitUntil: "networkidle" });
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { name: "Security Overview" }).waitFor();
  await page.getByRole("region", { name: "Security summary" }).waitFor();

  await page.screenshot({
    path: resolve(outputDirectory, "dashboard-overview.png"),
    fullPage: true,
  });

  await page.getByRole("button", { name: "Alerts", exact: true }).click();
  await page.getByRole("heading", { name: "Alerts" }).waitFor();
  await page.getByRole("row", { name: "Open alert 5", exact: true }).waitFor();
  await page.screenshot({
    path: resolve(outputDirectory, "alerts-workspace.png"),
    fullPage: true,
  });

  await page.getByRole("row", { name: "Open alert 5", exact: true }).click();
  await page.getByRole("dialog").waitFor();
  await page.screenshot({
    path: resolve(outputDirectory, "alert-investigation.png"),
    fullPage: true,
  });
} finally {
  await browser.close();
}

console.log(`Portfolio screenshots saved to ${outputDirectory}`);
