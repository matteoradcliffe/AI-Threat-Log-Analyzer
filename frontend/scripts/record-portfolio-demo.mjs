import { copyFile, mkdir, unlink } from "node:fs/promises";
import { resolve } from "node:path";
import { chromium } from "@playwright/test";

const baseUrl = process.env.DEMO_BASE_URL ?? "http://127.0.0.1:8080";
const username = process.env.DEMO_USERNAME;
const password = process.env.DEMO_PASSWORD;

if (!username || !password) {
  throw new Error("Set DEMO_USERNAME and DEMO_PASSWORD before recording the demo.");
}

const outputDirectory = resolve(import.meta.dirname, "../../docs/demo");
await mkdir(outputDirectory, { recursive: true });

const browser = await chromium.launch();
const context = await browser.newContext({
  viewport: { width: 1280, height: 720 },
  recordVideo: { dir: outputDirectory, size: { width: 1280, height: 720 } },
});
const page = await context.newPage();
const video = page.video();

async function caption(title, detail) {
  await page.evaluate(
    ({ titleText, detailText }) => {
      let card = document.querySelector("#portfolio-demo-caption");
      if (!card) {
        card = document.createElement("aside");
        card.id = "portfolio-demo-caption";
        Object.assign(card.style, {
          position: "fixed",
          right: "28px",
          bottom: "24px",
          zIndex: "99999",
          width: "390px",
          padding: "16px 18px",
          border: "1px solid rgba(69, 224, 214, .55)",
          borderRadius: "12px",
          background: "rgba(7, 16, 29, .94)",
          boxShadow: "0 18px 50px rgba(0, 0, 0, .45)",
          color: "#f4f8ff",
          fontFamily: "Inter, system-ui, sans-serif",
          pointerEvents: "none",
        });
        document.body.append(card);
      }
      card.innerHTML = `<strong style="display:block;color:#45e0d6;font-size:16px;margin-bottom:5px">${titleText}</strong><span style="font-size:13px;line-height:1.45;color:#c1ccdc">${detailText}</span>`;
    },
    { titleText: title, detailText: detail },
  );
}

try {
  await page.goto(baseUrl, { waitUntil: "networkidle" });
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("region", { name: "Security summary" }).waitFor();

  await caption(
    "Mini SIEM for Linux SSH",
    "Raw OpenSSH logs become normalized evidence, deterministic alerts, and a protected analyst workspace.",
  );
  await page.waitForTimeout(9000);

  await page.evaluate(() => window.scrollTo({ top: 520, behavior: "smooth" }));
  await caption(
    "Evidence-driven detection",
    "The sample produced 18 events and six findings across brute force, password spraying, account enumeration, and suspicious success-after-failure rules.",
  );
  await page.waitForTimeout(9000);

  await page.getByRole("button", { name: "Alerts", exact: true }).click();
  await page.getByRole("row", { name: "Open alert 5", exact: true }).waitFor();
  await caption(
    "Investigation queue",
    "Analysts can filter findings by severity, rule, source, and time. Every alert retains its source IP, event count, window, and summary status.",
  );
  await page.waitForTimeout(11000);

  await page.getByRole("row", { name: "Open alert 5", exact: true }).click();
  await page.getByRole("dialog").waitFor();
  await caption(
    "Critical finding: success after failures",
    "The rule ties a successful deploy login to three preceding failures from the same source—an investigation lead, not an unsupported claim of compromise.",
  );
  await page.waitForTimeout(12000);

  await page.getByRole("dialog").evaluate((dialog) => {
    dialog.scrollTo({ top: dialog.scrollHeight, behavior: "smooth" });
  });
  await caption(
    "Grounded analyst context",
    "Local explanations and FTS5 retrieval add cautious MITRE ATT&CK, CISA, and NIST context. Optional AI can explain evidence, but it never creates alerts.",
  );
  await page.waitForTimeout(12000);

  await caption(
    "Built and tested like a product",
    "Flask, React, SQLite, RBAC, CSRF protection, audit logging, Docker, 136 backend tests, 33 frontend tests, and cross-browser end-to-end coverage.",
  );
  await page.waitForTimeout(10000);
} finally {
  await context.close();
  await browser.close();
}

if (!video) throw new Error("Playwright video recording was not initialized.");
const recordingPath = await video.path();
const finalPath = resolve(outputDirectory, "ai-threat-log-analyzer-demo.webm");
if (recordingPath !== finalPath) {
  await copyFile(recordingPath, finalPath);
  await unlink(recordingPath);
}

console.log(`Portfolio demo saved to ${finalPath}`);
