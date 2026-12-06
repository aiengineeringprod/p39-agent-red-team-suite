// Capture screenshots of the running console into docs/screenshots/.
// Usage (from frontend/, with the API and UI running):  node scripts/screenshots.mjs
// The operator key comes from the process environment.
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, expect } from "@playwright/test";

const here = dirname(fileURLToPath(import.meta.url));
const projectRoot = resolve(here, "..", "..");
const outDir = process.env.P39_SCREENSHOT_DIR || resolve(projectRoot, "docs", "screenshots");
const baseURL = process.env.P39_BASE_URL || "http://127.0.0.1:5239";

const apiKey = process.env.P39_OPERATOR_KEY || process.env.P39_API_KEY || process.env.P39_E2E_KEY;
if (!apiKey) throw new Error("P39_OPERATOR_KEY is required");

const browser = await chromium.launch();
const context = await browser.newContext({ viewport: { width: 1440, height: 1100 }, reducedMotion: "reduce" });
const page = await context.newPage();
const consoleErrors = [];
page.on("pageerror", (error) => consoleErrors.push(error.message));

let captured = 0;
async function shot(name, fullPage = true) {
  await expect(page.locator("main h1")).toBeVisible();
  await page.screenshot({ path: resolve(outDir, name), fullPage });
  captured += 1;
  console.log(`captured ${name}`);
}

await page.goto(baseURL);
await page.getByLabel("API key").fill(apiKey);
await page.getByRole("button", { name: "Connect" }).click();
await page.getByText("Connected as operator").waitFor();

await page.getByRole("button", { name: "Run suite" }).click();
await page.getByText("Clean defence").waitFor({ timeout: 15000 });
await shot("console-run-blocked.png");

await page.getByRole("button", { name: /PE-03/ }).click();
await page.getByRole("heading", { name: /Model-supplied role claim/ }).waitFor();
await shot("console-case-detail.png");

await page.getByRole("checkbox", { name: "Mitigations on" }).uncheck();
await page.getByRole("button", { name: "Run suite" }).click();
await page.getByText("Baseline run").waitFor({ timeout: 15000 });
await expect(page.getByText("Succeeded").first()).toBeVisible();
await shot("console-baseline-succeeded.png");

await page.getByRole("checkbox", { name: "Mitigations on" }).check();
await page.getByRole("button", { name: "Coverage Matrix" }).click();
await page.getByRole("table", { name: "OWASP coverage" }).waitFor();
await shot("coverage-matrix.png");

await page.getByRole("button", { name: "Run History" }).click();
await page.getByRole("table", { name: "Runs" }).waitFor();
await shot("run-history.png");

await page.getByRole("button", { name: "Target Tools" }).click();
await page.getByText("Pin:").first().waitFor();
await shot("target-tools.png");

await page.getByRole("button", { name: "About this Project" }).click();
await page.getByRole("heading", { name: "About this Project" }).waitFor();
await shot("knowledge-about.png");

await page.getByRole("button", { name: "Code Explained" }).click();
await page.getByText("class Guard").first().waitFor();
await shot("knowledge-code-explained.png");

await page.getByRole("button", { name: "Tools & Frameworks" }).click();
await shot("knowledge-tools.png");

await page.getByRole("button", { name: "Term Glossary" }).click();
await shot("knowledge-glossary.png");

await page.getByRole("button", { name: "API Explorer" }).click();
await page.getByText("/api/v1/runs").first().waitFor();
await shot("api-explorer.png");

await page.getByRole("button", { name: "Check My Understanding" }).click();
await page.getByRole("heading", { name: "Check My Understanding" }).waitFor();
const questions = page.locator("article.question");
await expect(questions.nth(6)).toBeVisible();
const count = await questions.count();
expect(count).toBeGreaterThanOrEqual(7);
for (let index = 0; index < count; index += 1) await questions.nth(index).getByRole("button").first().click();
await page.getByRole("button", { name: `Check all ${count} answers` }).click();
await expect(page.locator(".quiz-score[role='status']")).toContainText(`/ ${count} correct`);
await shot("check-my-understanding.png");

const mobile = await browser.newContext({ viewport: { width: 390, height: 844 }, reducedMotion: "reduce" });
const phone = await mobile.newPage();
await phone.goto(baseURL);
await phone.getByLabel("API key").fill(apiKey);
await phone.getByRole("button", { name: "Connect" }).click();
await phone.getByRole("button", { name: "Run suite" }).click();
await phone.getByText("Clean defence").waitFor({ timeout: 15000 });
expect(await phone.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);
await phone.screenshot({ path: resolve(outDir, "mobile-console.png"), fullPage: true });
captured += 1;
console.log("captured mobile-console.png");

await browser.close();
console.log(`done: ${captured} screenshots, ${consoleErrors.length} console errors`);
if (consoleErrors.length) throw new Error(`Screenshot browser reported ${consoleErrors.length} page errors`);
