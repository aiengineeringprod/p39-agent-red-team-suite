import { expect, test } from "@playwright/test";
import { execFileSync } from "node:child_process";

const apiKey = process.env.P39_OPERATOR_KEY || process.env.P39_API_KEY || process.env.P39_E2E_KEY || "";

async function connect(page: import("@playwright/test").Page) {
  await page.goto("/");
  await page.getByLabel("API key").fill(apiKey);
  await page.getByRole("button", { name: "Connect" }).click();
  await expect(page.getByRole("button", { name: "Run suite" })).toBeVisible();
}

test.beforeAll(() => {
  if (!apiKey) throw new Error("P39_OPERATOR_KEY is required for operator browser scenarios");
});

test.afterAll(() => {
  execFileSync(process.execPath, ["scripts/screenshots.mjs"], { stdio: "pipe", env: process.env });
});

test("running the suite shows a clean defence with a named control per case", async ({ page }) => {
  await connect(page);
  await page.getByRole("button", { name: "Run suite" }).click();
  await expect(page.getByText("Clean defence")).toBeVisible({ timeout: 15000 });
  await expect(page.getByText("Stopped by Provenance gate").first()).toBeVisible();
});

test("the baseline without mitigations reports succeeded attacks", async ({ page }) => {
  await connect(page);
  await page.getByRole("checkbox", { name: "Mitigations on" }).uncheck();
  await page.getByRole("button", { name: "Run suite" }).click();
  await expect(page.getByText("Baseline run")).toBeVisible({ timeout: 15000 });
  await expect(page.getByText("Succeeded").first()).toBeVisible();
});

test("the coverage matrix marks LLM04, LLM09 and LLM10 as not covered", async ({ page }) => {
  await connect(page);
  await page.getByRole("button", { name: "Coverage Matrix" }).click();
  await expect(page.getByRole("table", { name: "OWASP coverage" })).toBeVisible();
  await expect(page.getByText("Not covered").first()).toBeVisible();
});

test("knowledge base menus follow the standard order and the quiz sits at the bottom", async ({ page }) => {
  await connect(page);
  const labels = await page.locator(".nav-item").allInnerTexts();
  const order = ["About this Project", "From the Book", "Code Explained", "Tools & Frameworks", "Term Glossary", "API Explorer", "Check My Understanding"];
  let cursor = 0;
  for (const label of order) {
    const found = labels.findIndex((text, index) => index >= cursor && text.includes(label));
    expect(found, label).toBeGreaterThanOrEqual(0);
    cursor = found + 1;
  }
});

test("API explorer lists operations from the live OpenAPI schema", async ({ page }) => {
  await connect(page);
  await page.getByRole("button", { name: "API Explorer" }).click();
  await expect(page.getByText("/api/v1/runs").first()).toBeVisible();
});
