import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";

test("renders six Theia tracks with the blind-well evidence and grade legend", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("PetroVault-QA");
  await page.getByRole("link", { name: "Preview", exact: true }).click();
  const preview = page.locator("#preview");
  await expect(preview).toBeInViewport();
  await expect(preview.locator("figcaption")).toHaveText(
    "PetroVault-QA v1.0.0 inspecting real open-access Goldwyer Formation wireline logs (Theia_1: 2,657 depth samples; 43/109 = 39.4% blind-well coverage).",
  );
  await expect(preview.getByTestId("well-log-track")).toHaveCount(6);
  await expect(preview.locator(".log-title")).toHaveText(["Depth", "GR", "RHOB", "NPHI", "DT", "RES", "TOC"]);
  await expect(preview.locator('[aria-label="NPHI"] path')).toHaveAttribute("stroke-dasharray", "5 3");
  await expect(preview.locator(".interval-band")).toHaveCSS("fill", "rgb(205, 229, 223)");
  await expect(preview.locator('[aria-label="TOC"] path[stroke]')).toHaveCount(2);
  await expect(preview.getByRole("listitem")).toHaveCount(4);
});

test("copies deployment commands and exports the same BibTeX it copies", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("/");
  await page.getByRole("button", { name: "Copy PowerShell commands" }).click();
  const commands = await page.evaluate(() => navigator.clipboard.readText());
  expect(commands).toContain("git clone https://github.com/auwalmusa/petrovault-qa.git");
  expect(commands).toContain("docker compose up -d");

  await page.getByRole("link", { name: "Read the Preprint" }).click();
  await expect(page.locator("#cite")).toBeInViewport();
  await expect(page.getByText("EarthArXiv preprint: Link pending")).toBeVisible();
  await page.getByRole("button", { name: "Copy BibTeX" }).click();
  // Windows converts clipboard line endings to CRLF.
  const bib = (await page.evaluate(() => navigator.clipboard.readText())).replaceAll("\r\n", "\n");
  expect(bib).toContain("Air-Gapped Petrophysical Assurance \\& Preflight QA Workbench");
  expect(bib).toContain("doi = {10.5281/zenodo.25076662}");
  const pending = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download .bib" }).click();
  const download = await pending;
  expect(download.suggestedFilename()).toBe("petrovault-qa-1.0.0.bib");
  expect(await readFile(await download.path(), "utf8")).toBe(bib);
});

test("narrow landing page keeps navigation, tracks, and disclosures accessible", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto("/");
  await expect(page.getByRole("link", { name: "Try Browser Preview" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(375);
  await page.getByRole("link", { name: "Q&A" }).click();
  await expect(page.locator("details")).toHaveCount(5);
  await page.getByText("How is prediction uncertainty quantified?").click();
  await expect(page.locator("details[open] p")).toContainText("90% conformal bands (lower bound, prediction, upper bound)");
  await expect(page.locator("footer")).toContainText("Auwal Musa, PhD, CChem MRSC | UWE Bristol");
  await page.getByRole("link", { name: "Back to top" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toBeInViewport();
});
