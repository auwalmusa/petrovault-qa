import { generateKeyPairSync, sign } from "node:crypto";
import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";
import type { Download, Page, Route } from "@playwright/test";
import { unzipSync } from "fflate";
import type { components } from "../src/api/schema";

const partitionId = "sprint-test";
const token = "header.payload.signature";
const wellId = "WELL-001";
const rowId = "766c79db-f565-4a4b-a6d6-90f495e78040";
const blindId = "5f68bfeb-2134-460a-b344-66f75f784360";
const jobId = "098b0f0d-8103-47eb-b6f8-284093383468";
const requestId = "4b1136e5-917a-4f21-ad07-a9aa0574f567";
const timestamp = "2026-03-12T12:30:00Z";
const hash = "ad".repeat(32);
const previous = "0".repeat(64);

async function openSession(page: Page) {
  await page.getByRole("button", { name: "Session", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Data partition ID").fill(partitionId);
  await dialog.getByLabel("Access token").fill(token);
  await dialog.getByRole("button", { name: "Set session" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText(partitionId, { exact: true })).toBeVisible();
}

function assertSession(route: Route) {
  expect(route.request().headers()).toMatchObject({
    authorization: `Bearer ${token}`,
    "x-data-partition-id": partitionId,
    "x-request-id": expect.stringMatching(/^[0-9a-f-]{36}$/),
  });
}

function experiment(id: string, protocol: "A" | "B"): components["schemas"]["ExperimentResponse"] {
  const row = protocol === "A";
  const pooled = {
    n_samples: 90, n_wells: 3, rmse: row ? 0.31 : 0.83, mae: row ? 0.23 : 0.61,
    r2: { value: row ? 0.93 : 0.72, reason: null, n_samples: 90 },
    coverage_90: row ? 0.94 : 0.87, mpiw_90: 1.42,
  };
  return {
    id, protocol, status: "completed", model_type: "RandomForest",
    experiment_name: row ? "Internal row run" : "Blind-well run",
    evaluation_label: row ? "within_well_interpolation" : "blind_well", holdout_well_id: null,
    predictor_columns: ["GR", "DT"], input_manifest_sha256: hash, created_at: timestamp,
    metrics: {
      pooled_oof: pooled, per_well: [{ ...pooled, well_id: wellId }], holdout: null,
      coverage_note: "90% is nominal marginal coverage. Depth samples within a well are correlated.",
    },
    assurance: {
      data_grade: "C", passed: true, blocking_codes: [],
      flags: { leakage_firewall_passed: true, blocked_columns: [], severe_washout_intervals: 0 },
    },
  };
}

async function downloadBytes(download: Download) {
  return readFile(await download.path());
}

async function enterManualId(page: Page, label: string, value: string) {
  const field = page.locator(".resource-field").filter({ has: page.getByLabel(label, { exact: true }) });
  await field.getByRole("button", { name: "Enter ID manually" }).click();
  await field.getByLabel(label, { exact: true }).fill(value);
}

test("navigates all workspaces and synchronizes SVG track depth", async ({ page }) => {
  const errors: Error[] = [];
  const requests: string[] = [];
  page.on("pageerror", (error) => { errors.push(error); });
  page.on("request", (request) => {
    if (new URL(request.url()).pathname.startsWith("/api/")) requests.push(request.url());
  });
  await page.goto("/");
  await page.getByRole("link", { name: "Try Browser Preview" }).click();
  await expect(page).toHaveURL(/\/ingest$/);
  await page.reload();
  await expect(page.getByRole("heading", { name: "LAS Upload & Preflight QA Inspector" })).toBeVisible();
  const nav = page.getByRole("navigation", { name: "Workspaces" });
  await nav.getByRole("link", { name: "Well Logs" }).click();
  await expect(nav.getByRole("link", { name: "Well Logs" })).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("heading", { name: "Multi-Track Well-Log Viewer" })).toBeVisible();
  await expect(page.getByText("Fixture preview", { exact: true })).toBeVisible();
  const chart = page.getByTestId("well-log-svg");
  await expect(chart.getByTestId("well-log-track")).toHaveCount(5);
  await expect(chart.locator("path.interval-band")).toHaveAttribute("d", /M.+Z/);
  await expect(chart.locator("path.crossover-band")).toHaveAttribute("d", /M.+Z/);
  await chart.hover({ position: { x: 215, y: 205 } });
  const crosshair = chart.getByTestId("depth-crosshair");
  await expect(crosshair).toBeVisible();
  await expect(crosshair.locator("line")).toHaveCount(2);
  await expect(crosshair.locator("line").first()).toHaveAttribute("x2", "1012");
  await expect(page.getByTestId("depth-readout")).toHaveText(/1,5\d\d.* m$/);
  const hoveredDepth = await page.getByTestId("depth-readout").textContent();
  await chart.focus();
  await page.keyboard.press("ArrowDown");
  await expect(page.getByTestId("depth-readout")).not.toHaveText(hoveredDepth ?? "");
  await page.getByRole("button", { name: "Zoom in" }).click();
  await expect(chart).toHaveAttribute("data-zoomed", "true");
  const zoomed = await page.getByText("Visible interval").textContent();
  await page.getByRole("button", { name: "Deeper", exact: true }).click();
  await expect(page.getByText("Visible interval")).not.toHaveText(zoomed ?? "");
  await page.getByRole("button", { name: "Reset depth" }).click();
  await expect(chart).toHaveAttribute("data-zoomed", "false");
  await nav.getByRole("link", { name: "CV & SHAP" }).click();
  await expect(page.getByRole("heading", { name: "Row-CV vs Blind-Well & SHAP Comparator" })).toBeVisible();
  await nav.getByRole("link", { name: "Audit & Exports" }).click();
  await expect(page.getByRole("heading", { name: "Audit Ledger & PDF/Script Export" })).toBeVisible();
  await expect(page.getByRole("table", { name: "Hash-chained ledger" })).toBeVisible();
  await nav.getByRole("link", { name: "Upload & QA" }).click();
  await expect(page.getByRole("heading", { name: "Ingest validation", exact: true })).toBeVisible();
  expect(errors).toEqual([]);
  expect(requests).toEqual([]);
});

test("keeps the well-log tracks scrollable on a narrow viewport", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/well-logs");
  await expect(page.getByRole("heading", { name: "Multi-Track Well-Log Viewer" })).toBeVisible();
  const viewport = page.locator(".log-viewport");
  expect(await viewport.evaluate((element) => element.scrollWidth)).toBeGreaterThan(390);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
  await viewport.scrollIntoViewIfNeeded();
  const scrollLeft = await viewport.evaluate((element) => {
    element.scrollLeft = element.scrollWidth;
    return element.scrollLeft;
  });
  expect(scrollLeft).toBeGreaterThan(0);
  await expect(viewport.getByText("TOC", { exact: true })).toBeInViewport();
});

test("uploads LAS, reuses a key on retry, polls and loads experiment assurance", async ({ page }) => {
  const keys: (string | undefined)[] = [];
  let polls = 0;
  await page.route(`**/api/v1/wells/${wellId}/curves/ingest`, async (route) => {
    assertSession(route);
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["content-type"]).toMatch(/^multipart\/form-data; boundary=/);
    expect(route.request().postData()).toContain('filename="sample.las"');
    expect(route.request().postData()).toMatch(/name="file_format"\r?\n\r?\nLAS/);
    keys.push(route.request().headers()["idempotency-key"]);
    if (keys.length === 1) {
      await route.fulfill({ status: 503, json: { error: {
        code: "SERVICE_UNAVAILABLE", message: "Internal traceback must stay hidden",
        request_id: requestId, timestamp, details: [{ field: "server", issue: "internal implementation detail" }],
      } } });
      return;
    }
    await route.fulfill({ status: 202, json: { job_id: jobId, status: "pending", well_id: wellId, raw_sha256: hash, message: "Queued" } });
  });
  await page.route(`**/api/v1/ingest/jobs/${jobId}`, async (route) => {
    assertSession(route);
    polls += 1;
    await route.fulfill({ json: {
      job_id: jobId, well_id: wellId, created_at: timestamp, status: polls === 1 ? "running" : "succeeded",
      ...(polls > 1 ? { validation: {
        row_count: 301, available_mnemonics: ["GR", "DT", "MEASURED_TOC"],
        dropped_columns: ["SP"], blocked_columns: [],
        warnings: ["CALI not available; washout detection skipped"],
      } } : {}),
    } });
  });
  await page.route(`**/api/v1/experiments/${blindId}`, async (route) => {
    assertSession(route);
    await route.fulfill({ json: experiment(blindId, "B") });
  });
  await page.goto("/ingest");
  await openSession(page);
  await enterManualId(page, "Well ID", wellId);
  await page.getByLabel("Choose LAS file").setInputFiles({
    name: "sample.las", mimeType: "application/octet-stream", buffer: Buffer.from("~Version Information\nVERS. 2.0"),
  });
  await page.getByRole("button", { name: "Upload LAS", exact: true }).click();
  const alert = page.getByRole("alert");
  await expect(alert).toContainText("SERVICE_UNAVAILABLE");
  await expect(alert).toContainText(requestId);
  await expect(alert).not.toContainText("Internal traceback");
  await page.getByRole("button", { name: "Retry upload" }).click();
  await expect(page.getByText("running", { exact: true })).toBeVisible();
  await expect(page.getByText("succeeded", { exact: true })).toBeVisible();
  await expect(page.getByText("GR, DT, MEASURED_TOC")).toBeVisible();
  await expect(page.getByText("CALI not available; washout detection skipped")).toBeVisible();
  expect(keys[0]).toMatch(/^[0-9a-f-]{36}$/);
  expect(keys[1]).toBe(keys[0]);
  await page.getByRole("button", { name: "Start new upload" }).click();
  await page.getByRole("button", { name: "Upload LAS", exact: true }).click();
  await expect(page.getByText("succeeded", { exact: true })).toBeVisible();
  expect(keys[2]).toMatch(/^[0-9a-f-]{36}$/);
  expect(keys[2]).not.toBe(keys[1]);
  await enterManualId(page, "Assurance experiment ID", blindId);
  await page.getByRole("button", { name: "Load assurance" }).click();
  await expect(page.getByLabel("Context and KPIs").getByText("Grade C", { exact: true })).toBeVisible();
  await expect(page.getByText(/Research and validation only/)).toBeVisible();
  await page.reload();
  await expect(page.getByRole("switch", { name: "Interactive Demo" })).toBeChecked();
  await page.getByRole("switch", { name: "Interactive Demo" }).click();
  await expect(page.getByText("No active partition")).toBeVisible();
  await expect(page.getByText("Grade unavailable", { exact: true })).toBeVisible();
});

test("accepts a dropped LAS and displays an asynchronous leakage failure", async ({ page }) => {
  await page.route(`**/api/v1/wells/${wellId}/curves/ingest`, async (route) => {
    assertSession(route);
    expect(route.request().postData()).toContain('filename="dropped.LAS"');
    await route.fulfill({ status: 202, json: { job_id: jobId, status: "pending", well_id: wellId, raw_sha256: hash, message: "Queued" } });
  });
  await page.route(`**/api/v1/ingest/jobs/${jobId}`, async (route) => {
    await route.fulfill({ json: {
      job_id: jobId, status: "failed", well_id: wellId, created_at: timestamp,
      error: { code: "LEAKAGE_DETECTED", message: "Blocked columns detected in input",
        details: [{ field: "columns", issue: "PASSEY_DLOR matches leakage pattern" }] },
    } });
  });
  await page.goto("/ingest");
  await openSession(page);
  await enterManualId(page, "Well ID", wellId);
  const dataTransfer = await page.evaluateHandle(() => {
    const transfer = new DataTransfer();
    transfer.items.add(new File(["~Version"], "dropped.LAS"));
    return transfer;
  });
  await page.getByTestId("las-drop-zone").dispatchEvent("drop", { dataTransfer });
  await page.getByRole("button", { name: "Upload LAS", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("LEAKAGE_DETECTED");
  await expect(page.getByRole("alert")).toContainText("PASSEY_DLOR matches leakage pattern");
  await expect(page.getByText("Leakage firewall flagged blocked proxies.")).toBeVisible();
});

test("loads live TOC predictions separately from the fixture curves", async ({ page }) => {
  await page.route(`**/api/v1/experiments/${blindId}/predictions?*`, async (route) => {
    assertSession(route);
    const params = new URL(route.request().url()).searchParams;
    expect(params.get("well_id")).toBe(wellId);
    expect(params.get("set")).toBe("holdout");
    await route.fulfill({ json: {
      experiment_id: blindId, set: "holdout", holdout_well_id: wellId, evaluation_label: "blind_well", summary: {},
      predictions: [2200, 2201, 2202].map((depth_m) => ({
        well_id: wellId, depth_m, measured_toc: 2.5, prediction: 2.3, lower_90: 1.8, upper_90: 2.8, residual: 0.2,
      })),
    } });
  });
  await page.goto("/well-logs");
  await openSession(page);
  await enterManualId(page, "Experiment ID", blindId);
  await enterManualId(page, "Well ID", wellId);
  await page.getByLabel("Evaluation set").selectOption("holdout");
  await page.getByRole("button", { name: "Load live TOC" }).click();
  await expect(page.getByText("Live API · TOC")).toBeVisible();
  await expect(page.getByText("TOC · Reserved holdout · 3 samples")).toBeVisible();
  await expect(page.getByTestId("well-log-track")).toHaveCount(1);
  await expect(page.getByTestId("well-log-svg").locator("path.interval-band")).toBeVisible();
  await page.getByRole("button", { name: "Show fixture preview" }).click();
  await expect(page.getByTestId("well-log-track")).toHaveCount(5);
});

test("compares pooled CV metrics and renders global and per-well TreeSHAP", async ({ page }) => {
  for (const [id, protocol] of [[rowId, "A"], [blindId, "B"]] satisfies [string, "A" | "B"][]) {
    await page.route(`**/api/v1/experiments/${id}`, async (route) => {
      assertSession(route);
      await route.fulfill({ json: experiment(id, protocol) });
    });
  }
  await page.route(`**/api/v1/experiments/${blindId}/shap?*`, async (route) => {
    assertSession(route);
    const params = new URL(route.request().url()).searchParams;
    if (params.get("scope") === "well") {
      expect(params.get("well_id")).toBe(wellId);
      await route.fulfill({ json: { shap_values: [
        { depth_m: 2200, shap_DT: 0.45, shap_GR: -0.13 },
        { depth_m: 2201, shap_DT: -0.19, shap_GR: 0.23 },
      ] } });
    } else {
      expect(params.get("scope")).toBe("global");
      await route.fulfill({ json: {
        feature_importance: [{ feature: "DT", mean_abs_shap: 0.42 }, { feature: "GR", mean_abs_shap: 0.25 }],
        shap_values_summary: { total_samples: 90, features: ["DT", "GR"] },
      } });
    }
  });
  await page.goto("/experiments");
  await openSession(page);
  await enterManualId(page, "Row-CV experiment ID", rowId);
  await enterManualId(page, "Blind-Well experiment ID", blindId);
  await page.getByRole("button", { name: "Compare runs" }).click();
  const comparison = page.getByRole("table", { name: "Pooled out-of-fold comparison" });
  await expect(comparison.getByRole("row", { name: /R²/ })).toContainText("+0.210");
  await expect(comparison.getByRole("row", { name: /Conformal coverage/ })).toContainText("+7.0 pp");
  await expect(page.getByText("Potential leakage inflation.", { exact: true })).toBeVisible();
  await expect(page.getByRole("img", { name: "TreeSHAP feature importance bars" }).locator("rect")).toHaveCount(2);
  await page.getByLabel("SHAP well", { exact: true }).selectOption(wellId);
  await page.getByRole("button", { name: "Load well SHAP" }).click();
  await expect(page.getByRole("img", { name: "TreeSHAP per-well beeswarm" }).locator("circle")).toHaveCount(4);
});

test("checks the audit chain, verifies a certificate signature and downloads both exports", async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(crypto, "randomUUID", { value: undefined });
    Object.defineProperty(crypto, "subtle", { value: undefined });
  });
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  // Keys are inserted in RFC 8785 order so the test signer is independent of the app.
  const certificate = {
    anchored_checkpoint: { record_hash: hash, sequence: 4 },
    data_grade: "B", experiment_id: blindId, metrics: { "10": 0.6, "2": 0.8 },
    signature_algorithm: "Ed25519", signing_key_id: "test-export-key",
  };
  const canonical = JSON.stringify(certificate).replace('"2":0.8,"10":0.6', '"10":0.6,"2":0.8');
  const signature = sign(null, Buffer.from(canonical), privateKey).toString("base64");
  const pdf = "%PDF-1.4\n%Test certificate\n%%EOF\n";
  const fileNames = ["predictor_template.py", "predictor_config.json", "fitted_pipeline.joblib", "requirements.lock",
    "parity_fixture.parquet", "parity_expected.json", "bundle_manifest.json", "bundle_manifest.sig"];
  await page.route("**/api/v1/audit/ledger?*", async (route) => {
    assertSession(route);
    const params = new URL(route.request().url()).searchParams;
    expect(params.get("limit")).toBe("25");
    const offset = Number(params.get("offset"));
    await route.fulfill({ json: {
      entries: [{
        sequence: offset + 1, event_id: requestId, actor_id: "test-actor", action: "experiment.complete",
        resource_type: "experiment", resource_id: blindId, payload_hash: hash, prev_hash: previous,
        record_hash: hash, created_at: timestamp,
      }],
      pagination: { total: 26, limit: 25, offset },
    } });
  });
  await page.route("**/api/v1/audit/ledger/verify", async (route) => {
    assertSession(route);
    expect(route.request().method()).toBe("POST");
    expect(route.request().postData()).toBe('{"from_sequence":1,"to_sequence":null}');
    await route.fulfill({ json: {
      valid: true, verification_scope: "full", verified_entries: 5, last_sequence: 5,
      latest_checkpoint: { sequence: 4, signature_valid: true, matches_ledger: true },
      unanchored_tail: { from_sequence: 5, to_sequence: 5, count: 1 }, verification_timestamp: timestamp,
    } });
  });
  let tamper = false;
  await page.route(`**/api/v1/experiments/${blindId}/export/certificate?*`, async (route) => {
    assertSession(route);
    const format = new URL(route.request().url()).searchParams.get("format");
    if (format === "pdf") {
      await route.fulfill({ contentType: "application/pdf", body: pdf });
    } else {
      expect(format).toBe("json");
      await route.fulfill({ json: { certificate: { ...certificate, data_grade: tamper ? "A" : "B", signature } } });
    }
  });
  await page.route(`**/api/v1/experiments/${blindId}/export/script?*`, async (route) => {
    assertSession(route);
    expect(new URL(route.request().url()).searchParams.get("include_real_rows")).toBe("false");
    await route.fulfill({ json: {
      experiment_id: blindId, verification: { parity_gate_passed: true, fixture_kind: "synthetic" },
      files: Object.fromEntries(fileNames.map((name) => [name, Buffer.from(name).toString("base64")])),
    } });
  });
  await page.goto("/audit");
  await openSession(page);
  await page.getByRole("button", { name: "Load ledger" }).click();
  const table = page.getByRole("table", { name: "Hash-chained ledger" });
  await expect(table.getByText("experiment.complete")).toBeVisible();
  await expect(table.getByText(hash, { exact: true }).last()).toBeVisible();
  await page.getByRole("button", { name: "Next page" }).click();
  await expect(table.getByRole("rowheader", { name: "#26" })).toBeVisible();
  await page.getByRole("button", { name: "Verify chain" }).click();
  await expect(page.getByText("Chain verified", { exact: true })).toBeVisible();
  await expect(page.getByText("Unanchored tail · 1 record")).toBeVisible();
  await enterManualId(page, "Export experiment ID", blindId);
  await page.getByLabel("Trusted Ed25519 export public key").fill(publicKey.export({ type: "spki", format: "pem" }).toString());
  await page.getByRole("button", { name: "Verify certificate signature" }).click();
  await expect(page.getByText(/Ed25519 certificate signature verified/)).toBeVisible();
  tamper = true;
  await page.getByRole("button", { name: "Verify certificate signature" }).click();
  await expect(page.getByText(/Ed25519 certificate signature could not be verified/)).toBeVisible();
  const [pdfDownload] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: "Download PDF certificate" }).click(),
  ]);
  expect(pdfDownload.suggestedFilename()).toBe(`certificate-${blindId}.pdf`);
  expect((await downloadBytes(pdfDownload)).toString()).toBe(pdf);
  const [zipDownload] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: "Download parity script bundle" }).click(),
  ]);
  expect(zipDownload.suggestedFilename()).toBe(`prediction-parity-${blindId}.zip`);
  const zip = unzipSync(await downloadBytes(zipDownload));
  expect(Object.keys(zip).sort()).toEqual([...fileNames].sort());
  expect(Buffer.from(zip["predictor_template.py"] ?? []).toString()).toBe("predictor_template.py");
});

test("runs all demo workspaces offline and gates Grade D across the selected well", async ({ page, context }) => {
  await page.setViewportSize({ width: 1024, height: 768 });
  const unexpected: string[] = [];
  await page.addInitScript(() => {
    Object.defineProperty(crypto, "subtle", { value: undefined });
  });
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.origin !== "http://127.0.0.1:4178" || url.pathname.startsWith("/api/")) unexpected.push(request.url());
  });
  await page.goto("/ingest");
  const strip = page.getByLabel("Context and KPIs");
  const partition = strip.getByTitle("goldwyer-public-demo", { exact: true });
  await expect(partition).toHaveText("goldwyer-public-demo");
  expect(await partition.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true);
  await expect(strip).toContainText("Theia_1");
  await expect(strip).toContainText("Grade C");
  await expect(strip).toContainText("Verified");
  await context.setOffline(true);
  await page.getByLabel("Demo well").selectOption("SYN_WELL_GRADE_D_WASHOUT");
  await expect(strip).toContainText("Grade D");
  await expect(page.getByText("Severe washout", { exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Open well logs" }).click();
  await expect(page.getByTestId("well-log-track")).toHaveCount(5);
  await expect(page.getByLabel("severe washout interval", { exact: true })).toBeVisible();
  await expect(page.locator(".log-legend")).not.toContainText("90% conformal");
  await page.getByRole("link", { name: "CV & SHAP" }).click();
  await expect(page.getByRole("heading", { name: "Experiment blocked at preflight" })).toBeVisible();
  await page.getByRole("link", { name: "Audit & Exports" }).click();
  await expect(page.getByText("Issuance blocked", { exact: true })).toBeVisible();
  await page.getByLabel("Demo well").selectOption("Theia_1");
  await expect(strip).toContainText("Goldwyer TOC benchmark");
  await expect(page.getByText("Signature verified", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Verify chain", exact: true }).click();
  await expect(page.getByText(/Chain verified again locally/)).toBeVisible();
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download signed demo certificate" }).click();
  const certificate = await download;
  expect(certificate.suggestedFilename()).toBe("demo-certificate-Theia_1.json");
  expect(JSON.parse(await readFile(await certificate.path(), "utf8"))).toMatchObject({
    partition_id: "goldwyer-public-demo",
    signing_key_id: expect.stringMatching(/^goldwyer-public-demo-ed25519-/),
  });
  await page.getByRole("link", { name: "CV & SHAP" }).click();
  await expect(page.getByRole("heading", { name: "Blind-Well CV", exact: true })).toBeVisible();
  const chart = page.getByRole("img", { name: "TreeSHAP feature importance bars" });
  const initial = await chart.locator("text").allTextContents();
  await page.getByRole("button", { name: "Row-CV", exact: true }).click();
  expect(await chart.locator("text").allTextContents()).not.toEqual(initial);
  expect(unexpected).toEqual([]);
});

test("discovers named live records and retains their catalog across mode switches", async ({ page }) => {
  const offsets: number[] = [];
  await page.route("**/api/v1/audit/ledger?*", async (route) => {
    assertSession(route);
    const params = new URL(route.request().url()).searchParams;
    const type = params.get("resource_type");
    const offset = Number(params.get("offset"));
    if (type === "experiment") offsets.push(offset);
    await route.fulfill({ json: {
      entries: type === "experiment" && offset === 5 ? [{
        sequence: 30, event_id: requestId, actor_id: "test-actor", action: "experiment.complete",
        resource_type: "experiment", resource_id: blindId, payload_hash: hash, prev_hash: previous,
        record_hash: hash, created_at: timestamp,
      }] : [],
      pagination: { total: type === "experiment" ? 30 : 0, limit: 25, offset },
    } });
  });
  await page.route(`**/api/v1/wells/${wellId}`, async (route) => {
    assertSession(route);
    await route.fulfill({ json: { id: jobId, tenant_id: partitionId, well_id: wellId, well_name: "Frontier appraisal", created_at: timestamp } });
  });
  await page.route(`**/api/v1/experiments/${blindId}`, async (route) => {
    assertSession(route);
    await route.fulfill({ json: experiment(blindId, "B") });
  });
  await page.goto("/ingest");
  await openSession(page);
  await page.getByRole("button", { name: "Session", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Load recent records" }).click();
  await expect(dialog.getByText(/Found 1 well and 1 experiment/)).toBeVisible();
  expect(offsets).toEqual([0, 5]);
  await dialog.getByRole("switch", { name: "Interactive Demo" }).click();
  await expect(dialog.getByRole("switch", { name: "Interactive Demo" })).toBeChecked();
  await dialog.getByRole("button", { name: "Close session settings" }).click();
  await expect(page.getByLabel("Context and KPIs")).toContainText("goldwyer-public-demo");
  await page.getByRole("switch", { name: "Interactive Demo" }).click();
  const context = page.getByLabel("Context and KPIs");
  await expect(context).toContainText(partitionId);
  await expect(page.getByLabel("Well", { exact: true }).getByRole("option", { name: "Frontier appraisal (WELL-001)" })).toHaveCount(1);
  await page.getByLabel("Assurance experiment", { exact: true }).selectOption({ label: "Blind-well run" });
  await page.getByRole("button", { name: "Load assurance" }).click();
  await expect(context).toContainText("Blind-well run");
  await expect(context).toContainText("Grade C");
  await page.getByRole("link", { name: "Well Logs" }).click();
  await expect(page.getByLabel("Experiment", { exact: true })).toHaveValue(blindId);
});
