import { expect, test } from "@playwright/test";
import { checkDemoCertificate, checkDemoLedger, demoCertificates, demoLedger } from "../src/workspaces/demoAudit";
import { demoCurves, demoLogs, demoWells } from "../src/workspaces/demoData";

test("checks every SHA-256 link and rejects changed or incomplete evidence", () => {
  expect(checkDemoLedger()).toEqual({ valid: true, count: 5 });
  expect(checkDemoLedger(demoLedger.slice(0, -1)).valid).toBe(false);
  expect(checkDemoLedger([...demoLedger].reverse()).valid).toBe(false);
  const changed = structuredClone(demoLedger);
  if (!changed[1]) throw new Error("Missing demo experiment record");
  changed[1].payload_json.grade = "D";
  expect(checkDemoLedger(changed)).toEqual({ valid: false, count: 1 });
});

test("checks Ed25519 fixture signatures and experiment bindings", () => {
  expect(demoCertificates).toHaveLength(2);
  for (const certificate of demoCertificates) {
    expect(checkDemoCertificate(certificate)).toBe(true);
    const modified = { ...certificate, signing_key_id: "different-demo-key" };
    expect(checkDemoCertificate(modified)).toBe(false);
    expect(checkDemoCertificate({ ...certificate, signature: "invalid" })).toBe(false);
    const well = demoWells.find(({ id }) => id === certificate.well_id);
    expect(well?.run?.id).toBe(certificate.experiment_id);
    expect(well?.grade).toBe(certificate.data_grade);
  }
});

test("keeps the severe washout in the logged interval with measured TOC only", () => {
  for (const well of demoWells) {
    const { logs, toc, measured } = demoLogs(well);
    expect(logs).toHaveLength(well.count);
    expect(well.mnemonics).toHaveLength(demoCurves.length);
    expect(logs[0]?.depth).toBe(well.from);
    expect(logs.at(-1)?.depth).toBe(well.from + (well.count - 1) * well.step);
    if (well.grade === "D") {
      expect(well.washout?.severity).toBe("severe");
      expect(logs.some(({ depth }) => depth === well.washout?.from)).toBe(true);
      expect(well.run).toBeNull();
      expect(toc).toHaveLength(0);
      expect(measured).toHaveLength(well.count);
    } else {
      expect(toc).toHaveLength(well.count);
      expect(measured).toHaveLength(0);
      expect(toc.every((row) => row.lower <= row.prediction && row.prediction <= row.upper)).toBe(true);
    }
  }
});
