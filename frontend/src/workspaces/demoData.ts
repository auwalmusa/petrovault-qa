import type { LogSample, TocSample } from "./wellLogFixture";
import theia from "./theia.json" with { type: "json" };

export const demoPartition = "nnpc-rti-demo";
export type Grade = "A" | "B" | "C" | "D";
export const gradeMeaning: Record<Grade, string> = {
  A: "Full production use",
  B: "Production with monitoring",
  C: "Research and validation only",
  D: "Training and production certification blocked",
};

export function readGrade(value: unknown): Grade | null {
  return value === "A" || value === "B" || value === "C" || value === "D" ? value : null;
}

interface DemoRun {
  id: string;
  name: string;
  row: DemoMetrics;
  blind: DemoMetrics;
}

export interface DemoMetrics {
  r2: number;
  rmse: number;
  mae: number;
  coverage: number;
  importance: readonly number[];
}

export interface Washout {
  severity: "minor" | "severe";
  from: number;
  to: number;
  ratio: number;
}

interface DemoWell {
  id: string;
  source: string;
  role: string;
  interpretation: string;
  grade: Grade;
  from: number;
  step: number;
  count: number;
  washout: Washout | null;
  run: DemoRun | null;
  mnemonics: readonly string[];
}

const syntheticMnemonics = ["DEPTH", "GR", "RHOB", "NPHI", "DT", "RES_DEEP", "CALI", "MEASURED_TOC"];

export const demoWells: readonly [DemoWell, ...DemoWell[]] = [
  {
    id: "Theia_1", source: "Goldwyer benchmark", role: "Domain Shift Audit", grade: "C",
    interpretation: "Blind-well TOC prediction with 90% conformal bands (lower bound, prediction, upper bound). Isolates inter-well domain shift (39.4% coverage) so exploration teams flag overconfident intervals before coring or drilling decisions.",
    from: theia.from, step: theia.step, count: theia.rows.length, washout: null,
    mnemonics: ["DEPTH", "GR", "DENS", "NEUT", "DTC", "RESD", "CAL", "MEASURED_TOC"],
    run: {
      id: "b4a63a28-4291-4b83-b964-47e9469abd22", name: "Goldwyer TOC benchmark",
      row: { r2: 0.91, rmse: 0.36, mae: 0.27, coverage: 0.94, importance: [0.41, 0.31, 0.25, 0.16, 0.13] },
      blind: { r2: -0.434, rmse: 1.33, mae: 0.91, coverage: 222 / 288, importance: [0.29, 0.26, 0.33, 0.17, 0.10] },
    },
  },
  {
    id: "SYN_WELL_01", source: "Synthetic Frontier", role: "Clean Baseline", grade: "A",
    interpretation: "Synthetic baseline well passing all physical-bounds, caliper, and target-leakage checks (Assurance Grade A).",
    from: 1500, step: 0.5, count: 120, mnemonics: syntheticMnemonics,
    washout: null,
    run: {
      id: "393b32f8-d525-4a01-b276-75b9886db411", name: "Frontier TOC baseline",
      row: { r2: 0.94, rmse: 0.31, mae: 0.23, coverage: 0.93, importance: [0.47, 0.34, 0.23, 0.18, 0.11] },
      blind: { r2: 0.71, rmse: 0.69, mae: 0.48, coverage: 0.88, importance: [0.39, 0.32, 0.25, 0.18, 0.12] },
    },
  },
  {
    id: "SYN_WELL_GRADE_D_WASHOUT", source: "Synthetic Frontier", role: "Negative QA Stress Test", grade: "D",
    interpretation: "Intentional washout test (1,522.5–1,525.5 m, CALI/BS = 1.75x). Borehole caving corrupts density/neutron logs so they mimic organic matter; PetroVault-QA assigns Grade D and blocks model certification until remediated.",
    from: 1510, step: 0.5, count: 120, mnemonics: syntheticMnemonics,
    washout: { severity: "severe", from: 1522.5, to: 1525.5, ratio: 1.75 },
    run: null,
  },
];

export const demoCurves = [
  ["DEPTH_M", "m", "Measured depth"],
  ["GR", "gAPI", "Gamma ray"],
  ["RHOB", "g/cm³", "Bulk density"],
  ["NPHI", "v/v", "Neutron porosity"],
  ["DT", "µs/ft", "Compressional sonic"],
  ["RES_DEEP", "Ω·m", "Deep resistivity"],
  ["CALI", "in", "Caliper"],
  ["MEASURED_TOC", "wt%", "Measured target"],
] as const;

export const demoFeatures = ["GR", "RES_DEEP", "DT", "RHOB", "NPHI"] as const;

export function demoLogs(well: DemoWell): { logs: LogSample[]; toc: TocSample[]; measured: { depth: number; measured: number }[] } {
  // Goldwyer QC field pack, 1206–1611 m. Protocol B, seed 42, LightGBM defaults.
  // Only the fold holding out Theia (W005872) predicts these rows. Rock-Eval TOC is sparse.
  if (well.id === "Theia_1") {
    const logs: LogSample[] = [];
    const toc: TocSample[] = [];
    theia.rows.forEach(({ gr, rhob, nphi, dt, resistivity, measured, lower, prediction, upper }, i) => {
      const depth = well.from + i * well.step;
      logs.push({ depth, gr, rhob, nphi, dt, resistivity });
      toc.push({ depth, measured, lower, prediction, upper });
    });
    return { logs, toc, measured: [] };
  }
  const logs = Array.from({ length: well.count }, (_, i) => {
    const depth = well.from + i * well.step;
    const shale = 0.5 + 0.32 * Math.sin(i * 0.13) + 0.16 * Math.cos(i * 0.39);
    const washout = well.washout && depth >= well.washout.from && depth <= well.washout.to ? well.washout : null;
    return {
      depth,
      gr: 28 + 104 * shale + 8 * Math.sin(i * 0.83),
      rhob: 2.7 - 0.44 * shale + 0.06 * Math.sin(i * 0.4) - (washout?.severity === "severe" ? 0.31 : washout ? 0.05 : 0),
      nphi: 0.04 + 0.38 * shale + 0.045 * Math.cos(i * 0.50),
      dt: 60 + 65 * shale + 9 * Math.sin(i * 0.57),
      resistivity: 10 ** (0.34 + 1.9 * (1 - shale) + 0.43 * Math.cos(i * 0.24)),
    };
  });
  const measured = logs.map(({ depth, gr }, i) => ({
    depth, measured: 0.66 + gr / 43 + 0.29 * Math.cos(i * 0.57) + 0.15 * Math.sin(i * 0.92),
  }));
  const toc = well.run ? measured.map((row, i) => {
    const prediction = row.measured + 0.36 * Math.sin(i * 0.21);
    return { ...row, prediction, lower: prediction - 0.62, upper: prediction + 0.74 };
  }) : [];
  return { logs, toc, measured: well.run ? [] : measured };
}
