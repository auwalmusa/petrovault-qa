export interface TocSample {
  depth: number;
  measured: number;
  prediction: number;
  lower: number;
  upper: number;
}

export interface LogSample {
  depth: number;
  gr: number;
  rhob: number;
  nphi: number;
  dt: number;
  resistivity: number;
}

export const fixtureWellId = "PV-DEMO-01";

export const fixtureLogs: readonly LogSample[] = Array.from({ length: 301 }, (_, i) => {
  const shale = (1 + Math.sin(i * 0.061) * 0.65 + Math.cos(i * 0.174) * 0.31) / 2;
  return {
    depth: 2180 + i * 0.4,
    gr: 27 + 116 * shale + 7 * Math.sin(i * 0.83),
    rhob: 2.69 - 0.37 * shale + 0.08 * Math.sin(i * 0.20),
    nphi: 0.065 + 0.34 * shale + 0.055 * Math.cos(i * 0.25),
    dt: 59 + 71 * shale + 7 * Math.sin(i * 0.37),
    resistivity: 10 ** (0.28 + 2.05 * (1 - shale) + 0.36 * Math.cos(i * 0.14)),
  };
});

export const fixtureToc: readonly TocSample[] = fixtureLogs.map(({ depth, gr }, i) => {
  const prediction = 0.68 + gr / 44 + 0.43 * Math.sin(i * 0.079);
  return {
    depth,
    prediction,
    measured: prediction + 0.28 * Math.cos(i * 0.31) + 0.13 * Math.sin(i * 0.72),
    lower: prediction - 0.64 - 0.15 * Math.cos(i * 0.12),
    upper: prediction + 0.78 + 0.17 * Math.sin(i * 0.086),
  };
});
