export interface TocSample {
  depth: number;
  measured: number | null;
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
