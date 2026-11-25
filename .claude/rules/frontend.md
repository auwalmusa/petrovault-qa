---
paths:
  - "frontend/**"
---
- React + TypeScript strict mode (`noImplicitAny: true`, zero `any`).
- Generate API client types strictly from `docs/openapi.json` via `openapi-typescript`; never hand-write API types.
- Build synchronized vertical depth tracks for GR, RHOB, NPHI, DT, RES, and Measured vs P50 TOC + shaded P10-P90 band.