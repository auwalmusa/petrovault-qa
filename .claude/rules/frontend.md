---
paths:
  - "frontend/**"
---
- React + TypeScript strict mode (`noImplicitAny: true`, zero `any`).
- Generate API client types strictly from `docs/openapi.json` via `openapi-typescript`; never hand-write API types.
- Build synchronized vertical depth tracks for GR, RHOB, NPHI, DT, RES, and Measured TOC vs `prediction` + shaded `lower_90`-`upper_90` band (90% nominal conformal interval).