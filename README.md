# PetroVault-QA

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25076662.svg)](https://doi.org/10.5281/zenodo.25076662)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-petrovault--qa.netlify.app-0F766E)](https://petrovault-qa.netlify.app)

Air-gap-ready quality assurance for well-log machine learning: LAS/CSV curve QC, a
target-leakage firewall, blind-well cross-validation with conformal prediction intervals,
a SHA-256 hash-chained audit ledger, and signed exports.

## Documentation

| Document | Contents |
|----------|----------|
| [docs/SPEC.md](docs/SPEC.md) | Engineering specification (authoritative contract) |
| [docs/openapi.json](docs/openapi.json) | API contract |
| [docs/architecture.md](docs/architecture.md) | C4 context, container and pipeline views; runtime reference |
| [docs/security.md](docs/security.md) | STRIDE threat model, trust boundaries, supply-chain controls |
| [docs/osdu.md](docs/osdu.md) | OSDU WellLog mapping and integration patterns |
| [deploy/README.md](deploy/README.md) | Deployment packaging, Helm, rollback |
| [deploy/AIRGAP_INSTALL.md](deploy/AIRGAP_INSTALL.md) | Offline installation runbook |
