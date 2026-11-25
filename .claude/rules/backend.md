---
paths:
  - "backend/**"
---
- Python 3.11+, strict type hints, Pydantic v2, async FastAPI, SQLAlchemy 2.0 typed models.
- Parameterized SQL only. Never build raw SQL strings.
- Enforce OAuth2/JWT RBAC (`viewer`, `analyst`, `admin`) and required `X-Data-Partition-ID` header on all data endpoints.
- All LAS/CSV uploads must pass physical bounds and the leakage denylist before persistence.