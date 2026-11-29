# Goldwyer Benchmark Field Pack (`T-18`)

Canning Basin (Western Australia) benchmark pack assembled for `petrovault-qa` from WAPIMS / GSWA homogenised well logs and Rock-Eval datasets.

## Included Wells (4)

| Well | LAS File | Depth Interval (`lasio`) | Rock-Eval File | Non-Null `TOC` |
| :--- | :--- | :--- | :--- | :--- |
| `Theia 1` | `raw/las/Theia_1.las` | `0.0-1640.9 m` (`10768` rows) | `raw/rock_eval/Theia_1_rock_eval.xlsx` | `109` (`1206.64-1610.55 m`) |
| `Looma 1` | `raw/las/Looma_1.las` | `0.5-2535.9 m` (`49911` rows) | `raw/rock_eval/Looma_1_rock_eval.xlsx` | `14` (`1288.3-2046.6 m`) |
| `Nicolay 1` | `raw/las/Nicolay_1.las` | `0.0-3512.4 m` (`23048` rows) | `raw/rock_eval/Nicolay_1_rock_eval.xlsx` | `91` (`180.0-3522.3 m`) |
| `Solanum 1` | `raw/las/Solanum_1.las` | `0.0-831.2 m` (`5455` rows) | `raw/rock_eval/Solanum_1_rock_eval.xlsx` | `102` (`228.0-813.5 m`) |

## Raw File Checksums (`MANIFEST.sha256`)

- `raw/las/Looma_1.las`: `b818125335f89e7d8a194158a6592f7b3e6753f1a24a7924a996de4142e895f2`
- `raw/las/Nicolay_1.las`: `079e8d3740c7eedff23b1429afb3a9327d87c311e20c74296301c43c1dfcdb37`
- `raw/las/Solanum_1.las`: `816261e375112bd694efac7da8ef61c4936e2d5c27ca8927f494768279a1d7f4`
- `raw/las/Theia_1.las`: `c45c8b22413e9a7f51929a7e548088805b43b3b48b52835dc22284f960d3ac61`
- `raw/rock_eval/Looma_1_rock_eval.xlsx`: `78b2150f06013d5f51ce856e5262264de7d02b6e11172c2887a43ab41bc8e746`
- `raw/rock_eval/Nicolay_1_rock_eval.xlsx`: `fea5bf5c9b16a831152ed9ad51f0584194246d33dbf0ddfa4acaf9b3f061cf68`
- `raw/rock_eval/Solanum_1_rock_eval.xlsx`: `02b2ed632b98dcb33281df6c11c5feb47e1340e18eb45546007ef9d543800cae`
- `raw/rock_eval/Theia_1_rock_eval.xlsx`: `4085a58857f2a86f4f7cd54962efc67b1ccb694f3adbcc70c71cdb4dee646b6c`

## Notes & Known Loader Behavior

- All files in `raw/` are kept unmodified from source downloads so `MANIFEST.sha256` remains a strict byte-for-byte record.
- `Theia 1`, `Nicolay 1`, and `Solanum 1` each start at `0.0 m` (`1` row at `<= 0.0 m`) before stepping to `0.1524 m` (`0.5 ft`). `backend.app.petrophysics.loader.load_las` enforces `0.0 < DEPTH_M < 15000.0` and raises `DepthValidationError` if a `0.0 m` row is present.
- `Solanum 1` has `0` non-null `NEUT` rows in the LAS file while retaining `GR`, `DENS`, `DTC`, `RESD`, `CAL`, `BS`, and `102` Rock-Eval `TOC` rows.
- `Looma 1` includes `CGR`, `GR`, and `SGR` in its LAS curves (`0.508-2535.936 m`), which causes `load_las` to raise `AmbiguousMappingError` when multiple source curves map to canonical `GR`.
