# Constants

## Fixed constants (single source of truth: `crates/vigil-core/src/consts.rs`, mirrored in `docs/03` and `schemas/`)

| Name | Value |
|---|---|
| Score range / baseline | 0–100 / 50 |
| `SAFE_MIN` / `MALICIOUS_MAX` | 80 / 29 (score ≤ 29 is "low", still Unknown; Malicious needs a hard rule or advisor/reputation evidence) |
| Modes | `observe`, `learning`, `enforce` |
| Verdicts | `safe`, `unknown`, `malicious` |
| Decision actions | `allow`, `block`, `kill` |
| Decision scopes | `once`, `1h`, `24h`, `forever` |
| Decision apply_to | `file` (sha256 + path), `publisher`, `package_source` (same trusted source + tools folder) |
| Pipe | `\\.\pipe\vigil-control` |
| Protocol version | `1` |
| Service name | `VigilSvc` |
| Data dir | `%ProgramData%\Vigil` (ACL: SYSTEM + Administrators only) |
| CLI | `vigilctl` |
