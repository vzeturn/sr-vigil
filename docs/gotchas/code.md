# Code

You are implementing **Vigil**, a Windows endpoint tool that classifies every process and network connection as Safe / Unknown / Malicious, enforces policy, and optionally asks Claude for a second opinion. The full design lives in `docs/`. Read the relevant doc **before** writing code for a milestone. When code and docs disagree, stop and fix the doc in the same change.

## Workspace and dependency rules

- `vigil-core` depends on nothing OS-specific and on no other Vigil crate. All scoring/policy logic lives here and is unit-testable on Linux.
- `vigil-store`, `vigil-ipc`, `vigil-ai` depend only on `vigil-core`.
- `vigil-win` depends on `vigil-core`; the whole crate is `#![cfg(windows)]`.
- `vigil-svc` orchestrates everything; `vigilctl` talks to the service via `vigil-ipc` only.
- `apps/ui` never touches the pipe from JavaScript. The Tauri Rust side owns the pipe; React uses `invoke` and Tauri events.

## Commands

```
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                       # core/store/ipc/ai run on any OS
cargo test -p vigil-win --features integration   # Windows + elevated shell only
cargo run -p vigilctl -- status
pnpm -C apps/ui install && pnpm -C apps/ui tauri dev
pnpm -C apps/ui lint && pnpm -C apps/ui test
```

## Conventions

- Rust edition 2024, `thiserror` for library errors, `anyhow` only in binaries, `tracing` for logs (structured fields, no string-built messages).
- Public types crossing IPC derive `serde::{Serialize, Deserialize}` and match `schemas/ipc.schema.json` exactly; add a contract test that validates sample payloads against the schema.
- Rules are data (`rules/*.toml`), embedded with `include_str!`, overridable from `%ProgramData%\Vigil\rules.d\`. Adding a signal means: rule entry + doc row in `docs/03` + fixture test.
- Every enforcement action writes an audit row (hash-chained, see `docs/09`).
- UI is English only (user decision); strings still live in the i18next table in `apps/ui/src/i18n`, never inline.
- Commit small, one concern per commit, message format `area: imperative summary` (e.g. `win: add WinVerifyTrust wrapper`).

## Workflow

1. Use `/milestone Mx` to execute a milestone end-to-end; it reads the milestone's acceptance criteria and stops when all are verified.
2. Write tests first for `vigil-core` logic (fixtures in `crates/vigil-core/tests/fixtures/`).
3. Windows-only behaviour must be verifiable by an integration test or a documented manual check in `docs/11-testing.md`.
4. Before declaring done: fmt, clippy, tests, and a self-review via `/review`.
5. If a requirement is ambiguous or a Windows API behaves differently than the docs assume, record the finding in `docs/` and ask the user before changing the design.
