# CLAUDE.md — Vigil
Windows endpoint tool, processes/connections Safe|Unknown|Malicious; design docs/ (read before milestone, doc != code: fix doc)
test: cargo fmt --all -- --check; cargo clippy --workspace --all-targets -- -D warnings; cargo test --workspace
win (elevated): cargo test -p vigil-win --features integration; ui: pnpm -C apps/ui lint && pnpm -C apps/ui test
NEVER: kernel driver/callout; delete files/registry/tasks/services automatically (disable = approval + backup, delete = second approval)
NEVER: kill/block never-kill set unless HR-001..003; AI overrides hard rule; new network call, telemetry, auto-update (allowed list: rule 10)
Secrets: API key service-only, DPAPI, never IPC/log/UI. Host strings untrusted: no shell, SQL concat, log format, AI instructions
Service crash: dynamic block filter, machine stays online; unknown apps fail closed. unsafe only vigil-win + // SAFETY:
Ambiguous / Windows API differs from docs: record in docs/, ask owner before design change
touch enforcement, policy, AI, network, secrets, any "CLAUDE.md rule N" -> read docs/gotchas/rules.md
touch consts, scores, modes, pipe, IPC, service, data dir -> read docs/gotchas/constants.md (source: crates/vigil-core/src/consts.rs)
touch crates, deps, commands, conventions, commit, milestone, done -> read docs/gotchas/code.md
