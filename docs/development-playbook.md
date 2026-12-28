# Development playbook

## Scope and dependencies

Read [AGENTS.md](../AGENTS.md) and relevant crate instructions. External contributors may use a scoped public proposal with acceptance criteria. Maintainers use the assigned Confluence specification when authorized. Check dependencies and existing PRs before coding. No tracker account is required.



Confluence holds product direction and historical RFCs. Keep internal plans and links out of public changes. Preserve accepted architecture and security invariants. If a contract conflicts with an accepted decision, document and resolve the decision before implementing it.

## Delivery

1. Start from current main in a clean branch named `<type>/<slug>`. Use a separate worktree for concurrent work and preserve unrelated changes.
2. State the public scope and testable criteria in the PR. Use [implement-spec](../.agents/skills/implement-spec/SKILL.md) and [rust-systems](../.agents/skills/rust-systems/SKILL.md). Keep one delivery per PR and use English Conventional Commits.
3. Write deterministic acceptance and negative tests. For Rust changes run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace --all-targets`. Record platform and any skipped checks. For docs check links and consistency.
4. Run independent [validation](../.agents/skills/validate-spec/SKILL.md) and [security review](../.agents/skills/security-review/SKILL.md). Include affected crates, criterion-by-criterion results, commands, sanitized evidence, risks, unresolved deviations and rollback in the PR. Never infer success from missing evidence.
5. Maintainers record progress and PR evidence in the authorized specification. Mark delivered after merge and verification. Use a fresh branch for the next change.
