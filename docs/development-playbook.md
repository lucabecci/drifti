# Development playbook

## Start from the repository

Read [AGENTS.md](../AGENTS.md), the [SDD index](../sdd/README.md), the selected contract and relevant crate instructions. Use the requested SDD or the first ready entry. Check merged dependencies and existing PRs before starting. No ticket, external status change or Atlassian session is required.

Confluence holds product direction and historical RFCs. Keep execution details in Git. Preserve accepted architecture and security invariants. If a contract conflicts with an accepted decision, document and resolve the decision before implementing it.

## Delivery

1. Start from current main in a clean branch named `<type>/sdd-<NNN>-<slug>`. Use a separate worktree for concurrent work and preserve unrelated changes.
2. Link the contract in the PR. Use [implement-spec](../.agents/skills/implement-spec/SKILL.md) and [rust-systems](../.agents/skills/rust-systems/SKILL.md). Keep one delivery per PR and use English Conventional Commits.
3. Write deterministic acceptance and negative tests. For Rust changes run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace --all-targets`. Record platform and any skipped checks. For docs check links and consistency.
4. Run independent [validation](../.agents/skills/validate-spec/SKILL.md) and [security review](../.agents/skills/security-review/SKILL.md). Include affected crates, criterion-by-criterion results, commands, sanitized evidence, risks, unresolved deviations and rollback in the PR. Never infer success from missing evidence.
5. Update the index in the implementation PR with evidence and newly eligible successors. Only merged changes count as delivered. Use a fresh branch for the next SDD.
