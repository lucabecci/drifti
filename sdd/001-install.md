# SDD-001 — Source installation and CI

[Delivery plan](README.md) · Depends on —

## Scope

Make the existing Cargo path the primary install. Audit target-specific dependencies in the workspace, gate Linux imports and dependencies with cfg, and document Rust, linker, SQLite and PATH requirements per host. Keep native Linux tests.

## Acceptance criteria

- [ ] AC-01 — From clean Linux x64, macOS arm64 and Windows x64 runners clone, run `cargo install --path crates/drifti-cli --locked --root <temp>` and invoke the installed binary outside the checkout.
- [ ] AC-02 — Check help, init twice without overwriting a sentinel contract, and doctor with an explicit unsupported observation result until 003 lands.

## Verification

Run workspace tests and smoke jobs on all three hosts. Capture OS, Rust version and exit codes. Fail CI on a missing binary or Linux regression. Verify the README path without --root on a disposable account.

Record evidence for every criterion and any untested platform in the PR. Follow the [playbook](../docs/development-playbook.md).

## Rollback

Restore previous CI and install instructions. Keep user configuration.
