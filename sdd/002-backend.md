# SDD-002 — Backend selection and coverage

[Delivery plan](README.md) · Depends on 001

## Scope

Use the existing Observer boundary. Define auto, portable and linux selections for run and doctor. Keep policy and OS dependencies outside each other. Reserve native macOS and Windows for later decisions.

## Acceptance criteria

- [ ] AC-01 — Auto prefers usable Linux tracing, otherwise reports the reason and selects portable when available.
- [ ] AC-02 — Explicit unavailable requests fail before spawn.
- [ ] AC-03 — Never retry a started child.
- [ ] AC-04 — Preserve existing observe and verify behavior.

## Verification

Table-test OS, permission denial, unavailable portable adapter and explicit overrides with fake probes. Assert doctor and run agree, no double spawn, and incomplete evidence never produces a clean verification.

Record evidence for every criterion and any untested platform in the PR. Follow the [playbook](../docs/development-playbook.md).

## Rollback

Disable automatic selection and retain explicit existing Linux commands.
