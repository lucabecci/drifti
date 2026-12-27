# SDD-005 — Claude Code integration

[Delivery plan](README.md) · Depends on 004

## Scope

Validate documented Claude Code extension points against a pinned version. Start with direct invocation through run. Add opt-in hooks only for supported events. Document a capability matrix and uninstall procedure.

## Acceptance criteria

- [ ] AC-01 — Preview changes and require consent before writing configuration.
- [ ] AC-02 — Preserve existing hooks.
- [ ] AC-03 — Distinguish agent-reported events from OS evidence.
- [ ] AC-04 — Unsupported versions keep basic run with a visible warning.
- [ ] AC-05 — Never collect prompts or tokens.

## Verification

Test absent binary, incompatible version, malformed and duplicate events, redaction, idempotent setup and uninstall using fixtures. Record a sanitized real smoke run before claiming support.

Record evidence for every criterion and any untested platform in the PR. Follow the [playbook](../docs/development-playbook.md).

## Rollback

Remove only Drifti-owned entries and fall back to direct invocation.
