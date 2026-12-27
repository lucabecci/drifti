---
name: implement-spec
description: Use implement-spec for the selected repository SDD and its acceptance criteria.
---

# Implement one SDD

Follow the [playbook](../../../docs/development-playbook.md) and [index](../../../sdd/README.md).

## Context order

Load context in this order. Do not load every product document.

1. [Development Playbook](../../../docs/development-playbook.md), for workflow and agent rules.
2. The selected SDD as the implementation contract.
3. Referenced dependency SPECs, only when their public types or behavior are needed.
4. RFC-001, only for architectural boundaries relevant to the change.
5. Design System, when CLI, output, or product language is affected.
6. PRD, only when product intent remains ambiguous.

## Before coding

- Summarize the affected crates.
- Identify the acceptance criteria.
- Identify architectural risks.

## Rules

- Check dependencies and create a branch for this SDD.
- Read the linked SPEC before designing the change.
- Load RFC and Design context only when needed.
- Add automated tests for acceptance criteria when possible.
- Report deviations explicitly.
- `drifti-core` must not depend on Linux APIs, ptrace, SQLite, or CLI rendering.

## Report

- Requirements implemented.
- Affected crates.
- Tests added.
- Commands run.
- Acceptance criteria status.
- Unresolved deviations.
- Any required follow-up SPEC or RFC change.

The session that implemented the change does not declare the SPEC complete. An independent pass uses [validate-spec](../validate-spec/SKILL.md) and [security-review](../security-review/SKILL.md) before the pull request.
