# SDD-008 — macOS native feasibility

[Delivery plan](README.md) · Depends on 004

## Scope

Produce a decision record and isolated local probe for macOS. Reconcile RFC-007 and SPEC-011 with Endpoint Security entitlement, signing and permissions. No default backend switch.

## Acceptance criteria

- [ ] AC-01 — Document supported versions, required privileges, distribution impact, event classes and gaps.
- [ ] AC-02 — Decide go, defer or reject.
- [ ] AC-03 — Require a separate implementation SDD for production activation.

## Verification

Compare a known child fixture to observed events. Record denied access and dropped events with incomplete coverage. If permissions are unavailable, document blocked checks and defer. Verify portable remains usable.

Record evidence for every criterion and any untested platform in the PR. Follow the [playbook](../docs/development-playbook.md).

## Rollback

Remove the probe and leave portable selection unchanged.
