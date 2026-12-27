# SDD-003 — Portable workspace changes

[Delivery plan](README.md) · Depends on 002

## Scope

Add drifti-observer-portable. Snapshot regular files under a canonical workspace before and after one child. Compare transient content digests in memory. Exclude .git, .drifti and secrets by default. Skip symlinks and junctions. Bound traversal, bytes and runtime with documented limits.

## Acceptance criteria

- [ ] AC-01 — Report sorted relative paths added, modified and deleted as workspace deltas, never attributed reads or network events.
- [ ] AC-02 — Always mark INCOMPLETE.
- [ ] AC-03 — Surface skipped files, concurrent changes as a limitation and truncation.
- [ ] AC-04 — Never feed snapshots into trusted policy learning.

## Verification

Run temp-directory fixtures on all hosts for equal-size edits, deletion, empty diff, ignored secrets, escape links, inaccessible paths, budget exhaustion and nonzero child status. Assert no raw content, absolute paths or digests persist.

Record evidence for every criterion and any untested platform in the PR. Follow the [playbook](../docs/development-playbook.md).

## Rollback

Remove portable registration. Doctor must report unsupported where native observation is unavailable.
