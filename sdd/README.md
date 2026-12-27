# Drifti v0.2 delivery plan

[Product plan](https://lucabecci.atlassian.net/wiki/spaces/~5e5ee73f27b3910afc2fba2c/pages/23920641/Drifti+v0.2+Experiencia+multiplataforma+y+plan+de+entrega+por+SDD) · [Workflow](../docs/development-playbook.md)

These are implementation contracts, not shipped features. Begin with 001. A dependency is satisfied only by merged, verified work. Independent rows may proceed concurrently after their dependencies land. Update status and link evidence in the implementation PR.

| SDD | Priority | Deliverable | Depends on | Status |
| --- | --- | --- | --- | --- |
| 001 | P0 | [Source installation and CI](001-install.md) | — | Ready |
| 002 | P0 | [Backend selection and coverage](002-backend.md) | 001 | Planned |
| 003 | P0 | [Portable workspace changes](003-portable.md) | 002 | Planned |
| 004 | P0 | [First run and terminal report](004-run.md) | 003 | Planned |
| 005 | P1 | [Claude Code integration](005-claude.md) | 004 | Planned |
| 006 | P1 | [Codex integration](006-codex.md) | 004 | Planned |
| 007 | P1 | [Local report export](007-reports.md) | 004 | Planned |
| 008 | P2 | [macOS native feasibility](008-macos.md) | 004 | Planned |
| 009 | P2 | [Windows native feasibility](009-windows.md) | 004 | Planned |

## Release gate

Ship the portable preview only after 001–004 pass on the advertised hosts. Report partial coverage explicitly. Keep native Linux regression checks. Invite five external developers across the three hosts, target four unaided installs and three repeat users within seven days. Record feedback voluntarily, without background telemetry.

## Adding a contract

Use the next number and a stable slug. Include dependencies, scope, observable acceptance criteria, negative tests, evidence and rollback. Separate proposed behavior from verified behavior.
