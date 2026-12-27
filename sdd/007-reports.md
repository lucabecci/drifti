# SDD-007 — Local report export

[Delivery plan](README.md) · Depends on 004

## Scope

Add explicit offline HTML export from a versioned sanitized report model shared with the terminal. Default to counts and redacted paths. No hosted service, external resources or telemetry.

## Acceptance criteria

- [ ] AC-01 — Preserve coverage, source, skips and exit status.
- [ ] AC-02 — Escape untrusted filenames, omit environment, argv, prompts and transcripts.
- [ ] AC-03 — Refuse accidental overwrite.

## Verification

Open a fixture offline, compare counts with terminal output and test hostile markup, secret canaries, incomplete runs and unwritable destinations.

Record evidence for every criterion and any untested platform in the PR. Follow the [playbook](../docs/development-playbook.md).

## Rollback

Disable export and retain terminal reports.
