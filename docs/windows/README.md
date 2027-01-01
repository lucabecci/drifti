# Windows native observation feasibility

This directory holds **non-secret** feasibility records and validation references for evaluating native Windows observation (Event Tracing for Windows — ETW).

## Repository artifacts

| File | Purpose |
|------|---------|
| [native-feasibility-decision.md](native-feasibility-decision.md) | Decision record (`DEFER`), ETW provider/privilege/loss analysis, and activation gates |

## Scripts

| Script | Role |
|--------|------|
| [`../../scripts/windows/run-feasibility-probe.ps1`](../../scripts/windows/run-feasibility-probe.ps1) | Isolated local Windows ETW feasibility probe runner |
| [`../../scripts/windows/etw-feasibility-probe.c`](../../scripts/windows/etw-feasibility-probe.c) | Standalone Win32 ETW probe source (outside the Rust workspace) |
