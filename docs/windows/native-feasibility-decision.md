# Windows Native Observation Feasibility Decision Record

- **Status:** Decided
- **Decision:** **DEFER**
- **Default backend on Windows:** Unchanged (`portable` workspace-change backend, `INCOMPLETE` coverage)
- **Production activation gate:** Requires a separate dedicated implementation specification and pull request after live Windows x64 ETW validation, privilege-separation design, and distribution signing are ratified.

---

## 1. Decision Summary

Drifti **defers** production native Windows observation (`drifti-observer-windows`) and keeps the `portable` workspace-change backend as the default on Windows.

While Windows provides documented Event Tracing for Windows (ETW) kernel providers for process, file, and network telemetry, enabling those providers requires **Administrator / `SYSTEM` session rights**, introduces **lossy asynchronous event delivery** (`EventsLost` / `RealTimeBuffersLost`), has **incomplete attribution and failed-connect/idle-listen gaps**, and cannot be delivered through an unprivileged `cargo install` workflow without either elevating the developer shell (breaking privilege separation) or shipping a code-signed Windows Service installer.

Therefore:

1. **No default backend switch** is made on Windows; `drifti doctor` and `drifti run` continue selecting `portable` with explicit `INCOMPLETE` coverage.
2. **No `drifti-observer-windows` crate** is introduced in this decision record.
3. **Production activation** is strictly gated behind a separate implementation specification once live Windows x64 ETW probe evidence, privilege-separated service architecture, and distribution prerequisites are satisfied.

---

## 2. Supported Versions and Architectures

| Target | Feasibility Status | Notes |
|--------|--------------------|-------|
| **Windows 10 (22H2+) / Windows 11 (23H2+) on `x86_64`** | Candidate test baseline | Target for future ETW validation. Not an advertised native support claim. |
| **Windows on `arm64`** | Untested / unadvertised | Requires dedicated test evidence before advertising support. |
| **Windows < 10 / Server legacy builds** | Out of scope | Excluded from candidate baseline. |

---

## 3. Documented ETW Providers Evaluated

| Capability Domain | Documented ETW Provider | Provider GUID | Expected Fidelity | Known Gaps / Coverage Impact |
|-------------------|-------------------------|---------------|-------------------|------------------------------|
| **Process execution** | `Microsoft-Windows-Kernel-Process` | `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}` | High for start/stop when session is unthrottled | Windows aggressively recycles PIDs; lineage attribution must key on `(PID, CreateTime)`. Missed start events under buffer loss break descendant tracking and force `INCOMPLETE`. |
| **Filesystem read / write / metadata** | `Microsoft-Windows-Kernel-File` | `{EDD08927-9CC4-4E65-B970-C2560FB5C289}` | Partial / high volume | Requires correlating `FileObject` handles against `NameCreate` / `FileRundown` events to recover paths; pre-existing handles or lost rundown events produce unresolved paths. High I/O bursts increase `EventsLost`. |
| **Network connect / listen** | `Microsoft-Windows-Kernel-Network` | `{7DD42A49-5329-4832-8DFD-43D979153A88}` | Partial | Emits TCP/UDP connect, accept, and data events, but failed `connect()` attempts and idle `listen()` sockets are not uniformly proven without supplemental Winsock/WFP correlation, and DPC-deferred completions can drop process attribution. |

---

## 4. Required Privileges and Session Rights

1. **Kernel ETW session creation (`StartTraceW` + `EnableTraceEx2`):**
   - Standard non-elevated developer accounts fail closed with `ERROR_ACCESS_DENIED (5)`.
   - Membership in `BUILTIN\Performance Log Users` permits starting user-mode ETW sessions, but enabling `Microsoft-Windows-Kernel-*` providers still requires **Administrator** or `NT AUTHORITY\SYSTEM` privileges.
2. **Privilege separation requirement:**
   - Running `drifti` directly in an elevated Administrator shell risks elevating the observed coding agent child process unless the launcher explicitly drops privileges with a restricted token.
   - A production native backend therefore requires either an ACL-authenticated local Windows Service (`LocalSystem`) receiving requests from an unprivileged `drifti` CLI over a Named Pipe, or a proven de-elevated launcher boundary.
3. **System-wide ETW session limits & hygiene:**
   - Windows caps concurrent ETW logger sessions (typically 64 machine-wide). Sessions persist across process crashes unless explicitly stopped (`ControlTraceW(..., EVENT_TRACE_CONTROL_STOP)`), so crash-safe cleanup is mandatory.

---

## 5. Event Loss and Coverage Semantics

ETW is designed as an **asynchronous, non-blocking, lossy** kernel-to-user ring buffer:

- If the user-mode consumer thread (`ProcessTrace`) falls behind under burst filesystem/process load, ETW drops events and increments `EVENT_TRACE_PROPERTIES.EventsLost`, `RealTimeBuffersLost`, or `LogBuffersLost`.
- Per Drifti's coverage invariants, **any non-zero `EventsLost` or `RealTimeBuffersLost` must monotonically degrade execution coverage to `INCOMPLETE`** (never producing clean `PASSED` verification or default learned contract authority).
- Post-exit draining is required because ETW buffers flush asynchronously after the child process exits.

---

## 6. Distribution Impact

| Distribution Channel | Portable Backend (`drifti run`) | Native Windows Observer (ETW) |
|----------------------|---------------------------------|-------------------------------|
| `cargo install --path crates/drifti-cli --locked` | **Works out of the box** (unprivileged user, MSVC C++ Build Tools) | **Not sufficient for privilege-separated UX** — cannot install or register a signed Windows Service |
| Signed MSI / MSIX installer + Windows Service | Optional | **Required for production UX** — requires Authenticode code-signing certificate (to avoid SmartScreen warnings) and one-time Administrator install |

### Rejected Shortcuts

The following alternatives are explicitly rejected for production verification:

- Running the observed child workload with Administrator privileges
- Unsigned kernel minifilter drivers (blocked by Driver Signature Enforcement and HVCI)
- `ReadDirectoryChangesW`-only verification (lacks process attribution and misses reads/exec/network)
- Wrapping third-party GUI tools (`procmon`) in production
- Treating advisory agent-reported hooks as OS evidence

---

## 7. Isolated Local Probe and Verification Status

An isolated local ETW probe is provided at [`scripts/windows/etw-feasibility-probe.c`](../../scripts/windows/etw-feasibility-probe.c) and executed via [`scripts/windows/run-feasibility-probe.ps1`](../../scripts/windows/run-feasibility-probe.ps1). It lives completely outside the Rust workspace and does not touch `drifti-core`, `drifti-observer`, or `drifti-cli`.

### Blocked Checks Recorded Honestly

This decision record was authored on a **macOS `arm64`** host where native Win32 ETW APIs (`StartTraceW` / `EnableTraceEx2` / `ProcessTrace`) cannot execute directly:

- **Standard-user Windows x64 ETW probe (`ERROR_ACCESS_DENIED` control):** **Blocked** — requires a Windows 10/11 `x86_64` host with MSVC Build Tools.
- **Elevated / Service Windows x64 child-fixture event comparison & `EventsLost` capture:** **Blocked** — requires a Windows 10/11 `x86_64` host with Administrator session rights.

Per Drifti's verification discipline, native Windows ETW support is **not claimed** and remains **`DEFER`** until both blocked checks are executed and recorded on a real Windows `x86_64` host.

### Portable Backend Usability

- Portable workspace observation (`drifti-observer-portable`) remains the default on Windows with zero changes to `crates/`, `drifti doctor`, or `drifti run`, and is continuously validated on the `windows-latest` CI matrix.

---

## 8. Requirements for Production Activation

Production activation of native Windows observation **must** happen in a **separate implementation specification and pull request** only after:

1. Live Windows 10/11 `x86_64` executions of `scripts/windows/run-feasibility-probe.ps1` record sanitized evidence for both unprivileged denial (`ERROR_ACCESS_DENIED`) and elevated child-fixture observation (process, file, network counts + `EventsLost` / `RealTimeBuffersLost` handling).
2. A privilege-separated architecture (unprivileged CLI + ACL-authenticated local service, never elevating the observed child) is ratified and security-reviewed.
3. File-object path correlation, PID-reuse (`CreateTime`) lineage tracking, failed-connect/idle-listen network gaps, and monotonic `INCOMPLETE` degradation on any event loss are specified and tested with deterministic fixtures.
4. `drifti-observer-windows` is added behind the existing `drifti-observer` trait boundary without leaking Win32/ETW types into `drifti-core`, and default backend selection switches only after full end-to-end verification passes.

---

## 9. Rollback

Because this work is strictly isolated to documentation and a standalone local probe script:

- Deleting `scripts/windows/etw-feasibility-probe.c`, `scripts/windows/run-feasibility-probe.ps1`, `docs/windows/native-feasibility-decision.md`, and `docs/windows/README.md` completely rolls back the change.
- `drifti`'s portable backend selection, CLI commands, and workspace crates remain completely unchanged.
