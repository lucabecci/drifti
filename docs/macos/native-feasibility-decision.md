# macOS Native Observation Feasibility Decision Record

- **Status:** Decided
- **Decision:** **DEFER**
- **Default backend on macOS:** Unchanged (`portable` workspace-change backend, `INCOMPLETE` coverage)
- **Production activation gate:** Requires a separate dedicated implementation specification and pull request after all signing, entitlement, and technical gates are closed.

---

## 1. Decision Summary

Drifti **defers** production native macOS observation (`drifti-observer-macos`) and keeps the `portable` workspace-change backend as the default on macOS.

Native macOS observation via Apple's Endpoint Security (ES) framework is technically viable for process and filesystem notifications **only** under Apple-approved restricted entitlements, Developer ID signing, notarization, and elevated/system-extension privileges. On a standard SIP-enabled macOS developer machine without an Apple-granted `com.apple.developer.endpoint-security.client` entitlement, Endpoint Security client creation fails closed (`ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED`), and Endpoint Security alone does not cover network `connect`/`listen` observation.

Therefore:

1. **No default backend switch** is made on macOS; `drifti doctor` and `drifti run` continue selecting `portable` with explicit `INCOMPLETE` coverage.
2. **No `drifti-observer-macos` crate** is introduced in this decision record.
3. **Production activation** is strictly gated behind a separate implementation specification once all external Apple prerequisites and technical gates below are satisfied with reproducible signed evidence under SIP.

---

## 2. Supported Versions and Architectures

| Target | Feasibility Status | Notes |
|--------|--------------------|-------|
| **macOS 14+ (Sonoma) on Apple silicon (`arm64`)** | Candidate test baseline | Tested on `macOS 14.3.1 (23D60) arm64` with SIP enabled (`Xcode` macOS SDK `EndpointSecurity.h` + `libEndpointSecurity.tbd`). Not an advertised native support claim. |
| **macOS on Intel (`x86_64`)** | Untested / unadvertised | Requires dedicated test evidence before advertising support. |
| **Rosetta 2 translated workloads** | Untested / unadvertised | Process/exec attribution under Rosetta requires explicit validation. |
| **macOS < 14** | Out of scope | Excluded from candidate baseline. |

---

## 3. Required Privileges, Entitlements, and Signing

Running a native Endpoint Security observer under System Integrity Protection (SIP enabled — disabling SIP is explicitly rejected) requires:

1. **Restricted Apple entitlement:** `com.apple.developer.endpoint-security.client` granted by Apple for a specific Apple Developer Team ID. Ad-hoc signed binaries cannot obtain this entitlement under SIP.
2. **Privileged execution boundary:** Either:
   - A signed host `.app` bundle shipping a System Extension (`com.apple.developer.system-extension.install`) approved once by a local administrator, communicating over authenticated local IPC with an unprivileged `drifti` CLI, **or**
   - A descendants-only ES client topology (requires SDK/runtime verification under SIP for whether it satisfies Drifti's unprivileged-CLI trust boundary without elevating the observed child).
3. **Full Disk Access (TCC):** Required for ES clients to avoid `ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED` when subscribing to filesystem/process events.
4. **Separate Network Extension capability:** Required if native macOS observation is expected to cover network `connect`/`listen` events (`NEFilterDataProvider` / `NETransparentProxyProvider`), with its own entitlement, provisioning profile, and user approval flow.

---

## 4. Distribution Impact

| Distribution Channel | Portable Backend (`drifti run`) | Native macOS Observer (ES + NE) |
|----------------------|---------------------------------|---------------------------------|
| `cargo install --path crates/drifti-cli --locked` | **Works out of the box** (only Xcode Command Line Tools required) | **Not sufficient** — Cargo cannot embed Apple provisioning profiles, restricted entitlements, or notarized System Extensions |
| Signed `.app` / `.pkg` / `.dmg` | Optional | **Mandatory** — requires Apple Developer Program membership, Developer ID Application certificate, provisioning profiles, hardened runtime, and Apple notarization |
| CI reproducibility | Standard `macos-latest` GitHub Actions | Requires maintainer-managed signing certificates and notarization credentials in a secret store |

Keeping `portable` as the default preserves Drifti's zero-account, zero-signing `cargo install` developer experience on macOS while leaving a clean architectural boundary for a future signed native lane.

---

## 5. Event Classes and Coverage Gaps

Reconciling RFC-007 and SPEC-011 against Endpoint Security and Network Extension capabilities:

| Capability Domain | Native macOS Mechanism | Expected Fidelity | Known Gaps / Coverage Impact |
|-------------------|------------------------|-------------------|------------------------------|
| **Process execution** | `ES_EVENT_TYPE_NOTIFY_EXEC`, `FORK`, `EXIT` | High when entitled and unmuted | Asynchronous queue can drop events under load; any `global_seq_num` gap must degrade execution coverage monotonically to `INCOMPLETE`. |
| **Filesystem read / write / metadata** | `ES_EVENT_TYPE_NOTIFY_OPEN`, `CREATE`, `WRITE`, `RENAME`, `UNLINK`, `TRUNCATE`, `STAT` | Partial / notification-only | ES `NOTIFY` events report observed notifications rather than full Linux `ptrace` syscall entry/exit pairs; failed access attempts and default ES muted paths create blind spots requiring an explicit indeterminate observation outcome so uncertain events never become learned `Capability` authority. |
| **Network connect / listen** | Separate Network Extension adapter (not ES) | **Blocked / unverified** | Endpoint Security does not provide full socket `connect()` / `listen()` telemetry. Mapping flow arrival, failed connects, and idle listeners without inspecting payload content or introducing enforcement verdicts remains unproven. Missing network keeps full verification blocked (`UNSUPPORTED` / `INCOMPLETE`). |
| **Enforcement / policy verdicts** | None (`NOTIFY` only, no `ES_AUTH_*`) | Detection-oriented | Drifti remains detection-oriented; ES `AUTH` callbacks and blocking NE verdicts are out of scope for observation. |

### Rejected Shortcuts

The following alternatives are explicitly rejected for production verification (consistent with RFC-007):

- Parsing `eslogger` CLI output in production
- `DTrace` or any workflow requiring `csrutil disable` (SIP off)
- `DYLD_INSERT_LIBRARIES` interposition (bypassed by SIP/hardened runtime and static binaries)
- `FSEvents`-only verification (lossy, coalesced, lacks process attribution)
- Packet capture of arbitrary user traffic
- Treating advisory agent-reported hooks (`claude-code` / `codex`) as OS evidence

---

## 6. Reconciliation with RFC-007 and SPEC-011 Gates

| Gate | Requirement | Current Status | Blocker |
|------|-------------|----------------|---------|
| **G1** (ES process/FS/drain proof) | Signed ES client observes controlled child fixture under SIP; exact subscriptions, mute behavior, and `seq_num` drop handling verified | **Blocked** | Requires G3 (`com.apple.developer.endpoint-security.client` grant + signed binary) |
| **G2** (Network feasibility) | Metadata-only Network Extension proves connect, failed connect, and idle listen attribution without content capture | **Blocked** | Requires NE capability profile and lab validation |
| **G3** (Entitlement & signing) | Apple entitlement granted, Developer ID cert + provisioning profile active, signed runtime start under SIP | **Pending account holder** | External Apple Developer approval (see [signing-prerequisites.md](signing-prerequisites.md) and [account-holder-entitlement-request.md](account-holder-entitlement-request.md)) |
| **G4** (Topology & OS ratification) | Maintainer ratifies classic System Extension vs descendants client, minimum OS/arch, and per-action matrix | **Pending G1–G3** | Cannot ratify without G1–G3 runtime evidence |

---

## 7. Isolated Local Probe Evidence (Sanitized)

An isolated local probe is provided at [`scripts/macos/es-feasibility-probe.c`](../../scripts/macos/es-feasibility-probe.c) and executed via [`scripts/macos/run-feasibility-probe.sh`](../../scripts/macos/run-feasibility-probe.sh). It is completely outside the Rust workspace and does not alter `drifti-core`, `drifti-observer`, or `drifti-cli`.

### Probe Run on SIP-Enabled macOS Host

```text
=== Host Metadata ===
os: macOS 14.3.1 (23D60)
arch: arm64
uid: 501
sip: System Integrity Protection status: enabled.

=== Compile Isolated ES Probe ===
compiled: ok

=== Signing & Entitlements Inspection ===
=== codesign -dv ===
Format=Mach-O thin (arm64)
Signature=adhoc
TeamIdentifier=not set
=== entitlements (XML) ===
=== spctl assess (may fail for ad-hoc) ===

=== Endpoint Security Probe Execution ===
es_new_client_result: ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED (5)
coverage: incomplete
observed_exec_events: 0
observed_fs_events: 0
dropped_events: 0
blocked_reason: Endpoint Security client creation denied (ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED)
probe_exit_code: 10
status: blocked (missing Apple Endpoint Security entitlement, root privilege, or Full Disk Access)
```

### Blocked Checks Recorded

- **Child fixture event comparison (ES):** Blocked by `ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED (5)` (no Apple `com.apple.developer.endpoint-security.client` entitlement, non-root standard user, ad-hoc signature under SIP). Coverage reported honestly as `incomplete` with `0` observed events.
- **Network Extension connect/listen probe:** Blocked pending Apple Network Extension capability grant.

### Portable Backend Usability Verification (Same Host)

Verified outside the repository on `macOS 14.3.1 (23D60) arm64`:

- `drifti doctor`: `status: ok`, `ready: true`, `store: open`, `backend: portable (requested: auto)`, fallback: `Native process observation is unsupported on macos (Linux ptrace is required).`
- `drifti run --backend portable -- /bin/sh -c "printf 'hello' > probe.txt"`: exited `0`, `coverage: incomplete`, `evidence: 1 added, 0 modified, 0 deleted` (`+ probe.txt`), explicit `not observed` limitations listed.

---

## 8. Requirements for Production Activation

Production activation of native macOS observation **must** happen in a **separate implementation specification and pull request** only after:

1. Apple grants `com.apple.developer.endpoint-security.client` and G3 sanitized signing evidence is recorded per [g3-evidence-template.md](g3-evidence-template.md).
2. G1 runtime evidence proves controlled child-fixture observation, sequence-gap drop degradation to `INCOMPLETE`, and clean teardown under SIP.
3. G2 resolves network connect/listen feasibility (or explicitly records network as `UNSUPPORTED` with matching verification semantics).
4. G4 ratifies the final topology, minimum OS/architecture, and support manifest.
5. `drifti-observer-macos` is added behind the existing `drifti-observer` trait boundary without leaking Darwin/ES types into `drifti-core`, and default backend selection switches only after full end-to-end verification passes.

---

## 9. Rollback

Because this work is strictly isolated to documentation and a standalone local probe script:

- Deleting `scripts/macos/es-feasibility-probe.c`, `scripts/macos/run-feasibility-probe.sh`, and `docs/macos/native-feasibility-decision.md` (and removing the two index rows in `docs/macos/README.md`) completely rolls back the change.
- `drifti`'s portable backend selection, CLI commands, and workspace crates remain completely unchanged.
