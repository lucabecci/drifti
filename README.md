# Drifti

Capability contracts and drift detection for AI agents.

Drifti learns what an AI agent actually needs, turns that into an explicit capability contract, and detects when later behavior drifts outside it.

Know when your agents cross the line.

Authored and maintained by Luca Becci.

## Status

The workspace ships `drifti-core`, `drifti-observer`, `drifti-observer-linux`, `drifti-observer-portable`, `drifti-store`, and the **`drifti` CLI**.

| Platform | CLI install (`cargo install`) | `drifti run` (portable workspace deltas) | Native process observation (`observe`, `verify`) |
|----------|-------------------------------|------------------------------------------|--------------------------------------------------|
| **Linux x86_64** | Supported | Supported (prefers `linux` tracing, falls back to `portable`) | Supported (`ptrace` + `/proc`) |
| **macOS arm64** | Supported | Supported (`portable`, `INCOMPLETE` coverage) | Unsupported (`drifti doctor --backend linux` reports unsupported) |
| **Windows x86_64** | Supported | Supported (`portable`, `INCOMPLETE` coverage) | Unsupported (`drifti doctor --backend linux` reports unsupported) |

## Install from source

Cargo installation from source is the primary developer installation path:

```sh
git clone https://github.com/lucabecci/drifti.git
cd drifti
cargo install --path crates/drifti-cli --locked
```

Verify the installed binary from any directory outside the checkout:

```sh
drifti --help
drifti init
drifti doctor
```

From the repository checkout (or any workspace directory by passing the script's path), run the local credential-free demo:

```sh
drifti run -- sh ./examples/local-demo/demo.sh
```

On Windows PowerShell:

```powershell
drifti run -- pwsh -NoProfile -File .\examples\local-demo\demo.ps1
```

Repeated `drifti init` calls initialize `.drifti/` without overwriting an existing `drifti.yaml`. `drifti run` inherits interactive terminal streams, stores no transcripts, never auto-writes `drifti.yaml`, and prints a summary report showing the selected backend, coverage, elapsed time, exit status, workspace evidence, and what could not be observed.

To export a self-contained offline HTML report (counts and redacted paths only, zero external resources or telemetry, refusing to overwrite existing files):

```sh
drifti run --report-html ./drifti-report.html -- ./examples/local-demo/demo.sh
```

### Prerequisites by platform

- **All platforms**:
  - **Rust 1.84+** (`rustup` / `cargo`) and `git`.
  - **SQLite**: bundled via `rusqlite` and compiled from source during `cargo install`; no separate system `libsqlite3` package is required, but a host C compiler and linker are needed.
  - **PATH**: ensure Cargo's binary directory is on `PATH` (`$HOME/.cargo/bin` on Linux and macOS, `%USERPROFILE%\.cargo\bin` on Windows).
- **Linux x86_64**:
  - C compiler and linker (for example `build-essential` on Debian/Ubuntu or equivalent `gcc`/`cc` toolchain).
  - Linux kernel with `ptrace` and `/proc` access for `observe` and `verify`. See [docs/linux/README.md](docs/linux/README.md).
- **macOS arm64**:
  - Xcode Command Line Tools (`xcode-select --install`) for `cc` and the Apple linker.
  - `drifti run` uses the portable workspace-change backend (`INCOMPLETE` coverage); native observation is not supported yet (`drifti doctor --backend linux` reports `Unsupported`).
- **Windows x86_64**:
  - Visual Studio Build Tools with the **Desktop development with C++** workload (MSVC C compiler and linker).
  - `drifti run` uses the portable workspace-change backend (`INCOMPLETE` coverage); native observation is not supported yet (`drifti doctor --backend linux` reports `Unsupported`).

### Workspace checks

```sh
cargo test --workspace --all-targets --locked
```

## Quick start (Linux)

```sh
drifti init
drifti doctor
drifti observe -- ./your-command
drifti learn
drifti generate --write   # review drifti.yaml before trusting
drifti verify -- ./your-command
```

Traces stay under `.drifti/` locally. Put the reviewed contract in `drifti.yaml` and commit it like any other policy file.

## What it does

Drifti sits between observation and enforcement. It answers what authority an agent should have, and whether that authority changed. It does not replace a sandbox, and it is not a coding agent.

```text
Observe → Learn → Capability contract → Verify → Detect drift
```

The trust boundary is deterministic. An LLM is never required to use Drifti, and it never approves a capability or changes a trusted contract.

## Workspace

| Crate | Role |
|-------|------|
| `drifti-core` | Capabilities, policy, contracts, learning, drift |
| `drifti-observer` | Platform-neutral observation types |
| `drifti-observer-linux` | Linux ptrace backend |
| `drifti-observer-portable` | Cross-platform workspace-change backend |
| `drifti-store` | SQLite execution history |
| `drifti-cli` | `drifti` command |

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

`SPDX-License-Identifier: MIT OR Apache-2.0`

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

## Community

- [Claude Code integration](docs/integrations/claude-code.md)
- [Codex CLI integration](docs/integrations/codex.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Security policy](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Guidance for coding agents](AGENTS.md)
- [Development Playbook](docs/development-playbook.md)
- [LLM-readable index](llms.txt)
