# Codex CLI Integration

Drifti supports OpenAI Codex CLI through two complementary layers:

1. **Direct invocation (default, no hooks required):** wrap Codex with `drifti run -- codex ...`. Works on any Codex version across Linux, macOS, and Windows.
2. **Opt-in lifecycle hooks:** optionally install Drifti-owned `PreToolUse` and `PostToolUse` hooks in `.codex/hooks.json` to record sanitized, advisory `agent_reported` tool metadata alongside workspace/OS evidence.

## Pinned version compatibility

Opt-in hooks are validated against Codex CLI **`>=0.100.0, <1.0.0`** using the documented project-local `.codex/hooks.json` schema (`PreToolUse` and `PostToolUse`).

If `codex` is absent or reports a version outside this range:
- `drifti codex status` and `drifti codex setup` display a visible compatibility warning.
- Basic `drifti run -- codex ...` remains fully usable without hooks.

## Capability matrix

Agent-reported hook events are always tagged `source: agent_reported` and are strictly separate from OS-observed (`os_observed`) and portable workspace-delta (`workspace_delta`) evidence. They never grant capabilities, never auto-write `drifti.yaml`, and never enter trusted policy learning (`drifti learn` / `drifti generate`).

| Capability / Signal | Direct `drifti run` (Portable) | Direct `drifti run` (Linux `ptrace`) | Opt-in Codex Hooks (`agent_reported`) |
|---------------------|--------------------------------|--------------------------------------|---------------------------------------|
| Workspace file add/modify/delete | Yes (`workspace_delta`, `INCOMPLETE`) | Yes (`os_observed`) | Advisory tool name & sanitized path hint only |
| Filesystem reads | Not observed | Yes (`os_observed`) | Advisory tool name & sanitized path hint only |
| Process execution | Not observed | Yes (`os_observed`) | Advisory shell/tool invocation name only |
| Network endpoints | Not observed | Yes (`os_observed`) | Not observed |
| Prompts, messages, transcripts, tokens | Never collected | Never collected | Never collected (dropped & redacted) |
| Trusted policy learning (`drifti learn`) | Never fed | Only via `drifti observe` | Never fed |

## Opt-in setup (preview + explicit consent)

Check binary compatibility and hook status:

```sh
drifti codex status
```

Preview the exact `.codex/hooks.json` changes without writing anything:

```sh
drifti codex setup
```

Apply the previewed changes with explicit consent (`--yes`). Existing settings and user-owned hooks are preserved, and repeated runs are idempotent:

```sh
drifti codex setup --yes
```

> **Codex hook trust:** Codex verifies project-local hooks before running them. After enabling hooks in a repository, review and trust them interactively via `/hooks` inside Codex.

## Privacy guarantees

`drifti codex hook-ingest` reads a bounded stdin envelope (max 64 KiB) and records only:
- `source`: `"agent_reported"`
- `integration`: `"codex"`
- `hook_event`: `"PreToolUse"` or `"PostToolUse"`
- `tool_name`: sanitized tool name
- `target_hint`: optional redacted relative path or basename (never host absolute paths)
- `dedup_key`: deterministic deduplication key

Prompts, messages, `transcript_path` contents, `tool_response`, raw shell commands, file contents, and secret tokens (`sk-*`, `ghp_*`, `AKIA*`, `Bearer *`, `token=*`, `api_key=*`, JWTs, PEM headers) are never collected or persisted.

## Uninstall and rollback

Preview removal of Drifti-owned hook entries without writing:

```sh
drifti codex uninstall
```

Remove **only** Drifti-owned hook entries (`drifti codex hook-ingest`) while preserving all other hooks and settings:

```sh
drifti codex uninstall --yes
```

After uninstalling, direct invocation (`drifti run -- codex ...`) continues working unchanged.
