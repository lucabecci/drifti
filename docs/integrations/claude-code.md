# Claude Code Integration

Drifti supports Claude Code through two complementary layers:

1. **Direct invocation (default, no hooks required):** wrap Claude Code with `drifti run -- claude ...`. Works on any Claude Code version across Linux, macOS, and Windows.
2. **Opt-in lifecycle hooks:** optionally install Drifti-owned `PreToolUse` and `PostToolUse` hooks in `.claude/settings.local.json` to record sanitized, advisory `agent_reported` tool metadata alongside workspace/OS evidence.

## Pinned version compatibility

Opt-in hooks are validated against Claude Code **`>=1.0.0, <3.0.0`** using the documented `.claude/settings.local.json` `hooks` schema (`PreToolUse` and `PostToolUse`).

If `claude` is absent or reports a version outside this range:
- `drifti claude-code status` and `drifti claude-code setup` display a visible compatibility warning.
- Basic `drifti run -- claude ...` remains fully usable without hooks.

## Capability matrix

Agent-reported hook events are always tagged `source: agent_reported` and are strictly separate from OS-observed (`os_observed`) and portable workspace-delta (`workspace_delta`) evidence. They never grant capabilities, never auto-write `drifti.yaml`, and never enter trusted policy learning (`drifti learn` / `drifti generate`).

| Capability / Signal | Direct `drifti run` (Portable) | Direct `drifti run` (Linux `ptrace`) | Opt-in Claude Code Hooks (`agent_reported`) |
|---------------------|--------------------------------|--------------------------------------|---------------------------------------------|
| Workspace file add/modify/delete | Yes (`workspace_delta`, `INCOMPLETE`) | Yes (`os_observed`) | Advisory tool name & sanitized path hint only |
| Filesystem reads | Not observed | Yes (`os_observed`) | Advisory tool name & sanitized path hint only |
| Process execution | Not observed | Yes (`os_observed`) | Advisory `Bash`/tool invocation name only |
| Network endpoints | Not observed | Yes (`os_observed`) | Not observed |
| Prompts, messages, transcripts, tokens | Never collected | Never collected | Never collected (dropped & redacted) |
| Trusted policy learning (`drifti learn`) | Never fed | Only via `drifti observe` | Never fed |

## Opt-in setup (preview + explicit consent)

Check binary compatibility and hook status:

```sh
drifti claude-code status
```

Preview the exact `.claude/settings.local.json` changes without writing anything:

```sh
drifti claude-code setup
```

Apply the previewed changes with explicit consent (`--yes`). Existing settings and user-owned hooks are preserved, and repeated runs are idempotent:

```sh
drifti claude-code setup --yes
```

## Privacy guarantees

`drifti claude-code hook-ingest` reads a bounded stdin envelope (max 64 KiB) and records only:
- `source`: `"agent_reported"`
- `integration`: `"claude_code"`
- `hook_event`: `"PreToolUse"` or `"PostToolUse"`
- `tool_name`: sanitized tool name
- `target_hint`: optional redacted relative path or basename (never host absolute paths)
- `dedup_key`: deterministic deduplication key

Prompts, messages, `transcript_path` contents, `tool_response`, raw shell commands, file contents, and secret tokens (`sk-*`, `ghp_*`, `AKIA*`, `Bearer *`, `token=*`, `api_key=*`, JWTs, PEM headers) are never collected or persisted.

## Uninstall and rollback

Preview removal of Drifti-owned hook entries without writing:

```sh
drifti claude-code uninstall
```

Remove **only** Drifti-owned hook entries (`drifti claude-code hook-ingest`) while preserving all other hooks and settings:

```sh
drifti claude-code uninstall --yes
```

After uninstalling, direct invocation (`drifti run -- claude ...`) continues working unchanged.
