# Runoscope

Runoscope is a portable flight recorder for AI coding-agent runs.

It wraps tools like Codex, Claude Code, OpenCode, Aider, Goose, or any local agent command and writes a `.runo.jsonl` trace: process output, git status, git diff, policy decisions, secret findings, MCP JSON-RPC traffic, and a hash chain that makes tampering visible.

Think of it as a HAR file for agent work.

```powershell
cargo run -- record -- codex
cargo run -- guard --mode strict -- claude
cargo run -- report .runoscope/runs/record-<id>.runo.jsonl
cargo run -- replay .runoscope/runs/record-<id>.runo.jsonl --metadata
```

## Why

AI coding agents can read files, run shell commands, call MCP tools, spend tokens, and edit code faster than humans can inspect every step. The useful question is no longer "did the final diff look okay?" It is:

- What did the agent read, run, and write?
- Which tool calls crossed trust boundaries?
- Did it leak or generate secrets?
- Did policy block anything?
- Can this run be replayed, diffed, and shared as evidence?

Runoscope focuses on the artifact: a local-first trace that you can keep in CI, attach to a PR, render to static HTML, or compare against another run.

## Current Features

- `record`: wrap any command and capture stdout, stderr, git status, git diff, risks, and exit code.
- `guard`: record plus policy enforcement for dangerous command patterns and secret findings.
- `report`: render a single self-contained HTML timeline from a `.runo.jsonl` trace.
- `replay`: print captured output from a trace, optionally with event metadata.
- `diff`: compare two traces by event counts, risk counts, exit code, and changed files.
- `mcp-proxy`: wrap an MCP stdio server and audit JSON-RPC messages without changing the server.
- Hash-chained events: every event includes `prev_hash` and `hash`.
- Secret redaction: common API keys and token assignments are redacted by default.

## Install

For now, build from source:

```powershell
cargo build --release
.\target\release\runoscope.exe doctor
```

Planned distribution targets:

- Cargo crate
- Homebrew tap
- npm shim for `npx runoscope`
- GitHub release binaries for Windows, macOS, and Linux

## Commands

### Record

```powershell
runoscope record -- codex
runoscope record --output traces/demo.runo.jsonl -- powershell -NoProfile -Command "Write-Output hello"
```

The default output is:

```text
.runoscope/runs/record-<uuid>.runo.jsonl
```

### Guard

```powershell
runoscope guard --mode warn -- codex
runoscope guard --mode strict -- claude
```

Guard modes:

- `observe`: record findings, never block.
- `warn`: block high-risk preflight command matches.
- `strict`: block any preflight policy match.

Use a custom policy:

```powershell
runoscope init-policy
runoscope guard --policy runoscope.policy.json --mode strict -- codex
```

### Report

```powershell
runoscope report .runoscope/runs/record-<uuid>.runo.jsonl
```

This writes a static HTML report next to the trace.

### Replay

```powershell
runoscope replay .runoscope/runs/record-<uuid>.runo.jsonl
runoscope replay .runoscope/runs/record-<uuid>.runo.jsonl --metadata
```

Replay is deterministic output playback, not a claim that the original agent can be re-executed byte-for-byte yet.

### Diff

```powershell
runoscope diff traces/a.runo.jsonl traces/b.runo.jsonl
```

### MCP Proxy

Wrap any stdio MCP server:

```json
{
  "mcpServers": {
    "github-audited": {
      "command": "runoscope",
      "args": [
        "mcp-proxy",
        "--output",
        ".runoscope/runs/github-mcp.runo.jsonl",
        "--",
        "github-mcp-server"
      ]
    }
  }
}
```

The proxy forwards stdin/stdout unchanged and records redacted JSON-RPC metadata plus raw redacted lines.

## Trace Format

Each line is one JSON event:

```json
{
  "seq": 12,
  "timestamp": "2026-06-02T12:00:00Z",
  "kind": "process.stdout",
  "data": { "line": "hello" },
  "risks": [],
  "prev_hash": "sha256:...",
  "hash": "sha256:..."
}
```

The first event is `trace.header` and includes schema version, command, mode, cwd, repo root, OS, and policy snapshot.

## Design Principles

- Local-first. No hosted service required.
- Artifact-first. The `.runo.jsonl` file is the product.
- Agent-agnostic. Wrap commands and MCP servers before building deep adapters.
- Redact by default. Raw secrets should not land in reports.
- Hash every event. Mutable logs are not evidence.
- Static reports. A trace should be reviewable without a running backend.

## Roadmap

- Real PTY capture for richer interactive terminal sessions.
- Native hook adapters for Codex, Claude Code, OpenCode, Cursor, and Goose.
- OTLP export using OpenTelemetry GenAI and MCP semantic conventions.
- CI GitHub Action that fails on high-risk trace findings.
- Deterministic worktree replay for agent workflows that can be re-run safely.
- Signed trace receipts.

## License

Apache-2.0.
