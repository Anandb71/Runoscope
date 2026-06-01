# Runoscope

[![CI](https://github.com/Anandb71/Runoscope/actions/workflows/ci.yml/badge.svg)](https://github.com/Anandb71/Runoscope/actions/workflows/ci.yml)

**Black box recorder for AI coding agents.**

It wraps tools like Codex, Claude Code, OpenCode, Aider, Goose, or any local agent command and writes a `.runo.jsonl` trace: process output, git status, git diff, policy decisions, secret findings, MCP JSON-RPC traffic, and a hash chain that makes tampering visible.

Think of it as a HAR file for agent work.

![Runoscope showcase](docs/assets/screenshots/runoscope-showcase.png)

[Watch the Playwright-recorded demo](docs/assets/videos/runoscope-demo.webm) or open the static showcase at [site/index.html](site/index.html).

```powershell
cargo run -- record -- codex
cargo run -- record --pty --timeout-seconds 900 -- claude
cargo run -- guard --mode strict -- claude
cargo run -- verify .runoscope/runs/record-<id>.runo.jsonl
cargo run -- summary .runoscope/runs/record-<id>.runo.jsonl --json
cargo run -- gate .runoscope/runs/record-<id>.runo.jsonl
cargo run -- receipt create .runoscope/runs/record-<id>.runo.jsonl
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

## Screenshots

Static trace report:

![Runoscope report](docs/assets/screenshots/runoscope-report.png)

Filtered timeline view:

![Runoscope filtered report](docs/assets/screenshots/runoscope-report-filtered.png)

## Current Features

- `record`: wrap any command and capture stdout, stderr, git status, git diff, risks, and exit code.
- `guard`: record plus policy enforcement for dangerous command patterns and secret findings.
- `report`: render a single self-contained HTML timeline from a `.runo.jsonl` trace.
- `replay`: print captured output from a trace, optionally with event metadata.
- `diff`: compare two traces by event counts, risk counts, exit code, and changed files.
- `verify`: validate the hash chain and print a receipt with the final event hash and file hash.
- `summary`: emit human-readable or JSON trace summaries for CI and dashboards.
- `gate`: fail CI unless a trace satisfies exit-code, timeout, and risk budgets.
- `receipt`: create detached receipts and optionally sign them with Ed25519.
- `agents`: list known AI-agent CLIs visible on PATH.
- `mcp-proxy`: wrap an MCP stdio server and audit JSON-RPC messages without changing the server.
- Agent metadata: first-pass detection for Codex, Claude Code, OpenCode, Aider, Goose, Gemini CLI, Cline, Cursor, MCP servers, and generic commands.
- PTY mode: optional pseudo-terminal capture for terminal-native agent CLIs.
- Hash-chained events: every event includes `prev_hash` and `hash`.
- Secret redaction: common API keys and token assignments are redacted by default.

## Install

For now, build from source:

```powershell
cargo build --release
.\target\release\runoscope.exe doctor
```

Or install from GitHub with Cargo:

```powershell
cargo install --git https://github.com/Anandb71/Runoscope --locked
```

Install helper scripts are also included:

```powershell
.\scripts\install.ps1
```

```bash
sh scripts/install.sh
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
runoscope record --pty --timeout-seconds 900 -- claude
```

The default output is:

```text
.runoscope/runs/record-<uuid>.runo.jsonl
```

Use `--pty` when an agent changes behavior if stdout is piped. PTY mode defaults to a 300 second timeout unless you pass `--timeout-seconds`.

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

The report includes agent metadata, risk totals, final receipt hash, changed files, event mix, timeline search, and a risk-only filter.

### Verify

```powershell
runoscope verify .runoscope/runs/record-<uuid>.runo.jsonl
```

`verify` fails if the hash chain has been modified and prints a receipt:

```text
hash chain: valid
receipt: sha256:...
file sha256: sha256:...
```

### Summary

```powershell
runoscope summary .runoscope/runs/record-<uuid>.runo.jsonl
runoscope summary .runoscope/runs/record-<uuid>.runo.jsonl --json
```

The JSON summary includes run id, mode, agent, capture mode, command, duration, timeout status, risk counts, changed files, event kind counts, final event hash, and trace file hash.

### Gate

```powershell
runoscope gate .runoscope/runs/record-<uuid>.runo.jsonl
runoscope gate .runoscope/runs/record-<uuid>.runo.jsonl --max-high 0 --max-critical 0
```

`gate` is designed for CI. By default it requires exit code `0`, no timeout, no high risks, and no critical risks.

### Receipt

```powershell
runoscope receipt create .runoscope/runs/record-<uuid>.runo.jsonl
runoscope receipt verify .runoscope/runs/record-<uuid>.runo.jsonl .runoscope/runs/record-<uuid>.runo.receipt.json
```

Create and verify a signed receipt:

```powershell
runoscope receipt keygen --private-key .runoscope/keys/release.ed25519 --public-key .runoscope/keys/release.ed25519.pub
runoscope receipt create .runoscope/runs/record-<uuid>.runo.jsonl --private-key .runoscope/keys/release.ed25519
runoscope receipt verify .runoscope/runs/record-<uuid>.runo.jsonl .runoscope/runs/record-<uuid>.runo.receipt.json --public-key .runoscope/keys/release.ed25519.pub
```

Receipts include the final event hash, full trace file SHA-256, run metadata, risk totals, timeout status, and optional Ed25519 signature. The stored trace path is informational, so a receipt can travel with a renamed or moved trace file.

### Agents

```powershell
runoscope agents
runoscope agents --json
runoscope agents --versions
```

`agents` checks PATH for known agent CLIs without invoking them unless `--versions` is passed.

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

## GitHub Action

Use Runoscope as a PR gate:

```yaml
name: agent-guard

on:
  pull_request:

jobs:
  runoscope:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - uses: Anandb71/Runoscope@main
        with:
          mode: strict
          command: cargo test --locked
          output: .runoscope/ci/cargo-test.runo.jsonl
```

See `docs/GITHUB_ACTION.md`.

## Docs

| Doc | Purpose |
| --- | --- |
| [Getting Started](docs/GETTING_STARTED.md) | Five-minute local run, report, receipt, and CI path. |
| [Architecture](docs/ARCHITECTURE.md) | Component map and capture boundary. |
| [Trace Format](docs/TRACE_FORMAT.md) | JSONL event schema, hash chain, summaries, and receipts. |
| [Security Model](docs/SECURITY_MODEL.md) | What Runoscope proves, what it does not prove, and how to use it safely. |
| [GitHub Action](docs/GITHUB_ACTION.md) | Composite action setup and artifact contract. |
| [Demo](docs/DEMO.md) | Local demo commands for trace, report, receipt, PTY, and MCP. |
| [Media Pipeline](docs/MEDIA.md) | Reproduce the README screenshots and video with Playwright. |
| [Launch Playbook](docs/LAUNCH_PLAYBOOK.md) | Positioning, demo checklist, and release checklist. |

Generate launch assets locally:

```powershell
npm install
npm run media:install
npm run media:capture
```

## Demo

The `examples/` directory includes a tiny demo agent and demo MCP server:

```powershell
cargo run -- record --output .runoscope/demo/agent.runo.jsonl -- powershell -NoProfile -File examples/demo-agent.ps1
cargo run -- report .runoscope/demo/agent.runo.jsonl --output .runoscope/demo/agent.html
```

See `docs/DEMO.md`.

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

The first event is `trace.header` and includes schema version, command, agent metadata, capture metadata, mode, cwd, repo root, OS, and policy snapshot.

## Design Principles

- Local-first. No hosted service required.
- Artifact-first. The `.runo.jsonl` file is the product.
- Agent-agnostic. Wrap commands and MCP servers before building deep adapters.
- Redact by default. Raw secrets should not land in reports.
- Hash every event. Mutable logs are not evidence.
- Static reports. A trace should be reviewable without a running backend.

## Roadmap

- Deeper PTY stdin forwarding with safe close semantics.
- Native hook adapters for Codex, Claude Code, OpenCode, Cursor, and Goose.
- OTLP export using OpenTelemetry GenAI and MCP semantic conventions.
- Release binaries and package-manager distribution.
- Deterministic worktree replay for agent workflows that can be re-run safely.
- Key management integrations for signed trace receipts.

## License

Apache-2.0.
