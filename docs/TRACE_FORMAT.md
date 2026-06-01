# Trace Format

Runoscope traces are newline-delimited JSON files with a `.runo.jsonl` extension. Each line is one event.

## Event Shape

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

`hash` is computed from the event fields except `hash` itself. `prev_hash` points at the previous event hash. The first event uses `genesis`.

## Header Event

The first event is always `trace.header`.

Important fields:

- `schema_version`: current trace schema, currently `runo.trace.v1`
- `run_id`: UUID for the run
- `runoscope_version`: CLI version that wrote the trace
- `mode`: `Record`, `Guard`, or `McpProxy`
- `command`: redacted command argv
- `agent`: best-effort agent detection
- `capture`: pipes or PTY metadata
- `policy`: guard/redaction policy snapshot
- `cwd`, `repo_root`, `host_os`

## Common Event Kinds

- `policy.preflight`: command policy decision before execution
- `process.start`: wrapped command start metadata
- `process.stdout`: one captured stdout line
- `process.stderr`: one captured stderr line
- `terminal.output`: PTY output chunk
- `process.exit`: exit code and timeout state
- `process.blocked`: guard preflight block
- `git.status.before`: git status before execution
- `git.status.after`: git status after execution
- `git.diff`: redacted git diff after execution
- `mcp.client.message`: MCP JSON-RPC from client to server
- `mcp.server.message`: MCP JSON-RPC from server to client
- `mcp.proxy.exit`: MCP proxy process exit

## Risk Entries

Risks are attached to the event where they were observed.

```json
{
  "level": "high",
  "code": "process.timeout",
  "message": "process exceeded timeout of 300 second(s)",
  "evidence": null
}
```

Levels are `info`, `low`, `medium`, `high`, and `critical`.

## Summary Contract

`runoscope summary --json` emits:

- trace path and schema version
- run id, mode, command, agent, capture
- event count and event kind counts
- risk totals and high/critical totals
- exit code and timeout state
- changed files
- final event hash
- full trace file SHA-256
- hash-chain validity

## Receipt Contract

`runoscope receipt create` writes a detached JSON receipt:

- receipt schema version
- creation time and Runoscope version
- trace schema version, run id, mode, agent, command
- event count and risk totals
- exit code and timeout state
- final event hash
- full trace file SHA-256
- optional Ed25519 public key and signature

The stored trace path is informational. A trace and receipt can be moved together and still verify.
