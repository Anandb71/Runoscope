# Runoscope Architecture

Runoscope is intentionally artifact-first. The core contract is a `.runo.jsonl` trace that can be created locally, checked into CI artifacts, rendered to static HTML, or consumed by other tools.

## Components

- `cli`: command-line interface and argument normalization.
- `agent`: lightweight command-based agent detection for trace headers.
- `trace`: schema, hash-chain writer, reader, and verifier.
- `inspect`: receipt verification and machine-readable summaries.
- `policy`: guard modes and command preflight checks.
- `redact`: local secret scanning and redaction.
- `git`: repository root, status, changed files, and diff capture.
- `recorder`: command wrapper for `record` and `guard`.
- `mcp_proxy`: stdio MCP proxy that records JSON-RPC traffic.
- `report`: static HTML timeline renderer.
- `replay`: captured stdout/stderr playback.
- `diff`: trace-to-trace comparison.

## Event Model

Every event has:

- monotonic `seq`
- UTC `timestamp`
- string `kind`
- structured `data`
- zero or more `risks`
- `prev_hash`
- `hash`

The hash is computed over all event fields except `hash` itself. This makes accidental or malicious mutation visible during report, replay, and diff.

`verify` validates the hash chain and prints both:

- final event hash: the receipt for the ordered event stream
- trace file SHA-256: the receipt for the exact file bytes

## Modes

- `record`: observe and capture.
- `guard`: observe, capture, and fail based on policy.
- `mcp-proxy`: forward MCP stdio while capturing JSON-RPC metadata.
- `verify`: validate trace integrity.
- `summary`: emit human or JSON trace summaries.

## Current Capture Boundary

The first implementation uses standard process wrapping with inherited stdin and piped stdout/stderr. This is enough for non-TUI commands and many agent invocations, but rich terminal UI capture will need PTY support.

The MCP proxy is protocol-aware for newline-delimited JSON-RPC over stdio. It forwards bytes as lines, records method/id/tool metadata, redacts secrets, and leaves the underlying MCP server unchanged.

## Next Technical Milestones

1. PTY abstraction for Windows/macOS/Linux.
2. Hook adapters for agents that expose structured lifecycle events.
3. Signed trace receipt using Ed25519.
4. OTLP exporter.
5. PTY-backed interactive terminal capture.
