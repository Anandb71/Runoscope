# Runoscope Architecture

Runoscope is intentionally artifact-first. The core contract is a `.runo.jsonl` trace that can be created locally, checked into CI artifacts, rendered to static HTML, or consumed by other tools.

## Components

- `cli`: command-line interface and argument normalization.
- `agent`: lightweight command-based agent detection for trace headers.
- `trace`: schema, hash-chain writer, reader, and verifier.
- `inspect`: receipt verification and machine-readable summaries.
- `receipt`: detached trace receipts and optional Ed25519 signatures.
- `policy`: guard modes and command preflight checks.
- `redact`: local secret scanning and redaction.
- `git`: repository root, status, changed files, and diff capture.
- `recorder`: command wrapper for `record` and `guard`.
- `mcp_proxy`: stdio MCP proxy that records JSON-RPC traffic.
- `report`: static HTML timeline renderer.
- `replay`: captured stdout/stderr playback.
- `diff`: trace-to-trace comparison.
- `gate`: implemented in `inspect`, enforces CI budgets over trace summaries.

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

`receipt create` writes a detached JSON receipt containing those hashes plus run metadata, risk totals, timeout status, and optional Ed25519 signature. The receipt's stored trace path is informational so the trace/receipt pair can be moved together.

## Modes

- `record`: observe and capture.
- `guard`: observe, capture, and fail based on policy.
- `mcp-proxy`: forward MCP stdio while capturing JSON-RPC metadata.
- `verify`: validate trace integrity.
- `summary`: emit human or JSON trace summaries.
- `gate`: fail unless risk, timeout, and exit-code budgets pass.
- `agents`: inspect known agent CLIs on PATH.
- `receipt`: create, verify, and sign detached evidence receipts.

## Current Capture Boundary

The default implementation uses standard process wrapping with inherited stdin and piped stdout/stderr. This is enough for non-TUI commands and many agent invocations.

`--pty` uses `portable-pty` to allocate a pseudo-terminal for agents that behave differently when stdout is piped. PTY mode records combined terminal output as `terminal.output`, marks the trace header capture mode as `Pty`, and defaults to a 300 second timeout to avoid wedged terminal sessions. On Windows, some shells may enter an interactive terminal even when arguments are supplied; the timeout and `process.timeout` risk make that failure visible instead of silent.

The MCP proxy is protocol-aware for newline-delimited JSON-RPC over stdio. It forwards bytes as lines, records method/id/tool metadata, redacts secrets, and leaves the underlying MCP server unchanged.

## Next Technical Milestones

1. Deeper PTY stdin forwarding with safe close semantics.
2. Hook adapters for agents that expose structured lifecycle events.
3. Key management integrations for signed trace receipts.
4. OTLP exporter.
5. First-class release installation paths.
