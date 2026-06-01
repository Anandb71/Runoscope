# Security Model

Runoscope is an evidence tool, not a sandbox. It records and verifies what happened around an agent run so reviewers and CI can make better decisions.

## What Runoscope Protects

- Accidental trace edits: hash-chain verification catches modified events.
- Missing evidence: CI can require a trace, summary, receipt, and report artifact.
- Dangerous command patterns: guard mode can block or flag risky commands before execution.
- Secret exposure in output and diffs: common API keys and token assignments are redacted by default.
- MCP opacity: `mcp-proxy` records JSON-RPC methods, ids, tool metadata, and redacted lines while forwarding the server unchanged.
- Artifact portability: static HTML reports and detached receipts can travel with a PR or release.

## What Runoscope Does Not Protect

- It does not isolate the wrapped process from the host system.
- It does not prevent all data exfiltration.
- It does not prove that the agent's reasoning was correct.
- It does not prove that every side effect happened inside git.
- It does not replace code review, least-privilege credentials, or sandboxing.

Use Runoscope with existing controls: disposable worktrees, scoped credentials, CI permissions, and human review.

## Hash Chain

Every event contains `prev_hash` and `hash`. Verification recomputes each event hash and checks that the chain is intact from `genesis` to the final event.

This catches edits to:

- event order
- timestamps
- event kinds
- data payloads
- risk entries
- previous-hash pointers

`verify` also prints the SHA-256 of the exact trace file bytes, which catches formatting or newline changes outside the event hash model.

## Receipts and Signatures

Receipts bind the run summary to:

- final event hash
- full trace file SHA-256
- risk totals
- exit code and timeout state
- run metadata

Unsigned receipts are useful for CI artifacts. Signed receipts add an Ed25519 signature over the canonical receipt payload.

Key files are local hex-encoded keys. Store private keys like release signing secrets. Do not commit `.runoscope/keys`.

## Redaction

Runoscope scans command metadata, stdout, stderr, terminal output, and git diff text for common secret patterns. Matches are replaced with `[REDACTED:<kind>]` unless `--no-redact` is passed.

Redaction is best-effort. Treat traces as potentially sensitive unless your environment and policy say otherwise.

## Guard Modes

- `observe`: record findings, never block.
- `warn`: block high-risk preflight command matches.
- `strict`: block any preflight policy match.

The default policy is intentionally conservative. Use `runoscope init-policy` to create a local policy file when a team needs project-specific deny or warn patterns.

## Recommended CI Policy

For pull requests:

```bash
runoscope verify "$TRACE"
runoscope summary "$TRACE" --json > "$TRACE.summary.json"
runoscope gate "$TRACE" --max-high 0 --max-critical 0
runoscope receipt create "$TRACE" --output "$TRACE.receipt.json"
runoscope report "$TRACE" --output "$TRACE.html"
```

Upload all four artifacts.
