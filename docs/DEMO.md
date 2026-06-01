# Demo

Generate a normal trace:

```powershell
cargo run -- record --output .runoscope/demo/agent.runo.jsonl -- powershell -NoProfile -File examples/demo-agent.ps1
cargo run -- verify .runoscope/demo/agent.runo.jsonl
cargo run -- summary .runoscope/demo/agent.runo.jsonl --json
cargo run -- gate .runoscope/demo/agent.runo.jsonl
cargo run -- receipt create .runoscope/demo/agent.runo.jsonl
cargo run -- receipt verify .runoscope/demo/agent.runo.jsonl .runoscope/demo/agent.runo.receipt.json
cargo run -- report .runoscope/demo/agent.runo.jsonl --output .runoscope/demo/agent.html
```

Generate a signed evidence receipt:

```powershell
cargo run -- receipt keygen --private-key .runoscope/demo/keys/demo.ed25519 --public-key .runoscope/demo/keys/demo.ed25519.pub --force
cargo run -- receipt create .runoscope/demo/agent.runo.jsonl --output .runoscope/demo/agent.signed.receipt.json --private-key .runoscope/demo/keys/demo.ed25519
cargo run -- receipt verify .runoscope/demo/agent.runo.jsonl .runoscope/demo/agent.signed.receipt.json --public-key .runoscope/demo/keys/demo.ed25519.pub
```

Generate a guard failure with a fake API key:

```powershell
cargo run -- guard --mode warn --output .runoscope/demo/secret.runo.jsonl -- powershell -NoProfile -File examples/demo-agent.ps1 -EmitSecret
```

The terminal output and trace should contain `[REDACTED:secret.openai_style_key]`, not the raw fake key.

Exercise PTY mode with a timeout:

```powershell
cargo run -- record --pty --timeout-seconds 3 --output .runoscope/demo/pty.runo.jsonl -- powershell -NoProfile -Command "Write-Output pty"
cargo run -- summary .runoscope/demo/pty.runo.jsonl
```

On Windows, this may record terminal escape sequences and a timeout finding depending on shell behavior. That is still useful evidence: `runoscope gate` will fail the trace unless you pass `--allow-timeout`.

Audit a tiny stdio MCP server:

```powershell
'{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | cargo run -- mcp-proxy --output .runoscope/demo/mcp.runo.jsonl -- node examples/demo-mcp-server.js
cargo run -- summary .runoscope/demo/mcp.runo.jsonl
```
