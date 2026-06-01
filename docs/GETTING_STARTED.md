# Getting Started

This path gives you a real trace, a static report, a CI gate result, and a detached receipt in under five minutes.

## Install

```powershell
cargo install --git https://github.com/Anandb71/Runoscope --locked
runoscope doctor
```

From a local checkout:

```powershell
cargo build --release --locked
.\target\release\runoscope.exe doctor
```

## Record a Run

Wrap any command after `--`:

```powershell
runoscope record --output .runoscope/runs/demo.runo.jsonl -- powershell -NoProfile -Command "Write-Output hello-from-agent"
```

For agent CLIs that behave differently when stdout is piped, use PTY mode:

```powershell
runoscope record --pty --timeout-seconds 900 -- claude
```

## Verify and Summarize

```powershell
runoscope verify .runoscope/runs/demo.runo.jsonl
runoscope summary .runoscope/runs/demo.runo.jsonl --json
```

`verify` checks the event hash chain and prints the final event hash plus the full trace file SHA-256.

## Render the Report

```powershell
runoscope report .runoscope/runs/demo.runo.jsonl
```

The report is a standalone HTML file. It can be opened locally, uploaded as a CI artifact, or attached to a release without running a backend service.

## Gate CI

```powershell
runoscope gate .runoscope/runs/demo.runo.jsonl
```

By default, the gate requires:

- exit code `0`
- no process timeout
- no high risks
- no critical risks

Use explicit budgets when you want a softer policy:

```powershell
runoscope gate .runoscope/runs/demo.runo.jsonl --max-risks 3 --max-high 0 --max-critical 0
```

## Create a Receipt

Unsigned receipt:

```powershell
runoscope receipt create .runoscope/runs/demo.runo.jsonl
runoscope receipt verify .runoscope/runs/demo.runo.jsonl .runoscope/runs/demo.runo.receipt.json
```

Signed receipt:

```powershell
runoscope receipt keygen --private-key .runoscope/keys/release.ed25519 --public-key .runoscope/keys/release.ed25519.pub
runoscope receipt create .runoscope/runs/demo.runo.jsonl --private-key .runoscope/keys/release.ed25519
runoscope receipt verify .runoscope/runs/demo.runo.jsonl .runoscope/runs/demo.runo.receipt.json --public-key .runoscope/keys/release.ed25519.pub
```

## Use the GitHub Action

```yaml
- uses: Anandb71/Runoscope@main
  with:
    mode: strict
    command: cargo test --locked
    output: .runoscope/ci/cargo-test.runo.jsonl
```

The action uploads the trace, summary, receipt, and HTML report.
