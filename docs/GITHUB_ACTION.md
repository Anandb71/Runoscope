# GitHub Action

Runoscope ships as a composite GitHub Action for recording and guarding agent commands in CI.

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

The action uploads:

- the raw `.runo.jsonl` trace
- a machine-readable `.summary.json`
- a detached `.receipt.json`
- an HTML report

The action currently installs Runoscope from this repository with Cargo. Release-binary installation can replace that once tagged releases are available.

The action also runs:

```bash
runoscope verify "$TRACE"
runoscope summary "$TRACE" --json
runoscope gate "$TRACE"
runoscope receipt create "$TRACE" --output "$TRACE.receipt.json"
runoscope receipt verify "$TRACE" "$TRACE.receipt.json"
```

`gate` requires exit code `0`, no timeout, no high risks, and no critical risks.
The receipt is unsigned by default in the composite action so PR artifacts remain self-contained without requiring a repository secret key.
