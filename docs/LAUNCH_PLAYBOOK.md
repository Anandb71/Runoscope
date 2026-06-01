# Launch Playbook

Runoscope's category is simple: a black box recorder for AI coding agents.

The project should make that obvious in the first 30 seconds.

## Positioning

Use this line everywhere:

```text
Black box recorder for AI coding agents.
```

Then show the artifact:

```text
runoscope guard --mode strict -- claude
runoscope report .runoscope/runs/record.runo.jsonl
runoscope receipt create .runoscope/runs/record.runo.jsonl
```

## Launch Demo

The demo should show:

1. an agent command being wrapped
2. stdout/stderr and git changes captured
3. a static HTML report opened locally
4. `runoscope verify` proving the hash chain
5. `runoscope gate` passing or failing a CI budget
6. an unsigned or signed receipt attached as a portable artifact

Use:

```powershell
npm run media:capture
```

That produces screenshots, video, and a transcript from real CLI output.

## Repository Checklist

- README starts with the category and screenshot.
- `cargo install --git ... --locked` works.
- GitHub Action example is copy-pasteable.
- `docs/GETTING_STARTED.md` works on a fresh checkout.
- `docs/SECURITY_MODEL.md` states limits honestly.
- `docs/TRACE_FORMAT.md` explains the artifact contract.
- `docs/MEDIA.md` reproduces all launch media.
- CI runs fmt, check, clippy, tests, smoke, gate, receipt, and report.

## Release Checklist

- Build binaries for Windows, macOS, and Linux.
- Attach checksums.
- Attach a signed Runoscope receipt for release smoke tests.
- Publish install notes for Cargo, Homebrew, and npm shim.
- Include the Playwright-recorded demo video in the release notes.

## What Not to Claim

- Do not claim Runoscope is a sandbox.
- Do not claim it prevents all secrets from leaking.
- Do not claim deterministic replay of arbitrary agents yet.
- Do not claim hosted observability. The project is local-first.

The strongest claim is narrower and better: Runoscope turns fast, messy agent runs into portable evidence humans and CI can inspect.
