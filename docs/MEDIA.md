# Media Pipeline

The README images and demo video are generated from real Runoscope output with Playwright.

## Install Media Tooling

```powershell
npm install
npm run media:install
```

## Capture Screenshots and Video

```powershell
npm run media:capture
```

The script:

1. builds the release binary with `cargo build --release --locked`
2. creates a tiny disposable git repository under `.runoscope/media/demo-repo`
3. records an agent-like command with Runoscope
4. verifies the trace
5. writes a JSON summary
6. runs the CI gate
7. creates and verifies a detached receipt
8. renders the static HTML report
9. uses Playwright Chromium to capture screenshots and a video

## Generated Assets

- `docs/assets/screenshots/runoscope-showcase.png`
- `docs/assets/screenshots/runoscope-showcase-mobile.png`
- `docs/assets/screenshots/runoscope-report.png`
- `docs/assets/screenshots/runoscope-report-filtered.png`
- `docs/assets/videos/runoscope-demo.webm`
- `docs/assets/transcripts/runoscope-demo.txt`

The generated `.runoscope/media` working directory is ignored by git. The public screenshots, video, and transcript are committed because they are part of the launch surface.

## Static Showcase Page

Open:

```text
site/index.html
```

The page is intentionally static. It can be hosted by GitHub Pages, embedded in release notes, or captured by Playwright without a dev server.
