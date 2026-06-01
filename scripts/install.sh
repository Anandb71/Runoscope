#!/usr/bin/env sh
set -eu

if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo is required. Install Rust from https://rustup.rs first." >&2
  exit 1
fi

cargo install --git https://github.com/Anandb71/Runoscope --locked
runoscope doctor
