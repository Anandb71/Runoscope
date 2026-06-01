$ErrorActionPreference = "Stop"

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw "cargo is required. Install Rust from https://rustup.rs first."
}

cargo install --git https://github.com/Anandb71/Runoscope --locked
runoscope doctor
