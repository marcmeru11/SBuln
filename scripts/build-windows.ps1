$ErrorActionPreference = 'Stop'

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw 'Cargo is required. Install Rust using rustup and reopen PowerShell.'
}

cargo tauri build --config tauri.windows.conf.json
if ($LASTEXITCODE -ne 0) {
    throw "Tauri Windows build failed with exit code $LASTEXITCODE."
}

Write-Host 'Windows installers are in target/release/bundle/msi and target/release/bundle/nsis.'
