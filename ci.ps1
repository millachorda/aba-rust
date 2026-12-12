# Local CI: format check, clippy (warnings are errors), tests. Nothing is uploaded.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

function Invoke-Step($name, [scriptblock]$cmd) {
    Write-Host "== $name" -ForegroundColor Cyan
    & $cmd
    if ($LASTEXITCODE -ne 0) { Write-Host "FAILED: $name" -ForegroundColor Red; exit $LASTEXITCODE }
}

Invoke-Step 'fmt'    { cargo fmt --all -- --check }
Invoke-Step 'clippy' { cargo clippy --all-targets --all-features -- -D warnings }
Invoke-Step 'test'   { cargo test --all-features }
Write-Host 'CI OK' -ForegroundColor Green
