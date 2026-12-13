<#
.SYNOPSIS
  Builds ABA-Setup.exe from aba.iss: the Rust port of aba-go's installer/build/main.go.

.DESCRIPTION
  Call it once per built aba.exe (x64 and Arm64). Each call checks the program's
  machine type and stages it as bin\aba-<arch>.exe, and aba-app.exe (the window,
  -App, next to -Bin by default) as bin\aba-app-<arch>.exe; once both
  architectures are there, it runs the Inno Setup compiler and prints the SHA-256
  of the files.
  -Preview builds ABA-Setup-preview.exe: the wizard only, with no aba.exe inside.
  With ABA_WINDOWS_SIGNING set, every file is signed with -SignScript (PowerShell 7).

.EXAMPLE
  cargo build --release --target x86_64-pc-windows-msvc
  powershell -File installer\build.ps1 -Arch amd64 -Bin target\x86_64-pc-windows-msvc\release\aba.exe -Version v1.2.3
#>
param(
    [ValidateSet('', 'amd64', 'arm64')][string]$Arch = '',
    [string]$Bin = '',
    # Port-only: ABA's window and tray icon for this architecture (default: aba-app.exe next to -Bin).
    [string]$App = '',
    [string]$Version = '',
    [string]$Out = (Join-Path 'dist' 'installer'),
    [string]$Script = (Join-Path 'installer' 'aba.iss'),
    [switch]$Preview,
    # Port-only: build ABA-Setup.exe from the x64 aba.exe alone (no Arm64 toolchain needed).
    [switch]$X64Only,
    [string]$SignScript = (Join-Path 'scripts' 'sign-windows.ps1')
)
$ErrorActionPreference = 'Stop'
$machines = @{ amd64 = 0x8664; arm64 = 0xAA64 }

function Invoke-Sign([string]$file) {
    if (-not $env:ABA_WINDOWS_SIGNING) { return }
    $pwsh = Get-Command pwsh -ErrorAction SilentlyContinue
    if (-not $pwsh) { throw "ABA_WINDOWS_SIGNING is '$env:ABA_WINDOWS_SIGNING' but PowerShell 7 (pwsh) wasn't found to sign with" }
    & $pwsh.Source -NoProfile -NonInteractive -File $SignScript $file
    if ($LASTEXITCODE -ne 0) { throw "signing $file failed" }
}

function Get-Machine([string]$file) {
    $b = [IO.File]::ReadAllBytes($file)
    if ($b.Length -lt 64 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { throw "$file is not a Windows program" }
    $pe = [BitConverter]::ToInt32($b, 0x3C)
    if ($pe + 6 -gt $b.Length -or [BitConverter]::ToUInt32($b, $pe) -ne 0x4550) { throw "$file is not a Windows program" }
    [BitConverter]::ToUInt16($b, $pe + 4)
}

function Find-ISCC {
    if ($env:ISCC) {
        if (-not (Test-Path $env:ISCC)) { throw "ISCC is set to $env:ISCC, which doesn't exist" }
        return $env:ISCC
    }
    $c = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($c) { return $c.Source }
    throw "the Inno Setup compiler wasn't found. Run installer/get-inno.ps1 and set ISCC to the path it prints"
}

function Invoke-Compile([string]$out, [string]$binDir, [string]$version, [bool]$preview, [bool]$x64Only = $false) {
    $iscc = Find-ISCC
    $numeric = '0.0.0'
    if ($version -match '^v(\d+)\.(\d+)\.(\d+)') { $numeric = "$($Matches[1]).$($Matches[2]).$($Matches[3])" }
    if ($version -match '[" \t]') { throw "odd version '$version'" }
    $name = 'ABA-Setup.exe'
    $isccArgs = @('/Qp', "/DAppVersion=$version", "/DAppVersionNumeric=$numeric", "/DOutDir=$out")
    if ($preview) { $name = 'ABA-Setup-preview.exe'; $isccArgs += '/DPreview' } else { $isccArgs += "/DBinDir=$binDir" }
    if ($x64Only) { $isccArgs += '/DX64Only' }
    $target = Join-Path $out $name
    Remove-Item $target -ErrorAction SilentlyContinue
    & $iscc @isccArgs $Script
    if ($LASTEXITCODE -ne 0) { throw "the Inno Setup compiler ($iscc) failed" }
    if (-not (Test-Path $target)) { throw "the Inno Setup compiler reported success but $target is missing" }
    Write-Host "installer: built $target"
}

New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path
if ($Preview) {
    if (-not $Version) { $Version = 'v0.0.0' }
    Invoke-Compile $Out '' $Version $true
    exit 0
}
if (-not $Arch -or -not $Bin -or -not $Version) { throw 'need -Arch amd64|arm64, -Bin <aba.exe> and -Version <vX.Y.Z> (or -Preview)' }
if (-not $App) { $App = Join-Path (Split-Path $Bin) 'aba-app.exe' }
if (-not (Test-Path $App)) { throw "$App doesn't exist: build it (cargo build --release builds both) or pass -App <aba-app.exe>" }

# One build at a time per output folder (the x64 and Arm64 calls may run together).
$lock = Join-Path $Out '.lock'
$deadline = (Get-Date).AddMinutes(10)
while ($true) {
    try { New-Item -ItemType Directory $lock -ErrorAction Stop | Out-Null; break }
    catch { if ((Get-Date) -gt $deadline) { throw "$lock is held: another build, or a stale one (delete it)" }; Start-Sleep -Milliseconds 500 }
}
try {
    $binDir = Join-Path $Out 'bin'
    New-Item -ItemType Directory -Force $binDir | Out-Null
    Invoke-Sign $Bin
    $m = Get-Machine $Bin
    if ($m -ne $machines[$Arch]) { throw ("{0} is not built for {1} (machine type 0x{2:x4})" -f $Bin, $Arch, $m) }
    Invoke-Sign $App
    $m = Get-Machine $App
    if ($m -ne $machines[$Arch]) { throw ("{0} is not built for {1} (machine type 0x{2:x4})" -f $App, $Arch, $m) }
    # The app first: a staged aba-<arch>.exe is what says this architecture is ready.
    $dst = Join-Path $binDir "aba-app-$Arch.exe"
    Copy-Item $App "$dst.part" -Force
    Move-Item "$dst.part" $dst -Force
    $dst = Join-Path $binDir "aba-$Arch.exe"
    Copy-Item $Bin "$dst.part" -Force
    Move-Item "$dst.part" $dst -Force
    if ($X64Only -and $Arch -ne 'amd64') { throw '-X64Only needs -Arch amd64' }
    foreach ($a in $machines.Keys) {
        if ($X64Only -and $a -eq 'arm64') { continue }
        if (-not (Test-Path (Join-Path $binDir "aba-$a.exe")) -or -not (Test-Path (Join-Path $binDir "aba-app-$a.exe"))) {
            Write-Host "installer: kept the $Arch aba.exe; waiting for $a"
            exit 0
        }
    }
    Invoke-Compile $Out $binDir $Version $false $X64Only.IsPresent
    $setup = Join-Path $Out 'ABA-Setup.exe'
    Invoke-Sign $setup
    $files = @((Join-Path $binDir 'aba-amd64.exe'), (Join-Path $binDir 'aba-app-amd64.exe'), (Join-Path $binDir 'aba-arm64.exe'), (Join-Path $binDir 'aba-app-arm64.exe'), $setup)
    if ($X64Only) { $files = @($files[0], $files[1], $files[4]) }
    foreach ($f in $files) {
        Write-Host ("installer: {0}  {1}" -f (Get-FileHash -Algorithm SHA256 $f).Hash.ToLower(), (Split-Path $f -Leaf))
    }
}
finally { Remove-Item $lock -Recurse -Force -ErrorAction SilentlyContinue }
