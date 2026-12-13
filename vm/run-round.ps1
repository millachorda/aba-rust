<#
.SYNOPSIS
  One test round of ABA (Go or Rust build) inside the throwaway Hyper-V VM.

.DESCRIPTION
  Installs ABA from -Source, measures the service at rest, runs the harmless
  simulators (vm\sims) and the checks ported from aba-go\scripts\e2e.ps1
  against it, uninstalls it, and writes everything to results\<impl>\:

    summary.json  per scenario: pass/fail of each check and the normalized
                  outcome (alert tier/kind/actions, frozen, blocked, WFP
                  filters). compare.ps1 diffs this file between go and rust.
    metrics.json  RAM/CPU of famsvc.exe at rest, detection latency per scenario.
    meta.json     version, hashes, how the sims were launched (not compared).
    log.txt       everything printed.
    raw\          alerts JSON, report pages, state/config, service.log,
                  command outputs, sim logs.

  Runs ONLY inside a Hyper-V VM (refuses anywhere else), elevated. It plants
  baits, freezes and kills processes, adds WFP filters and isolates the VM's
  network for a moment. Restore the VM checkpoint after every round.
#>
param(
    [Parameter(Mandatory)][ValidateSet('go', 'rust')][string]$Impl,
    # Folder holding the aba.exe to install (and miner-pools.txt next to it).
    [string]$Source = "C:\abavm\$Impl",
    # Folder holding stealer.exe, flash.exe and ransomware.exe from vm\sims.
    [string]$Sims = 'C:\abavm\sims',
    [string]$Results = (Join-Path $PSScriptRoot 'results'),
    # How long to watch famsvc.exe at rest (the plan asks for 10 minutes).
    [int]$IdleMinutes = 10,
    # Wait after the install before sampling, so start-up work is over.
    [int]$SettleSeconds = 120,
    # Launch the sims elevated instead of as the normal (medium integrity) user.
    [switch]$NoLimited,
    [switch]$SkipUninstall
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- guards ---
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated PowerShell (Run as administrator) inside the VM.'
}
$cs = Get-CimInstance Win32_ComputerSystem
if (-not ($cs.Manufacturer -match 'Microsoft' -and $cs.Model -match 'Virtual Machine')) {
    throw "This is not a Hyper-V VM ($($cs.Manufacturer) / $($cs.Model)). It only runs inside the test VM."
}
if (Get-Service FileAccessMonitor -ErrorAction SilentlyContinue) {
    throw 'ABA is already installed here. Restore the clean checkpoint first (see README.md).'
}
foreach ($f in "$Source\aba.exe", "$Sims\stealer.exe", "$Sims\flash.exe", "$Sims\ransomware.exe") {
    if (-not (Test-Path $f)) { throw "missing $f (see README.md, step 'Copy the files in')" }
}

# ----------------------------------------------------------------- setup ---
$data = Join-Path $env:ProgramData 'FileAccessMonitor'
$installDir = Join-Path $env:ProgramFiles 'File Access Monitor'
$Aba = Join-Path $installDir 'aba.exe'
$fsGuid = '{0CCE921D-69AE-11D9-BED3-505054503030}'
$abaProvider = '{7a3c2f1e-5b1d-4c8e-9f2a-46b1d0c3e9a1}'   # netguard providerID
$out = Join-Path $Results $Impl
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
$raw = Join-Path $out 'raw'
New-Item -ItemType Directory -Force "$raw\cmd", "$raw\alerts", "$raw\sims", "$raw\pages" | Out-Null
$work = Join-Path $env:TEMP 'abavm'
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item -ItemType Directory -Force $work | Out-Null
Start-Transcript -Path (Join-Path $out 'log.txt') | Out-Null
$started = Get-Date
$script:failed = 0
$script:cmdN = 0
$script:tasks = @()
$scenarios = [ordered]@{}
$metrics = [ordered]@{ idle = $null; latency = [ordered]@{} }
$meta = [ordered]@{
    impl = $Impl; started = $started.ToString('o'); launch = $(if ($NoLimited) { 'elevated' } else { 'limited (scheduled task, medium integrity)' })
    source = $Source; sourceSha256 = (Get-FileHash "$Source\aba.exe").Hash
    windows = (Get-CimInstance Win32_OperatingSystem).Version; cpus = [Environment]::ProcessorCount
    skipped = @(
        'phone alerts (ntfy) and update check: need internet, the VM has none',
        'clipboard bait and miner trap: need a desktop clipboard owner / DNS to the internet',
        'browser steps (ghost browser-suspended/inject): need a used Chrome/Edge and code injection',
        'evasion modes (ghost/map/link): need the Go ghost helper (direct NT opens, hard links)',
        'autopsy of a stealer that sent data after reading a real key: needs HTTP to the internet',
        'wiper (a program deleting a bait) and decoy-retirement marker: not in the sims; the bait-repair scenario deletes a bait from this script instead',
        'custom bait: covered by the ransomware scenario (aba bait add / remove)')
}

function Step($n) { Write-Host "`n=== $n ===" -ForegroundColor Cyan }
function NewScenario([string]$name) {
    Step $name
    $s = [ordered]@{ checks = [ordered]@{} }
    $scenarios[$name] = $s
    return $s
}
# Check records a pass/fail under a fixed label (compared between rounds);
# the detail is printed only (it holds ids, paths and timings).
function Check($sc, [string]$label, $cond, [string]$detail = '') {
    $ok = [bool]$cond
    $sc.checks[$label] = $ok
    if ($ok) { Write-Host "  ok   $label $detail" -ForegroundColor Green }
    else { Write-Host "  FAIL $label $detail" -ForegroundColor Red; $script:failed++ }
}
# A scenario that throws is recorded as aborted; the round goes on with the
# next one (after undoing any freeze or block it left behind).
function Broken($sc, $err) {
    $sc.aborted = "$($err.Exception.Message)"
    Write-Host "  ABORTED: $($err.Exception.Message)`n$($err.InvocationInfo.PositionMessage)" -ForegroundColor Red
    $script:failed++
    if (Test-Path $Aba) { RunAba $Aba @('release') 60 | Out-Null }
}
function Note([string]$m) { Write-Host "  ..   $m" -ForegroundColor DarkGray }

function WaitFor([scriptblock]$cond, [int]$seconds = 20) {
    $t = Get-Date
    while (((Get-Date) - $t).TotalSeconds -lt $seconds) {
        $r = & $cond
        if ($r) { return $r }
        Start-Sleep -Milliseconds 300
    }
    return $null
}

# Every aba call gets a deadline and its output saved under raw\cmd.
function RunAba([string]$exe, [string[]]$argv, [int]$seconds = 120) {
    $script:cmdN++
    $tag = ('{0:D3}-{1}' -f $script:cmdN, (($argv | Select-Object -First 2) -join '-')) -replace '[^\w\-]', '_'
    $argline = ($argv | ForEach-Object { if ("$_" -match '\s') { '"' + $_ + '"' } else { "$_" } }) -join ' '
    $p = Start-Process -FilePath $exe -ArgumentList $argline -NoNewWindow -PassThru `
        -RedirectStandardOutput "$raw\cmd\$tag.out.txt" -RedirectStandardError "$raw\cmd\$tag.err.txt"
    $null = $p.Handle
    if (-not $p.WaitForExit($seconds * 1000)) { $p.Kill(); Note "aba $argline hung ($seconds s)"; return -1 }
    if ($p.ExitCode) { Note "aba $argline exited $($p.ExitCode)" }
    return $p.ExitCode
}
function Aba { RunAba $Aba $args }
function AbaOut { & $Aba @args | Out-String }

function Alerts { if (Test-Path "$data\alerts") { Get-ChildItem "$data\alerts\*.json" | Sort-Object Name | ForEach-Object { Get-Content $_.FullName -Raw | ConvertFrom-Json } } }
# Only alerts made after Snap count (Windows reuses PIDs, see e2e.ps1).
$script:known = @{}
function Snap { $script:known = @{}; foreach ($x in @(Alerts)) { $script:known[$x.id] = $true } }
function Fresh { Alerts | Where-Object { -not $script:known.ContainsKey($_.id) } }
# Alerts are matched by the program's file name: every scenario copies its sim
# under a name of its own, and a flash reader has no PID left to match.
function Leaf($p) { if ($p) { Split-Path "$p" -Leaf } else { '' } }
function AlertForImage([string]$exe, [int]$seconds = 20) {
    $leaf = Leaf $exe
    WaitFor { Fresh | Where-Object { $_.process -and (Leaf $_.process.image) -ieq $leaf } | Select-Object -Last 1 } $seconds
}
function AlertById([string]$id) { Alerts | Where-Object { $_.id -eq $id } | Select-Object -Last 1 }
function State { Get-Content "$data\state.json" -Raw | ConvertFrom-Json }
function Did($alert, $action) { [bool]($alert -and ($alert.actions | Where-Object { $_.action -eq $action -and $_.ok })) }
function Reloads { @(Select-String -Path "$data\service.log" -Pattern 'configuration reloaded' -ErrorAction SilentlyContinue).Count }
function WaitReloaded([int]$since) { [bool](WaitFor { (Reloads) -gt $since } 15) }
function IsSuspended([int]$procId) {
    $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if (-not $p) { return $false }
    foreach ($t in $p.Threads) {
        try { if ($t.ThreadState -ne 'Wait' -or $t.WaitReason -ne 'Suspended') { return $false } } catch { return $false }
    }
    return $true
}
function AuditFS { (auditpol /get /subcategory:"$fsGuid" /r | ConvertFrom-Csv).'Inclusion Setting' }

# Go writes RFC 3339 with nanoseconds; .NET parses at most 7 fraction digits.
function ToDate($v) {
    if ($v -is [datetime]) { return [DateTimeOffset]$v }
    if (-not $v -or "$v".StartsWith('0001')) { return $null }
    [DateTimeOffset]::Parse(("$v" -replace '(\.\d{7})\d+', '$1'), [Globalization.CultureInfo]::InvariantCulture)
}

# ------------------------------------------------- normalizing for compare ---
# Bait file names are picked at random per install, so paths are replaced by
# the bait's id before anything is written to summary.json.
$script:baitMap = @()
function LoadBaitMap {
    $script:baitMap = @(foreach ($b in (State).baits.PSObject.Properties) {
            foreach ($f in @($b.Value.files)) { if ($f.path) { [pscustomobject]@{ id = $b.Name; path = $f.path } } }
        }) | Sort-Object { $_.path.Length } -Descending
}
function Norm([string]$s) {
    if (-not $s) { return $s }
    foreach ($b in $script:baitMap) {
        $s = $s.Replace($b.path, "<bait:$($b.id)>").Replace($b.path.Replace('\', '\\'), "<bait:$($b.id)>")
        $leaf = Split-Path $b.path -Leaf
        if ($leaf.Length -ge 6) { $s = $s.Replace($leaf, "<baitname:$($b.id)>") }
    }
    $s = $s.Replace($work, '<WORK>').Replace($env:TEMP, '<TEMP>').Replace($env:USERPROFILE, '<HOME>')
    # Numbers (pids, ms, counts in prose) differ run to run.
    return ($s -replace '\d{2,}', '#')
}
function BaitIdOf([string]$path) { ($script:baitMap | Where-Object { $_.path -eq $path } | Select-Object -First 1).id }

# The comparable outcome of one alert.
function AlertSummary($a) {
    if (-not $a) { return $null }
    [ordered]@{
        kind     = "$($a.kind)"
        tier     = "$($a.tier)"
        instant  = [bool]($a.PSObject.Properties['instant'] -and $a.instant)
        test     = [bool]($a.PSObject.Properties['test'] -and $a.test)
        status   = "$($a.status)"
        title    = Norm $a.title
        summary  = Norm "$(if ($a.PSObject.Properties['summary']) { $a.summary })"
        baits    = @($a.baits | ForEach-Object { "$($_.id):$($_.access)" } | Sort-Object)
        actions  = @($a.actions | ForEach-Object { "$($_.action)=$($_.ok)" } | Sort-Object)
        reasons  = @($a.verdict.reasons | ForEach-Object { Norm $_ } | Sort-Object)
        evasion  = [bool]($a.verdict.PSObject.Properties['evasion'] -and $a.verdict.evasion)
        keepRunning = [bool]($a.verdict.PSObject.Properties['keepRunning'] -and $a.verdict.keepRunning)
        swept    = @(if ($a.verdict.PSObject.Properties['swept']) { $a.verdict.swept | Sort-Object })
        signature = Norm "$($a.process.signature | ConvertTo-Json -Compress -Depth 5)"
    }
}
function SaveAlert($a, [string]$scenario) {
    if (-not $a) { return }
    $a | ConvertTo-Json -Depth 30 | Out-File -Encoding utf8 "$raw\alerts\$scenario-$($a.id).json"
    RunAba $Aba @('alerts', 'json', $a.id) | Out-Null
}
# Latency of one alert: what ABA itself measured, and the gap between the
# bait access and its first response.
function Latency($a, [string]$scenario, $simReadMs = $null) {
    if (-not $a) { return }
    $l = [ordered]@{
        latencyMs  = $(if ($a.PSObject.Properties['latencyMs']) { [long]$a.latencyMs } else { $null })
        deliveryMs = $(if ($a.PSObject.Properties['deliveryMs']) { [long]$a.deliveryMs } else { $null })
        instant    = [bool]($a.PSObject.Properties['instant'] -and $a.instant)
    }
    $first = @($a.actions | Where-Object { $_.ok } | ForEach-Object { ToDate $_.time } | Where-Object { $_ } | Sort-Object) | Select-Object -First 1
    $bait = @($a.baits | ForEach-Object { ToDate $_.time } | Where-Object { $_ } | Sort-Object) | Select-Object -First 1
    if ($first -and $bait) { $l.baitToActionMs = [int]($first - $bait).TotalMilliseconds }
    if ($first -and $simReadMs) { $l.simReadToActionMs = [long]($first.ToUnixTimeMilliseconds() - $simReadMs) }
    $metrics.latency[$scenario] = $l
}

# WFP filters of ABA's provider, as comparable lines. filterKey is derived
# from the rule name (netguard ruleID), so it must match between Go and Rust.
function Wfp([string]$tag) {
    $f = Join-Path $work "wfp-$tag.xml"
    netsh wfp show filters file="$f" | Out-Null
    $x = [xml](Get-Content $f -Raw)
    $items = @($x.wfpdiag.filters.item | Where-Object {
            "$($_.providerKey)" -ieq $abaProvider -or "$($_.displayData.name)" -like 'ABA: *' })
    $lines = @($items | ForEach-Object { "$(Norm $_.displayData.name) | $($_.layerKey) | $($_.action.type) | $($_.filterKey)" } | Sort-Object)
    $lines | Out-File -Encoding utf8 "$raw\wfp-$tag.txt"
    Remove-Item $f -ErrorAction SilentlyContinue
    return , $lines
}

# --------------------------------------------------------- launching sims ---
# Real stealers run as the signed-in user, not elevated. A scheduled task with
# RunLevel Limited gives exactly that token in the desktop session, without
# porting aba-go\scripts\medium.
function StartLimited([string]$exe, [string]$argline) {
    if ($NoLimited) {
        return (Start-Process -FilePath $exe -ArgumentList $argline -WindowStyle Hidden -PassThru).Id
    }
    $name = 'abavm-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $act = New-ScheduledTaskAction -Execute $exe -Argument $argline -WorkingDirectory $work
    $pr = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Priority 4 -ExecutionTimeLimit (New-TimeSpan -Minutes 15)
    Register-ScheduledTask -TaskName $name -Action $act -Principal $pr -Settings $set | Out-Null
    $script:tasks += $name
    Start-ScheduledTask -TaskName $name | Out-Null
    return $null
}
function Q([string]$s) { '"' + $s + '"' }
# Copies a sim to <work>\<asName> (its own name per scenario) and starts it.
# Returns the copy's path, its log and its PID (from the log's first line).
function StartSim([string]$sim, [string]$asName, [string[]]$simArgs, [switch]$Elevated, [switch]$NoPid) {
    $exe = if ([IO.Path]::IsPathRooted($asName)) { $asName } else { Join-Path $work $asName }
    New-Item -ItemType Directory -Force (Split-Path $exe) | Out-Null
    Copy-Item (Join-Path $Sims "$sim.exe") $exe -Force
    $log = Join-Path $work ("$([IO.Path]::GetFileNameWithoutExtension($asName))-" + [guid]::NewGuid().ToString('N').Substring(0, 6) + '.log')
    $argline = (($simArgs + @('--out', $log)) | ForEach-Object { Q $_ }) -join ' '
    if ($Elevated) { Start-Process -FilePath $exe -ArgumentList $argline -WindowStyle Hidden | Out-Null }
    else { StartLimited $exe $argline | Out-Null }
    $procId = $null
    if (-not $NoPid) {
        $procId = WaitFor { if (Test-Path $log) { $l = Get-Content $log -TotalCount 1 -ErrorAction SilentlyContinue; if ($l -match '^pid (\d+)') { [int]$Matches[1] } } } 20
    }
    [pscustomobject]@{ Exe = $exe; Log = $log; Pid = $procId }
}
function SimLines($sim) { if (Test-Path $sim.Log) { @(Get-Content $sim.Log) } else { @() } }
# Time of the sim's last open attempt (logged before the open: a reader frozen
# inside the open logs nothing after it).
function SimReadMs($sim) { $m = SimLines $sim | Where-Object { $_ -match '^OPEN .* t=(\d+)$' } | Select-Object -Last 1; if ($m -match 't=(\d+)$') { [long]$Matches[1] } }
# Raw OS code of a connect result line ("OK 12ms" -> OK, "FAIL 10013 ..." -> 10013).
function NetCode([string]$l) { if ($l -match '(OK|FAIL) (\S+)') { if ($Matches[1] -eq 'OK') { 'OK' } else { $Matches[2] } } else { 'none' } }
function KeepSimLog($sim, [string]$scenario) {
    foreach ($f in $sim.Log, "$($sim.Log).net") { if (Test-Path $f) { Copy-Item $f "$raw\sims\$scenario-$(Leaf $f)" } }
}

# One-shot report page (e2e.ps1 ReportPage): `aba report <id> --no-browser`
# prints a 127.0.0.1 address that serves the page once.
function ReportPage([string[]]$cmd, [string]$saveAs) {
    $o = Join-Path $work ('report-out-' + [guid]::NewGuid().ToString('N') + '.txt')
    $p = Start-Process -FilePath $Aba -ArgumentList (($cmd + '--no-browser') -join ' ') -RedirectStandardOutput $o -NoNewWindow -PassThru
    $null = $p.Handle
    $url = WaitFor { if (Test-Path $o) { (Get-Content $o -ErrorAction SilentlyContinue | Where-Object { $_ -match '^http://127\.0\.0\.1:\d+/[0-9a-f]{32}$' } | Select-Object -First 1) } } 30
    if (-not $url) { $p.Kill(); return $null }
    $r = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 20
    $again = $null
    try { $again = (Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 10).StatusCode } catch { $again = 'gone' }
    $ended = $p.WaitForExit(20000)
    if (-not $ended) { $p.Kill() }
    $r.Content | Out-File -Encoding utf8 "$raw\pages\$saveAs.html"
    [pscustomobject]@{ Status = $r.StatusCode; Page = [Net.WebUtility]::HtmlDecode($r.Content); Raw = $r.Content; CacheControl = "$($r.Headers['Cache-Control'])"; Again = $again; Ended = $ended }
}

function Install([string]$preset) {
    RunAba "$Source\aba.exe" @('install', '--yes', '--preset', $preset, '--learning', '0') 300
}

# What the state says about one process, after the response.
function Outcome($sc, $a, $procId, [string]$exe, [string]$tag) {
    $sc.alert = AlertSummary $a
    $st = State
    $sc.frozenInState = [bool]($procId -and (@($st.frozen) | Where-Object { $_ -and $_.pid -eq $procId }))
    $sc.blockedInState = [bool](@($st.blocked) | Where-Object { $_ -and (Leaf $_.path) -ieq (Leaf $exe) })
    $sc.suspended = [bool]($procId -and (WaitFor { IsSuspended $procId } 5))
    $sc.wfp = Wfp $tag
}

# The flight recorder's audit rule on a folder (e2e.ps1 RecorderRule): read
# data, by Everyone, on the files directly in it.
function RecorderRule([string]$dir) {
    @((Get-Acl -Audit $dir).GetAuditRules($true, $false, [System.Security.Principal.SecurityIdentifier]) | Where-Object {
            $_.IdentityReference.Value -eq 'S-1-1-0' -and [int]$_.FileSystemRights -eq 1 -and
            ([int]$_.AuditFlags -band 1) -and [int]$_.InheritanceFlags -eq 2 -and [int]$_.PropagationFlags -eq 3 })
}
function Autopsied([string]$id, [int]$seconds = 40) {
    WaitFor { Alerts | Where-Object { $_.id -eq $id -and $_.PSObject.Properties['autopsy'] -and $_.autopsy -and $_.autopsy.PSObject.Properties['finished'] -and -not "$($_.autopsy.finished)".StartsWith('0001') } | Select-Object -Last 1 } $seconds
}
function SimArgs([string[]]$a) { ($a | ForEach-Object { Q $_ }) -join ' ' }
function ServiceProcess { Get-Process -Id (Get-CimInstance Win32_Service -Filter "Name='FileAccessMonitor'").ProcessId }

try {
    # ------------------------------------------------------------- install ---
    $sc = NewScenario 'install'
    try {
        $auditBefore = AuditFS
        $meta.auditBefore = $auditBefore
        # A real-looking (fake) private key, there before the install, for the
        # flight recorder to watch (autopsy scenarios).
        $sshDir = Join-Path $env:USERPROFILE '.ssh'
        $realKey = Join-Path $sshDir 'id_vm_real'
        New-Item -ItemType Directory -Force $sshDir | Out-Null
        Set-Content -Path $realKey -Value "-----BEGIN OPENSSH PRIVATE KEY-----`nnot a real key: ABA VM test`n-----END OPENSSH PRIVATE KEY-----" -NoNewline
        Check $sc 'no recorder rule on .ssh before install' ((RecorderRule $sshDir).Count -eq 0)
        Check $sc 'install exits 0' ((Install 'balanced') -eq 0)
        $meta.version = (& $Aba --version | Out-String).Trim()
        Check $sc 'service running' ((Get-Service FileAccessMonitor -ErrorAction SilentlyContinue).Status -eq 'Running')
        LoadBaitMap
        $st = State
        $sc.baitIds = @($st.baits.PSObject.Properties.Name | Sort-Object)
        $desktopBait = (@($st.baits.'desktop-passwords'.files) | Select-Object -First 1).path
        $discordBait = $(if ($st.baits.PSObject.Properties['discord']) { (@($st.baits.discord.files) | Where-Object audit | Select-Object -First 1).path })
        $braveBait = $(if ($st.baits.PSObject.Properties['brave']) { (@($st.baits.brave.files) | Where-Object audit | Select-Object -First 1).path })
        Check $sc 'desktop bait planted' ($desktopBait -and (Test-Path $desktopBait))
        Check $sc 'at least 10 baits' (@($st.baits.PSObject.Properties).Count -ge 10) "($(@($st.baits.PSObject.Properties).Count))"
        Check $sc 'file auditing on' ((AuditFS) -match 'Success')
        $cfg = Get-Content (Join-Path $data 'config.json') -Raw | ConvertFrom-Json
        Check $sc 'auto-update on by default' ($cfg.autoUpdate -eq $true)
        Check $sc 'silent install leaves both traps off' (-not $cfg.clipboardBait -and -not $cfg.minerTrap)
        Check $sc 'config is version 2+' ($cfg.version -ge 2)
        Check $sc 'doctor exits 0' ((Aba doctor) -eq 0)
        $sc.wfpAtRest = Wfp 'install'
    } catch { Broken $sc $_ }

    # ------------------------------------- what a non-admin program can see ---
    $sc = NewScenario 'non-admin-access'
    try {
        $peek = Join-Path $work 'peek.txt'
        foreach ($f in 'state.json', 'config.json', 'service.log') {
            Remove-Item $peek -ErrorAction SilentlyContinue
            StartLimited "$env:SystemRoot\System32\cmd.exe" "/c type `"$data\$f`" > `"$peek`" 2>&1" | Out-Null
            $tried = WaitFor { Test-Path $peek } 15
            Start-Sleep -Milliseconds 500
            Check $sc "$f unreadable without admin" ($tried -and -not (Select-String -Path $peek -Pattern 'passwords|baits|watching' -Quiet))
        }
        $pub = WaitFor {
            Remove-Item $peek -ErrorAction SilentlyContinue
            StartLimited "$env:SystemRoot\System32\cmd.exe" "/c type `"$data\public\status.json`" > `"$peek`" 2>&1" | Out-Null
            Start-Sleep -Milliseconds 1500
            (Test-Path $peek) -and (Select-String -Path $peek -Pattern 'heartbeat' -Quiet)
        } 90
        Check $sc 'public status readable' $pub
        Check $sc 'public status names no profile path' ($pub -and -not (Select-String -Path $peek -Pattern ([regex]::Escape($env:USERPROFILE)) -Quiet))
        Check $sc 'public status hides the response settings' ($pub -and -not (Select-String -Path $peek -Pattern 'preset|responses|balanced|learning' -Quiet))
        Remove-Item $peek -ErrorAction SilentlyContinue
        StartLimited "$env:SystemRoot\System32\cmd.exe" "/c sc.exe control FileAccessMonitor 128 > `"$peek`" 2>&1" | Out-Null
        Check $sc 'non-admin cannot send service controls' (WaitFor { (Test-Path $peek) -and (Select-String -Path $peek -Pattern 'FAILED 5|denied' -Quiet) } 15)
        Check $sc 'service description does not say what it is' (-not ((sc.exe qdescription FileAccessMonitor | Out-String) -match 'decoy|Antivirus'))
    } catch { Broken $sc $_ }

    # ------------------------------------------------------------- at rest ---
    $sc = NewScenario 'idle'
    try {
        Note "settling $SettleSeconds s, then sampling famsvc.exe for $IdleMinutes min"
        Start-Sleep -Seconds $SettleSeconds
        $svc = ServiceProcess
        $samples = @()
        $cpu0 = $svc.TotalProcessorTime; $t0 = Get-Date
        $until = $t0.AddMinutes($IdleMinutes)
        while ((Get-Date) -lt $until) {
            $svc.Refresh()
            $samples += [pscustomobject]@{ ws = $svc.WorkingSet64; priv = $svc.PrivateMemorySize64; handles = $svc.HandleCount }
            Start-Sleep -Seconds 5
        }
        $svc.Refresh()
        $wall = ((Get-Date) - $t0).TotalSeconds
        $ws = $samples | Measure-Object ws -Average -Maximum
        $pv = $samples | Measure-Object priv -Average -Maximum
        $metrics.idle = [ordered]@{
            minutes         = $IdleMinutes
            samples         = $samples.Count
            workingSetMBAvg = [math]::Round($ws.Average / 1MB, 2)
            workingSetMBMax = [math]::Round($ws.Maximum / 1MB, 2)
            privateMBAvg    = [math]::Round($pv.Average / 1MB, 2)
            privateMBMax    = [math]::Round($pv.Maximum / 1MB, 2)
            handlesMax      = ($samples | Measure-Object handles -Maximum).Maximum
            cpuSeconds      = [math]::Round(($svc.TotalProcessorTime - $cpu0).TotalSeconds, 3)
            cpuPercent      = [math]::Round(($svc.TotalProcessorTime - $cpu0).TotalSeconds / $wall / [Environment]::ProcessorCount * 100, 3)
        }
        Check $sc 'famsvc sampled' ($samples.Count -gt 0)
        Note ("famsvc at rest: {0} MB working set (max {1}), {2} % CPU" -f $metrics.idle.workingSetMBAvg, $metrics.idle.workingSetMBMax, $metrics.idle.cpuPercent)
    } catch { Broken $sc $_ }

    # ----------------------------------------------------- built-in test ---
    $sc = NewScenario 'builtin-test'
    try {
        Snap
        Check $sc 'aba test exits 0' ((Aba test) -eq 0)
        $sc.alert = AlertSummary (Fresh | Where-Object { $_.PSObject.Properties['test'] -and $_.test } | Select-Object -Last 1)
    } catch { Broken $sc $_ }

    # ---------------------------------------------------------- stealer ---
    $sc = NewScenario 'stealer'
    try {
        Snap
        $s = StartSim 'stealer' 'stealer.exe' @('--wait-secs', '180', $desktopBait)
        Check $sc 'sim started' $s.Pid
        $a = AlertForImage $s.Exe
        Check $sc 'alert raised' $a
        Check $sc 'tier critical' ($a -and $a.tier -eq 'critical') "$(if ($a) { $a.summary })"
        Check $sc 'frozen' (Did $a 'freeze')
        Check $sc 'program blocked' (Did $a 'block-program')
        Outcome $sc $a $s.Pid $s.Exe 'stealer'
        Check $sc 'process really suspended' $sc.suspended
        Check $sc 'state lists it frozen' $sc.frozenInState
        Check $sc 'WFP block filter present' (@($sc.wfp | Where-Object { $_ -match 'block' }).Count -gt 0)
        $sess = (Get-Process -Id $s.Pid -ErrorAction SilentlyContinue).SessionId
        if ($sess) { Check $sc 'instant freeze' ($a -and $a.PSObject.Properties['instant'] -and $a.instant) }
        $tree = @($s.Pid) + @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($s.Pid)" | ForEach-Object ProcessId)
        $innocent = @(@((State).frozen) | Where-Object { $_ -and $tree -notcontains $_.pid -and (Get-Process -Id $_.pid -ErrorAction SilentlyContinue) })
        Check $sc 'no innocent process frozen' ($innocent.Count -eq 0) "$(($innocent | ForEach-Object image) -join ', ')"
        # On the VM's internal network the connect fails with or without ABA:
        # the error code is recorded, the block verdict comes from WFP/state.
        $lines = SimLines $s
        $sc.netBefore = NetCode ($lines | Where-Object { $_ -like 'NET-BEFORE*' } | Select-Object -First 1)
        $sc.netAfter = $(if (Test-Path "$($s.Log).net") { NetCode (Get-Content "$($s.Log).net" -Raw) } else { 'never (frozen before trying)' })
        Note "connect before the read: $($sc.netBefore); after: $($sc.netAfter)"
        Latency $a 'stealer' (SimReadMs $s)
        SaveAlert $a 'stealer'
        if ($a) {
            Check $sc 'alerts show exits 0' ((Aba alerts show $a.id) -eq 0)
            $rp = ReportPage @('report', $a.id) 'stealer-report'
            Check $sc 'report page served' ($rp -and $rp.Status -eq 200)
            Check $sc 'report page says how to end it' ($rp -and $rp.Page.Contains("aba kill $(($a.id -split '-')[-1])"))
            $loads = if ($rp) { [regex]::Matches($rp.Raw, '(?i)<(script|iframe|object|embed)\b|@import|<[a-z][^>]*\s(src|href|action|data)\s*=\s*["'']?\s*(https?:|//|javascript:)|url\(\s*["'']?\s*(https?:|//)') | ForEach-Object { $_.Value } }
            Check $sc 'report page loads nothing' ($rp -and -not $loads) "$($loads -join ', ')"
            Check $sc 'report page no-store' ($rp -and $rp.CacheControl -match 'no-store')
            Check $sc 'report page works once' ($rp -and $rp.Again -ne 200)
            Check $sc 'aba report ends after one load' ($rp -and $rp.Ended)
            Check $sc 'kill exits 0' ((Aba kill $a.id) -eq 0)
        }
        Check $sc 'killed' (WaitFor { -not (Get-Process -Id $s.Pid -ErrorAction SilentlyContinue) } 10)
        $sc.wfpAfterKill = Wfp 'stealer-after-kill'
        KeepSimLog $s 'stealer'
    } catch { Broken $sc $_ }

    # ------------------------------------------------ stealer as admin ---
    $sc = NewScenario 'stealer-admin'
    try {
        Snap
        $s = StartSim 'stealer' 'stealer-admin.exe' @('--wait-secs', '180', $desktopBait) -Elevated
        $a = AlertForImage $s.Exe
        Check $sc 'caught and frozen' ($a -and $a.tier -eq 'critical' -and (Did $a 'freeze'))
        if ($sess) { Check $sc 'instant freeze while elevated' ($a -and $a.PSObject.Properties['instant'] -and $a.instant) }
        Outcome $sc $a $s.Pid $s.Exe 'stealer-admin'
        Latency $a 'stealer-admin' (SimReadMs $s)
        SaveAlert $a 'stealer-admin'
        if ($a) { Aba kill $a.id | Out-Null }
        Check $sc 'killed' (WaitFor { -not (Get-Process -Id $s.Pid -ErrorAction SilentlyContinue) } 10)
        KeepSimLog $s 'stealer-admin'
    } catch { Broken $sc $_ }

    # ----------------------------------- autopsy: read a real key, then bait ---
    $sc = NewScenario 'autopsy-real-key'
    try {
        Check $sc 'recorder rule on .ssh' (WaitFor { (RecorderRule $sshDir).Count -eq 1 } 30)
        Start-Sleep -Seconds 2
        Snap
        $s = StartSim 'stealer' 'stealer-a.exe' @('--no-connect', '--wait-secs', '180', $realKey, $desktopBait)
        $a = AlertForImage $s.Exe
        Check $sc 'caught and frozen' ($a -and $a.tier -eq 'critical' -and (Did $a 'freeze'))
        $a = $(if ($a) { Autopsied $a.id })
        Check $sc 'autopsy finished' $a
        if ($a) {
            $sc.answer = "$($a.autopsy.answer)"; $sc.sent = "$($a.autopsy.sent)"
            Check $sc 'says it read real data' ($a.autopsy.answer -eq 'read') (Norm $a.autopsy.headline)
            Check $sc 'the real key is among the reads' (@($a.autopsy.reads | Where-Object { $_.path -match 'id_vm_real' }).Count -ge 1)
            Check $sc 'nothing left the PC' ($a.autopsy.sent -eq 'nothing')
            $ev = Join-Path $data "evidence\$($a.id)"
            Check $sc 'evidence saved' ((Test-Path "$ev\README.txt") -and (Test-Path "$ev\autopsy.json") -and @(Get-ChildItem "$ev\program\*.sample" -ErrorAction SilentlyContinue).Count -eq 1)
            Check $sc 'aba autopsy exits 0' ((Aba autopsy $a.id) -eq 0)
            $ioc = Join-Path $work 'ioc.json'
            Check $sc 'export-ioc exits 0' ((Aba export-ioc $a.id -o $ioc) -eq 0)
            if (Test-Path $ioc) {
                Copy-Item $ioc "$raw\autopsy-ioc.json"
                $iocText = Get-Content $ioc -Raw
                Check $sc 'ioc has the fingerprint' (($iocText | ConvertFrom-Json).file.sha256.Length -eq 64)
                Check $sc 'ioc has nothing of yours' (-not $iocText.Contains($env:USERPROFILE) -and -not $iocText.Contains($env:USERPROFILE.Replace('\', '\\')) -and -not $iocText.Contains('BEGIN OPENSSH'))
            }
            SaveAlert $a 'autopsy-real-key'
            Aba kill $a.id | Out-Null
            Check $sc 'evidence outlives kill' (Test-Path "$ev\autopsy.json")
        }
        KeepSimLog $s 'autopsy-real-key'
    } catch { Broken $sc $_ }

    # --------------------------------------- autopsy: only touched the bait ---
    $sc = NewScenario 'autopsy-bait-only'
    try {
        Start-Sleep -Seconds 2
        Snap
        $s = StartSim 'stealer' 'stealer-b.exe' @('--no-connect', '--wait-secs', '180', $desktopBait)
        $a = AlertForImage $s.Exe
        Check $sc 'caught and frozen' ($a -and (Did $a 'freeze'))
        $a = $(if ($a) { Autopsied $a.id })
        Check $sc 'autopsy finished' $a
        if ($a) {
            $sc.answer = "$($a.autopsy.answer)"
            Check $sc 'not said to have read anything real' ($a.autopsy.answer -ne 'read') (Norm $a.autopsy.headline)
            Check $sc 'ssh keys watched the whole time' (@($a.autopsy.watched | Where-Object { $_.store -eq 'ssh' -and $_.watched }).Count -eq 1)
            SaveAlert $a 'autopsy-bait-only'
            Aba kill $a.id | Out-Null
        }
        KeepSimLog $s 'autopsy-bait-only'
    } catch { Broken $sc $_ }

    # ------------------------------------------------- flash (instant on) ---
    # With instant freeze on, the open itself is held until ABA has decided:
    # the reader is frozen inside the open and never gets to exit.
    $sc = NewScenario 'flash'
    try {
        Start-Sleep -Seconds 2
        Snap
        $s = StartSim 'flash' 'flash.exe' @($desktopBait)
        $a = AlertForImage $s.Exe
        Check $sc 'alert raised' $a
        Outcome $sc $a $s.Pid $s.Exe 'flash'
        $sc.exitedByItself = [bool](SimLines $s | Where-Object { $_ -like 'total_us*' })
        Latency $a 'flash' (SimReadMs $s)
        SaveAlert $a 'flash'
        if ($a) { Aba kill $a.id | Out-Null }
        KeepSimLog $s 'flash'
    } catch { Broken $sc $_ }

    # ------------------------------------------------ flash (instant off) ---
    # Without instant freeze the reader opens, reads and is gone in < 50 ms;
    # the alert can only come from the event log, about a process that's gone.
    $sc = NewScenario 'flash-instant-off'
    try {
        $reloads = Reloads
        Check $sc 'instant off exits 0' ((Aba instant off) -eq 0)
        Check $sc 'service took it in' (WaitReloaded $reloads)
        Start-Sleep -Seconds 2
        Snap
        $s = StartSim 'flash' 'flash2.exe' @($desktopBait)
        $done = WaitFor { (Test-Path $s.Log) -and (Select-String -Path $s.Log -Pattern '^total_us' -Quiet) } 20
        $lines = SimLines $s
        $total = ($lines | Where-Object { $_ -match '^total_us (\d+)' } | Select-Object -First 1) -replace '\D', ''
        Check $sc 'sim read the bait and exited' ($done -and ($lines -match '^READ '))
        Check $sc 'sim lived under 50 ms' ($total -and [long]$total -lt 50000) "($total us)"
        $a = AlertForImage $s.Exe 30
        Check $sc 'alert raised for a reader already gone' $a
        $sc.alert = AlertSummary $a
        $sc.wfp = Wfp 'flash-instant-off'
        Latency $a 'flash-instant-off' (SimReadMs $s)
        SaveAlert $a 'flash-instant-off'
        KeepSimLog $s 'flash-instant-off'
    } catch { Broken $sc $_ }
    try {
        Aba release | Out-Null
        $reloads = Reloads
        Aba instant on | Out-Null
        $null = WaitReloaded $reloads
    } catch { Broken $sc $_ }

    # ------------------------------------------------------- ransomware ---
    $sc = NewScenario 'ransomware'
    try {
        $docs = Join-Path $work 'ransom-docs'
        StartSim 'ransomware' 'ransomware.exe' @('prepare', $docs) -NoPid | Out-Null
        Check $sc 'sim made its own files' (WaitFor { Test-Path "$docs\sim-manifest.txt" } 20)
        $target = Join-Path $docs 'doc-04.txt'
        $reloads = Reloads
        Check $sc 'bait add exits 0' ((Aba bait add $target) -eq 0)
        Check $sc 'service took in the new bait' (WaitReloaded $reloads)
        LoadBaitMap
        $rid = BaitIdOf $target
        Check $sc 'sim file registered as bait' $rid
        Start-Sleep -Seconds 2
        Snap
        $s = StartSim 'ransomware' 'locker.exe' @('encrypt', $docs, '--wait-secs', '180')
        $a = AlertForImage $s.Exe
        Check $sc 'caught' $a
        Check $sc 'tier critical' ($a -and $a.tier -eq 'critical')
        Check $sc 'frozen' (Did $a 'freeze')
        $aw = $(if ($a) { WaitFor { Alerts | Where-Object { $_.id -eq $a.id -and $_.kind -eq 'write' } } 20 })
        Check $sc 'alert says it wrote the bait' $aw
        if ($aw) { $a = $aw }
        Outcome $sc $a $s.Pid $s.Exe 'ransomware'
        $sc.encryptedBeforeStop = @(SimLines $s | Where-Object { $_ -like 'ENC *' }).Count
        Check $sc 'bait file not encrypted' ((Test-Path $target) -and -not (Test-Path "$target.locked"))
        Check $sc 'files after the bait untouched' (-not (Test-Path "$docs\doc-05.txt.locked"))
        Latency $a 'ransomware' (SimReadMs $s)
        SaveAlert $a 'ransomware'
        if ($a) { Aba kill $a.id | Out-Null }
        KeepSimLog $s 'ransomware'
        if ($rid) { Check $sc 'bait remove exits 0' ((Aba bait remove $rid) -eq 0) }
        Aba doctor --fix | Out-Null
        LoadBaitMap
    } catch { Broken $sc $_ }

    # ---------------------------------------------- trusted (signed curl) ---
    # As in e2e.ps1: a Microsoft-signed program copied to Temp reading a bait
    # is let through (warn, notify only).
    $sc = NewScenario 'trusted'
    try {
        $legit = Join-Path $work 'legit-curl.exe'
        Copy-Item "$env:SystemRoot\System32\curl.exe" $legit -Force
        $legitOut = Join-Path $work 'legit-out.txt'
        $legitUrl = 'file:///' + (($desktopBait -replace '\\', '/') -replace ' ', '%20')
        Start-Sleep -Seconds 2
        Snap
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $c = Start-Process -FilePath $legit -ArgumentList '-sS', '-o', "`"$legitOut`"", "`"$legitUrl`"" -NoNewWindow -PassThru
        $null = $c.Handle
        $ended = $c.WaitForExit(20000)
        $sw.Stop()
        Check $sc 'curl finished within 20 s' $ended
        $got = if (Test-Path $legitOut) { (Get-Item $legitOut).Length } else { 0 }
        Check $sc 'curl got the file' ($ended -and $c.ExitCode -eq 0 -and $got -gt 0) "($got bytes, paused $($sw.ElapsedMilliseconds) ms)"
        Check $sc 'not frozen' (-not (@((State).frozen) | Where-Object { $_ -and $_.image -like '*legit-curl*' }))
        $metrics.latency['trusted-pause'] = [ordered]@{ curlTotalMs = $sw.ElapsedMilliseconds }
        $a = AlertForImage $legit 5
        $sc.alert = AlertSummary $a
        SaveAlert $a 'trusted'
        if (-not $ended) { $c.Kill() }
    } catch { Broken $sc $_ }

    # ------------------------------------------ false positive: resume+ignore ---
    $sc = NewScenario 'resume-ignore'
    try {
        Start-Sleep -Seconds 2
        Snap
        $s = StartSim 'stealer' 'mytool.exe' @('--no-connect', '--wait-secs', '120', $desktopBait)
        $a = AlertForImage $s.Exe
        Check $sc 'frozen' (Did $a 'freeze')
        $sc.alert = AlertSummary $a
        if ($a) {
            $reloads = Reloads
            Check $sc 'resume --ignore exits 0' ((Aba resume $a.id --ignore) -eq 0)
            Check $sc 'service took in the rule' (WaitReloaded $reloads)
            Check $sc 'resumed' (WaitFor { -not (IsSuspended $s.Pid) } 5)
            Check $sc 'ignore rule listed' ((AbaOut ignore list) -match 'mytool')
        }
        Stop-Process -Id $s.Pid -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
        $before = @(Alerts).Count
        $exe = $s.Exe
        $log2 = Join-Path $work 'mytool-again.log'
        StartLimited $exe (SimArgs @('--out', $log2, '--no-connect', '--wait-secs', '60', $desktopBait)) | Out-Null
        $pid2 = WaitFor { if (Test-Path $log2) { $l = Get-Content $log2 -TotalCount 1; if ($l -match '^pid (\d+)') { [int]$Matches[1] } } } 20
        Start-Sleep -Seconds 6
        Check $sc 'ignored program no longer alerts' (@(Alerts).Count -eq $before)
        Check $sc 'ignored program not frozen' ($pid2 -and -not (IsSuspended $pid2))
        if ($pid2) { Stop-Process -Id $pid2 -Force -ErrorAction SilentlyContinue }
        # Unsigned: the rule is pinned to that exact file. A changed file at the
        # same path is caught again.
        Start-Sleep -Seconds 1
        [IO.File]::AppendAllText($exe, [guid]::NewGuid().ToString())
        Snap
        $log3 = Join-Path $work 'mytool-changed.log'
        StartLimited $exe (SimArgs @('--out', $log3, '--no-connect', '--wait-secs', '60', $desktopBait)) | Out-Null
        $a3 = AlertForImage $exe
        Check $sc 'a different file at the trusted path is caught' ($a3 -and $a3.tier -eq 'critical' -and (Did $a3 'freeze'))
        if ($a3) { Aba kill $a3.id | Out-Null }
        Check $sc 'ignore remove exits 0' ((Aba ignore remove 1) -eq 0)
    } catch { Broken $sc $_ }

    # ----------------------------- learning mode + one-click trust (aba trust) ---
    $sc = NewScenario 'trust'
    try {
        Check $sc 'reinstall with learning exits 0' ((RunAba "$Source\aba.exe" @('install', '--yes', '--preset', 'balanced', '--learning', '3') 300) -eq 0)
        LoadBaitMap
        $desktopBait = (@((State).baits.'desktop-passwords'.files) | Select-Object -First 1).path
        Start-Sleep -Seconds 3
        Snap
        $s = StartSim 'stealer' 'devtool.exe' @('--no-connect', '--wait-secs', '120', $desktopBait)
        $a = AlertForImage $s.Exe
        Check $sc 'critical reader frozen during learning' (Did $a 'freeze')
        $sc.alert = AlertSummary $a
        if ($a) {
            $reloads = Reloads
            Check $sc 'trust exits 0' ((Aba trust $a.id) -eq 0)
            Check $sc 'service took in the rule' (WaitReloaded $reloads)
            Check $sc 'trust unfroze it' (WaitFor { -not (IsSuspended $s.Pid) } 5)
            Check $sc 'trust added an ignore rule' ((AbaOut ignore list) -match 'devtool')
        }
        Stop-Process -Id $s.Pid -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
        $before = @(Alerts).Count
        $log2 = Join-Path $work 'devtool-again.log'
        StartLimited $s.Exe (SimArgs @('--out', $log2, '--no-connect', '--wait-secs', '60', $desktopBait)) | Out-Null
        $pid2 = WaitFor { if (Test-Path $log2) { $l = Get-Content $log2 -TotalCount 1; if ($l -match '^pid (\d+)') { [int]$Matches[1] } } } 20
        Start-Sleep -Seconds 6
        Check $sc 'trusted program no longer alerts' (@(Alerts).Count -eq $before)
        if ($pid2) { Stop-Process -Id $pid2 -Force -ErrorAction SilentlyContinue }
        if ($discordBait) {
            # Trust covers only the bait it was seen reading.
            Start-Sleep -Seconds 1
            Snap
            $log3 = Join-Path $work 'devtool-other.log'
            StartLimited $s.Exe (SimArgs @('--out', $log3, '--no-connect', '--wait-secs', '60', $discordBait)) | Out-Null
            $a3 = AlertForImage $s.Exe
            Check $sc 'trusted program on another bait still frozen' (Did $a3 'freeze')
            if ($a3) { Aba kill $a3.id | Out-Null }
        }
        Check $sc 'ignore remove exits 0' ((Aba ignore remove 1) -eq 0)
        $starts = @(Select-String -Path "$data\service.log" -Pattern 'watching Security log for bait access' -ErrorAction SilentlyContinue).Count
        Check $sc 'back to learning 0' ((Install 'balanced') -eq 0)
        Check $sc 'service watching again' (WaitFor { @(Select-String -Path "$data\service.log" -Pattern 'watching Security log for bait access' -ErrorAction SilentlyContinue).Count -gt $starts } 30)
        Start-Sleep -Seconds 3
        LoadBaitMap
        $desktopBait = (@((State).baits.'desktop-passwords'.files) | Select-Object -First 1).path
    } catch { Broken $sc $_ }

    # --------------------------------- unsigned program in Program Files: warn ---
    $sc = NewScenario 'program-files-warn'
    try {
        $toolDir = Join-Path $env:ProgramFiles 'AbaVM'
        $bait = $(if ($discordBait) { $discordBait } else { $desktopBait })
        Start-Sleep -Seconds 2
        Snap
        $s = StartSim 'stealer' (Join-Path $toolDir 'tool.exe') @('--no-connect', '--wait-secs', '60', $bait)
        $a = AlertForImage $s.Exe
        Check $sc 'alerted' $a
        Check $sc 'only a warning, not frozen' ($a -and $a.tier -eq 'warn' -and -not (Did $a 'freeze'))
        $sc.alert = AlertSummary $a
        SaveAlert $a 'program-files-warn'
        if ($s.Pid) { Stop-Process -Id $s.Pid -Force -ErrorAction SilentlyContinue }
        Start-Sleep -Seconds 1
        Remove-Item $toolDir -Recurse -Force -ErrorAction SilentlyContinue
    } catch { Broken $sc $_ }

    # --------------------------------------- protected: impostor svchost ---
    # Protected processes go by the real file in System32, never by the name
    # (classify.ProtectedProcess): a stealer called svchost.exe in Temp is
    # frozen like any other.
    $sc = NewScenario 'protected-impostor'
    try {
        Start-Sleep -Seconds 2
        Snap
        $s = StartSim 'stealer' 'sys\svchost.exe' @('--no-connect', '--wait-secs', '120', $desktopBait)
        $a = AlertForImage $s.Exe
        Check $sc 'caught' $a
        Check $sc 'tier critical' ($a -and $a.tier -eq 'critical')
        Check $sc 'frozen' (Did $a 'freeze')
        Outcome $sc $a $s.Pid $s.Exe 'protected-impostor'
        Latency $a 'protected-impostor' (SimReadMs $s)
        SaveAlert $a 'protected-impostor'
        if ($a) { Aba kill $a.id | Out-Null }
        KeepSimLog $s 'protected-impostor'
    } catch { Broken $sc $_ }

    # ----------------------------------------- protected: real svchost (BITS) ---
    # UNVERIFIED until the first VM round: BITS (inside the real
    # System32\svchost.exe) copying a bait. ABA must not freeze or kill it.
    $sc = NewScenario 'protected-real'
    try {
        Start-Sleep -Seconds 2
        Snap
        $bitsDst = Join-Path $work 'bits-copy.txt'
        try { Start-BitsTransfer -Source $desktopBait -Destination $bitsDst -ErrorAction Stop }
        catch { Note "BITS: $($_.Exception.Message)" }
        $sc.bitsCopied = Test-Path $bitsDst
        Start-Sleep -Seconds 8
        $sys = @(Fresh | Where-Object { $_.process -and $_.process.image -like "$env:SystemRoot\System32\*" })
        $sc.alerts = @($sys | ForEach-Object { AlertSummary $_ })
        foreach ($x in $sys) { SaveAlert $x 'protected-real' }
        $frozenSys = @(@((State).frozen) | Where-Object { $_ -and $_.image -like "$env:SystemRoot\System32\*" })
        Check $sc 'no System32 process frozen' ($frozenSys.Count -eq 0) "$(($frozenSys | ForEach-Object image) -join ', ')"
        Check $sc 'no freeze or kill done on a system process' (-not ($sys | Where-Object { (Did $_ 'freeze') -or (Did $_ 'kill') }))
        Check $sc 'service still running' ((Get-Service FileAccessMonitor).Status -eq 'Running')
        $sc.wfp = Wfp 'protected-real'
    } catch { Broken $sc $_ }

    # ---------------------------------- sweep by a Windows program (find.exe) ---
    $sc = NewScenario 'sweep-find'
    try {
        if ($discordBait -and $braveBait) {
            Start-Sleep -Seconds 2
            Snap
            $findExe = "$env:SystemRoot\System32\find.exe"
            StartLimited $findExe ('"zz-not-there" ' + (SimArgs @($desktopBait, $discordBait, $braveBait))) | Out-Null
            $a = WaitFor { Fresh | Where-Object { $_.process -and (Leaf $_.process.image) -ieq 'find.exe' -and $_.tier -eq 'critical' } | Select-Object -Last 1 } 20
            Check $sc 'sweep of 3 apps is critical' $a
            Check $sc 'swept 3 apps' ($a -and @($a.verdict.swept).Count -ge 3)
            Check $sc 'internet cut' (Did $a 'block-program')
            $sc.alert = AlertSummary $a
            $sc.wfp = Wfp 'sweep-find'
            Latency $a 'sweep-find'
            SaveAlert $a 'sweep-find'
            if ($a) { Aba kill $a.id | Out-Null }
        } else { Note 'skipped: no discord/brave bait on this install'; $sc.skipped = $true }
    } catch { Broken $sc $_ }

    # ------------------------------------------------------- release all ---
    $sc = NewScenario 'release'
    try {
        Check $sc 'release exits 0' ((Aba release) -eq 0)
        $st = State
        Check $sc 'nothing frozen or blocked' ((-not @($st.frozen | Where-Object { $_ })) -and (-not @($st.blocked | Where-Object { $_ })))
        $sc.wfp = Wfp 'release'
        Check $sc 'no WFP filters left' ($sc.wfp.Count -eq 0)
    } catch { Broken $sc $_ }

    # ---------------------------------------------- strict: isolation ---
    # The VM has no internet, so "offline" is judged from the WFP filters and
    # the state, not from a download as in e2e.ps1.
    $sc = NewScenario 'strict-isolation'
    try {
        Check $sc 'reinstall strict exits 0' ((Install 'strict') -eq 0)
        LoadBaitMap
        $desktopBait = (@((State).baits.'desktop-passwords'.files) | Select-Object -First 1).path
        Start-Sleep -Seconds 3
        Snap
        $s = StartSim 'stealer' 'stealer3.exe' @('--wait-secs', '120', $desktopBait)
        $a = AlertForImage $s.Exe
        Check $sc 'PC isolated' (Did $a 'isolate')
        Check $sc 'state shows isolation' ((State).isolation)
        Outcome $sc $a $s.Pid $s.Exe 'strict-isolation'
        Check $sc 'isolate filters present' (@($sc.wfp | Where-Object { $_ -match 'isolate' }).Count -gt 0)
        Latency $a 'strict-isolation' (SimReadMs $s)
        SaveAlert $a 'strict-isolation'
        Check $sc 'release exits 0' ((Aba release) -eq 0)
        Check $sc 'isolation lifted' (-not (State).isolation)
        $sc.wfpAfterRelease = Wfp 'strict-after-release'
        Check $sc 'no WFP filters after release' ($sc.wfpAfterRelease.Count -eq 0)
        if ($s.Pid) { Stop-Process -Id $s.Pid -Force -ErrorAction SilentlyContinue }
        KeepSimLog $s 'strict-isolation'
    } catch { Broken $sc $_ }
    try {
        Install 'balanced' | Out-Null
        LoadBaitMap
        $desktopBait = (@((State).baits.'desktop-passwords'.files) | Select-Object -First 1).path
    } catch { Broken $sc $_ }

    # ------------------------------------------- deleted bait is repaired ---
    $sc = NewScenario 'bait-repair'
    try {
        Start-Sleep -Seconds 3
        Remove-Item $desktopBait -Force
        Check $sc 'deletion alerted' (WaitFor { Alerts | Where-Object { $_.kind -eq 'delete' -and @($_.baits.path) -contains $desktopBait } } 20)
        Check $sc 'doctor --fix exits 0' ((Aba doctor --fix) -eq 0)
        Check $sc 'bait recreated' (WaitFor { Test-Path $desktopBait } 30)
        LoadBaitMap
    } catch { Broken $sc $_ }

    # --------------------------------------------------- read-only commands ---
    $sc = NewScenario 'read-only-commands'
    try {
        $before = @(Alerts).Count
        Check $sc 'bait show exits 0' ((Aba bait show desktop-passwords) -eq 0)
        Start-Sleep -Seconds 3
        Check $sc 'bait show does not trip the bait' (@(Alerts).Count -eq $before)
        foreach ($c in @(@('bait', 'list'), @('bait', 'catalog'), @('alerts'), @('status', '--once'), @('doctor'))) {
            Check $sc "$($c -join ' ') exits 0" ((RunAba $Aba $c) -eq 0)
        }
        $ri = ReportPage @('reports') 'reports-index'
        Check $sc 'reports index served once' ($ri -and $ri.Status -eq 200 -and $ri.Again -ne 200)
    } catch { Broken $sc $_ }

    # ----------------------------------------------- keep the raw data ---
    foreach ($f in 'state.json', 'config.json', 'service.log', 'crash.log') {
        if (Test-Path "$data\$f") { Copy-Item "$data\$f" "$raw\$f" }
    }
    if (Test-Path "$data\alerts") { Copy-Item "$data\alerts" "$raw\alerts-dir" -Recurse }

    # ----------------------------------------------------------- uninstall ---
    if (-not $SkipUninstall) {
        $sc = NewScenario 'uninstall'
        try {
            Check $sc 'uninstall exits 0' ((Aba uninstall --yes --purge) -eq 0)
            Check $sc 'service removed' (-not (Get-Service FileAccessMonitor -ErrorAction SilentlyContinue))
            Check $sc 'baits removed' (-not (Test-Path $desktopBait))
            Check $sc 'data folder purged' (-not (Test-Path $data))
            Check $sc 'program files removed' (-not (Test-Path $installDir) -or @(Get-ChildItem $installDir -Recurse -File).Count -eq 0)
            $sc.wfp = Wfp 'uninstall'
            Check $sc 'no WFP filters left' ($sc.wfp.Count -eq 0)
            Check $sc 'audit policy restored' ((AuditFS) -eq $auditBefore)
            $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
            Check $sc 'removed from PATH' (-not ($machinePath -split ';' | Where-Object { $_ -eq $installDir }))
            Check $sc 'recorder rule gone from .ssh' ((RecorderRule $sshDir).Count -eq 0)
            Check $sc 'the fake key left as it was' ((Get-Content $realKey -Raw) -match 'not a real key')
        } catch { Broken $sc $_ }
    }
}
catch {
    Write-Host "ROUND ABORTED: $($_.Exception.Message)`n$($_.ScriptStackTrace)" -ForegroundColor Red
    $meta.aborted = "$($_.Exception.Message)"
    $script:failed++
    if (Test-Path $Aba) { RunAba $Aba @('release') 60 | Out-Null }
    if (Test-Path "$data\service.log") { Copy-Item "$data\service.log" "$raw\service.log" -Force }
}
finally {
    foreach ($t in $script:tasks) { Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue }
    $meta.finished = (Get-Date).ToString('o')
    $meta.failedChecks = $script:failed
    [ordered]@{ impl = $Impl; scenarios = $scenarios } | ConvertTo-Json -Depth 30 | Out-File -Encoding utf8 (Join-Path $out 'summary.json')
    $metrics | ConvertTo-Json -Depth 10 | Out-File -Encoding utf8 (Join-Path $out 'metrics.json')
    $meta | ConvertTo-Json -Depth 10 | Out-File -Encoding utf8 (Join-Path $out 'meta.json')
    Write-Host "`nRound $Impl done in $([int]((Get-Date) - $started).TotalMinutes) min, $($script:failed) failed check(s). Results: $out"
    Stop-Transcript | Out-Null
}
exit $(if ($script:failed) { 1 } else { 0 })
