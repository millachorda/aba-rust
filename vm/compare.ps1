<#
.SYNOPSIS
  Compares a Go round with a Rust round (results\go vs results\rust).

.DESCRIPTION
  Behaviour: every value in summary.json (check results, alert tier/kind/
  actions/text, frozen, blocked, WFP filters), field by field. ids, times,
  pids and hashes are ignored; run-round.ps1 already replaced bait paths and
  numbers in text. Any difference fails.

  Metrics (metrics.json): RAM/CPU at rest and detection latency, shown side
  by side with "Rust <= Go" and the plan's target (<= 15 MB at rest). They
  only fail the comparison with -StrictMetrics.

  Exit code: 0 same behaviour, 1 differences (or metrics with -StrictMetrics),
  2 a results folder is missing.
  Read-only: runs anywhere, touches nothing.
#>
param(
    [string]$Results = (Join-Path $PSScriptRoot 'results'),
    [string]$Go = (Join-Path $Results 'go'),
    [string]$Rust = (Join-Path $Results 'rust'),
    # Show equal fields too, not only the differences.
    [switch]$All,
    [switch]$StrictMetrics
)

$ErrorActionPreference = 'Stop'
foreach ($d in $Go, $Rust) {
    foreach ($f in 'summary.json', 'metrics.json') {
        if (-not (Test-Path (Join-Path $d $f))) { Write-Host "missing $(Join-Path $d $f)" -ForegroundColor Red; exit 2 }
    }
}
function Load([string]$dir, [string]$f) { Get-Content (Join-Path $dir $f) -Raw | ConvertFrom-Json }

# Keys that differ every run by nature.
$ignore = '(^|\.)(id|time|pid|pids|started|finished|sha256|version|\w*Ms)$'

# Flatten JSON into path -> value. Arrays of plain values become one
# "a; b; c" value (run-round.ps1 sorts them), arrays of objects are indexed.
function Flatten($o, [string]$prefix, [hashtable]$into) {
    if ($null -eq $o) { $into[$prefix] = 'null'; return }
    if ($o -is [System.Management.Automation.PSCustomObject]) {
        foreach ($p in $o.PSObject.Properties) {
            $k = if ($prefix) { "$prefix.$($p.Name)" } else { $p.Name }
            Flatten $p.Value $k $into
        }
        return
    }
    if ($o -is [array]) {
        if (-not ($o | Where-Object { $_ -is [System.Management.Automation.PSCustomObject] -or $_ -is [array] })) {
            $into[$prefix] = '[' + (($o | ForEach-Object { "$_" }) -join '; ') + ']'
            return
        }
        for ($i = 0; $i -lt $o.Count; $i++) { Flatten $o[$i] "$prefix[$i]" $into }
        return
    }
    $into[$prefix] = "$o"
}
function Cut([string]$s, [int]$n = 70) { if ($s.Length -gt $n) { $s.Substring(0, $n - 3) + '...' } else { $s } }

# ------------------------------------------------------------ behaviour ---
$g = @{}; Flatten (Load $Go 'summary.json').scenarios '' $g
$r = @{}; Flatten (Load $Rust 'summary.json').scenarios '' $r
$rows = foreach ($k in (@($g.Keys) + @($r.Keys) | Sort-Object -Unique)) {
    if ($k -match $ignore) { continue }
    $gv = if ($g.ContainsKey($k)) { $g[$k] } else { '(missing)' }
    $rv = if ($r.ContainsKey($k)) { $r[$k] } else { '(missing)' }
    [pscustomobject]@{ Field = $k; Go = $gv; Rust = $rv; Same = ($gv -ceq $rv) }
}
$diffs = @($rows | Where-Object { -not $_.Same })
Write-Host "`n=== Behaviour: $(@($rows).Count) fields, $($diffs.Count) different ===" -ForegroundColor Cyan
$show = if ($All) { $rows } else { $diffs }
$show | ForEach-Object { [pscustomobject]@{ ' ' = $(if ($_.Same) { '=' } else { 'DIFF' }); Field = $_.Field; Go = Cut $_.Go; Rust = Cut $_.Rust } } |
    Format-Table -AutoSize -Wrap | Out-Host
# Failed checks on either side are worth seeing even when both agree.
$bothFail = @($rows | Where-Object { $_.Same -and $_.Field -match '\.checks\.' -and $_.Go -eq 'False' })
if ($bothFail.Count) {
    Write-Host "Checks that fail in BOTH rounds (same behaviour, but still a problem):" -ForegroundColor Yellow
    $bothFail | ForEach-Object { Write-Host "  $($_.Field)" }
}

# -------------------------------------------------------------- metrics ---
$gm = Load $Go 'metrics.json'
$rm = Load $Rust 'metrics.json'
$mrows = @()
function Metric([string]$name, $gv, $rv, [string]$target = '') {
    $better = if ($null -ne $gv -and $null -ne $rv -and "$gv" -ne '' -and "$rv" -ne '') { [double]$rv -le [double]$gv } else { $null }
    $script:mrows += [pscustomobject]@{ Metric = $name; Go = $gv; Rust = $rv; 'Rust<=Go' = $better; Target = $target }
}
function Prop($o, [string]$n) { if ($o -and $o.PSObject.Properties[$n]) { $o.$n } else { $null } }
foreach ($n in 'workingSetMBAvg', 'workingSetMBMax', 'privateMBAvg', 'privateMBMax', 'handlesMax', 'cpuPercent') {
    $t = if ($n -like 'workingSet*' -or $n -like 'private*') { 'plan: <= 15' } elseif ($n -eq 'cpuPercent') { 'plan: ~0' } else { '' }
    Metric "idle.$n" (Prop $gm.idle $n) (Prop $rm.idle $n) $t
}
$scen = @(@($gm.latency.PSObject.Properties.Name) + @($rm.latency.PSObject.Properties.Name) | Sort-Object -Unique)
foreach ($s in $scen) {
    $gl = Prop $gm.latency $s; $rl = Prop $rm.latency $s
    foreach ($n in 'latencyMs', 'deliveryMs', 'baitToActionMs', 'simReadToActionMs', 'curlTotalMs') {
        if ((Prop $gl $n) -ne $null -or (Prop $rl $n) -ne $null) { Metric "latency.$s.$n" (Prop $gl $n) (Prop $rl $n) $(if ($n -ne 'curlTotalMs') { 'plan: Rust <= Go' }) }
    }
}
Write-Host "`n=== Metrics (informational) ===" -ForegroundColor Cyan
$mrows | Format-Table -AutoSize | Out-Host
$worse = @($mrows | Where-Object { $_.'Rust<=Go' -eq $false })
$ramMiss = @($mrows | Where-Object { $_.Metric -like 'idle.workingSetMBMax' -and $null -ne $_.Rust -and [double]$_.Rust -gt 15 })

$code = 0
if ($diffs.Count) { $code = 1 }
if ($StrictMetrics -and ($worse.Count -or $ramMiss.Count)) { $code = 1 }
$verdict = if ($diffs.Count) { "DIFFERENT behaviour in $($diffs.Count) field(s)" } else { 'SAME behaviour' }
Write-Host "`n$verdict; Rust slower/bigger in $($worse.Count) metric(s); RAM target $(if ($ramMiss.Count) { 'MISSED' } else { 'met or not measured' })." -ForegroundColor $(if ($code) { 'Red' } else { 'Green' })
exit $code
