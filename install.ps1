# A Better Antivirus installer.
#
#   irm https://update.abetterantivirus.com/install.ps1 | iex
#
# Downloads the latest release for this PC from ABA's update site
# (update.abetterantivirus.com), the way the automatic updates do: the site's
# release manifest and the release's SHA256SUMS.txt must each carry a valid
# signature from one of ABA's release keys (the same keys the automatic
# updates check, their public halves written out below). Then it checks the
# download against that list, and runs `aba install --yes --keep-settings`
# (Windows asks for permission, and it continues in its own window). It asks
# nothing, like ABA-Setup.exe: the recommended baits, the Balanced response
# and automatic updates; then the ABA app opens, and its welcome tour offers
# phone alerts, two more traps and NetShield. An install that's there already
# is updated or repaired, its settings kept. Afterwards `aba` works in this
# window too.
# Pass other arguments with $env:ABA_ARGS, e.g. for a test VM (the app isn't
# opened then):
#   $env:ABA_ARGS = 'install --yes --preset strict --learning 0'
# NetShield's block lists for an unattended install (with --yes in ABA_ARGS):
#   $env:ABA_NETSHIELD = 'malware,ads'   (or default, all, off)
# The ABA app (aba-app.exe, ABA's window) comes along, checked the same way.
# To leave it out, and have updates leave it out too:
#   $env:ABA_NO_APP = '1'

& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue' # Windows PowerShell's progress bar makes downloads crawl
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    # Built from code points so the script reads the same in any encoding.
    $ok = [string][char]0x2713; $arrow = [string][char]0x203A; $no = [string][char]0x2717
    $dim = 'DarkGray'
    function Say([string]$mark, [string]$text, [string]$color = 'Green', [string]$note = '') {
        Write-Host ' ' -NoNewline
        Write-Host $mark -ForegroundColor $color -NoNewline
        Write-Host " $text" -NoNewline
        if ($note) { Write-Host "  $note" -ForegroundColor $dim } else { Write-Host '' }
    }
    # Stop-Install explains what went wrong and ends the installer without a
    # PowerShell error dump (and without closing the user's window).
    function Stop-Install([string]$why, [string]$hint = '') {
        Write-Host ''
        Say $no $why 'Red'
        if ($hint) { Write-Host "   $hint" -ForegroundColor $dim }
        Write-Host ''
        throw 'aba-install-stopped'
    }

    # ABA's release keys (ed25519, base64): the ones the automatic updates
    # check (internal/update: PublicKey, then NextKeys) and install.sh carries.
    $releaseKeys = @('VLEZ7MWwcu4LFSYPzA71J9M0WWbqQryOGki0GSvuihU=', 'SC7IC0R0KPMKpJ3WN8sxEIO1RnQYPUrJAtif/8SvdTE=', 'ul/gh0qnU2YnidyWEM1Z9uVRjeFMdLs5AUgfKAefmg0=')
    # Where releases come from, and nowhere else.
    $site = 'https://update.abetterantivirus.com'

    # >>> ed25519
    # Test-Ed25519 checks an ed25519 signature (RFC 8032) with the same
    # equation as Go's crypto/ed25519, which made it (and is stricter about a
    # key that isn't written the one canonical way). Windows PowerShell has no
    # ed25519 of its own, so the curve arithmetic is done here with BigInteger.
    # It only verifies: nothing secret passes through it, so it needn't run in
    # constant time.
    # (PowerShell names are case-insensitive: no $p next to $P in here.)
    function Test-Ed25519([byte[]]$Key, [byte[]]$Message, [byte[]]$Signature) {
        if ($null -eq $Key -or $null -eq $Signature -or $Key.Length -ne 32 -or $Signature.Length -ne 64) { return $false }
        if ($null -eq $Message) { $Message = New-Object byte[] 0 }
        $big = [System.Numerics.BigInteger]
        $zero = $big::Zero; $one = $big::One; $two = $big::Parse('2')
        $fp = $big::Pow($two, 255) - $big::Parse('19')   # the field's prime
        $ord = $big::Parse('7237005577332262213973186563042994240857116359379907606001950938285454250989')   # the group's order
        $cd = $big::Parse('37095705934669439343138083508754565189542113879843219016388785533085940283555')   # the curve's d
        $cd2 = ($cd * $two) % $fp
        $sqrtM1 = $big::ModPow($two, ($fp - $one) / $big::Parse('4'), $fp)

        # Little-endian bytes to a number and back (32 bytes).
        function LeInt([byte[]]$bytes) { New-Object System.Numerics.BigInteger (, ([byte[]]($bytes + 0))) }
        function LeBytes($n) {
            $out = New-Object byte[] 32
            $raw = $n.ToByteArray()
            [Array]::Copy($raw, $out, [Math]::Min($raw.Length, 32))
            , $out
        }
        # A point is (X, Y, Z, T) with x = X/Z, y = Y/Z, xy = T/Z.
        function PtAdd($pt1, $pt2) {
            $ta = (($pt1[1] + $fp - $pt1[0]) * ($pt2[1] + $fp - $pt2[0])) % $fp
            $tb = (($pt1[1] + $pt1[0]) * ($pt2[1] + $pt2[0])) % $fp
            $tc = ((($pt1[3] * $cd2) % $fp) * $pt2[3]) % $fp
            $td = ((($pt1[2] * $two) % $fp) * $pt2[2]) % $fp
            $te = ($tb + $fp - $ta) % $fp
            $tf = ($td + $fp - $tc) % $fp
            $tg = ($td + $tc) % $fp
            $th = ($tb + $ta) % $fp
            , @((($te * $tf) % $fp), (($tg * $th) % $fp), (($tf * $tg) % $fp), (($te * $th) % $fp))
        }
        function PtMul([byte[]]$scalar, $pt) {
            $acc = @($zero, $one, $one, $zero)
            for ($bit = 255; $bit -ge 0; $bit--) {
                $acc = PtAdd $acc $acc
                if (($scalar[$bit -shr 3] -shr ($bit -band 7)) -band 1) { $acc = PtAdd $acc $pt }
            }
            , $acc
        }
        # The point 32 bytes stand for, or $null when they stand for none.
        function PtDecode([byte[]]$bytes) {
            $yb = [byte[]]$bytes.Clone()
            $odd = ($yb[31] -shr 7) -eq 1
            $yb[31] = $yb[31] -band 0x7f
            $y = LeInt $yb
            if ($y -ge $fp) { return $null }
            $y2 = ($y * $y) % $fp
            $u = ($y2 + $fp - $one) % $fp
            $v = ($cd * $y2 + $one) % $fp
            $v3 = ((($v * $v) % $fp) * $v) % $fp
            $v7 = ((($v3 * $v3) % $fp) * $v) % $fp
            $x = ((($u * $v3) % $fp) * $big::ModPow(($u * $v7) % $fp, ($fp - $big::Parse('5')) / $big::Parse('8'), $fp)) % $fp
            $vx2 = ((($v * $x) % $fp) * $x) % $fp
            if ($vx2 -ne $u) {
                if ($vx2 -ne (($fp - $u) % $fp)) { return $null }
                $x = ($x * $sqrtM1) % $fp
            }
            if ($x.IsZero -and $odd) { return $null }
            if ((-not $x.IsEven) -ne $odd) { $x = $fp - $x }
            , @($x, $y, $one, (($x * $y) % $fp))
        }

        $sigR = [byte[]]$Signature[0..31]
        $sigS = [byte[]]$Signature[32..63]
        if ((LeInt $sigS) -ge $ord) { return $false }
        $pub = PtDecode $Key
        if ($null -eq $pub) { return $false }
        $sha = [System.Security.Cryptography.SHA512]::Create()
        try { $digest = $sha.ComputeHash([byte[]]($sigR + $Key + $Message)) } finally { $sha.Dispose() }
        $challenge = LeBytes ((LeInt $digest) % $ord)

        # R' = [s]B - [h]A must come out as the signature's R, byte for byte.
        $bx = $big::Parse('15112221349535400772501151409588531511454012693041857206046113283949847762202')
        $by = $big::Parse('46316835694926478169428394003475163141307993866256225615783033603165251855960')
        $basePt = @($bx, $by, $one, (($bx * $by) % $fp))
        $negPub = @((($fp - $pub[0]) % $fp), $pub[1], $one, (($fp - $pub[3]) % $fp))
        $sum = PtAdd (PtMul $sigS $basePt) (PtMul $challenge $negPub)
        $zInv = $big::ModPow($sum[2], $fp - $two, $fp)
        $x = ($sum[0] * $zInv) % $fp
        $enc = LeBytes (($sum[1] * $zInv) % $fp)
        if (-not $x.IsEven) { $enc[31] = $enc[31] -bor 0x80 }
        for ($at = 0; $at -lt 32; $at++) { if ($enc[$at] -ne $sigR[$at]) { return $false } }
        return $true
    }
    # <<< ed25519

    Write-Host ''
    Write-Host ' A Better Antivirus' -NoNewline
    Write-Host "   it's not an antivirus. it's a better one." -ForegroundColor $dim
    Write-Host ''

    $dir = $null
    $held = @()
    try {
        if ([Environment]::OSVersion.Version.Major -lt 10) {
            Stop-Install 'A Better Antivirus needs Windows 10 or 11.'
        }
        # What Windows lets run, said plainly before anything is downloaded:
        # S mode runs only Store apps, Smart App Control blocks programs that
        # aren't signed or known to Microsoft (ABA's aren't signed yet), and a
        # PowerShell held to its "constrained" mode (Smart App Control, or a
        # company's policy) can't run the checks below.
        $sacOn = $false
        $ciPolicy = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue
        $sacHint = 'ABA can only run with Smart App Control off (Windows Security > App & browser control). Turning it off is your choice: it can''t be turned back on without resetting Windows.'
        if ($ciPolicy -and $ciPolicy.SkuPolicyRequired -eq 1) {
            Stop-Install 'This PC runs Windows in S mode, which only runs apps from the Microsoft Store, so ABA can''t run on it.' 'Leaving S mode is free (Settings > System > Activation), but it can''t be undone.'
        }
        if ($ciPolicy -and $ciPolicy.VerifiedAndReputablePolicyState -eq 1) {
            $sacOn = $true
            Say '!' 'Smart App Control is on: Windows will most likely block ABA.' 'Yellow'
            Write-Host "   $sacHint Trying anyway." -ForegroundColor $dim
        }
        if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
            $why = 'PowerShell is held to its "' + $ExecutionContext.SessionState.LanguageMode + '" mode here, so this installer can''t check the download.'
            if ($sacOn) { Stop-Install $why $sacHint }
            Stop-Install $why 'This is set by Smart App Control or by a company''s policy. ABA-Setup.exe from abetterantivirus.com may still work.'
        }

        $arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') { 'arm64' } else { 'amd64' }
        $siteName = ([Uri]$site).Host
        # A fresh folder each time, so a half-finished earlier download is never reused.
        $dir = Join-Path $env:TEMP ('aba-install-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Force $dir | Out-Null

        # Test-Signed: $Signature (base64) is a release key's signature of
        # $Message. The key that signed the manifest is tried first for the
        # checksum list (each check takes a moment in Windows PowerShell).
        $keyUsed = @{ key = $null }
        function Test-Signed([byte[]]$Message, [string]$Signature) {
            try { $sigBytes = [Convert]::FromBase64String($Signature.Trim()) } catch { return $false }
            $keys = @($releaseKeys)
            if ($keyUsed.key) { $keys = @($keyUsed.key) + @($releaseKeys | Where-Object { $_ -ne $keyUsed.key }) }
            foreach ($k in $keys) {
                $verdict = Test-Ed25519 ([Convert]::FromBase64String($k)) $Message $sigBytes
                if (($verdict -is [bool]) -and $verdict) { $keyUsed.key = $k; return $true }
            }
            return $false
        }
        function Get-Hex([byte[]]$bytes) {
            $sha = [Security.Cryptography.SHA256]::Create()
            try { -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('X2') }) } finally { $sha.Dispose() }
        }

        # Which release is the latest: the site's stable manifest, which must
        # be signed with a release key (the site itself isn't trusted).
        $manFile = Join-Path $dir 'latest.json'
        try {
            Invoke-WebRequest "$site/stable/latest.json" -OutFile $manFile -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 0
        } catch {
            Stop-Install "Couldn't reach $siteName to find the latest release." 'Check your internet connection and run the command again.'
        }
        $manifest = $null
        try {
            if ((Get-Item $manFile).Length -le 65536) {
                $signedManifest = [IO.File]::ReadAllText($manFile) | ConvertFrom-Json
                $payload = [Convert]::FromBase64String([string]$signedManifest.manifest)
                if (Test-Signed $payload ([string]$signedManifest.signature)) {
                    $manifest = [Text.Encoding]::UTF8.GetString($payload) | ConvertFrom-Json
                }
            }
        } catch { $manifest = $null }
        if (-not $manifest) {
            Stop-Install "The update site's release manifest isn't signed with ABA's key, so nothing was downloaded." 'Run the command again. If it keeps happening, please let us know.'
        }
        $tag = [string]$manifest.version
        $v = '(0|[1-9][0-9]{0,5})'
        if ($manifest.kind -cne 'aba-update-manifest' -or $manifest.schema -ne 1 -or $manifest.channel -cne 'stable' -or $tag -cnotmatch "^v$v\.$v\.$v\z") {
            Stop-Install "The update site's release manifest isn't one this installer understands, so nothing was downloaded." 'Get the newest installer and run it again.'
        }
        $listSum = [string]$manifest.lists.'SHA256SUMS.txt'
        if ($listSum -notmatch '^[0-9a-fA-F]{64}\z') { Stop-Install "Release $tag has no build for Windows yet." 'Try again later.' }
        Say $ok "Latest release: $tag" 'Green' "signed manifest from $siteName"

        $base = "$site/releases/$tag"
        $name = "aba_${tag}_windows_$arch.exe"
        # The app, unless asked to leave it out.
        $noApp = "$env:ABA_NO_APP" -match '^(1|true|yes)$'
        $appName = "aba-app_${tag}_windows_$arch.exe"
        $exe = Join-Path $dir 'aba.exe'
        # aba install picks the app up from next to aba.exe, under this name.
        $appExe = Join-Path $dir 'aba-app.exe'
        $sumFile = Join-Path $dir 'SHA256SUMS.txt'
        $sigFile = Join-Path $dir 'SHA256SUMS.txt.sig'
        try {
            Invoke-WebRequest "$base/SHA256SUMS.txt" -OutFile $sumFile -UseBasicParsing -TimeoutSec 60 -MaximumRedirection 0
            Invoke-WebRequest "$base/SHA256SUMS.txt.sig" -OutFile $sigFile -UseBasicParsing -TimeoutSec 60 -MaximumRedirection 0
        } catch {
            Stop-Install "The download didn't finish." 'Check your internet connection and run the command again.'
        }

        # The checksum list must be signed with ABA's release key too, and be
        # the very list the signed manifest names: whoever can change the
        # site's files can change a checksum list, but can't sign it.
        $sumBytes = [IO.File]::ReadAllBytes($sumFile)
        $signed = $false
        try { $signed = Test-Signed $sumBytes ([IO.File]::ReadAllText($sigFile)) } catch { $signed = $false }
        if (-not $signed -or (Get-Hex $sumBytes) -ne $listSum.ToUpper()) {
            Stop-Install "The release's checksum list isn't signed with ABA's key, so nothing was run." 'Run the command again. If it keeps happening, please let us know.'
        }
        Say $ok "Signed with ABA's release key" 'Green' 'ed25519'

        # Each file's line in the list that was just verified (those bytes,
        # not the file read again): "<sha256>  <name>".
        function Find-Listed([string]$listed) {
            foreach ($line in ([Text.Encoding]::UTF8.GetString($sumBytes) -split "`n")) {
                $parts = $line.Trim() -split '\s+'
                if ($parts.Count -eq 2 -and $parts[1].TrimStart('*') -ceq $listed -and $parts[0] -match '^[0-9a-fA-F]{64}\z') { return $parts[0] }
            }
            return $null
        }
        if (-not (Find-Listed $name)) { Stop-Install "Release $tag has no build for this PC ($arch)." }
        $withApp = (-not $noApp) -and [bool](Find-Listed $appName)
        try {
            Invoke-WebRequest "$base/$name" -OutFile $exe -UseBasicParsing -TimeoutSec 300 -MaximumRedirection 0
            if ($withApp) { Invoke-WebRequest "$base/$appName" -OutFile $appExe -UseBasicParsing -TimeoutSec 300 -MaximumRedirection 0 }
        } catch {
            Stop-Install "The download didn't finish." 'Check your internet connection and run the command again.'
        }
        $size = (Get-Item $exe).Length
        if ($withApp) { $size += (Get-Item $appExe).Length }
        Say $ok "Downloaded $tag" 'Green' ('{0:N1} MB, {1}' -f ($size / 1MB), $arch)

        # The programs are held open from here until setup has finished, letting
        # others only read them: what was checked is what setup runs and copies
        # (anything running as you could otherwise swap a file in between).
        $held = @()
        foreach ($f in @($exe) + @(if ($withApp) { $appExe })) {
            $held += [IO.File]::Open($f, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        }
        # Each download hashed through the handle that holds it.
        function Test-Listed($stream, [string]$listed) {
            $expected = Find-Listed $listed
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $stream.Position = 0; $actual = -join ($sha.ComputeHash($stream) | ForEach-Object { $_.ToString('X2') }) } finally { $sha.Dispose() }
            return [bool]($expected -and $actual -eq $expected.ToUpper())
        }
        if (-not (Test-Listed $held[0] $name) -or ($withApp -and -not (Test-Listed $held[1] $appName))) {
            Stop-Install "The download doesn't match the release's signed checksum, so it was not run." 'Run the command again. If it keeps happening, please let us know.'
        }
        Say $ok 'Checksum matches the signed list' 'Green' 'SHA-256'
        # Left out on purpose: aba install sees this next to aba.exe and
        # remembers it, so updates don't bring the app back either. Held open
        # like the programs (nobody may delete or change it until setup has
        # finished). Whatever aba-app.exe turns up next to aba.exe is never
        # trusted anyway: aba.exe installs only its own release's app.
        if ($noApp) {
            $off = [IO.File]::Open((Join-Path $dir 'aba-app.off'), [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::Read)
            $offText = [Text.Encoding]::ASCII.GetBytes("leave the app out`r`n")
            $off.Write($offText, 0, $offText.Length)
            $off.Flush()
            $held += $off
        }

        $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        $installedExe = Join-Path $env:ProgramFiles 'File Access Monitor\aba.exe'
        $wasThere = Test-Path $installedExe
        if (-not $admin -and -not $env:ABA_ARGS) {
            Say $arrow 'Starting setup' 'Green' 'Windows asks for permission, then setup runs in its own window'
            if (-not $wasThere -and -not $noApp) {
                # The setup window waits for Enter at the end (so it can be read): the app opens after that.
                Write-Host '   When that window says "Press Enter to close this window", press Enter: ABA opens next.' -ForegroundColor $dim
            }
        }
        # No questions (the app's welcome tour asks); an install that's there keeps its settings.
        $argv = if ($env:ABA_ARGS) { $env:ABA_ARGS -split '\s+' } else { @('install', '--yes', '--keep-settings') }
        if ($env:ABA_NETSHIELD) {
            if ($env:ABA_NETSHIELD -notmatch '^[a-z,]{1,200}$') { Stop-Install 'ABA_NETSHIELD must be lists separated by commas, like malware,ads (or default, all, off).' '' }
            $argv += "--netshield=$($env:ABA_NETSHIELD)"
        }
        try {
            if (-not $admin -and -not $env:ABA_ARGS) {
                # --yes doesn't ask for administrator rights by itself: ask
                # here, the way aba does (its own window, kept open at the end).
                $p = Start-Process -FilePath $exe -ArgumentList ($argv + '--elevated-pause') -Verb RunAs -PassThru -Wait
                $code = $p.ExitCode
            } else {
                & $exe $argv
                $code = $LASTEXITCODE
            }
        } catch {
            if ("$_" -match 'canceled by the user|operation was canceled') {
                Stop-Install 'Setup needs administrator rights, and the Windows prompt was declined.' 'Run the command again and choose Yes.'
            }
            # Refused by Windows itself ("An Application Control policy has
            # blocked this file", or an antivirus): say why in words.
            if ($sacOn -or "$_" -match 'Application Control|Smart App Control|policy has blocked') {
                Stop-Install 'Windows blocked ABA''s program: Smart App Control (or a company''s app policy) only lets signed or known programs run, and ABA''s aren''t signed yet.' $sacHint
            }
            if ("$_" -match 'virus|potentially unwanted') {
                Stop-Install 'Windows Security (or another antivirus) took ABA''s program for a threat and stopped it.' 'ABA plants fake passwords and watches who opens them, which some antivirus programs mistake for malware. If you trust this download, allow it in your antivirus and run the command again.'
            }
            throw
        }

        # Pick up the PATH change, so `aba` works in this window right away.
        $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
        $installed = Test-Path $installedExe
        $app = Join-Path $env:ProgramFiles 'File Access Monitor\aba-app.exe'
        Write-Host ''
        if ($code -eq 0 -and $installed) {
            Say $ok 'A Better Antivirus is installed.'
            if (-not $wasThere -and -not $env:ABA_ARGS -and (Test-Path $app)) {
                # A first install: the app shows ABA, offers the extras and ends with the safe test.
                Say $arrow 'Opening ABA' 'Green' 'Windows asks for permission; ABA then shows you around'
                try { Start-Process -FilePath $app -ArgumentList '--elevate' } catch { Write-Host '   Open it from the Start menu: ABA' -ForegroundColor $dim }
            } elseif (-not (Test-Path $app)) {
                Write-Host '   Phone alerts, the clipper and miner traps and NetShield are off. Turn them on with ' -NoNewline -ForegroundColor $dim
                Write-Host 'aba configure' -NoNewline -ForegroundColor Green
                Write-Host ' (as administrator).' -ForegroundColor $dim
            }
            Write-Host '   Type ' -NoNewline -ForegroundColor $dim
            Write-Host 'aba' -NoNewline -ForegroundColor Green
            Write-Host ' for the dashboard, or ' -NoNewline -ForegroundColor $dim
            Write-Host 'aba test' -NoNewline -ForegroundColor Green
            Write-Host ' to watch it catch a fake stealer.' -ForegroundColor $dim
        } elseif ($code -ne 0) {
            Say $no "Setup didn't finish (exit code $code)." 'Red' 'Run the command again to retry.'
        }
        Write-Host ''
    } catch {
        if ("$_" -ne 'aba-install-stopped') {
            Write-Host ''
            Say $no "Something went wrong: $_" 'Red'
            Write-Host ''
        }
    } finally {
        foreach ($h in $held) { if ($h) { $h.Dispose() } }
        # aba.exe copied itself into Program Files; the download isn't needed any more.
        if ($dir) { Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue }
    }
}
