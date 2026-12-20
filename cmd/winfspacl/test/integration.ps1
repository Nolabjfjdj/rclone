<#
Integration test of `rclone mountacl` against a real WinFsp installation.

Requires Windows, WinFsp, and an elevated shell (it creates two local users).
The remote is an encrypted (crypt) remote over a local directory, like
the real setup (crypt over S3). Usage:  .\integration.ps1 -Rclone .\rclone.exe
#>
param([string]$Rclone = ".\rclone.exe")

$ErrorActionPreference = 'Continue'
$Rclone = (Resolve-Path $Rclone).Path
$work = Join-Path ($env:RUNNER_TEMP, $env:TEMP | Where-Object { $_ } | Select-Object -First 1) 'winfspacl-it'
$data = Join-Path $work 'data'
$conf = Join-Path $work 'rclone.conf'
Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $data | Out-Null

$obscured = & $Rclone obscure 'integration-test-password'
@"
[espace-crypt]
type = crypt
remote = $data
password = $obscured
"@ | Set-Content $conf -Encoding ascii

$results = New-Object System.Collections.Generic.List[object]
function Check([string]$Name, [scriptblock]$Test) {
    try {
        $ok = [bool](& $Test)
        $detail = ''
    } catch {
        $ok = $false
        $detail = $_.Exception.Message
    }
    $results.Add([pscustomobject]@{ Test = $Name; Result = $(if ($ok) { 'PASS' } else { 'FAIL' }); Detail = $detail })
    Write-Host ("[{0}] {1} {2}" -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $Name, $detail)
}
function Acl([string]$Path) { (& icacls $Path 2>&1) -join "`n" }
function Can-Write([string]$Path) {
    try { Add-Content -LiteralPath $Path -Value 'x' -ErrorAction Stop; $true } catch { $false }
}
function Can-Read([string]$Path) {
    try { $null = Get-Content -LiteralPath $Path -ErrorAction Stop; $true } catch { $false }
}

$script:mountCount = 0
function Start-Mount([string]$Mountpoint, [string]$Probe) {
    $script:mountCount++
    $log = Join-Path $work "mount-$script:mountCount.log"
    # Start-Process does not quote array items: the volume name has a space.
    $argList = @('mountacl', 'espace-crypt:', $Mountpoint, '--config', $conf,
        '--vfs-cache-mode', 'full', '--volname', '"Espace documentaire"', '-vv', '--log-file', $log)
    $stdout = Join-Path $work "mount-$script:mountCount.stdout"
    $stderr = Join-Path $work "mount-$script:mountCount.stderr"
    $p = Start-Process -FilePath $Rclone -ArgumentList $argList -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline -and -not (Test-Path -LiteralPath $Probe)) {
        if ($p.HasExited) {
            # A Go panic or a usage error goes to stderr, not to --log-file.
            Start-Sleep -Milliseconds 500
            foreach ($f in @($stderr, $stdout, $log)) {
                Write-Host "--- $(Split-Path $f -Leaf) (first 80 lines)"
                if (Test-Path $f) { Get-Content $f -TotalCount 80 | Write-Host }
            }
            throw "rclone exited early with code $($p.ExitCode), see $log"
        }
        Start-Sleep -Milliseconds 500
    }
    if (-not (Test-Path -LiteralPath $Probe)) { throw "mount did not appear, see $log" }
    return $p
}
function Stop-Mount($Process, [string]$Probe) {
    # Creations, renames and deletions are flushed every 2 seconds.
    Start-Sleep -Seconds 4
    Stop-Process -Id $Process.Id -Force
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline -and (Test-Path -LiteralPath $Probe)) { Start-Sleep -Milliseconds 500 }
}

# ---------------------------------------------------------------- phase A
Write-Host "== Phase A: drive Z: =="
$z = Start-Mount 'Z:' 'Z:\'
$me = "$env:USERDOMAIN\$env:USERNAME"

Check 'volume is named "Espace documentaire"' { (cmd /c vol Z: 2>&1) -join ' ' -match 'Espace documentaire' }
Check 'root: Everyone has full control, inheritable' { (Acl 'Z:\') -match 'Everyone:\(OI\)\(CI\)\(F\)' }

New-Item -ItemType Directory Z:\docs | Out-Null
Set-Content Z:\docs\a.txt 'a'
Set-Content Z:\docs\b.txt 'b'
Check 'new folder inherits from the parent' { (Acl 'Z:\docs') -match 'Everyone:\(I\)\(OI\)\(CI\)\(F\)' }
Check 'new file inherits from the parent' { (Acl 'Z:\docs\a.txt') -match 'Everyone:\(I\)\(F\)' }

& icacls Z:\docs\a.txt /grant 'BUILTIN\Users:(R)' | Out-Null
Check 'per-file ACL: granted ACE is shown on a.txt' { (Acl 'Z:\docs\a.txt') -match 'BUILTIN\\Users:\(R\)' }
Check 'per-file ACL: b.txt is unaffected' { (Acl 'Z:\docs\b.txt') -notmatch 'BUILTIN\\Users' }

& icacls Z:\docs\a.txt /inheritance:d | Out-Null
Check 'disable inheritance (convert): ACEs become explicit' {
    $a = Acl 'Z:\docs\a.txt'; ($a -match 'Everyone:\(F\)') -and ($a -notmatch 'Everyone:\(I\)')
}
& icacls Z:\docs\a.txt /remove Everyone | Out-Null
Check 'explicit ACE can be removed once inheritance is disabled' { (Acl 'Z:\docs\a.txt') -notmatch 'Everyone' }
& icacls Z:\docs\a.txt /inheritance:e | Out-Null
Check 're-enabling inheritance restores inherited ACEs' { (Acl 'Z:\docs\a.txt') -match 'Everyone:\(I\)\(F\)' }

& icacls Z:\docs /grant 'BUILTIN\Users:(OI)(CI)(RX)' | Out-Null
Check 'change on parent propagates to existing children' { (Acl 'Z:\docs\b.txt') -match 'BUILTIN\\Users:\(I\)\(RX\)' }
Set-Content Z:\docs\c.txt 'c'
Check 'file created after the change inherits it' { (Acl 'Z:\docs\c.txt') -match 'BUILTIN\\Users:\(I\)\(RX\)' }

Set-Content Z:\docs\d.txt 'd'
& icacls Z:\docs\d.txt /deny "${me}:(W)" | Out-Null
Check 'explicit deny: writing is refused' { -not (Can-Write 'Z:\docs\d.txt') }
Check 'explicit deny: reading is still allowed' { Can-Read 'Z:\docs\d.txt' }
Check 'explicit deny is listed before allow ACEs' {
    $a = (Acl 'Z:\docs\d.txt'); $a.IndexOf("${me}:(DENY)") -ge 0 -and $a.IndexOf("${me}:(DENY)") -lt $a.IndexOf('Everyone')
}
& icacls Z:\docs\d.txt /remove:d $me | Out-Null
Check 'removing the deny allows writing again' { Can-Write 'Z:\docs\d.txt' }

# Files kept for the persistence phase.
Set-Content Z:\docs\keep-deny.txt 'k'
& icacls Z:\docs\keep-deny.txt /deny "${me}:(W)" | Out-Null
& icacls Z:\docs\keep-deny.txt /grant 'BUILTIN\Users:(M)' | Out-Null
New-Item -ItemType Directory Z:\private | Out-Null
& icacls Z:\private /inheritance:r | Out-Null
& icacls Z:\private /grant 'BUILTIN\Administrators:(OI)(CI)(F)' | Out-Null

Set-Content Z:\docs\x.txt 'x'
& icacls Z:\docs\x.txt /grant 'BUILTIN\Users:(M)' | Out-Null
Rename-Item Z:\docs\x.txt y.txt
Check 'rename: the file keeps its ACL' { (Acl 'Z:\docs\y.txt') -match 'BUILTIN\\Users:\(M\)' }
Remove-Item Z:\docs\y.txt
Set-Content Z:\docs\y.txt 'again'
Check 'delete then recreate: the new file does not reuse the old ACL' { (Acl 'Z:\docs\y.txt') -notmatch 'BUILTIN\\Users:\(M\)' }
Rename-Item Z:\docs docs2
Check 'renaming a folder: children keep their ACLs' { (Acl 'Z:\docs2\keep-deny.txt') -match 'BUILTIN\\Users:\(M\)' }
Rename-Item Z:\docs2 docs

Check 'manifest is not listed on the drive' {
    -not (Get-ChildItem Z:\ -Force | Where-Object { $_.Name -like '.rclone-winacl*' }) -and
    -not ((cmd /c dir /a Z:\ 2>&1) -join "`n" -match 'rclone-winacl')
}
Check 'manifest cannot be opened or created through the drive' {
    -not (Test-Path -LiteralPath 'Z:\.rclone-winacl.json') -and
    -not (Can-Read 'Z:\.rclone-winacl.json') -and
    -not (try { Set-Content 'Z:\.rclone-winacl.json' 'x' -ErrorAction Stop; $true } catch { $false })
}
Start-Sleep -Seconds 3
Check 'manifest is stored on the remote' { (& $Rclone lsf espace-crypt: --config $conf) -contains '.rclone-winacl.json' }
Check 'manifest is encrypted on disk' {
    $names = Get-ChildItem $data -Recurse -File | ForEach-Object Name
    $blob = (Get-ChildItem $data -Recurse -File | ForEach-Object { [Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes($_.FullName)) }) -join ''
    ($names -notcontains '.rclone-winacl.json') -and ($blob -notmatch 'entries') -and ($blob -notmatch 'O:BAG:SY')
}
Check 'manifest holds SDDL for created paths' { (& $Rclone cat espace-crypt:.rclone-winacl.json --config $conf) -match 'keep-deny' }

Stop-Mount $z 'Z:\'
Write-Host "== Phase A2: remount on Z: =="
$z = Start-Mount 'Z:' 'Z:\'
Check 'persistence: root ACL after remount' { (Acl 'Z:\') -match 'Everyone:\(OI\)\(CI\)\(F\)' }
Check 'persistence: custom ACE after remount' { (Acl 'Z:\docs\keep-deny.txt') -match 'BUILTIN\\Users:\(M\)' }
Check 'persistence: explicit deny after remount' { (Acl 'Z:\docs\keep-deny.txt') -match 'DENY' -and -not (Can-Write 'Z:\docs\keep-deny.txt') }
Check 'persistence: inheritance disabled folder after remount' {
    $a = Acl 'Z:\private'; ($a -match 'Administrators:\(OI\)\(CI\)\(F\)') -and ($a -notmatch 'Everyone')
}
Check 'persistence: renamed folder and propagated ACE after remount' { (Acl 'Z:\docs\b.txt') -match 'BUILTIN\\Users:\(I\)\(RX\)' }
Check 'persistence: manifest still hidden after remount' { -not (Get-ChildItem Z:\ -Force | Where-Object { $_.Name -like '.rclone-winacl*' }) }
Stop-Mount $z 'Z:\'

# ---------------------------------------------------------------- phase B
Write-Host "== Phase B: network share, two Windows users =="
$share = '\\rclone\aclshare'
$pw = 'Acl-T3st!Passw0rd'
$secure = ConvertTo-SecureString $pw -AsPlainText -Force
foreach ($u in 'aclu1', 'aclu2') {
    Remove-LocalUser -Name $u -ErrorAction SilentlyContinue
    New-LocalUser -Name $u -Password $secure -PasswordNeverExpires | Out-Null
}
$cred = @{ aclu1 = New-Object pscredential('.\aclu1', $secure); aclu2 = New-Object pscredential('.\aclu2', $secure) }
$shared = Join-Path $work 'asuser'
New-Item -ItemType Directory -Force $shared | Out-Null
& icacls $shared /grant 'Everyone:(OI)(CI)(M)' | Out-Null

function Run-AsUser([string]$User, [string]$Script) {
    $id = [guid]::NewGuid().ToString('N')
    $file = Join-Path $shared "$id.ps1"; $out = Join-Path $shared "$id.out"; $err = Join-Path $shared "$id.err"
    Set-Content $file $Script
    Start-Process powershell.exe -Credential $cred[$User] -WorkingDirectory $shared -Wait `
        -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $file `
        -RedirectStandardOutput $out -RedirectStandardError $err | Out-Null
    if (Test-Path $out) { return (Get-Content $out -Raw) }
    return ''
}

try {
    $n = Start-Mount $share ($share + '\')
    Check 'share: ACLs from the earlier mount are visible' { (Acl "$share\docs\keep-deny.txt") -match 'BUILTIN\\Users:\(M\)' }

    New-Item -ItemType Directory "$share\open" | Out-Null
    New-Item -ItemType Directory "$share\restricted" | Out-Null
    & icacls "$share\restricted" /inheritance:r | Out-Null
    & icacls "$share\restricted" /grant 'BUILTIN\Administrators:(OI)(CI)(F)' 'aclu1:(OI)(CI)(M)' | Out-Null
    Set-Content "$share\open\note.txt" 'note'
    & icacls "$share\open\note.txt" /deny 'aclu2:(R)' | Out-Null

    $probe = @"
function T([string]`$n, [scriptblock]`$b) { try { `$r = [bool](& `$b) } catch { `$r = `$false }; "`$n=`$r" }
T 'write-open' { Set-Content '$share\open\from-$([char]36)env:USERNAME.txt' 'hi' -ErrorAction Stop; `$true }
T 'list-restricted' { `$null = Get-ChildItem '$share\restricted' -ErrorAction Stop; `$true }
T 'write-restricted' { Set-Content '$share\restricted\w.txt' 'w' -ErrorAction Stop; `$true }
T 'read-denied-note' { `$null = Get-Content '$share\open\note.txt' -ErrorAction Stop; `$true }
"@
    # Fix the file name per user by expanding at run time.
    $probe = $probe.Replace("from-`$env:USERNAME", 'from-user')
    $r1 = Run-AsUser 'aclu1' $probe
    $r2 = Run-AsUser 'aclu2' $probe
    Write-Host "aclu1: $r1"; Write-Host "aclu2: $r2"
    Check 'user 1: can write in the open folder' { $r1 -match 'write-open=True' }
    Check 'user 1: can list and write in the restricted folder (granted)' { ($r1 -match 'list-restricted=True') -and ($r1 -match 'write-restricted=True') }
    Check 'user 1: can read note.txt (no deny for this user)' { $r1 -match 'read-denied-note=True' }
    Check 'user 2: can write in the open folder' { $r2 -match 'write-open=True' }
    Check 'user 2: cannot list nor write in the restricted folder' { ($r2 -match 'list-restricted=False') -and ($r2 -match 'write-restricted=False') }
    Check 'user 2: explicit deny blocks reading note.txt despite inherited Everyone' { $r2 -match 'read-denied-note=False' }
} catch {
    Check 'phase B could run' { throw $_ }
}
if ($n) { Stop-Mount $n ($share + '\') }

Write-Host "`n== Summary =="
$results | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
if ($env:GITHUB_STEP_SUMMARY) {
    "### winfspacl integration results`n" | Add-Content $env:GITHUB_STEP_SUMMARY
    "| Test | Result | Detail |`n|---|---|---|" | Add-Content $env:GITHUB_STEP_SUMMARY
    $results | ForEach-Object { "| $($_.Test) | $($_.Result) | $($_.Detail -replace '\|','/') |" } | Add-Content $env:GITHUB_STEP_SUMMARY
}
Get-ChildItem $work -Filter 'mount-*.log' | ForEach-Object { Write-Host "--- $($_.Name) (tail)"; Get-Content $_.FullName -Tail 15 }
if ($results | Where-Object Result -eq 'FAIL') { exit 1 }
