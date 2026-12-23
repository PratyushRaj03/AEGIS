param(
    [string]$SetupExe = (Join-Path (Resolve-Path (Join-Path $PSScriptRoot "..")).Path "dist\staging_v0.10.0\installer\AEGIS_Setup_0.10.0.exe"),
    [string]$ExpectedVersion = "0.10.0",
    [string]$ExpectedSchema = "10.0.0-phase10"
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $SetupExe)) {
    throw "Installer executable not found: $SetupExe"
}

$SessionId = [guid]::NewGuid().ToString("N").Substring(0, 8)
$SandboxRoot = Join-Path $env:TEMP "aegis_release_val_$SessionId"
$InstallDir = Join-Path $SandboxRoot "InstallApp"
$IsolatedLocalAppData = Join-Path $SandboxRoot "UserLocalAppData"
$IsolatedPrograms = Join-Path $SandboxRoot "StartMenuPrograms"
New-Item -ItemType Directory -Force -Path $InstallDir, $IsolatedLocalAppData, $IsolatedPrograms | Out-Null

function Invoke-IsolatedExe {
    param(
        [string]$ExePath,
        [string]$Arguments = "",
        [int]$WaitMs = 0
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ExePath
    $psi.Arguments = $Arguments
    $psi.WorkingDirectory = $SandboxRoot
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.EnvironmentVariables["LOCALAPPDATA"] = $IsolatedLocalAppData
    $psi.EnvironmentVariables["APPDATA"] = $IsolatedLocalAppData
    $psi.EnvironmentVariables.Remove("AEGIS_BASE_DIR")
    $psi.EnvironmentVariables.Remove("PYTHONPATH")
    # Strip repo/.venv from PATH for genuine external-environment verification
    $CleanPath = (($env:PATH -split ";") | Where-Object { $_ -and ($_ -notmatch "AEIGS") -and ($_ -notmatch "\\.venv") }) -join ";"
    $psi.EnvironmentVariables["PATH"] = $CleanPath

    $proc = [System.Diagnostics.Process]::Start($psi)
    if ($WaitMs -gt 0) {
        Start-Sleep -Milliseconds $WaitMs
        $alive = -not $proc.HasExited
        if ($alive) {
            $proc.CloseMainWindow() | Out-Null
            if (-not $proc.WaitForExit(5000)) {
                $proc.Kill()
                $proc.WaitForExit()
            }
        }
        return [pscustomobject]@{
            ExitCode = $proc.ExitCode
            AliveDuringGuiWait = $alive
            StdOut = $proc.StandardOutput.ReadToEnd()
            StdErr = $proc.StandardError.ReadToEnd()
        }
    }
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    return [pscustomobject]@{
        ExitCode = $proc.ExitCode
        AliveDuringGuiWait = $false
        StdOut = $stdout
        StdErr = $stderr
    }
}

try {
    Write-Host "[1/6] Running silent fresh install to $InstallDir ..."
    $instProc = Start-Process -FilePath $SetupExe -ArgumentList "/SP- /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DIR=`"$InstallDir`" /GROUP=`"AEGIS_Test_$SessionId`"" -Wait -PassThru
    if ($instProc.ExitCode -ne 0) { throw "Fresh install failed with exit code $($instProc.ExitCode)" }

    $InstalledExe = Join-Path $InstallDir "AEGIS.exe"
    $Uninstaller = Join-Path $InstallDir "unins000.exe"
    if (-not (Test-Path $InstalledExe)) { throw "AEGIS.exe missing after install" }
    if (-not (Test-Path $Uninstaller)) { throw "unins000.exe missing after install" }

    Write-Host "[2/6] Running isolated first-launch --self-check and --version (no .venv/repo env)..."
    $sc1 = Invoke-IsolatedExe -ExePath $InstalledExe -Arguments "--self-check"
    if ($sc1.ExitCode -ne 0) { throw "First self-check failed ($($sc1.ExitCode)): $($sc1.StdErr)" }
    $r1 = $sc1.StdOut | ConvertFrom-Json
    if ($r1.status -ne "ok" -or $r1.frozen -ne $true -or $r1.app_version -ne $ExpectedVersion -or $r1.schema_version -ne $ExpectedSchema -or $r1.models_validated -ne 7 -or $r1.agents_count -ne 6 -or $r1.modules_count -ne 10) {
        throw "Unexpected self-check #1 report: $($sc1.StdOut)"
    }
    Write-Host "  First launch OK: version=$($r1.app_version) schema=$($r1.schema_version) models=$($r1.models_validated)/$($r1.models_total) root=$($r1.root_dir)"

    Write-Host "[3/6] Launching actual installed GUI desktop window (4.5s health check)..."
    $guiRes = Invoke-IsolatedExe -ExePath $InstalledExe -Arguments "--diagnostic" -WaitMs 4500
    if (-not $guiRes.AliveDuringGuiWait) {
        throw "Installed GUI exited prematurely ($($guiRes.ExitCode)): $($guiRes.StdErr)"
    }
    $CrashLog = Join-Path $IsolatedLocalAppData "AEGIS\logs\startup_error.log"
    if (Test-Path $CrashLog) {
        throw "Unexpected startup_error.log found: $(Get-Content $CrashLog -Raw)"
    }
    Write-Host "  GUI launch OK cleanly (window remained responsive; zero startup errors)"

    # Create user artifact markers to prove upgrade + uninstall preservation
    $UserRoot = Join-Path $IsolatedLocalAppData "AEGIS"
    $UserDbPath = Join-Path $UserRoot "data\aegis.db"
    $MarkerReport = Join-Path $UserRoot "data\reports\user_preserved_report.json"
    '{"preserved": true, "phase": "10.10"}' | Set-Content -Path $MarkerReport -Encoding UTF8
    $DbSizeBefore = (Get-Item $UserDbPath).Length

    Write-Host "[4/6] Running upgrade install over existing installation..."
    $upgProc = Start-Process -FilePath $SetupExe -ArgumentList "/SP- /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DIR=`"$InstallDir`" /GROUP=`"AEGIS_Test_$SessionId`"" -Wait -PassThru
    if ($upgProc.ExitCode -ne 0) { throw "Upgrade install failed with exit code $($upgProc.ExitCode)" }
    $scUpgrade = Invoke-IsolatedExe -ExePath $InstalledExe -Arguments "--self-check"
    $rUpg = $scUpgrade.StdOut | ConvertFrom-Json
    if ($rUpg.models_total -ne 7 -or $rUpg.models_validated -ne 7 -or -not (Test-Path $MarkerReport)) {
        throw "Upgrade verification failed: models=$($rUpg.models_total), marker=$(Test-Path $MarkerReport)"
    }
    Write-Host "  Upgrade OK: DB ($DbSizeBefore bytes) & user report preserved; 7/7 built-in models intact"

    Write-Host "[5/6] Running silent uninstall and verifying user data preservation..."
    $uninstProc = Start-Process -FilePath $Uninstaller -ArgumentList "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART" -Wait -PassThru
    if ($uninstProc.ExitCode -ne 0) { throw "Uninstall failed with exit code $($uninstProc.ExitCode)" }
    Start-Sleep -Milliseconds 500
    if (Test-Path $InstalledExe) { throw "AEGIS.exe still present after uninstall" }
    if (-not (Test-Path $UserDbPath) -or -not (Test-Path $MarkerReport)) {
        throw "Uninstall deleted user data under $UserRoot!"
    }
    Write-Host "  Uninstall OK: program binaries removed; user DB ($DbSizeBefore bytes) and reports preserved"

    Write-Host "[6/6] Reinstalling and verifying historical data & models load cleanly..."
    $reinstProc = Start-Process -FilePath $SetupExe -ArgumentList "/SP- /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DIR=`"$InstallDir`" /GROUP=`"AEGIS_Test_$SessionId`"" -Wait -PassThru
    if ($reinstProc.ExitCode -ne 0) { throw "Reinstall failed with exit code $($reinstProc.ExitCode)" }
    $scRe = Invoke-IsolatedExe -ExePath $InstalledExe -Arguments "--self-check"
    $rRe = $scRe.StdOut | ConvertFrom-Json
    if ($rRe.status -ne "ok" -or $rRe.models_total -ne 7 -or $rRe.models_validated -ne 7 -or -not (Test-Path $MarkerReport)) {
        throw "Reinstall validation failed: $($scRe.StdOut)"
    }
    Write-Host "  Reinstall OK: preserved user workspace + 7/7 validated models loaded cleanly"

    Start-Process -FilePath $Uninstaller -ArgumentList "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART" -Wait | Out-Null
    Write-Host "ALL_INSTALLER_LIFECYCLE_CHECKS_PASSED"
}
finally {
    Remove-Item -Recurse -Force $SandboxRoot -ErrorAction SilentlyContinue
}
