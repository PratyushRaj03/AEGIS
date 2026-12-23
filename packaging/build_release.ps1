param(
    [string]$Version = "0.10.0",
    [string]$StagingRoot = "dist\staging_v0.10.0",
    [switch]$SkipInstaller
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$PyInstaller = Join-Path $RepoRoot ".venv\Scripts\pyinstaller.exe"
$SpecFile = Join-Path $PSScriptRoot "AEGIS.spec"
$ResolvedDistParent = Join-Path $RepoRoot $StagingRoot
$WorkRoot = Join-Path $RepoRoot ("build\staging_v" + $Version)
$DistAppDir = Join-Path $ResolvedDistParent "AEGIS"
$DistExe = Join-Path $DistAppDir "AEGIS.exe"
$InstallerOutDir = Join-Path $ResolvedDistParent "installer"

if (-not (Test-Path $PyInstaller)) {
    throw "PyInstaller not found at $PyInstaller"
}

Write-Host "Cleaning staging build directories under $ResolvedDistParent ..."
Remove-Item -Recurse -Force $WorkRoot -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $DistAppDir -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $ResolvedDistParent, $InstallerOutDir | Out-Null

Write-Host "Building standalone Windows v$Version executable via PyInstaller..."
& $PyInstaller --noconfirm --distpath $ResolvedDistParent --workpath $WorkRoot $SpecFile
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $DistExe)) {
    throw "PyInstaller build failed."
}

$InstallerExe = Join-Path $InstallerOutDir "AEGIS_Setup_$Version.exe"
if (-not $SkipInstaller) {
    $IsccCandidates = @(
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
    )
    $Iscc = $IsccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $Iscc) {
        throw "Inno Setup 6 ISCC.exe not found."
    }
    Write-Host "Compiling Windows v$Version installer via $Iscc ..."
    & $Iscc "/DMyAppVersion=$Version" "/DSourceDistDir=$DistAppDir" "/DOutInstallerDir=$InstallerOutDir" (Join-Path $PSScriptRoot "aegis_installer.iss")
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $InstallerExe)) {
        throw "Inno Setup compilation failed."
    }
}

$ChecksumsFile = Join-Path $InstallerOutDir "SHA256SUMS.txt"
$Lines = @()
foreach ($Target in @($DistExe, $InstallerExe)) {
    if (Test-Path $Target) {
        $Hash = (Get-FileHash -Path $Target -Algorithm SHA256).Hash.ToLowerInvariant()
        $Rel = $Target.Substring($RepoRoot.Length + 1).Replace("\", "/")
        $Lines += "$Hash  $Rel"
    }
}
$Lines | Set-Content -Path $ChecksumsFile -Encoding UTF8
Write-Host "Build completed successfully. Checksums written to $ChecksumsFile"
