<#
.SYNOPSIS
    Stages the minimal Housecat Security Engine runtime into the output directory
    for bundling into the portable ZIP and Windows MSI installer.
.DESCRIPTION
    Copies only the runtime executables (clamscan.exe, freshclam.exe), required
    shared libraries (*.dll), TLS certificate bundle (certs/), and license notice
    (COPYING.txt) — excluding debug symbols (.pdb), static libraries (.lib), and
    unused daemon/dev tools.

    If a local runtime installation exists under "C:\Program Files\ClamAV", it is
    used directly; otherwise the official Windows x64 archive is downloaded from
    the upstream release.
#>
[CmdletBinding()]
param(
    [string]$OutputDir = 'target\release\security',
    [string]$EngineVersion = '1.5.5'
)

$ErrorActionPreference = 'Stop'

$requiredExes = @('clamscan.exe', 'freshclam.exe', 'clamd.exe')

function Test-EngineReady([string]$Dir) {
    if (-not (Test-Path $Dir)) { return $false }
    foreach ($exe in $requiredExes) {
        if (-not (Test-Path (Join-Path $Dir $exe))) { return $false }
    }
    if (-not (Test-Path (Join-Path $Dir 'libclamav.dll'))) { return $false }
    if (-not (Test-Path (Join-Path $Dir 'libfreshclam.dll'))) { return $false }
    return $true
}

if (Test-EngineReady $OutputDir) {
    Write-Host "Security engine runtime already staged at $OutputDir" -ForegroundColor DarkGray
    exit 0
}

$sourceDir = $null
$tempRoot = $null

try {
    $localInstall = 'C:\Program Files\ClamAV'
    if (Test-EngineReady $localInstall) {
        Write-Host "Staging security engine runtime from local install ($localInstall)..." -ForegroundColor Cyan
        $sourceDir = $localInstall
    } else {
        $url = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-$EngineVersion/clamav-$EngineVersion.win.x64.zip"
        $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("hck-engine-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
        $zipPath = Join-Path $tempRoot "engine.zip"
        $extractDir = Join-Path $tempRoot "extract"

        Write-Host "Downloading security engine runtime v$EngineVersion..." -ForegroundColor Cyan
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $url -OutFile $zipPath -UseBasicParsing
        Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

        # The zip extracts into a single clamav-<ver>.win.x64 subfolder.
        $nested = Get-ChildItem -Path $extractDir -Directory | Select-Object -First 1
        if ($nested -and (Test-EngineReady $nested.FullName)) {
            $sourceDir = $nested.FullName
        } elseif (Test-EngineReady $extractDir) {
            $sourceDir = $extractDir
        } else {
            throw "Extracted archive did not contain expected security engine binaries."
        }
    }

    if (Test-Path $OutputDir) { Remove-Item $OutputDir -Recurse -Force }
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

    foreach ($exe in $requiredExes) {
        Copy-Item (Join-Path $sourceDir $exe) $OutputDir
    }
    Get-ChildItem -Path $sourceDir -Filter '*.dll' -File | ForEach-Object {
        Copy-Item $_.FullName $OutputDir
    }
    $certsDir = Join-Path $sourceDir 'certs'
    if (Test-Path $certsDir) {
        Copy-Item $certsDir $OutputDir -Recurse
    }
    $copying = Join-Path $sourceDir 'COPYING.txt'
    if (Test-Path $copying) {
        Copy-Item $copying $OutputDir
    }

    if (-not (Test-EngineReady $OutputDir)) {
        throw "Staged security engine directory is incomplete: $OutputDir"
    }

    $sizeMb = [math]::Round(((Get-ChildItem $OutputDir -Recurse -File | Measure-Object Length -Sum).Sum / 1MB), 1)
    Write-Host "Staged Housecat Security Engine runtime ($sizeMb MB) to $OutputDir" -ForegroundColor Green
}
finally {
    if ($tempRoot -and (Test-Path $tempRoot)) {
        Remove-Item $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
