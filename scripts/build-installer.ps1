<#
.SYNOPSIS
    Builds Housecat TaskMan release binaries, portable ZIP, and Windows MSI installer.
.DESCRIPTION
    Requires the Rust toolchain (from rust-toolchain.toml) and .NET SDK (for WiX Toolset 5
    and the optional hardware provider helper).
.EXAMPLE
    .\scripts\build-installer.ps1
#>
[CmdletBinding()]
param(
    [string]$Version = '',
    [switch]$SkipHardware,
    [string]$SignThumbprint = $env:HCK_SIGN_THUMBPRINT,
    [string]$TimestampUrl = 'http://timestamp.digicert.com'
)

function Invoke-OptionalCodeSign([string[]]$Files) {
    if ([string]::IsNullOrWhiteSpace($SignThumbprint)) { return }
    $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1
    if (-not $signtool) {
        $kits = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
        if (Test-Path $kits) {
            $signtool = Get-ChildItem -Path $kits -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '\\x64\\' } |
                Sort-Object FullName -Descending |
                Select-Object -ExpandProperty FullName -First 1
        }
    }
    if (-not $signtool) {
        throw "SignThumbprint was provided, but signtool.exe was not found in PATH or Windows Kits."
    }
    foreach ($f in $Files) {
        if (Test-Path $f) {
            Write-Host "Signing $f..." -ForegroundColor Cyan
            & $signtool sign /sha1 $SignThumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 $f
            if ($LASTEXITCODE -ne 0) { throw "signtool failed for $f (exit $LASTEXITCODE)" }
        }
    }
}

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root

try {
    if ([string]::IsNullOrWhiteSpace($Version)) {
        $toml = Get-Content (Join-Path $root 'Cargo.toml') -Raw
        $match = [regex]::Match($toml, '(?m)^version\s*=\s*"([^"]+)"')
        if (-not $match.Success) { throw 'Could not read version from Cargo.toml' }
        $Version = $match.Groups[1].Value
    }

    Write-Host "Building Housecat TaskMan v$Version (release)..." -ForegroundColor Cyan
    cargo build --locked --release --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }

    if (-not $SkipHardware) {
        Write-Host "Building hardware provider..." -ForegroundColor Cyan
        & (Join-Path $root 'scripts\build-hardware.ps1') -OutputDir (Join-Path $root 'target\release\hardware')
        if ($LASTEXITCODE -ne 0) { throw "build-hardware.ps1 failed with exit code $LASTEXITCODE" }
    }

    Write-Host "Staging Housecat Security Engine runtime..." -ForegroundColor Cyan
    & (Join-Path $root 'scripts\stage-security-engine.ps1') -OutputDir (Join-Path $root 'target\release\security')
    if ($LASTEXITCODE -ne 0) { throw "stage-security-engine.ps1 failed with exit code $LASTEXITCODE" }

    Invoke-OptionalCodeSign @(
        (Join-Path $root 'target\release\housecat-taskman.exe'),
        (Join-Path $root 'target\release\hck.exe'),
        (Join-Path $root 'target\release\hck-service.exe'),
        (Join-Path $root 'target\release\hck-updater.exe'),
        (Join-Path $root 'target\release\hardware\wtm-hardware.exe')
    )

    $dist = Join-Path $root 'dist'
    $stage = Join-Path $dist 'housecat-taskman'
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    New-Item -ItemType Directory -Path $stage -Force | Out-Null

    Copy-Item target\release\housecat-taskman.exe, target\release\hck.exe, target\release\hck-service.exe, target\release\hck-updater.exe $stage
    if (Test-Path 'target\release\hardware') {
        Copy-Item target\release\hardware $stage -Recurse
    }
    if (Test-Path 'target\release\security') {
        Copy-Item target\release\security $stage -Recurse
    }
    Copy-Item docs $stage -Recurse
    New-Item -ItemType Directory -Path (Join-Path $stage 'assets') -Force | Out-Null
    Copy-Item assets\logo.svg, assets\housecat-taskman.ico (Join-Path $stage 'assets')
    Copy-Item scripts\install.ps1, scripts\uninstall.ps1, README.md, LICENSE, CHANGELOG.md $stage

    $zipName = 'housecat-taskman-x86_64-pc-windows-msvc.zip'
    $zipPath = Join-Path $dist $zipName
    if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            Compress-Archive -Path "$stage\*" -DestinationPath $zipPath -Force
            break
        }
        catch {
            if ($attempt -eq 5) { throw }
            if (Test-Path $zipPath) { Remove-Item $zipPath -Force -ErrorAction SilentlyContinue }
            Start-Sleep -Milliseconds 1000
        }
    }
    $zipHash = (Get-FileHash -Algorithm SHA256 $zipPath).Hash.ToLowerInvariant()
    Set-Content -Path "$zipPath.sha256" -Value "$zipHash  $zipName" -NoNewline
    Write-Host "Created $zipPath" -ForegroundColor Green

    Write-Host "Building MSI installer with WiX Toolset 5..." -ForegroundColor Cyan
    dotnet tool restore
    if ($LASTEXITCODE -ne 0) { throw "dotnet tool restore failed (install .NET SDK to build MSI locally)" }
    dotnet wix extension add WixToolset.Util.wixext/5.0.2
    if ($LASTEXITCODE -ne 0) { throw "dotnet wix extension add failed" }

    $msiName = "HousecatTaskMan-$Version-x64.msi"
    $msiPath = Join-Path $dist $msiName
    $binDir = Join-Path $root 'target\release'
    dotnet wix build installer\HousecatTaskMan.wxs -ext WixToolset.Util.wixext -arch x64 -d Version=$Version -d "BinDir=$binDir" -o $msiPath
    if ($LASTEXITCODE -ne 0) { throw "dotnet wix build failed" }

    Invoke-OptionalCodeSign @($msiPath)

    $msiHash = (Get-FileHash -Algorithm SHA256 $msiPath).Hash.ToLowerInvariant()
    Set-Content -Path "$msiPath.sha256" -Value "$msiHash  $msiName" -NoNewline
    Write-Host "Created $msiPath" -ForegroundColor Green
}
finally {
    Pop-Location
}
