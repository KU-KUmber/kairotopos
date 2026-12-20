#requires -Version 5.1
<#
.SYNOPSIS
Publish the Kairotopos workspace crates to crates.io in dependency order.

.DESCRIPTION
crates.io rate-limits brand-new crate names: a burst of 5 new crates, then at
most 1 new crate per 10 minutes (https://crates.io/docs/rate-limits). This
script publishes sequentially, backs off on HTTP 429, and is resumable: crates
already published at this version are skipped.

Token: set the CARGO_REGISTRY_TOKEN environment variable (or run `cargo login`).

.EXAMPLE
$env:CARGO_REGISTRY_TOKEN = '...'
pwsh scripts/publish-crates.ps1
# resume / start from a given crate:
pwsh scripts/publish-crates.ps1 -From kairotopos-verifier
# verify packaging only (no upload):
pwsh scripts/publish-crates.ps1 -DryRun
#>
param(
    [switch]$DryRun,
    [string]$From = '',
    [int]$MaxCrates = 0,
    [int]$RateLimitSleepSeconds = 600,
    [int]$Retries = 60,
    [string]$LogPath = (Join-Path $env:TEMP 'kairotopos-publish.log')
)

$ErrorActionPreference = 'Continue'
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo

# Dependency order (dependents after their dependencies). `verifier` needs the
# qr-dynamic / p2p-witness / zk-location crates (dev-dependencies); `ffi` needs
# the 8 bridged providers plus core/totp.
$order = @(
    'kairotopos-core',
    'kairotopos-geo',
    'kairotopos-totp',
    'kairotopos-provider-qr-dynamic',
    'kairotopos-provider-p2p-witness',
    'kairotopos-provider-zk-location',
    'kairotopos-provider-gnss',
    'kairotopos-provider-ble',
    'kairotopos-provider-wifi',
    'kairotopos-provider-baro',
    'kairotopos-provider-ip-net',
    'kairotopos-provider-cellular',
    'kairotopos-provider-imu',
    'kairotopos-provider-ambient',
    'kairotopos-provider-uwb',
    'kairotopos-provider-nfc',
    'kairotopos-provider-ultrasonic',
    'kairotopos-provider-vlc',
    'kairotopos-provider-cv',
    'kairotopos-provider-tee-attest',
    'kairotopos-provider-biometric',
    'kairotopos-attestation',
    'kairotopos-camara',
    'kairotopos-verifier',
    'kairotopos-ffi'
)

function Write-Log {
    param([string]$Message)
    $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    Write-Output $line
    Add-Content -Path $LogPath -Value $line -Encoding UTF8
}

Write-Log "publish-crates: dry-run=$DryRun from='$From' log=$LogPath"
if (-not $DryRun -and -not $env:CARGO_REGISTRY_TOKEN) {
    Write-Log 'WARNING: CARGO_REGISTRY_TOKEN is not set (relies on `cargo login` credentials).'
}

$started = ($From -eq '')
$publishedCount = 0

foreach ($crate in $order) {
    if (-not $started) {
        if ($crate -eq $From) { $started = $true } else { continue }
    }

    $attempt = 0
    $done = $false
    while (-not $done -and $attempt -lt $Retries) {
        $attempt++
        $cargoArgs = @('publish', '-p', $crate)
        if ($DryRun) { $cargoArgs += '--dry-run' }
        $out = (& cargo @cargoArgs 2>&1 | Out-String)
        $code = $LASTEXITCODE

        if ($code -eq 0) {
            Write-Log "PUBLISHED $crate (attempt $attempt)"
            $done = $true
            $publishedCount++
            break
        }
        if ($out -match 'already exists|already been published|already uploaded|already on crates\.io|version .* already') {
            Write-Log "SKIP $crate (already published)"
            $done = $true
            break
        }
        if ($out -match '429|too many|rate.?limit|try again|try later|wait a bit|temporarily') {
            Write-Log "RATE-LIMITED $crate (attempt $attempt) - sleeping $RateLimitSleepSeconds s"
            Start-Sleep -Seconds $RateLimitSleepSeconds
            continue
        }
        Write-Log "ERROR $crate (attempt $attempt)`n$out"
        break
    }

    if (-not $done) {
        Write-Log "STOPPED at $crate after $attempt attempt(s)"
        break
    }
    if ($MaxCrates -gt 0 -and $publishedCount -ge $MaxCrates) {
        Write-Log "Reached MaxCrates=$MaxCrates; stopping."
        break
    }
    # Give the registry index a moment to make the new crate visible.
    Start-Sleep -Seconds 5
}

Write-Log "DONE (published $publishedCount crate(s))"
