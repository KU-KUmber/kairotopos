#Requires -Version 5.1
<#
.SYNOPSIS
Regenerate the Swift and Kotlin bindings for kairotopos-ffi.

.DESCRIPTION
Builds the release cdylib for the host platform and regenerates
bindings/kotlin and bindings/swift from scratch with uniffi-bindgen 0.33.0.
Formatting is disabled (--no-format) so the output does not depend on whether
ktlint / swift-format are installed and is byte-for-byte reproducible. Do not
edit the generated files by hand; change crates/ffi and run this script.

Requirements:
  * Rust toolchain (cargo on PATH, or in $CARGO_HOME\bin / %USERPROFILE%\.cargo\bin)
  * uniffi-bindgen 0.33.0:
      cargo install uniffi --version 0.33.0 --features cli --locked

Environment overrides:
  UNIFFI_BINDGEN   path or name of the uniffi-bindgen executable
  CARGO            path or name of the cargo executable

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts/gen-bindings.ps1

.EXAMPLE
  pwsh -File scripts/gen-bindings.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$ExpectedUniffi = '0.33.0'
$Root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$CargoName = if ($env:CARGO) { $env:CARGO } else { 'cargo' }
$BindgenName = if ($env:UNIFFI_BINDGEN) { $env:UNIFFI_BINDGEN } else { 'uniffi-bindgen' }

# cargo install puts binaries in $CARGO_HOME/bin (default: ~/.cargo/bin;
# %USERPROFILE%\.cargo\bin on Windows).
$UserHome = if ($env:USERPROFILE) { $env:USERPROFILE } elseif ($env:HOME) { $env:HOME } else { $null }
$CargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } elseif ($UserHome) { Join-Path $UserHome '.cargo' } else { $null }
$CargoBin = if ($CargoHome) { Join-Path $CargoHome 'bin' } else { $null }
$PathSeparator = [System.IO.Path]::PathSeparator
if ($CargoBin -and (Test-Path -LiteralPath $CargoBin) -and -not (($env:Path -split [regex]::Escape([string]$PathSeparator)) -contains $CargoBin)) {
    $env:Path = "$CargoBin$PathSeparator$env:Path"
}

$BindgenCommand = Get-Command -Name $BindgenName -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $BindgenCommand) {
    throw "uniffi-bindgen not found ('$BindgenName'). Install it with: cargo install uniffi --version $ExpectedUniffi --features cli --locked"
}
$Bindgen = $BindgenCommand.Source

# Under Set-StrictMode, $LASTEXITCODE is unset until a native command has run.
# Initialise it so the checks below also work when the generator is a shim.
$global:LASTEXITCODE = 0

$VersionText = (& $Bindgen --version | Out-String).Trim()
if ($LASTEXITCODE -ne 0) {
    throw "uniffi-bindgen --version failed (exit code $LASTEXITCODE)"
}
if ($VersionText -ne "uniffi-bindgen $ExpectedUniffi") {
    throw "uniffi-bindgen '$VersionText' found, but version $ExpectedUniffi is required. Install it with: cargo install uniffi --version $ExpectedUniffi --features cli --locked"
}

if ($env:OS -eq 'Windows_NT') {
    $Lib = 'target/release/kairotopos_ffi.dll'
} elseif (Test-Path -LiteralPath 'target/release/libkairotopos_ffi.dylib') {
    $Lib = 'target/release/libkairotopos_ffi.dylib'
} else {
    $Lib = 'target/release/libkairotopos_ffi.so'
}

$ExpectedFiles = @(
    'bindings/kotlin/uniffi/kairotopos_ffi/kairotopos_ffi.kt'
    'bindings/swift/kairotopos_ffi.swift'
    'bindings/swift/kairotopos_ffiFFI.h'
    'bindings/swift/kairotopos_ffiFFI.modulemap'
)

Push-Location -LiteralPath $Root
try {
    Write-Host '==> cargo build -p kairotopos-ffi --release'
    & $CargoName build -p kairotopos-ffi --release
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build failed (exit code $LASTEXITCODE)"
    }
    if (-not (Test-Path -LiteralPath $Lib -PathType Leaf)) {
        throw "expected release library not found: $Lib"
    }

    # Start from empty output directories so removed exports/types do not linger.
    foreach ($Dir in @('bindings/kotlin', 'bindings/swift')) {
        if (Test-Path -LiteralPath $Dir) {
            Remove-Item -LiteralPath $Dir -Recurse -Force
        }
        New-Item -ItemType Directory -Path $Dir -Force | Out-Null
    }

    Write-Host "==> uniffi-bindgen $ExpectedUniffi (Kotlin) -> bindings/kotlin"
    & $Bindgen generate $Lib --language kotlin --out-dir 'bindings/kotlin' --no-format
    if ($LASTEXITCODE -ne 0) {
        throw "Kotlin binding generation failed (exit code $LASTEXITCODE)"
    }

    Write-Host "==> uniffi-bindgen $ExpectedUniffi (Swift) -> bindings/swift"
    & $Bindgen generate $Lib --language swift --out-dir 'bindings/swift' --no-format
    if ($LASTEXITCODE -ne 0) {
        throw "Swift binding generation failed (exit code $LASTEXITCODE)"
    }

    foreach ($File in $ExpectedFiles) {
        if (-not (Test-Path -LiteralPath $File -PathType Leaf)) {
            throw "generation did not produce $File"
        }
    }

    Write-Host '==> generated files'
    $Total = 0
    foreach ($File in $ExpectedFiles) {
        $Bytes = (Get-Item -LiteralPath $File).Length
        $Total += $Bytes
        '{0,9}  {1}' -f $Bytes, $File | Write-Host
    }
    '{0,9}  total ({1} files)' -f $Total, $ExpectedFiles.Count | Write-Host
    Write-Host "Bindings regenerated. Review 'git status --short bindings' before committing."
} finally {
    Pop-Location
}
