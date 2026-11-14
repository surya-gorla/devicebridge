<#
.SYNOPSIS
Verifies the DeviceBridge GitHub handoff from PowerShell on Windows.

.DESCRIPTION
Performs read-only evidence integrity validation, standard-library Python
tests, Go tests, Rust workspace tests and branch inspection. It never
deploys, opens public ports or runs load traffic.
#>
[CmdletBinding()]
param(
    [switch]$SkipGo,
    [switch]$SkipRust
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path

function Invoke-VerifiedCommand {
    param(
        [string]$Label,
        [string]$Executable,
        [string[]]$Arguments
    )
    Write-Host "== $Label ==" -ForegroundColor Cyan
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Label failed with exit code $LASTEXITCODE"
    }
}

function Require-Tool {
    param([string]$Name)
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "Missing $Name. Install it first, then rerun this script."
    }
}

Push-Location $root
try {
    Require-Tool "git"

    if (Get-Command "py" -ErrorAction SilentlyContinue) {
        $pythonCommand = "py"
        $pythonArgs = @("-3")
    } elseif (Get-Command "python" -ErrorAction SilentlyContinue) {
        $pythonCommand = "python"
        $pythonArgs = @()
    } else {
        throw "Python 3 not found. Install Python before verifying the handoff."
    }

    Invoke-VerifiedCommand "Evidence checksums" $pythonCommand ($pythonArgs + @(
        "scripts/handoff/verify_evidence.py"
    ))
    Invoke-VerifiedCommand "Evidence verifier negative tests" $pythonCommand ($pythonArgs + @(
        "-m", "unittest", "discover", "-s", "scripts/handoff", "-p", "test_*.py"
    ))
    Invoke-VerifiedCommand "Financial model unit tests" $pythonCommand ($pythonArgs + @(
        "-m", "unittest", "discover", "-s", "finance", "-p", "test_*.py"
    ))

    if (-not $SkipGo) {
        Require-Tool "go"
        Invoke-VerifiedCommand "Go tests" "go" @("test", "./...")
        Invoke-VerifiedCommand "Go vet" "go" @("vet", "./...")
    }

    if (-not $SkipRust) {
        Require-Tool "cargo"
        Invoke-VerifiedCommand "Rust workspace tests" "cargo" @(
            "test", "--manifest-path", "rust/Cargo.toml", "--workspace", "--locked"
        )
    }

    Write-Host "== Git working tree ==" -ForegroundColor Cyan
    git status --short --branch
    if ($LASTEXITCODE -ne 0) { throw "Git status failed" }

    Write-Host "DEVICEBRIDGE_HANDOFF_VERIFIED" -ForegroundColor Green
} finally {
    Pop-Location
}
