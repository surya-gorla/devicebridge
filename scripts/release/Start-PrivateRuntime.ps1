<#
.SYNOPSIS
Runs only the pinned active devicebridge.exe foreground runtime.
.DESCRIPTION
Uses an already initialized temporary private app and an existing private
runtime configuration outside that app. Never initializes or repairs runtime,
enrollment, key, permission or operation state. No service, autostart, elevation,
trust-store or execution-policy change is made. Signed launch is the default.
AllowUnsignedPrivateTest is a separate explicit private acceptance mode; it is
not a signature result or customer-release authorization.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$AppRoot,
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ManifestSHA256,
    [Parameter(Mandatory = $true)][string]$Config,
    [string[]]$AllowedSignerSHA256 = @(),
    [switch]$AllowUnsignedPrivateTest,
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'WindowsCandidate.Common.ps1')

function Get-ExplicitRuntimePath {
    param([string]$Value)
    if ($Value -notmatch '^[A-Za-z]:\\' -or $Value -match '["\x00-\x1f]') {
        throw 'An explicit ordinary local drive path is required.'
    }
    $full = [System.IO.Path]::GetFullPath($Value)
    if (-not [StringComparer]::OrdinalIgnoreCase.Equals($full, $Value) -or $full.EndsWith('\')) {
        throw 'A canonical absolute path is required.'
    }
    return $full
}

$custody = $null
$lock = $null
$lockPath = $null
$process = $null
$started = $false
$exited = $false
$passed = $false
$signedCount = 0
$exitCode = $null
$stage = 'native_environment'
$failure = $null
try {
    $custody = New-CandidateCustody
    $stage = 'launch_policy'
    if ($AllowUnsignedPrivateTest) {
        if ($AllowedSignerSHA256.Count -ne 0) { throw 'Select exactly one explicit launch policy.' }
    } elseif ($AllowedSignerSHA256.Count -lt 1 -or $AllowedSignerSHA256.Count -gt 4) {
        throw 'Signed launch requires an explicit approved signer list.'
    }
    $appPath = Get-ExplicitRuntimePath $AppRoot
    $configPath = Get-ExplicitRuntimePath $Config
    if ($configPath.StartsWith($appPath + '\', [StringComparison]::OrdinalIgnoreCase) -or
        [StringComparer]::OrdinalIgnoreCase.Equals($configPath, $appPath)) {
        throw 'Runtime configuration must be outside the replaceable private app.'
    }

    $stage = 'app_custody'
    Hold-CandidateDirectoryChain $custody $appPath
    Hold-CandidateFile $custody $configPath
    Assert-ConfigOutsideCandidateApp $custody $appPath $configPath
    # Establish the existing OS-temp-only app and pin before any write. This
    # preliminary read is repeated under native custody and the acquired lock.
    $null = Invoke-CandidateCheck $custody @('active-private', '--app-root', $appPath,
        '--manifest-sha256', $ManifestSHA256)
    # The same exclusive-create lock is used by stage-private. Keep its handle
    # open so it cannot be removed while this foreground process is managed.
    $lockPath = Join-Path $appPath '.candidate-lock'
    $lock = [DeviceBridgeCandidateFilePinV2]::CreateAppLock($lockPath)
    Hold-CandidateFile $custody (Join-Path $appPath 'PRIVATE-APP.json')
    Hold-CandidateFile $custody (Join-Path $appPath 'state.json')

    $stage = 'active_integrity'
    $active = Invoke-CandidateCheck $custody @('active-private', '--app-root', $appPath,
        '--manifest-sha256', $ManifestSHA256)
    if ($active.executable -cne 'bin/devicebridge.exe') { throw 'Only the fixed foreground runtime may run.' }
    $bundle = Join-Path (Join-Path $appPath 'versions') $ManifestSHA256
    $manifest = Get-PinnedCandidate $custody $bundle $ManifestSHA256
    $hostArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
    if ($hostArch -eq 'x64') { $hostArch = 'amd64' }
    if ($hostArch -cne $manifest.target.arch) { throw 'Candidate architecture must match the native Windows host.' }
    if (-not $AllowUnsignedPrivateTest) {
        $stage = 'signature'
        $signedCount = Assert-CandidateSignatures $bundle $manifest $AllowedSignerSHA256
    }
    $stage = 'active_integrity'
    # Recheck active metadata and all bytes with the app lock, configuration,
    # manifest, binaries, notices and every ancestor directory still pinned.
    $null = Invoke-CandidateCheck $custody @('active-private', '--app-root', $appPath,
        '--manifest-sha256', $ManifestSHA256)

    if (-not $CheckOnly) {
        $stage = 'runtime_start'
        $start = [System.Diagnostics.ProcessStartInfo]::new()
        $start.FileName = Join-Path $bundle 'bin/devicebridge.exe'
        # Config is an existing regular file, has no quotes/control characters,
        # and cannot end with a separator. No shell or caller-selected args.
        $start.Arguments = 'serve --config "' + $configPath + '"'
        $start.UseShellExecute = $false
        $start.WorkingDirectory = [Environment]::SystemDirectory
        $process = [System.Diagnostics.Process]::new()
        $process.StartInfo = $start
        $started = $process.Start()
        if (-not $started) { throw 'Foreground process did not start.' }
        $stage = 'runtime_exit'
        while (-not $process.WaitForExit(200)) { }
        $exited = $true
        $exitCode = $process.ExitCode
        if ($exitCode -ne 0) { throw 'Foreground runtime returned failure.' }
    }
    $passed = $true
} catch {
    # Do not print exceptions: native/path/process errors can contain private
    # configuration paths. Child output belongs to the reviewed runtime CLI.
    $failure = $stage + '_failed_or_blocked'
} finally {
    if ($started -and -not $exited) {
        try {
            # Ctrl+C also reaches the attached Go console process. Give its
            # existing shutdown path time, then stop only this owned child.
            if (-not $process.WaitForExit(5000)) { $process.Kill() }
            $exited = $process.WaitForExit(5000)
        } catch { $exited = $false }
    }
    if ($null -ne $process) { $process.Dispose() }
    if ($null -ne $lock) {
        if (-not $started -or $exited) {
            try { [DeviceBridgeCandidateFilePinV2]::CompleteAppLock($lock) } catch {
                $passed = $false; $failure = 'app_lock_cleanup_failed'
            }
        } else {
            # A host termination or unconfirmed child leaves an ordinary stale
            # lock. No automatic recovery/removal or auth-state reset is offered.
            $passed = $false; $failure = 'owned_runtime_exit_unconfirmed'
        }
        $lock.Dispose()
    }
    Close-CandidateCustody $custody
}

[ordered]@{
    kind = 'private-runtime-foreground'
    manifest_sha256 = $ManifestSHA256
    passed = $passed
    check_only = [bool]$CheckOnly
    candidate_process_started = $started
    runtime_exit_code = $exitCode
    signature_verified = ($signedCount -gt 0)
    signed_binaries_verified = $signedCount
    unsigned_private_test = [bool]$AllowUnsignedPrivateTest
    customer_release_authorized = $false
    error = $failure
} | ConvertTo-Json
if (-not $passed) { exit 1 }
