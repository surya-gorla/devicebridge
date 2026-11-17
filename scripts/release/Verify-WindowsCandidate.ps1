<#
.SYNOPSIS
Validates a private candidate's integrity and real Windows signatures.
.DESCRIPTION
Does not install, run candidate executables, sign files, change execution policy,
request elevation, modify services, or authorize a customer release. Signer pins
and the manifest SHA256 must come from a separately trusted operator channel.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Bundle,
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ManifestSHA256,
    [Parameter(Mandatory = $true)][ValidateCount(1, 4)][string[]]$AllowedSignerSHA256,
    [switch]$RunNativeTests,
    [string]$SourceRoot
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'This signature verifier requires native Windows.'
}
foreach ($pin in $AllowedSignerSHA256) {
    if ($pin -cnotmatch '^[a-f0-9]{64}$') { throw 'An exact lowercase certificate SHA256 pin is required.' }
}
if (Get-Command py -ErrorAction SilentlyContinue) {
    $python = 'py'; $prefix = @('-3')
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $python = 'python'; $prefix = @()
} else {
    throw 'An already-approved Python 3.12+ installation is required.'
}
$verifier = Join-Path $PSScriptRoot 'candidate.py'
$bundlePath = (Resolve-Path -LiteralPath $Bundle).Path
if ($bundlePath -notmatch '^[A-Za-z]:\\') { throw 'Use an explicit local Windows drive path for candidate verification.' }

# Hold native handles across all hash and signature observations. A before/after
# hash alone does not prevent a mutable path from swapping bytes between checks.
# Add-Type or API denial is a hard failure; no execution-policy change is made.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class DeviceBridgeCandidateFilePinV1 {
    [StructLayout(LayoutKind.Sequential)]
    private struct FileInformation {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Creation;
        public System.Runtime.InteropServices.ComTypes.FILETIME Access;
        public System.Runtime.InteropServices.ComTypes.FILETIME Write;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access,
        uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file,
        out FileInformation information);
    public static SafeFileHandle Pin(string path, bool directory) {
        // Directories allow read/write sharing but deny deletion/rename.
        // Files permit read sharing only, denying modification and replacement.
        SafeFileHandle handle = CreateFileW(path, directory ? 0x80u : 0x80000000u,
            directory ? 3u : 1u, IntPtr.Zero, 3u,
            0x00200000u | (directory ? 0x02000000u : 0u), IntPtr.Zero);
        if (handle.IsInvalid) {
            handle.Dispose();
            throw new InvalidOperationException("Candidate custody handle unavailable.");
        }
        FileInformation info;
        if (!GetFileInformationByHandle(handle, out info) ||
            (info.Attributes & 0x400u) != 0 ||
            ((info.Attributes & 0x10u) != 0) != directory ||
            (!directory && info.Links != 1)) {
            handle.Dispose();
            throw new InvalidOperationException("Candidate custody rejected a link or file type.");
        }
        return handle;
    }
}
'@
$held = [System.Collections.Generic.List[System.IDisposable]]::new()
$heldDirectories = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
function Hold-DirectoryChain {
    param([string]$Directory)
    $chain = [System.Collections.Generic.Stack[string]]::new()
    $current = [System.IO.Path]::GetFullPath($Directory)
    while ($current) {
        $chain.Push($current)
        $parent = [System.IO.Directory]::GetParent($current)
        if ($null -eq $parent) { break }
        $current = $parent.FullName
    }
    while ($chain.Count -gt 0) {
        $name = $chain.Pop()
        if ($heldDirectories.Add($name)) { $held.Add([DeviceBridgeCandidateFilePinV1]::Pin($name, $true)) }
    }
}

try {
Hold-DirectoryChain $bundlePath
$manifestPath = Join-Path $bundlePath 'manifest.json'
$held.Add([DeviceBridgeCandidateFilePinV1]::Pin($manifestPath, $false))
$integrityResult = & $python @prefix $verifier verify --bundle $bundlePath --manifest-sha256 $ManifestSHA256
if ($LASTEXITCODE -ne 0) { throw 'Candidate integrity verification failed.' }
$manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
foreach ($relative in (@($manifest.files | ForEach-Object { $_.path }) + @('CHECKSUMS.sha256'))) {
    $artifact = Join-Path $bundlePath $relative
    Hold-DirectoryChain ([System.IO.Path]::GetDirectoryName($artifact))
    $held.Add([DeviceBridgeCandidateFilePinV1]::Pin($artifact, $false))
}
# Hash again with every declared artifact pinned. These exact bytes remain
# write/delete locked until all native observations and optional tests finish.
$integrityResult = & $python @prefix $verifier verify --bundle $bundlePath --manifest-sha256 $ManifestSHA256
if ($LASTEXITCODE -ne 0) { throw 'Candidate changed before verification custody was established.' }
$count = 0
foreach ($relative in $manifest.binaries) {
    # Python's verifier already checked paths, exact file set, hashes and PE arch.
    $path = Join-Path $bundlePath $relative
    $signature = Get-AuthenticodeSignature -LiteralPath $path
    if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or
        $null -eq $signature.SignerCertificate) {
        throw 'Candidate signature is unsigned, invalid or untrusted.'
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $pin = ([BitConverter]::ToString($sha.ComputeHash($signature.SignerCertificate.RawData))).Replace('-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
    if ($AllowedSignerSHA256 -cnotcontains $pin) { throw 'Candidate signer is not on the explicit approved certificate list.' }
    if ($null -eq $signature.TimeStamperCertificate) { throw 'Candidate signature lacks a timestamp certificate.' }
    $count++
}
# Retain handles while checking the final exact file inventory too.
$integrityResult = & $python @prefix $verifier verify --bundle $bundlePath --manifest-sha256 $ManifestSHA256
if ($LASTEXITCODE -ne 0) { throw 'Candidate changed during signature verification.' }

$nativeTested = $false
if ($RunNativeTests) {
    if (-not $SourceRoot) { throw 'Native tests require an explicit source checkout.' }
    foreach ($tool in @('git', 'go')) {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "Approved local $tool is required." }
    }
    Push-Location (Resolve-Path -LiteralPath $SourceRoot).Path
    try {
        $revision = (git rev-parse HEAD).Trim()
        if ($LASTEXITCODE -ne 0 -or $revision -cne $manifest.source_commit) { throw 'Source checkout differs from candidate source pin.' }
        $dirty = git status --porcelain
        if ($LASTEXITCODE -ne 0 -or $dirty) { throw 'Native tests require the clean pinned source checkout.' }
        $saved = @{}
        foreach ($name in @('GOTOOLCHAIN', 'GOENV', 'GOPROXY', 'GOSUMDB', 'GOWORK', 'GOFLAGS', 'GOOS', 'GOARCH')) {
            $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
        }
        try {
            $env:GOTOOLCHAIN = 'local'; $env:GOENV = 'off'; $env:GOPROXY = 'off'; $env:GOSUMDB = 'off'; $env:GOWORK = 'off'; $env:GOFLAGS = ''
            $goVersion = (go env GOVERSION).Trim()
            if ($LASTEXITCODE -ne 0 -or $goVersion -cne $manifest.target.go_version) { throw 'Native Go version differs from candidate pin.' }
            if ((go env GOHOSTOS).Trim() -cne 'windows' -or (go env GOHOSTARCH).Trim() -cne $manifest.target.arch) { throw 'Cross compilation is not native acceptance.' }
            $env:GOOS = 'windows'; $env:GOARCH = $manifest.target.arch
            go test -count=1 -timeout=120s ./...
            if ($LASTEXITCODE -ne 0) { throw 'Native tests failed or Windows policy blocked the compiler. No policy change is attempted.' }
            go vet ./...
            if ($LASTEXITCODE -ne 0) { throw 'Native vet failed.' }
            $nativeTested = $true
        } finally {
            foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process') }
        }
    } finally { Pop-Location }
}
[ordered]@{
    kind = 'signed-private-candidate-check'
    manifest_sha256 = $ManifestSHA256
    signed_binaries_verified = $count
    native_tests_passed = $nativeTested
    customer_release_authorized = $false
} | ConvertTo-Json
} finally {
    for ($index = $held.Count - 1; $index -ge 0; $index--) { $held[$index].Dispose() }
}
