# Shared native custody and Authenticode checks for private candidate tools.
# Callers retain this context until every observation or owned process ends.
# This file never changes trust, policy, permissions, services or stored state.
Set-StrictMode -Version Latest

function New-CandidateCustody {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw 'Candidate native custody requires Windows.'
    }
    if (-not ('DeviceBridgeCandidateFilePinV2' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class DeviceBridgeCandidateFilePinV2 {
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
    public static bool SameDirectory(SafeFileHandle left, SafeFileHandle right) {
        FileInformation a, b;
        if (!GetFileInformationByHandle(left, out a) || !GetFileInformationByHandle(right, out b) ||
            (a.Attributes & 0x10u) == 0 || (b.Attributes & 0x10u) == 0) {
            throw new InvalidOperationException("Candidate directory identity unavailable.");
        }
        return a.Volume == b.Volume && a.IndexHigh == b.IndexHigh && a.IndexLow == b.IndexLow;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct FileDisposition { public byte DeleteFile; }
    [DllImport("kernel32.dll", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle file,
        int informationClass, ref FileDisposition information, uint size);
    public static SafeFileHandle CreateAppLock(string path) {
        // CREATE_NEW + no sharing. DELETE access permits an atomic disposition
        // change on this exact handle after its owned process is confirmed gone.
        SafeFileHandle handle = CreateFileW(path, 0x40010000u, 0u,
            IntPtr.Zero, 1u, 0x00200000u, IntPtr.Zero);
        if (handle.IsInvalid) {
            handle.Dispose();
            throw new InvalidOperationException("Private app lock unavailable.");
        }
        return handle;
    }
    public static void CompleteAppLock(SafeFileHandle handle) {
        FileDisposition info = new FileDisposition { DeleteFile = 1 };
        if (!SetFileInformationByHandle(handle, 4, ref info, 1u)) {
            throw new InvalidOperationException("Private app lock retained.");
        }
    }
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
    }
    if (Get-Command py -CommandType Application -ErrorAction SilentlyContinue) {
        $python = (Get-Command py -CommandType Application).Source; $prefix = @('-3', '-I')
    } elseif (Get-Command python -CommandType Application -ErrorAction SilentlyContinue) {
        $python = (Get-Command python -CommandType Application).Source; $prefix = @('-I')
    } else {
        throw 'An already-approved Python 3.12+ installation is required.'
    }
    & $python @prefix -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)' 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'An already-approved Python 3.12+ installation is required.' }
    $custody = @{
        Handles = [System.Collections.Generic.List[System.IDisposable]]::new()
        # Exact spellings remain distinct even on an opt-in case-sensitive
        # directory. Handles, rather than lexical aliases, establish identity.
        DirectoryHandles = [System.Collections.Generic.Dictionary[string,Microsoft.Win32.SafeHandles.SafeFileHandle]]::new([StringComparer]::Ordinal)
        Python = $python
        Prefix = $prefix
        Verifier = Join-Path $PSScriptRoot 'candidate.py'
    }
    try {
        # This interpreter/script pair is a separately trusted bootstrap, not
        # authenticated by executing itself. Pin its exact verifier now so a
        # mutable tools checkout cannot swap code between integrity checks.
        Hold-CandidateFile $custody $custody.Verifier
        return $custody
    } catch {
        Close-CandidateCustody $custody
        throw
    }
}

function Close-CandidateCustody {
    param([hashtable]$Custody)
    if ($null -ne $Custody) {
        for ($index = $Custody.Handles.Count - 1; $index -ge 0; $index--) { $Custody.Handles[$index].Dispose() }
        $Custody.Handles.Clear()
    }
}

function Hold-CandidateDirectoryChain {
    param([hashtable]$Custody, [string]$Directory)
    $chain = [System.Collections.Generic.Stack[string]]::new()
    $current = [System.IO.Path]::GetFullPath($Directory)
    if ($current -notmatch '^[A-Za-z]:\\') { throw 'Use an explicit local Windows drive path.' }
    while ($current) {
        $chain.Push($current)
        $parent = [System.IO.Directory]::GetParent($current)
        if ($null -eq $parent) { break }
        $current = $parent.FullName
    }
    while ($chain.Count -gt 0) {
        $name = $chain.Pop()
        if (-not $Custody.DirectoryHandles.ContainsKey($name)) {
            $handle = [DeviceBridgeCandidateFilePinV2]::Pin($name, $true)
            $Custody.Handles.Add($handle)
            $Custody.DirectoryHandles.Add($name, $handle)
        }
    }
}

function Hold-CandidateFile {
    param([hashtable]$Custody, [string]$Path)
    Hold-CandidateDirectoryChain $Custody ([System.IO.Path]::GetDirectoryName($Path))
    $Custody.Handles.Add([DeviceBridgeCandidateFilePinV2]::Pin($Path, $false))
}

function Assert-ConfigOutsideCandidateApp {
    param([hashtable]$Custody, [string]$App, [string]$Config)
    $appHandle = $Custody.DirectoryHandles[[System.IO.Path]::GetFullPath($App)]
    $current = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($Config))
    while ($current) {
        # Both chains are already pinned. Native file IDs recognize 8.3/long
        # names, case and drive aliases that a string prefix cannot establish.
        if ([DeviceBridgeCandidateFilePinV2]::SameDirectory($appHandle, $Custody.DirectoryHandles[$current])) {
            throw 'Runtime configuration must be physically outside the private app.'
        }
        $parent = [System.IO.Directory]::GetParent($current)
        if ($null -eq $parent) { break }
        $current = $parent.FullName
    }
}

function Invoke-CandidateCheck {
    param([hashtable]$Custody, [string[]]$Arguments)
    $python = $Custody.Python; $prefix = $Custody.Prefix; $verifier = $Custody.Verifier
    $result = & $python @prefix $verifier @Arguments 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'Candidate integrity or active-state verification failed.' }
    return ($result | ConvertFrom-Json)
}

function Assert-CandidateIntegrity {
    param([hashtable]$Custody, [string]$Bundle, [string]$ManifestSHA256)
    $null = Invoke-CandidateCheck $Custody @('verify', '--bundle', $Bundle, '--manifest-sha256', $ManifestSHA256)
}

function Get-PinnedCandidate {
    param([hashtable]$Custody, [string]$Bundle, [string]$ManifestSHA256)
    if ($ManifestSHA256 -cnotmatch '^[a-f0-9]{64}$') { throw 'An exact manifest SHA256 pin is required.' }
    Hold-CandidateDirectoryChain $Custody $Bundle
    $manifestPath = Join-Path $Bundle 'manifest.json'
    Hold-CandidateFile $Custody $manifestPath
    Assert-CandidateIntegrity $Custody $Bundle $ManifestSHA256
    $manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
    foreach ($relative in (@($manifest.files | ForEach-Object { $_.path }) + @('CHECKSUMS.sha256'))) {
        Hold-CandidateFile $Custody (Join-Path $Bundle $relative)
    }
    # All manifest-derived paths were checked before opening them, and all bytes
    # are checked again once native handles deny writes/deletion/replacement.
    Assert-CandidateIntegrity $Custody $Bundle $ManifestSHA256
    return $manifest
}

function Assert-CandidateSignatures {
    param([string]$Bundle, $Manifest, [string[]]$AllowedSignerSHA256)
    if ($AllowedSignerSHA256.Count -lt 1 -or $AllowedSignerSHA256.Count -gt 4) {
        throw 'Signed verification requires an explicit approved certificate list.'
    }
    foreach ($pin in $AllowedSignerSHA256) {
        if ($pin -cnotmatch '^[a-f0-9]{64}$') { throw 'An exact lowercase certificate SHA256 pin is required.' }
    }
    $count = 0
    foreach ($relative in $Manifest.binaries) {
        $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $Bundle $relative)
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
    return $count
}
