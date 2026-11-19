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
. (Join-Path $PSScriptRoot 'WindowsCandidate.Common.ps1')
$bundlePath = (Resolve-Path -LiteralPath $Bundle).Path
if ($bundlePath -notmatch '^[A-Za-z]:\\') { throw 'Use an explicit local Windows drive path for candidate verification.' }
$custody = $null
try {
$custody = New-CandidateCustody
$manifest = Get-PinnedCandidate $custody $bundlePath $ManifestSHA256
$count = Assert-CandidateSignatures $bundlePath $manifest $AllowedSignerSHA256
Assert-CandidateIntegrity $custody $bundlePath $ManifestSHA256

$nativeTested = $false
if ($RunNativeTests) {
    if (-not $SourceRoot) { throw 'Native tests require an explicit source checkout.' }
    foreach ($tool in @('git', 'go')) {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "Approved local $tool is required." }
    }
    $sourcePath = (Resolve-Path -LiteralPath $SourceRoot).Path
    $nativeSource = Join-Path ([IO.Path]::GetTempPath()) ('devicebridge-native-tests-' + [Guid]::NewGuid().ToString('N'))
    $snapshot = $null
    try {
        $snapshot = Invoke-CandidateCheck $custody @('source-snapshot', '--repo', $sourcePath,
            '--revision', $manifest.source_commit, '--output', $nativeSource)
        Push-Location $nativeSource
        try {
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
            $null = Invoke-CandidateCheck $custody @('verify-source', '--repo', $sourcePath, '--revision', $manifest.source_commit)
            $nativeTested = $true
        } finally {
            foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process') }
        }
        } finally { Pop-Location }
    } finally {
        # Only a successfully created owned snapshot is removed. A failed or
        # interrupted source preparation is retained for local inspection.
        if ($null -ne $snapshot) { Remove-Item -LiteralPath $nativeSource -Recurse -Force }
    }
}
[ordered]@{
    kind = 'signed-private-candidate-check'
    manifest_sha256 = $ManifestSHA256
    signed_binaries_verified = $count
    native_tests_passed = $nativeTested
    customer_release_authorized = $false
} | ConvertTo-Json
} finally {
    Close-CandidateCustody $custody
}
