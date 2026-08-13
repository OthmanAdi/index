[CmdletBinding()]
param(
    [string]$SourceExecutable = (Join-Path $PSScriptRoot '..\..\src-tauri\target\release\index.exe'),
    [Parameter(Mandatory)][string]$Destination,
    [Parameter(Mandatory)][string]$ExpectedSignerThumbprint,
    [string]$Version = ((Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\..\VERSION') -Raw).Trim())
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $IsWindows) { throw 'INDEX public staging currently supports Windows x64 only.' }
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "Invalid INDEX version: $Version" }

$source = [IO.Path]::GetFullPath($SourceExecutable)
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
    throw "Built INDEX executable does not exist: $source"
}
if (-not ([IO.Path]::GetFileName($source)).Equals('index.exe', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The staged source executable must use the canonical INDEX filename index.exe.'
}
$sourceItem = Get-Item -LiteralPath $source -Force
if (($sourceItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'Built INDEX executable must not be a link or reparse point.'
}

$bytes = [IO.File]::ReadAllBytes($source)
if ($bytes.Length -lt 2 -or $bytes[0] -ne 0x4d -or $bytes[1] -ne 0x5a) {
    throw 'Built INDEX executable is not a Windows PE file.'
}

$expectedThumbprint = $ExpectedSignerThumbprint.Replace(' ', '').ToUpperInvariant()
if ($expectedThumbprint -notmatch '^[0-9A-F]{40}$') {
    throw 'Expected signer thumbprint must be a SHA-1 certificate thumbprint.'
}

function Assert-ValidSignature {
    param([Parameter(Mandatory)][string]$Path)
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne [Management.Automation.SignatureStatus]::Valid -or -not $signature.SignerCertificate) {
        throw "Authenticode signature is not valid: $Path ($($signature.Status))"
    }
    $actual = $signature.SignerCertificate.Thumbprint.Replace(' ', '').ToUpperInvariant()
    if ($actual -ne $expectedThumbprint) {
        throw "Authenticode signer does not match the configured release certificate: $Path"
    }
    if (-not $signature.TimeStamperCertificate) {
        throw "Authenticode signature is valid but has no timestamp: $Path"
    }
    return $signature
}

$sourceSignature = Assert-ValidSignature $source
$destinationRoot = [IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $destinationRoot) {
    $existing = @(Get-ChildItem -LiteralPath $destinationRoot -Force)
    if ($existing.Count -gt 0) { throw "Release staging directory is not empty: $destinationRoot" }
} else {
    [void](New-Item -ItemType Directory -Path $destinationRoot)
}

$artifactName = 'index.exe'
$artifactPath = Join-Path $destinationRoot $artifactName
Copy-Item -LiteralPath $source -Destination $artifactPath
$stagedSignature = Assert-ValidSignature $artifactPath

[ordered]@{
    schemaVersion = 'index-public-stage-receipt/v1'
    productId = 'index'
    productVersion = $Version
    platform = 'windows-x64'
    artifact = [ordered]@{
        role = 'portable-executable'
        path = $artifactName
        sizeBytes = (Get-Item -LiteralPath $artifactPath).Length
        sha256 = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash.ToLowerInvariant()
        signing = [ordered]@{
            status = 'signed'
            subject = $stagedSignature.SignerCertificate.Subject
            thumbprint = $stagedSignature.SignerCertificate.Thumbprint
            timestamped = $null -ne $stagedSignature.TimeStamperCertificate
        }
    }
} | ConvertTo-Json -Depth 6
