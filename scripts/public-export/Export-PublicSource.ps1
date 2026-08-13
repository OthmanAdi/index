[CmdletBinding()]
param(
    [string]$Destination,
    [string]$ManifestPath = (Join-Path $PSScriptRoot 'manifest.json'),
    [switch]$ValidateOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-NormalizedRelativePath {
    param([Parameter(Mandatory)][string]$Value)

    if ([string]::IsNullOrWhiteSpace($Value) -or [IO.Path]::IsPathRooted($Value)) {
        throw "Public-export paths must be non-empty relative paths: '$Value'"
    }

    $normalized = $Value.Replace('\', '/').Trim('/')
    $segments = @($normalized.Split('/', [StringSplitOptions]::RemoveEmptyEntries))
    if ($segments.Count -eq 0 -or $segments.Where({ $_ -eq '.' -or $_ -eq '..' }).Count -gt 0) {
        throw "Public-export path is not normalized: '$Value'"
    }
    return [string]::Join('/', $segments)
}

function Test-IsReparsePoint {
    param([Parameter(Mandatory)][IO.FileSystemInfo]$Item)
    return ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
}

$manifestFile = [IO.Path]::GetFullPath($ManifestPath)
if (-not (Test-Path -LiteralPath $manifestFile -PathType Leaf)) {
    throw "Public-export manifest does not exist: $manifestFile"
}

$manifest = Get-Content -LiteralPath $manifestFile -Raw | ConvertFrom-Json
if ($manifest.schemaVersion -ne 'index-public-export/v1') {
    throw "Unsupported public-export manifest schema: $($manifest.schemaVersion)"
}

$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$comparison = if ($IsWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
$excludedRoots = @($manifest.excludedRoots | ForEach-Object { ConvertTo-NormalizedRelativePath $_ })
$excludedRootFiles = @($manifest.excludedRootFiles | ForEach-Object { ConvertTo-NormalizedRelativePath $_ })
$excludedDirectoryNames = @($manifest.excludedDirectoryNames | ForEach-Object { $_.ToString() })
$excludedExtensions = @($manifest.excludedExtensions | ForEach-Object { $_.ToString().ToLowerInvariant() })

function Test-IsExcluded {
    param(
        [Parameter(Mandatory)][string]$RelativePath,
        [Parameter(Mandatory)][bool]$IsDirectory
    )

    $relative = ConvertTo-NormalizedRelativePath $RelativePath
    foreach ($excludedRoot in $excludedRoots) {
        if ($relative.Equals($excludedRoot, $comparison) -or
            $relative.StartsWith("$excludedRoot/", $comparison)) {
            return $true
        }
    }

    if (-not $IsDirectory) {
        foreach ($excludedFile in $excludedRootFiles) {
            if ($relative.Equals($excludedFile, $comparison)) { return $true }
        }
        if ($excludedExtensions -contains [IO.Path]::GetExtension($relative).ToLowerInvariant()) {
            return $true
        }
    }

    $segments = @($relative.Split('/'))
    $directorySegments = if ($IsDirectory) { $segments } else { @($segments | Select-Object -SkipLast 1) }
    foreach ($segment in $directorySegments) {
        if ($excludedDirectoryNames -contains $segment) { return $true }
    }
    return $false
}

$pathComparer = if ($IsWindows) { [StringComparer]::OrdinalIgnoreCase } else { [StringComparer]::Ordinal }
$files = [Collections.Generic.HashSet[string]]::new($pathComparer)

foreach ($rootFile in @($manifest.includedRootFiles)) {
    $relative = ConvertTo-NormalizedRelativePath $rootFile
    if (Test-IsExcluded -RelativePath $relative -IsDirectory $false) {
        throw "An included root file is also excluded: $relative"
    }
    $absolute = [IO.Path]::GetFullPath((Join-Path $projectRoot $relative))
    $item = Get-Item -LiteralPath $absolute -Force
    if ($item.PSIsContainer -or (Test-IsReparsePoint $item)) {
        throw "Included root file is not a stable regular file: $relative"
    }
    [void]$files.Add($relative)
}

$declaredRoots = @(
    @($manifest.includedRoots | ForEach-Object {
        [pscustomobject]@{ Path = (ConvertTo-NormalizedRelativePath $_); Optional = $false }
    })
    @($manifest.optionalIncludedRoots | ForEach-Object {
        [pscustomobject]@{ Path = (ConvertTo-NormalizedRelativePath $_); Optional = $true }
    })
)

foreach ($declaredRoot in $declaredRoots) {
    $relativeRoot = $declaredRoot.Path
    if (Test-IsExcluded -RelativePath $relativeRoot -IsDirectory $true) {
        throw "An included root is also excluded: $relativeRoot"
    }

    $absoluteRoot = [IO.Path]::GetFullPath((Join-Path $projectRoot $relativeRoot))
    if (-not (Test-Path -LiteralPath $absoluteRoot)) {
        if ($declaredRoot.Optional) { continue }
        throw "Required public-export root does not exist: $relativeRoot"
    }

    $rootItem = Get-Item -LiteralPath $absoluteRoot -Force
    if (-not $rootItem.PSIsContainer -or (Test-IsReparsePoint $rootItem)) {
        throw "Included root is not a stable directory: $relativeRoot"
    }

    $queue = [Collections.Generic.Queue[string]]::new()
    $queue.Enqueue($absoluteRoot)
    while ($queue.Count -gt 0) {
        $directory = $queue.Dequeue()
        foreach ($item in Get-ChildItem -LiteralPath $directory -Force) {
            $relative = ConvertTo-NormalizedRelativePath ([IO.Path]::GetRelativePath($projectRoot, $item.FullName))
            if (Test-IsExcluded -RelativePath $relative -IsDirectory $item.PSIsContainer) { continue }
            if (Test-IsReparsePoint $item) {
                throw "Public export refuses links and reparse points: $relative"
            }
            if ($item.PSIsContainer) {
                $queue.Enqueue($item.FullName)
            } else {
                [void]$files.Add($relative)
            }
        }
    }
}

$orderedFiles = @($files | Sort-Object)
if ($orderedFiles.Count -eq 0) { throw 'Public-export allowlist selected no files.' }

foreach ($relative in $orderedFiles) {
    if (Test-IsExcluded -RelativePath $relative -IsDirectory $false) {
        throw "Excluded content entered the public-export inventory: $relative"
    }
}

if ($ValidateOnly) {
    [pscustomobject]@{
        schemaVersion = 'index-public-export-validation/v1'
        passed = $true
        fileCount = $orderedFiles.Count
        destinationRepository = $manifest.destinationRepository
    } | ConvertTo-Json
    exit 0
}

if ([string]::IsNullOrWhiteSpace($Destination)) {
    throw '-Destination is required unless -ValidateOnly is used.'
}

$destinationRoot = [IO.Path]::GetFullPath($Destination)
$projectPrefix = $projectRoot.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
if ($destinationRoot.Equals($projectRoot, $comparison) -or $destinationRoot.StartsWith($projectPrefix, $comparison)) {
    throw 'The public-export destination must be outside the source workspace.'
}
if (Test-Path -LiteralPath $destinationRoot) {
    throw "The public-export destination already exists: $destinationRoot"
}

$sourceCommit = (& git -C $projectRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $sourceCommit -notmatch '^[0-9a-f]{40}$') {
    throw 'Could not bind the public export to a source commit.'
}
$dirtyLines = @(& git -C $projectRoot status --porcelain=v1 --untracked-files=all)
if ($LASTEXITCODE -ne 0 -or $dirtyLines.Count -gt 0) {
    throw 'Public export requires a clean source checkout. Use -ValidateOnly while preparing changes.'
}

[void](New-Item -ItemType Directory -Path $destinationRoot)
$receiptFiles = foreach ($relative in $orderedFiles) {
    $source = Join-Path $projectRoot $relative
    $target = Join-Path $destinationRoot $relative
    $targetDirectory = Split-Path -Parent $target
    if (-not (Test-Path -LiteralPath $targetDirectory)) {
        [void](New-Item -ItemType Directory -Path $targetDirectory)
    }
    Copy-Item -LiteralPath $source -Destination $target
    $hash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
    [ordered]@{
        path = $relative
        sizeBytes = (Get-Item -LiteralPath $target).Length
        sha256 = $hash
    }
}

$receipt = [ordered]@{
    schemaVersion = 'index-public-export-receipt/v1'
    sourceRepository = $manifest.sourceRepository
    destinationRepository = $manifest.destinationRepository
    sourceCommit = $sourceCommit
    sourceDirty = $false
    files = @($receiptFiles)
}
$receipt | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $destinationRoot 'PUBLIC_EXPORT_RECEIPT.json') -Encoding utf8NoBOM
$receipt | ConvertTo-Json -Depth 6
