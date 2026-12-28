param(
    [string]$SourceUrl = 'https://raw.githubusercontent.com/rozsazoltan/gnupg-pinentry-for-windows-hello/master/docs/examples/gitconfig',
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$userHome = $env:USERPROFILE
if ([string]::IsNullOrWhiteSpace($userHome)) {
    throw 'USERPROFILE is not set.'
}

$configDir = Join-Path $userHome 'gitconfig'
$configLink = Join-Path $userHome '.gitconfig'
$windowsConfig = Join-Path $configDir '.gitconfig-win'
$files = @('.gitconfig-win', '.gitconfig-wsl', '.gitconfig-global', '.gitconfig-identity')

function Test-HardLinkTarget {
    param(
        [Parameter(Mandatory = $true)][string]$LinkPath,
        [Parameter(Mandatory = $true)][string]$TargetPath
    )
    $link = Get-Item -LiteralPath $LinkPath -Force
    $expected = [System.IO.Path]::GetFullPath($TargetPath)
    $root = [System.IO.Path]::GetPathRoot($link.FullName)
    $entries = & fsutil.exe hardlink list $link.FullName 2>$null
    if ($LASTEXITCODE -ne 0) {
        return $false
    }
    foreach ($entry in @($entries)) {
        $relative = ([string]$entry).Trim().TrimStart('\')
        if ([string]::IsNullOrWhiteSpace($relative)) {
            continue
        }
        $candidate = [System.IO.Path]::GetFullPath($root + $relative)
        if ($candidate -ieq $expected) {
            return $true
        }
    }
    return $false
}

New-Item -ItemType Directory -Path $configDir -Force | Out-Null

foreach ($name in $files) {
    $destination = Join-Path $configDir $name
    if (Test-Path -LiteralPath $destination) {
        if ($name -eq '.gitconfig-identity') {
            Write-Host "Keeping existing $destination (identity is never overwritten)."
            continue
        }
        if (-not $Force) {
            Write-Host "Keeping existing $destination (use -Force to download it again)."
            continue
        }
    }
    Write-Host "Downloading $name..."
    Invoke-WebRequest -UseBasicParsing -Uri "$SourceUrl/$name" -OutFile $destination
}

$existing = Get-Item -LiteralPath $configLink -Force -ErrorAction SilentlyContinue
if ($null -ne $existing) {
    if ($existing.LinkType -eq 'SymbolicLink') {
        $target = @($existing.Target)[0]
        if ($target -ieq $windowsConfig) {
            Write-Host "Already linked: $configLink -> $windowsConfig"
            return
        }
        if (-not $Force) {
            throw "$configLink is already a symlink to $target. Use -Force to replace it."
        }
        Remove-Item -LiteralPath $configLink -Force
    }
    elseif ($existing.LinkType -eq 'HardLink') {
        if (Test-HardLinkTarget -LinkPath $configLink -TargetPath $windowsConfig) {
            if (-not $Force) {
                Write-Host "Already linked: $configLink -> $windowsConfig (hard link)"
                return
            }
        }
        elseif (-not $Force) {
            throw "$configLink is a hard link to a different file. Use -Force to replace it."
        }
        Remove-Item -LiteralPath $configLink -Force
    }
    else {
        throw "$configLink already exists as a regular file or directory. Move it first, then run this script again."
    }
}

try {
    New-Item -ItemType SymbolicLink -Path $configLink -Target $windowsConfig -ErrorAction Stop | Out-Null
    Write-Host "Linked $configLink -> $windowsConfig"
}
catch {
    Write-Host "Symbolic links are unavailable; using a hard link instead."
    New-Item -ItemType HardLink -Path $configLink -Target $windowsConfig -ErrorAction Stop | Out-Null
    Write-Host "Linked $configLink -> $windowsConfig (hard link)"
}
Write-Host "Edit $configDir\.gitconfig-identity with your name, email, and GPG key fingerprint."
