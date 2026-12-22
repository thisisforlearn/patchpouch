# PatchPouch one-line installer for Windows (PowerShell 5.1 and 7+).
#
# Stable (default):
#   irm https://raw.githubusercontent.com/thisisforlearn/patchpouch/main/scripts/install.ps1 | iex
# Nightly:
#   $env:PATCHPOUCH_CHANNEL = "nightly"; irm https://raw.githubusercontent.com/thisisforlearn/patchpouch/main/scripts/install.ps1 | iex
#
# Optional environment variables:
#   PATCHPOUCH_CHANNEL   stable (default) or nightly
#   PATCHPOUCH_TAG       exact release tag, e.g. v0.1.0 (overrides channel)
#   PATCHPOUCH_INSTALL_DIR  where to install (default: %LOCALAPPDATA%\Programs\PatchPouch)

$ErrorActionPreference = "Stop"
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }
$ProgressPreference = "SilentlyContinue"

$Repo = "thisisforlearn/patchpouch"
$ApiBase = "https://api.github.com/repos/$Repo"
$Headers = @{ "User-Agent" = "PatchPouch-Installer" }

function Get-Release {
    param([string]$Channel, [string]$Tag)
    if ($Tag) {
        return Invoke-RestMethod -Uri "$ApiBase/releases/tags/$Tag" -Headers $Headers
    }
    if ($Channel -eq "nightly") {
        $releases = Invoke-RestMethod -Uri "$ApiBase/releases?per_page=30" -Headers $Headers
        foreach ($release in $releases) {
            if ($release.prerelease -and $release.tag_name -like "nightly-*") {
                return $release
            }
        }
        throw "No nightly release found yet. Try the stable channel."
    }
    return Invoke-RestMethod -Uri "$ApiBase/releases/latest" -Headers $Headers
}

function Main {
    $channel = if ($env:PATCHPOUCH_CHANNEL) { $env:PATCHPOUCH_CHANNEL.ToLower() } else { "stable" }
    $tagOverride = $env:PATCHPOUCH_TAG

    $archRaw = if ($env:PROCESSOR_ARCHITECTURE) { $env:PROCESSOR_ARCHITECTURE } else { "AMD64" }
    $arch = switch ($archRaw.ToUpper()) {
        "AMD64" { "x86_64" }
        "ARM64" { "arm64" }
        default { throw "Unsupported Windows architecture: $archRaw" }
    }

    $release = Get-Release -Channel $channel -Tag $tagOverride
    $assetName = $null
    $assetUrl = $null
    $sumsUrl = $null
    foreach ($asset in $release.assets) {
        if ($asset.name -like "patchpouch-*-windows-$arch.zip") {
            $assetName = $asset.name
            $assetUrl = $asset.browser_download_url
        }
        if ($asset.name -eq "SHA256SUMS") {
            $sumsUrl = $asset.browser_download_url
        }
    }
    if (-not $assetUrl) {
        throw "No Windows $arch asset found in release $($release.tag_name)."
    }

    $installDir = $env:PATCHPOUCH_INSTALL_DIR
    if (-not $installDir) {
        $base = $env:LOCALAPPDATA
        if (-not $base) { $base = Join-Path $HOME "AppData\Local" }
        $installDir = Join-Path $base "Programs\PatchPouch"
    }

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("patchpouch-install-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
        $zipPath = Join-Path $tmp $assetName
        Write-Host "Downloading PatchPouch $($release.tag_name) for Windows $arch ..."
        Invoke-WebRequest -Uri $assetUrl -OutFile $zipPath -Headers $Headers

        if ($sumsUrl) {
            $sumsPath = Join-Path $tmp "SHA256SUMS"
            Invoke-WebRequest -Uri $sumsUrl -OutFile $sumsPath -Headers $Headers
            $expected = $null
            foreach ($line in Get-Content $sumsPath) {
                $parts = $line -split "\s+", 2
                if ($parts.Count -eq 2 -and $parts[1].Trim() -eq $assetName) {
                    $expected = $parts[0].Trim().ToLower()
                }
            }
            if ($expected) {
                $actual = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLower()
                if ($actual -ne $expected) {
                    throw "Checksum mismatch for $assetName (expected $expected, got $actual). Aborting."
                }
                Write-Host "Checksum verified."
            }
        }

        $extractDir = Join-Path $tmp "extract"
        Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
        $exe = Get-ChildItem -Path $extractDir -Recurse -File -Filter "patchpouch.exe" | Select-Object -First 1
        if (-not $exe) {
            throw "patchpouch.exe not found inside the downloaded archive."
        }

        New-Item -ItemType Directory -Force -Path $installDir | Out-Null
        Copy-Item -Path $exe.FullName -Destination (Join-Path $installDir "patchpouch.exe") -Force

        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $pathParts = @()
        if ($userPath) { $pathParts = $userPath -split ";" }
        $already = $false
        foreach ($part in $pathParts) {
            if ($part.Trim().TrimEnd("\") -ieq $installDir.TrimEnd("\")) { $already = $true }
        }
        if (-not $already) {
            $newPath = (@($installDir) + $pathParts) -join ";"
            [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
            Write-Host "Added $installDir to your user PATH (open a new terminal to use it)."
        }
        if ($env:Path -notlike "*$installDir*") {
            $env:Path = "$installDir;$env:Path"
        }

        $installed = Join-Path $installDir "patchpouch.exe"
        $version = & $installed --version
        Write-Host "PatchPouch installed to $installDir"
        Write-Host "  $version"
        Write-Host "Run 'patchpouch' in any folder to start. Docs: https://github.com/$Repo"
    }
    finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
}

Main
