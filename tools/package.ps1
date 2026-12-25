#Requires -Version 5.1
<#
.SYNOPSIS
    Builds the WordPress.org ZIP from the plugin folder.

.DESCRIPTION
    Copies the plugin to a staging folder, drops everything that must not
    ship (git metadata, dev tools, translation caches), and zips it as
    secondseal/<version>.zip next to the plugin folder.

.EXAMPLE
    .\tools\package.ps1
    .\tools\package.ps1 -Output C:\Temp\secondseal-0.1.0.zip
#>
param(
    [string]$Output
)

$ErrorActionPreference = 'Stop'

$plugin = Split-Path -Parent $PSScriptRoot
$slug   = Split-Path -Leaf $plugin
$version = (Select-String -Path (Join-Path $plugin "$slug.php") -Pattern 'Version:\s*([\d.]+)').Matches[0].Groups[1].Value

if (-not $Output) {
    $downloads = Join-Path $env:USERPROFILE 'Downloads'
    $folder    = if (Test-Path $downloads) { $downloads } else { [System.IO.Path]::GetTempPath() }
    $Output    = Join-Path $folder "$slug-$version.zip"
}

$version = (Select-String -Path (Join-Path $plugin "$slug.php") -Pattern 'Version:\s*([\d.]+)').Matches[0].Groups[1].Value
$stage   = Join-Path ([System.IO.Path]::GetTempPath()) "secondseal-stage"
$target  = Join-Path $stage $slug

Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $target | Out-Null

Get-ChildItem $plugin -Force | Copy-Item -Destination $target -Recurse -Force

foreach ($exclude in @('.git', '.gitignore', '.github', 'tools', 'tests', 'docs', 'assets-src', 'node_modules', 'vendor')) {
    $path = Join-Path $target $exclude
    if (Test-Path $path) {
        Remove-Item $path -Recurse -Force
    }
}

Get-ChildItem (Join-Path $target 'languages') -Filter 'mt-*.json' -ErrorAction SilentlyContinue | Remove-Item -Force
Remove-Item (Join-Path $target 'languages\uk-map.json') -Force -ErrorAction SilentlyContinue
Get-ChildItem $target -Filter '*.zip' -ErrorAction SilentlyContinue | Remove-Item -Force

$outDir = Split-Path -Parent $Output
if ($outDir -and -not (Test-Path $outDir)) {
    New-Item -ItemType Directory -Force $outDir | Out-Null
}

if (Test-Path $Output) {
    Remove-Item $Output -Force
}

Compress-Archive -Path $target -DestinationPath $Output -CompressionLevel Optimal

$size = [math]::Round((Get-Item $Output).Length / 1KB, 1)
Write-Host "Built $Output ($size KB, version $version)"
