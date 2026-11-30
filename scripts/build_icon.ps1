[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$magick = (Get-Command magick -ErrorAction Stop).Source
$source = Join-Path $repoRoot 'sunpack.png'
$destination = Join-Path $repoRoot 'sunpack.ico'
# Render each size from the master, never from another ICO frame. Small frames
# need stronger edges to keep the box opening visible; retain full RGBA, including
# at 16px, where indexed colour previously lost much of the silhouette.
$sizes = @(16, 20, 24, 28, 32, 40, 48, 56, 64, 72, 80, 96, 128, 256)
$arguments = @()
foreach ($size in $sizes) {
    $arguments += @('(', $source, '-channel', 'A', '-level', '18%,85%', '+channel',
        '-filter', 'Lanczos', '-resize', "${size}x${size}",
        '-gravity', 'center', '-background', 'none', '-extent', "${size}x${size}")
    if ($size -le 48) {
        $arguments += @('-unsharp', '0x0.45+0.6+0.02',
            '-channel', 'A', '-level', '8%,92%', '+channel')
    }
    $arguments += @('-depth', '8', '-type', 'TrueColorAlpha', ')')
}
$arguments += $destination
& $magick @arguments
if ($LASTEXITCODE -ne 0) { throw 'SunPack icon generation failed' }

# Badge the existing small-icon frames at their native DPI (100% through 500%).
$resources = Join-Path $repoRoot 'sunpack/sunpack_runtime/resources'
foreach ($state in @('idle', 'running')) {
    $fill = if ($state -eq 'running') { '#6ccb5f' } else { 'white' }
    $frames = @()
    for ($i = 0; $i -lt $sizes.Count -and $sizes[$i] -le 80; $i++) {
        $size = $sizes[$i]
        $radius = [math]::Round($size * 0.19)
        $stroke = [math]::Max(1, [math]::Round($size / 24))
        $edge = $size - 1 - [math]::Ceiling($stroke / 2)
        $center = $edge - $radius
        $frames += @('(', "${destination}[$i]", '-fill', $fill, '-stroke', '#354239',
            '-strokewidth', $stroke, '-draw', "circle $center,$center $edge,$center", ')')
    }
    & $magick @frames (Join-Path $resources "tray-$state.ico")
    if ($LASTEXITCODE -ne 0) { throw "SunPack $state tray icon generation failed" }
}
