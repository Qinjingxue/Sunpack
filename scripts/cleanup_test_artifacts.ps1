[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$testTempRoot = [IO.Path]::GetFullPath((Join-Path $repoRoot ".cache\test-vhd"))
$testServicePrefix = "SunPackWatchBrokerTest_"
$script:CleanupFailures = 0

. (Join-Path $PSScriptRoot "test_elevation.ps1")
$elevatedExitCode = Invoke-TestScriptElevated -ScriptPath $PSCommandPath -BoundParameters $PSBoundParameters
if ($null -ne $elevatedExitCode) {
    exit $elevatedExitCode
}

function Remove-StaleWatchBrokerServices {
    $services = @(Get-Service -Name ("{0}*" -f $testServicePrefix) -ErrorAction SilentlyContinue)
    foreach ($service in $services) {
        if ($service.Name -notmatch '^SunPackWatchBrokerTest_([0-9]+)_[0-9a-f]{32}$' -or
            (Get-Process -Id $Matches[1] -ErrorAction SilentlyContinue)) {
            continue
        }
        try {
            Stop-Service -InputObject $service -Force -ErrorAction SilentlyContinue
            & sc.exe delete $service.Name | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "sc.exe delete returned exit code $LASTEXITCODE"
            }
            Write-Host ("    Removed stale Watch Broker service: " + $service.Name)
        } catch {
            $script:CleanupFailures++
            Write-Warning ("Could not remove stale Watch Broker service {0}: {1}" -f $service.Name, $_.Exception.Message)
        }
    }
}

function Remove-StaleTestVhds {
    $roots = @($testTempRoot)
    if ($env:SUNPACK_SPACE_TEST_VHD_DIR) {
        $roots += [IO.Path]::GetFullPath($env:SUNPACK_SPACE_TEST_VHD_DIR)
    }

    foreach ($root in ($roots | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $root -PathType Container)) {
            continue
        }
        # Only the test owner writes here. A concurrent worker keeps its disk
        # mounted throughout extraction, outside the DiskPart attachment lock.
        foreach ($vhdFile in (Get-ChildItem -LiteralPath $root -Filter "SunPackTest_*.vhdx" -File)) {
            if ($vhdFile.Name -notmatch '^SunPackTest_([0-9]+)_[0-9a-f]{32}\.vhdx$' -or
                (Get-Process -Id $Matches[1] -ErrorAction SilentlyContinue)) {
                continue
            }
            try {
                if (Get-Command Dismount-DiskImage -ErrorAction SilentlyContinue) {
                    Dismount-DiskImage -ImagePath $vhdFile.FullName -ErrorAction SilentlyContinue | Out-Null
                }
                Remove-Item -LiteralPath $vhdFile.FullName -Force -ErrorAction Stop
                Write-Host ("    Removed stale test VHD: " + $vhdFile.FullName)
            } catch {
                $script:CleanupFailures++
                Write-Warning ("Could not remove stale test VHD {0}: {1}" -f $vhdFile.FullName, $_.Exception.Message)
            }
        }
    }
}

Remove-StaleWatchBrokerServices
Remove-StaleTestVhds

if ($script:CleanupFailures -gt 0) {
    Write-Warning ("SunPack test artifact cleanup completed with {0} failure(s)" -f $script:CleanupFailures)
    exit 1
}
Write-Host "SunPack test artifact cleanup completed"
