#Requires -RunAsAdministrator

param(
    [string]$BusId,
    [string]$HardwareId = "10c4:ea60"
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command usbipd -ErrorAction SilentlyContinue)) {
    throw "usbipd is not installed or is not available on PATH. Install usbipd-win first."
}

$usbipdList = & usbipd list
if ($LASTEXITCODE -ne 0) {
    throw "Unable to list USB devices with usbipd (exit code $LASTEXITCODE)."
}

$devices = foreach ($line in $usbipdList) {
    if ($line -match "^\s*(?<BusId>\d+-\d+)\s+(?<HardwareId>[0-9a-fA-F]{4}:[0-9a-fA-F]{4})\s+.+?\s+(?<State>Not shared|Shared|Attached)\s*$") {
        [PSCustomObject]@{
            BusId = $Matches.BusId
            HardwareId = $Matches.HardwareId.ToLowerInvariant()
            State = $Matches.State
        }
    }
}

$matchingDevices = @(
    $devices | Where-Object {
        $_.HardwareId -eq $HardwareId.ToLowerInvariant() -and
        (-not $BusId -or $_.BusId -eq $BusId)
    }
)

if ($matchingDevices.Count -eq 0) {
    $selector = if ($BusId) { "bus ID $BusId / hardware ID $HardwareId" } else { "hardware ID $HardwareId" }
    throw "No connected device matched $selector. Connect the board and check 'usbipd list'."
}

if ($matchingDevices.Count -gt 1) {
    $busIds = ($matchingDevices.BusId | Sort-Object) -join ", "
    throw "Multiple matching devices were found ($busIds). Rerun with -BusId <BUSID>."
}

$device = $matchingDevices[0]
Write-Host "Using CP2102 board at BUSID $($device.BusId) ($($device.HardwareId)); state: $($device.State)."

if ($device.State -eq "Not shared") {
    Write-Host "Binding $($device.BusId) (this persists the sharing permission)..."
    & usbipd bind --busid $device.BusId
    if ($LASTEXITCODE -ne 0) {
        throw "usbipd bind failed (exit code $LASTEXITCODE)."
    }
}

if ($device.State -ne "Attached") {
    Write-Host "Attaching $($device.BusId) to WSL..."
    & usbipd attach --wsl --busid $device.BusId
    if ($LASTEXITCODE -ne 0) {
        throw "usbipd attach failed (exit code $LASTEXITCODE)."
    }
} else {
    Write-Host "The board is already attached to WSL."
}

Write-Host ""
Write-Host "The board should now be available in WSL/VS Code."
Write-Host "In WSL, verify it with: ls /dev/ttyUSB* /dev/ttyACM* 2>/dev/null"
