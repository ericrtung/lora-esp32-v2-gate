# Heltec WiFi LoRa 32 V2

A PlatformIO project using ESP-IDF for the Heltec WiFi LoRa 32 V2. The
firmware supports USB Wi-Fi provisioning and shows connection status on
the onboard OLED. LoRa and the HTTPS dashboard are not implemented yet.

Open this folder in VS Code with the PlatformIO extension, or use PlatformIO
Core from a terminal:

```sh
pio run
pio run --target upload
pio device monitor
```

Connect the board over USB before uploading. The serial monitor runs at
115200 baud. If PlatformIO cannot identify the port automatically, set
`upload_port` and `monitor_port` in `platformio.ini`.

## Provision Wi-Fi over USB

After flashing a test board, run this from the project directory in the
VS Code WSL terminal:

```sh
make provision
```

This opens the serial monitor without flashing the board. It prefers the
PlatformIO extension's Linux installation when available and uses
`/dev/ttyUSB0` by default. To choose another port, run
`make provision PORT=/dev/ttyUSB1`.

In the monitor, type `provision` and press Enter, then follow the prompts for
Wi-Fi SSID, WPA2/WPA3 passphrase, and device name. The firmware does not echo the
input.
After saving, the board reboots and tries to join the configured network.
Repeat the same command to change the settings. The passphrase and signing
key are stored in device flash; this project does not enable flash encryption.

The OLED shows the SSID and IPv4 address after the board gets an IP, and
clears the address on disconnect. The four-character key ID is a suffix
of the signing public-key fingerprint and is for display, not verification.
The messages-heard count stays at zero until LoRa reception is implemented.

## Expose the USB serial port to WSL

The development board uses a CP2102 USB-to-UART bridge (`10c4:ea60`). From an
**Administrator PowerShell** on Windows, run this from the project directory:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\attach-board.ps1
```

The script finds the board even if Windows assigns it a different BUSID, binds
it for sharing when necessary, and attaches it to WSL. If multiple matching
boards are connected, select one explicitly:

```powershell
.\scripts\attach-board.ps1 -BusId 5-3
```

In the VS Code WSL terminal, verify that Linux can see the serial device:

```sh
ls /dev/ttyUSB* /dev/ttyACM* 2>/dev/null
```

Then open or reopen this project in WSL and use the PlatformIO upload or
monitor commands above. Re-run the PowerShell script after reconnecting the
board.

If VS Code reports missing ESP-IDF headers, run **PlatformIO: Rebuild
IntelliSense Index** from the Command Palette, or regenerate the VS Code
configuration with `pio project init --ide vscode`.

LoRa support is not configured yet. Before transmitting, choose settings
appropriate for the board's radio frequency and local regulations.
