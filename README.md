# Heltec WiFi LoRa 32 V2

A PlatformIO project using ESP-IDF for the Heltec WiFi LoRa 32 V2. The
starter firmware prints a message once per second; it does not transmit LoRa.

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

If VS Code reports missing ESP-IDF headers, run **PlatformIO: Rebuild
IntelliSense Index** from the Command Palette, or regenerate the VS Code
configuration with `pio project init --ide vscode`.

LoRa support is not configured yet. Before transmitting, choose settings
appropriate for the board's radio frequency and local regulations.
