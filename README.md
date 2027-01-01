# LoRa Gate for Heltec WiFi LoRa 32 V2

ESP-IDF firmware (PlatformIO) that turns a Heltec WiFi LoRa 32 V2 into a LoRa
messaging node with an HTTPS dashboard and a JSON API:

- Joins Wi-Fi with credentials provisioned over USB and rejoins after reboot.
- Discovers other boards over LoRa through signed beacons and keeps a
  user-chosen device name.
- Each board generates its own P-256 signing and key-agreement keys. Public
  messages are signed; direct messages are end-to-end encrypted (ECDH +
  AES-256-GCM) and retried until an authenticated ACK arrives.
- Serves a password-protected dashboard over HTTPS (self-signed certificate)
  listing peers in near real time, with public and direct chat, raw JSON
  messages, peer verification, a radio log and device settings.
- Exposes the same features to scripts and agents at `/api/v1`, documented at
  `/api` and `/api/openapi.json`.
- Shows WiFi SSID, IP address, LoRa status, battery percentage, device name, the
  last four hex digits of the signing key fingerprint and a messages-heard
  counter on the OLED. The OLED clears after 15 seconds; press `PRG` to wake it.
  On wake, the controller resets and receives a fresh frame before it turns on.
  Incoming LoRa messages flash the built-in LED without waking the display.

The OLED battery percentage is a voltage estimate for a standard single-cell
3.7 V nominal LiPo (4.2 V full), not a direct measurement of remaining charge.
It uses the 220 kΩ / 100 kΩ divider in the
[Heltec schematic](https://docs.heltec.org/en/node/esp32/wifi_lora_32/hardware_update_log.html).
For troubleshooting, wake the OLED with `PRG` and look for the `Battery ADC`
line in `make monitor`; it logs the sensed and estimated battery voltage on
the first reading and when the estimated voltage changes by at least 50 mV.

## Build and flash

On a fresh checkout, install the pinned PlatformIO Core version into a
repository-local virtual environment:

```sh
make setup
```

Then use the Makefile, or PlatformIO directly (`pio run`, `pio run -t upload`,
`pio device monitor`). Run `make help` for all targets:

```sh
make build      # compile
make test       # host-side mesh fragment tests
make flash      # compile, upload and open the serial monitor
make monitor    # serial monitor at 115200 baud (Ctrl+C exits)
```

The Makefile prefers the local `.venv` installation, then the PlatformIO
extension's installation (`~/.platformio/penv/bin/pio`), and finally `pio` from
`PATH`. PlatformIO Core is pinned in the Makefile. The default serial port is
`/dev/ttyUSB0`; override it with `PORT=/dev/ttyUSB1`. Close any open serial
monitor before uploading.

The firmware uses a custom partition table (`partitions.csv`) with a 3 MB app
partition. NVS keeps its default offset, so the device identity and settings
survive reflashing.

## First-time setup over USB

Serial input is not echoed. Each target opens the serial monitor; type the
command shown and press Enter, then answer the prompts.

1. `make provision`: Wi-Fi SSID, WPA2/WPA3 passphrase and device name. The
   board restarts and joins the network.
2. `make password`: dashboard password (10-64 characters, entered twice).
   Setting a new password signs out existing browser sessions.
3. `make token` (optional): creates an API bearer token for scripts and agents.
   It is printed once and only its hash is stored; running it again revokes the
   previous token.
4. `make status`: prints the dashboard URL, key fingerprint, TLS certificate
   SHA-256 and the public-key pin for curl.

## Dashboard

Open `https://<device-ip>/` (plain HTTP redirects to HTTPS). The certificate
is self-signed and generated on the device at first boot, so the browser will
warn once. Before accepting, compare the certificate SHA-256 the browser shows
with the `TLS SHA-256` line from `make status`.

- **Messages:** a Public channel plus one direct channel per peer, with unread
  badges and delivery state (queued, sent, delivered, failed). Choose *Text*
  (sent as `{"text": "..."}`) or *JSON* (any JSON value) in the row below
  the message box. The counter next to **Send** measures minified JSON in
  UTF-8 bytes, including the text wrapper, against a 512-byte limit in both
  channels (up to 501 plain, unescaped ASCII characters in Text mode).
- **Peers:** names, IDs, full fingerprints, last heard, signal strength,
  verification and forget. Peer keys are pinned the first time a valid beacon
  is heard. Mark a peer verified only after comparing its fingerprint with that
  device's own `status` output or dashboard. Duplicate names are flagged.
- **Radio log:** recent packets and counters. Expand **Message** to read the
  payload of a queued or accepted public message still in history. Direct and
  other packets show metadata only. For long messages, the receiver log shows
  progress such as `2 of 3 received`; the chat shows only complete messages.
- **Device and API:** rename, identity, network, TLS pin and system
  information; curl examples and a link to the API documentation.
- **Notifications:** optional browser notifications and an unread count in the
  tab title.

On a phone in portrait, open **Menu** to switch tabs or find device actions
and status. The header still shows unread messages and when the device is
offline. In **Messages**, tap the three-line icon at the left of the header
to open **Channels**. Selecting a conversation closes the drawer without
opening the keyboard. Only the message history scrolls, so the header and
compose box stay in view.

The device keeps the latest 32 messages in RAM, cleared on reboot. The
dashboard polls every 1.5 seconds and saves the public and direct messages
it receives in this browser's local storage. Saved chats survive reloads,
sign-out, and device restarts, and are shown after sign-in. Direct chats are
stored as readable text in this browser profile; use a trusted browser
profile. To remove one conversation, open its three-dot menu and choose
**Clear local chat history**. This only affects this browser; cleared messages
won't reappear when it polls the device. Clearing all site data in the
browser also removes the saved history and the record of which messages were
cleared, so messages the device still holds can reappear after signing in.
Hover over a four-character signing-key fingerprint to see the full value, or
activate it to copy the full fingerprint.

## API for scripts and agents

See `https://<device-ip>/api` for the full reference. Authenticate with the
token from `make token` and pin the certificate's public key (from
`make status` or the dashboard's Device tab):

```sh
export LORA_TOKEN=lg_...
export LORA_PIN='sha256//<pin>'
lora() { curl -sk --pinnedpubkey "$LORA_PIN" -H "Authorization: Bearer $LORA_TOKEN" "$@"; }

lora https://<device-ip>/api/v1/state
lora -X POST https://<device-ip>/api/v1/messages -H 'Content-Type: application/json' \
  -d '{"to":"public","payload":{"text":"hello"}}'
```

`-k` only skips CA validation; curl still refuses a server whose key does not
match the pin. Payloads and names received over LoRa come from other devices
and should be handled as untrusted data.

## Radio settings and compliance

US 915 MHz band: 915.0 MHz, 500 kHz bandwidth, SF9, CR 4/5, sync word 0x12,
14 dBm on PA_BOOST, with a 32-symbol preamble. Transmissions use CAD-based
listen-before-talk and are limited to a 10% duty cycle. Receivers sleep between
20 ms channel-activity checks. Every board should run the same firmware: older
transmitters using an 8-symbol preamble may be missed by a duty-cycled receiver.
Public payloads above 177 bytes and direct payloads above 205 bytes use up to
three LoRa packets and require upgraded receivers. Short messages keep the
existing packet format. Long messages take more airtime and aren't shown until
all fragments arrive. Public is best-effort; `sent` means all packets left the
sender. A direct receiver can report which fragments it has, so the sender
retries only the missing parts. Without that report, or on the final attempt,
the sender retries the whole message. `delivered` means the receiver accepted
the complete payload.
The Wi-Fi station uses minimum modem sleep to preserve dashboard responsiveness.
Radio settings are in `src/radio.h`. You are responsible for making sure your
antenna, power and channel use comply with local regulations. Do not transmit
without an antenna attached.

## Security notes and limitations

- Peer keys use trust on first use. The first beacon heard from a device is
  not authenticated; verify fingerprints out of band.
- Flash encryption is not enabled. Anyone with physical access can read the
  Wi-Fi passphrase, device keys, TLS key and password hash.
- Replay protection uses per-boot epochs and sequence windows. Right after the
  receiving board reboots, one replay of a message from a sender's current boot
  could be accepted.
- Login attempts are rate limited with an exponential lockout. The device
  stores hashes for up to four browser sessions in flash so they survive a
  reboot. Signing out revokes that browser's session; changing the password
  revokes all sessions. The browser cookie is renewed when you open the
  dashboard and during continued use. Clearing site data, browser cookie
  expiry, or a fifth login replacing a session can require signing in again.
- Some routers with protected management frames (802.11w) refuse to reconnect
  for 10-20 seconds after a quick reboot. The firmware keeps retrying.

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
