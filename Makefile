PYTHON ?= python3
PLATFORMIO_VERSION ?= 6.2.0
VENV ?= .venv
PIO ?= $(or $(wildcard $(VENV)/bin/pio),$(wildcard $(HOME)/.platformio/penv/bin/pio),pio)
PORT ?= /dev/ttyUSB0

.PHONY: help setup build test upload flash monitor provision password token status clean

help:
	@echo 'make setup      install PlatformIO Core $(PLATFORMIO_VERSION) locally'
	@echo 'make build      compile the firmware'
	@echo 'make test       run host-side mesh fragment tests'
	@echo 'make flash      compile, upload to $(PORT) and open the serial monitor'
	@echo 'make upload     compile and upload only'
	@echo 'make monitor    open the serial monitor (Ctrl+C to exit)'
	@echo 'make provision  set Wi-Fi SSID, passphrase and device name'
	@echo 'make password   set the web dashboard password'
	@echo 'make token      create an API bearer token (shown once)'
	@echo 'make status     show IP, fingerprints and the TLS pin'
	@echo 'Override the port with PORT=/dev/ttyUSB1'

setup:
	$(PYTHON) -m venv "$(VENV)"
	"$(VENV)/bin/python" -m pip install --upgrade "platformio==$(PLATFORMIO_VERSION)"

build:
	@"$(PIO)" run

test:
	@bin=$$(mktemp) && trap 'rm -f -- "$$bin"' EXIT && \
		$(CC) -std=c11 -Wall -Wextra -Werror -Isrc tests/mesh_fragments_test.c src/jsonutil.c -o "$$bin" && "$$bin"

upload:
	@"$(PIO)" run -t upload --upload-port "$(PORT)"

flash: upload monitor

monitor:
	@"$(PIO)" device monitor --port "$(PORT)"

# Serial input is not echoed. Type the command shown, press Enter, then answer the prompts.
provision password token status:
	@printf '%s\n' 'When the monitor opens, type $@ and press Enter (input is not echoed). Ctrl+C exits.'
	@"$(PIO)" device monitor --port "$(PORT)"

clean:
	@"$(PIO)" run -t clean
