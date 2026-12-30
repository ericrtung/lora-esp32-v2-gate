PIO ?= $(or $(wildcard $(HOME)/.platformio/penv/bin/pio),pio)
PORT ?= /dev/ttyUSB0

.PHONY: provision
provision:
	@printf '%s\n' 'When the monitor opens, type provision and press Enter.'
	@"$(PIO)" device monitor --port "$(PORT)"
