# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 Aoki-Shinshi
# CVE-2026-99235 - Android arm64 Rust harness build
# Usage: make [target]

CARGO      ?= cargo
BIN        := target/release/cve99235
DEVICE_DIR ?= /data/local/tmp
ADB        ?= adb

.PHONY: all build test push clean help

all: build

build:
	$(CARGO) build --release

test:
	$(CARGO) test

push: build
	$(ADB) push $(BIN) $(DEVICE_DIR)/cve99235

clean:
	$(CARGO) clean

help:
	@echo "Targets:"
	@echo "  all/build  cargo build --release"
	@echo "  test       cargo test"
	@echo "  push       push the engine to $(DEVICE_DIR)"
	@echo "  clean      cargo clean"
