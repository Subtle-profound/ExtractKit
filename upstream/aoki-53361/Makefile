# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 woshigenm <woshigenm@gmail.com>
# CVE-2026-53361 - Android arm64 Rust harness build
# Usage: make [target] [NDK=/path] [API=24] [ADB=adb]

NDK        ?= /opt/android-ndk-r29
API        ?= 24
TARGET     ?= aarch64-linux-android
NDK_BIN    := $(NDK)/toolchains/llvm/prebuilt/linux-x86_64/bin
CC         := $(NDK_BIN)/aarch64-linux-android$(API)-clang
AR         := $(NDK_BIN)/llvm-ar
CARGO      ?= cargo
BIN        := target/$(TARGET)/release/cve53361
DEVICE_DIR ?= /data/local/tmp
ENGINE_DIR := $(DEVICE_DIR)/cve53361
PROFILE    ?= profiles/cve53361-g142ddad31e60.profile
ADB        ?= adb

export CC_aarch64_linux_android = $(CC)
export AR_aarch64_linux_android = $(AR)
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = $(CC)
export RUSTFLAGS = -C link-arg=-Wl,--build-id=sha1

.PHONY: all build push run clean help

all: build

build:
	$(CARGO) build --release --target $(TARGET)

push: build
	$(ADB) shell mkdir -p $(ENGINE_DIR)
	$(ADB) push $(BIN) $(ENGINE_DIR)/cve53361
	$(ADB) push $(PROFILE) $(DEVICE_DIR)/cve53361.profile
	$(ADB) push harness/cve53361-post.sh $(DEVICE_DIR)/cve53361-post.sh
	$(ADB) push harness/ksu_chain.sh $(DEVICE_DIR)/ksu_chain.sh
	$(ADB) shell chmod 755 $(ENGINE_DIR)/cve53361 \
		$(DEVICE_DIR)/cve53361-post.sh $(DEVICE_DIR)/ksu_chain.sh

# The manager LKM, ksud, symbol table and ko_patch must already be staged.
run: push
	$(ADB) shell 'HB53361_ENGINE=$(ENGINE_DIR)/cve53361 sh $(DEVICE_DIR)/ksu_chain.sh'

clean:
	$(CARGO) clean

help:
	@echo "Targets:"
	@echo "  all/build  cargo build --release --target $(TARGET)"
	@echo "  push       push engine, profile and harness to $(DEVICE_DIR)"
	@echo "  run        run the staged full chain (destructive)"
	@echo "  clean      cargo clean"
