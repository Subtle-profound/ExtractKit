# CVE-2026-98260 - Android PoC/EXP build
# Usage: make [target] [NDK=/path] [API=24] [ARCH=arm64|arm]

NDK        ?= /opt/android-ndk-r29
API        ?= 24
ARCH       ?= arm64
BUILD      ?= build
SRC        ?= src
DEVICE_DIR ?= /data/local/tmp
ADB        ?= adb

NDK_BIN := $(NDK)/toolchains/llvm/prebuilt/linux-x86_64/bin

ifeq ($(ARCH),arm64)
TRIPLE := aarch64-linux-android$(API)
else ifeq ($(ARCH),arm)
TRIPLE := armv7a-linux-androideabi$(API)
else
$(error ARCH must be "arm64" or "arm")
endif

CC       := $(NDK_BIN)/$(TRIPLE)-clang
CFLAGS   ?= -O2 -g -Wall -Wextra -Wno-unused-parameter -fPIE -fstack-protector-strong
CPPFLAGS ?=
LDFLAGS  ?= -pie
LDLIBS   ?= -pthread

POC_SRC := $(SRC)/poc.c
EXP_SRC := $(SRC)/exp.c
UID0_SRC := $(SRC)/uid0.c
PRECHECK_H := $(SRC)/vuln_precheck.h
PROFILE_H := $(SRC)/kernel_profile.h
TRACE_IDS_H := $(SRC)/trace_ids.h
LIFECYCLE_H := $(SRC)/lifecycle.h
POC     := $(BUILD)/poc
EXP     := $(BUILD)/exp
UID0    := $(BUILD)/uid0

.DELETE_ON_ERROR:
.PHONY: all poc exp uid0 build-all push run logs clean help apk

all: poc

$(BUILD):
	@mkdir -p $@

$(POC): $(POC_SRC) $(PRECHECK_H) $(PROFILE_H) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

poc: $(POC)

exp:
	@if [ ! -f "$(EXP_SRC)" ]; then \
		echo "[-] $(EXP_SRC) not found: this repository ships a PoC only"; \
		exit 1; \
	fi
	@$(MAKE) --no-print-directory $(EXP)

$(EXP): $(EXP_SRC) $(PRECHECK_H) $(PROFILE_H) $(TRACE_IDS_H) $(LIFECYCLE_H) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

uid0:
	@if [ ! -f "$(UID0_SRC)" ]; then \
		echo "[-] $(UID0_SRC) not found"; \
		exit 1; \
	fi
	@$(MAKE) --no-print-directory $(UID0)

$(UID0): $(UID0_SRC) $(PRECHECK_H) $(PROFILE_H) $(TRACE_IDS_H) $(LIFECYCLE_H) | $(BUILD)
	$(CC) $(CPPFLAGS) -O2 -g -Wall -Wextra -fno-pie -no-pie -static -o $@ $< $(LDLIBS)

build-all: poc exp uid0 apk

push: poc
	$(ADB) push $(POC) $(DEVICE_DIR)/poc
	@if [ -f "$(EXP)" ]; then \
		$(ADB) push $(EXP) $(DEVICE_DIR)/exp; \
		$(ADB) shell chmod 755 $(DEVICE_DIR)/exp; \
	fi
	@if [ -f "$(UID0)" ]; then \
		$(ADB) push $(UID0) $(DEVICE_DIR)/uid0; \
		$(ADB) shell chmod 755 $(DEVICE_DIR)/uid0; \
	fi
	$(ADB) shell chmod 755 $(DEVICE_DIR)/poc

run: push
	$(ADB) shell $(DEVICE_DIR)/poc

logs:
	@mkdir -p logs
	$(ADB) logcat -d -b all -v threadtime > logs/logcat-$$(date +%Y%m%d-%H%M%S).log
	-$(ADB) shell dmesg > logs/dmesg-$$(date +%Y%m%d-%H%M%S).log

apk:
	sh app/build_apk.sh

clean:
	rm -rf $(BUILD)

help:
	@echo "Targets:"
	@echo "  all/poc   build PoC for $(ARCH) (API $(API))"
	@echo "  exp       build EXP when src/exp.c exists"
	@echo "  uid0      build uid-0 shell stage when src/uid0.c exists"
	@echo "  build-all build poc + exp + uid0 + apk"
	@echo "  push      push binaries to $(DEVICE_DIR)"
	@echo "  run       push and execute PoC on device"
	@echo "  logs      dump logcat and dmesg into logs/"
	@echo "  apk       build the root app APK (app/CVE98260Root.apk)"
	@echo "  clean     remove $(BUILD)/"
