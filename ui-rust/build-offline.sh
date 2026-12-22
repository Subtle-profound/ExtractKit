#!/bin/sh
# Rebuild the Android UI shared object from vendored sources, fully offline.
set -eu
cd "$(dirname "$0")"
export CARGO_NET_OFFLINE=true
cargo build --offline --release --target aarch64-linux-android
"D:/deepseek work/toolchain/ndk/android-ndk-r27b/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe" \
  --target=aarch64-linux-android35 -shared -nostdlib \
  -o libextractkit_ui-jni.so jni_shim.c \
  -Wl,--whole-archive target/aarch64-linux-android/release/libextractkit_ui.a -Wl,--no-whole-archive \
  -L"D:/deepseek work/toolchain/ndk/android-ndk-r27b/toolchains/llvm/prebuilt/windows-x86_64/sysroot/usr/lib/aarch64-linux-android/35" -llog -lc -ldl -Wl,-s
cp libextractkit_ui-jni.so ../app/src/main/jniLibs/arm64-v8a/libextractkit_ui.so
