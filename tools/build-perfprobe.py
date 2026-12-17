#!/usr/bin/env python3
"""build-perfprobe.py - 用 NDK 编译 honor 链的 perfprobe 目标。

honor 链已从当前源码移除（assets/payload/honor 不存在），源码实际在
payload/tools/perf_probe.c（不是旧的 payload/src/perfprobe.c）。
缺源码/缺 NDK 时打印 [skip] 并 exit 0；活跃时才编译并自动建输出目录。
"""
import hashlib
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NDK = os.environ.get("NDK_HOME", r"D:/dsh tool/android-ndk-r30")
CC = os.path.join(NDK, "toolchains", "llvm", "prebuilt",
                  "windows-x86_64" if os.name == "nt" else "linux-x86_64",
                  "bin", "aarch64-linux-android31-clang.cmd" if os.name == "nt"
                  else "aarch64-linux-android31-clang")
SRC = os.path.join(ROOT, "payload", "tools", "perf_probe.c")
OUT_DIR = os.path.join(ROOT, "app", "src", "main", "assets", "payload", "honor")
OUT = os.path.join(OUT_DIR, "perfprobe")


def main():
    if not os.path.isfile(SRC):
        print("[skip] perfprobe 源码不存在: %s" % SRC)
        return 0
    cc = CC if os.path.exists(CC) else CC.replace(".cmd", "")
    if not os.path.exists(cc):
        print("[skip] 未找到 NDK 编译器（设 NDK_HOME）: %s" % cc)
        return 0
    os.makedirs(OUT_DIR, exist_ok=True)
    cmd = [cc, "-O2", "-static", "-s", "-o", OUT, SRC]
    print("[cc]", " ".join(cmd))
    r = subprocess.run(cmd)
    if r.returncode:
        raise SystemExit("compile failed")
    data = open(OUT, "rb").read()
    print("[ok] %s %d B sha256=%s" % (OUT, len(data),
                                      hashlib.sha256(data).hexdigest()))
    return 0


if __name__ == "__main__":
    sys.exit(main())