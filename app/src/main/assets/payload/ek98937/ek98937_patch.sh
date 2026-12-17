#!/system/bin/sh
set -eu
D="${EK98937_HOME:?}"
# Keep a copy of the adapted input for diagnosis, then only announce success after kpatch returns 0.
cp "$D/ek98937_kernelsu.ko" "$D/ek98937_kernelsu.adapted.ko" || exit 31
timeout 60 "$D/ek98937_kpatch" "$D/ek98937_kernelsu.adapted.ko" /proc/kallsyms > "$D/kpatch.log" 2>&1 || { rc=$?; echo "EK98937_PATCH_FAIL rc=$rc"; exit "$rc"; }
cp "$D/ek98937_kernelsu.adapted.ko" "$D/ek98937_kernelsu.ko" || exit 31
echo EK98937_PATCH_OK
