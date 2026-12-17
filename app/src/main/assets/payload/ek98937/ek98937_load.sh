#!/system/bin/sh
set -eu
D="${EK98937_HOME:?}"
insmod "$D/ek98937_kernelsu.ko" allow_shell=1 || { rc=$?; echo "EK98937_LOAD_FAIL rc=$rc"; exit "$rc"; }
echo EK98937_LOAD_OK
