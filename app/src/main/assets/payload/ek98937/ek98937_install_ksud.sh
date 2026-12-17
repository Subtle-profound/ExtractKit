#!/system/bin/sh
set -eu
D="${EK98937_HOME:?}"
mkdir -p /data/adb/ksu/bin /data/adb/modules
cp "$D/ek98937_ksud" /data/adb/ksud
chmod 755 /data/adb/ksud
ln -sfn /data/adb/ksud /data/adb/ksu/bin/su
ln -sfn /data/adb/ksud /data/adb/ksu/bin/ksud
/data/adb/ksud install
echo 0 > /proc/sys/kernel/kptr_restrict
echo EK98937_KSUD_OK
