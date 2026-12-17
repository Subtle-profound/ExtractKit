#!/system/bin/sh
set -eu
D="${EK98937_HOME:?}"
"$D/ek98937_policy" --live "allow kernel * * *"
echo EK98937_POLICY_OK
