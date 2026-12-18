#!/system/bin/sh
# Dump the current device for offline kernel/module/profile work.
# - all .ko modules and module metadata
# - kernel config, kallsyms, BTF, cmdline, iomem, dmesg, version
# - SELinux policy, enforce state and related sysctls
# - perf/PMU event source, perf sysctls and cpuinfo
# - tracefs permissions/event ids, proc pressure, mount state
# - vendor mount components (framework jars, file manager APK, vold)
# - 98260 harness assets when present (kernelsu.ko, ko-syms, ksud, magicroot)
# - active-slot boot.img; init_boot/vendor_boot/dtbo only with DUMP_BOOT_EXTRA=1
# - build props and boot id
#
# Runs as root. It does not obtain root and does not assume any app is installed.
# Optional: DUMP_BOOT=0 skips boot images; DUMP_BOOT_EXTRA=1 adds
#           init_boot/vendor_boot/dtbo for the active slot;
#           KO_DIRS="..." overrides the module directory list.
# Output: /sdcard/device-dump.tar.gz (overwritten on each run)

set -u

if [ "$(id -u)" != "0" ]; then
    echo "FAIL=not_root uid=$(id -u)" >&2
    echo "run this script as root" >&2
    exit 1
fi

TS=$(date +%Y%m%d-%H%M%S)
NAME=device-dump-$TS
WORK=${WORK:-/data/local/tmp/$NAME}
OUT=${OUT:-/sdcard/device-dump.tar.gz}
KO_DIRS=${KO_DIRS:-"/vendor/lib/modules /vendor_dlkm/lib/modules /system_dlkm/lib/modules /system/lib/modules /product/lib/modules /odm/lib/modules /odm_dlkm/lib/modules /lib/modules"}
DUMP_BOOT=${DUMP_BOOT:-1}
TAR=/system/bin/tar
[ -x "$TAR" ] || TAR=tar

# Safety: never allow the work/archive paths to escape their intended areas.
case "$WORK" in
    /data/local/tmp/?*) ;;
    *) echo "FAIL=unsafe_work $WORK" >&2; exit 1 ;;
esac
case "$WORK" in
    *..*) echo "FAIL=unsafe_work_dotdot $WORK" >&2; exit 1 ;;
esac
case "$OUT" in
    /sdcard/?*.tar.gz) ;;
    *) echo "FAIL=unsafe_out $OUT" >&2; exit 1 ;;
esac
case "$OUT" in
    *..*) echo "FAIL=unsafe_out_dotdot $OUT" >&2; exit 1 ;;
esac
[ -L "$WORK" ] && { echo "FAIL=work_is_symlink $WORK" >&2; exit 1; }
[ -d "$OUT" ] && { echo "FAIL=out_is_directory $OUT" >&2; exit 1; }

KO=$WORK/ko
MOD=$WORK/modules
KERNEL=$WORK/kernel
CONFIG=$WORK/config
POLICY=$WORK/policy
BOOT=$WORK/boot
PERF=$WORK/perf
HARNESS=$WORK/harness
VENDOR=$WORK/vendor
TRACE=$WORK/tracefs
PROC=$WORK/proc
META=$WORK/meta
LOG=$WORK/dump.log
TARBALL=$WORK.tar.gz

mkdir "$WORK" 2>/dev/null || {
    echo "FAIL=work_exists_or_mkdir $WORK" >&2
    exit 1
}
mkdir -p "$KO" "$MOD" "$KERNEL" "$CONFIG" "$POLICY" "$BOOT" "$PERF" \
         "$HARNESS" "$VENDOR/framework" "$VENDOR/apks" "$VENDOR/bin" \
         "$TRACE" "$PROC" "$META" || {
    echo "FAIL=mkdir $WORK" >&2
    exit 1
}
: > "$LOG"

say() {
    echo "[dump] $*"
    echo "[dump] $*" >> "$LOG" 2>/dev/null
}

copy_file() {
    src=$1
    dst=$2
    if [ ! -r "$src" ]; then
        say "SKIP unreadable $src"
        return 0
    fi
    cp -f "$src" "$dst" 2>>"$LOG" || {
        say "FAIL copy $src"
        return 0
    }
    say "COPY $src"
}

say "start $TS"
say "uname: $(uname -a 2>/dev/null)"
say "enforce: $(getenforce 2>/dev/null)"

# --- modules ------------------------------------------------------------
n_ko=0
n_dup=0
for d in $KO_DIRS; do
    [ -d "$d" ] || continue
    say "scan $d"

    for f in "$d"/*.ko "$d"/*/*.ko; do
        [ -e "$f" ] || continue
        b=${f##*/}
        if [ -e "$KO/$b" ]; then
            n_dup=$((n_dup + 1))
            continue
        fi
        if cp -f "$f" "$KO/$b" 2>>"$LOG"; then
            n_ko=$((n_ko + 1))
        else
            say "FAIL ko $f"
        fi
    done

    for m in modules.dep modules.alias modules.softdep modules.order modules.builtin modules.builtin.modinfo; do
        [ -r "$d/$m" ] || continue
        if [ ! -e "$MOD/$m" ]; then
            cp -f "$d/$m" "$MOD/$m" 2>>"$LOG" && say "COPY $d/$m"
        fi
    done
done
say "ko: new=$n_ko duplicate=$n_dup"
if [ "$n_ko" -eq 0 ]; then
    say "WARN no .ko found"
fi

# --- kernel / BTF / symbols / logs -------------------------------------
copy_file /proc/config.gz                "$CONFIG/config.gz"
copy_file /proc/kallsyms                 "$KERNEL/kallsyms"
copy_file /proc/iomem                    "$KERNEL/iomem"
copy_file /proc/version                  "$KERNEL/version.txt"
copy_file /proc/cmdline                  "$KERNEL/cmdline.txt"
copy_file /proc/modules                  "$KERNEL/proc-modules.txt"
copy_file /proc/version_signature        "$KERNEL/version_signature.txt"
copy_file /sys/kernel/btf/vmlinux        "$KERNEL/btf-vmlinux"
copy_file /sys/kernel/notes              "$KERNEL/notes"

dmesg > "$KERNEL/dmesg.txt" 2>"$KERNEL/dmesg.err" || say "SKIP dmesg"
[ -s "$KERNEL/dmesg.txt" ] || rm -f "$KERNEL/dmesg.txt" "$KERNEL/dmesg.err"

# --- SELinux policy -----------------------------------------------------
copy_file /sys/fs/selinux/policy         "$POLICY/selinux-policy"
copy_file /sys/fs/selinux/policyvers     "$POLICY/policyvers.txt"
copy_file /sys/fs/selinux/enforce        "$POLICY/enforce.txt"
copy_file /sys/fs/selinux/checkreqprot   "$POLICY/checkreqprot.txt"
copy_file /sys/fs/selinux/deny_unknown   "$POLICY/deny_unknown.txt"

for f in /system/etc/selinux/precompiled_sepolicy \
         /vendor/etc/selinux/precompiled_sepolicy \
         /system_ext/etc/selinux/precompiled_sepolicy \
         /product/etc/selinux/precompiled_sepolicy \
         /odm/etc/selinux/precompiled_sepolicy; do
    [ -r "$f" ] || continue
    d=${f%/*}
    d=${d##*/}
    copy_file "$f" "$POLICY/${d}-$(basename "$f")"
done

# --- sysctl / config ----------------------------------------------------
{
    for f in /proc/sys/kernel/kptr_restrict \
             /proc/sys/kernel/dmesg_restrict \
             /proc/sys/kernel/perf_event_paranoid \
             /proc/sys/kernel/perf_event_mlock_kb \
             /proc/sys/kernel/perf_event_max_sample_rate \
             /proc/sys/kernel/perf_event_max_stack \
             /proc/sys/kernel/perf_event_max_contexts_per_stack \
             /proc/sys/kernel/panic_on_warn \
             /proc/sys/kernel/panic_on_oops \
             /proc/sys/kernel/panic_timeout \
             /proc/sys/kernel/unprivileged_bpf_disabled \
             /proc/sys/kernel/randomize_va_space \
             /proc/sys/vm/mmap_min_addr \
             /proc/sys/fs/pipe-user-pages-soft \
             /proc/sys/fs/pipe-user-pages-hard \
             /proc/sys/fs/pipe-max-size \
             /proc/sys/kernel/yama/ptrace_scope; do
        echo "== $f"
        cat "$f" 2>&1
    done
} > "$CONFIG/sysctl.txt" 2>&1

# --- perf / PMU ---------------------------------------------------------
copy_file /proc/cpuinfo                                   "$PERF/cpuinfo.txt"
copy_file /sys/devices/system/cpu/online                  "$PERF/cpu-online.txt"
for pmu in armv8_pmuv3 cpu; do
    d=/sys/bus/event_source/devices/$pmu
    [ -d "$d" ] || continue
    copy_file "$d/type" "$PERF/$pmu-type.txt"
    copy_file "$d/caps/pmu_name" "$PERF/$pmu-pmu_name.txt"
    copy_file "$d/events/cycles" "$PERF/$pmu-cycles.txt"
    copy_file "$d/events/instructions" "$PERF/$pmu-instructions.txt"
    for f in "$d/events/"*; do
        [ -f "$f" ] || continue
        copy_file "$f" "$PERF/$pmu-event-$(basename "$f").txt"
    done
    ls -l "$d" > "$PERF/$pmu-list.txt" 2>&1
done
ls -l /sys/bus/event_source/devices > "$PERF/event_sources.txt" 2>&1
{
    echo "perf=$(command -v perf 2>/dev/null || echo missing)"
    echo "perf_event_paranoid=$(cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null)"
    echo "selinux=$(getenforce 2>/dev/null)"
    echo "self_context=$(cat /proc/self/attr/current 2>/dev/null)"
} > "$PERF/status.txt" 2>&1

# --- proc pressure / mount state ---------------------------------------
for f in /proc/zoneinfo \
         /proc/buddyinfo \
         /proc/pagetypeinfo \
         /proc/vmstat \
         /proc/meminfo; do
    copy_file "$f" "$PROC/$(basename "$f").txt"
done
copy_file /proc/mounts "$META/mounts.txt"

# --- tracefs snapshot ---------------------------------------------------
copy_file /sys/kernel/tracing/available_tracers "$TRACE/available_tracers.txt"
copy_file /sys/kernel/tracing/current_tracer "$TRACE/current_tracer.txt"
copy_file /sys/kernel/tracing/tracing_on "$TRACE/tracing_on.txt"
copy_file /sys/kernel/tracing/buffer_size_kb "$TRACE/buffer_size_kb.txt"
copy_file /sys/kernel/tracing/events/kmem/rss_stat/trigger "$TRACE/rss_stat-trigger.txt"
copy_file /sys/kernel/tracing/events/kmem/rss_stat/enable "$TRACE/rss_stat-enable.txt"
for ev in kmem_cache_alloc mm_page_alloc mm_page_free rss_stat; do
    copy_file "/sys/kernel/tracing/events/kmem/$ev/id" "$TRACE/event-$ev-id.txt"
done
{
    ls -ld /sys/kernel/tracing /sys/kernel/tracing/events/kmem 2>&1
    ls -l /sys/kernel/tracing/tracing_on \
          /sys/kernel/tracing/buffer_size_kb \
          /sys/kernel/tracing/trace \
          /sys/kernel/tracing/per_cpu/cpu0/trace_pipe_raw \
          /sys/kernel/tracing/per_cpu/cpu4/trace \
          /sys/kernel/tracing/per_cpu/cpu4/trace_pipe_raw \
          /sys/kernel/tracing/events/kmem/rss_stat/trigger \
          /sys/kernel/tracing/events/kmem/rss_stat/enable \
          /sys/kernel/tracing/events/kmem/rss_stat/filter \
          /sys/kernel/tracing/events/kmem/enable \
          /sys/kernel/tracing/events/enable \
          /sys/kernel/tracing/tracing_cpumask \
          /sys/kernel/tracing/kprobe_events 2>&1
} > "$TRACE/permissions.txt" 2>&1

# --- harness assets (if present) ---------------------------------------
for f in kernelsu.ko ksu-patched.ko \
         ko-syms-6.12.38.txt ko-syms-6.12.58.txt ko-syms.txt \
         ksud magicroot libmagicroot.so; do
    [ -r "/data/local/tmp/cveapp/$f" ] || continue
    copy_file "/data/local/tmp/cveapp/$f" "$HARNESS/$f"
done
[ -r /data/adb/ksud ] && copy_file /data/adb/ksud "$HARNESS/ksud-data-adb"

# --- vendor mount components -------------------------------------------
for j in /system/framework/framework.jar /system/framework/services.jar; do
    copy_file "$j" "$VENDOR/framework/$(basename "$j")"
done
for j in /system/framework/*.jar; do
    [ -e "$j" ] || continue
    b=${j##*/}
    case "$b" in
        framework.jar|services.jar) continue ;;
        *honor*|*Honor*|*HONOR*|*hw*|*Hw*|*HW*|*hn*|*Hn*|*HN*)
            copy_file "$j" "$VENDOR/framework/$b" ;;
    esac
done
ls -l /system/framework/*.jar > "$VENDOR/framework-jars.txt" 2>&1

if command -v pm >/dev/null 2>&1; then
    pm list packages -f > "$META/packages.txt" 2>&1
    for pkg in com.hihonor.filemanager; do
        pm path "$pkg" 2>/dev/null | while IFS= read -r p; do
            p=${p#package:}
            [ -n "$p" ] || continue
            [ -r "$p" ] || continue
            cp -f "$p" "$VENDOR/apks/$(basename "$p")" 2>>"$LOG" && \
                say "COPY $p"
        done
        dumpsys package "$pkg" > "$VENDOR/apks/$pkg.dumpsys.txt" 2>&1 || true
    done
fi

for f in /system/bin/vold /system/bin/vold_prepare_subdirs; do
    copy_file "$f" "$VENDOR/bin/$(basename "$f")"
done

# --- boot images (read-only) -------------------------------------------
# For 6.12.58 profile work only the active slot's boot image matters.
# init_boot/vendor_boot/dtbo are optional extras.
n_boot=0
BOOT_SLOT=$(getprop ro.boot.slot_suffix 2>/dev/null)
case "$BOOT_SLOT" in
    _a|_b) ;;
    *)
        BOOT_SLOT=$(getprop ro.boot.slot 2>/dev/null)
        case "$BOOT_SLOT" in
            a|b) BOOT_SLOT="_$BOOT_SLOT" ;;
            *) BOOT_SLOT="" ;;
        esac
        ;;
esac

BOOT_DEVS=""
if [ "$DUMP_BOOT" = "1" ]; then
    if [ -n "$BOOT_SLOT" ]; then
        [ -r "/dev/block/by-name/boot$BOOT_SLOT" ] && \
            BOOT_DEVS="/dev/block/by-name/boot$BOOT_SLOT"
    fi
    [ -n "$BOOT_DEVS" ] || {
        [ -r /dev/block/by-name/boot ] && BOOT_DEVS=/dev/block/by-name/boot
    }
    if [ "${DUMP_BOOT_EXTRA:-0}" = "1" ]; then
        for name in init_boot$BOOT_SLOT vendor_boot$BOOT_SLOT dtbo$BOOT_SLOT; do
            [ -r "/dev/block/by-name/$name" ] && \
                BOOT_DEVS="$BOOT_DEVS /dev/block/by-name/$name"
        done
    fi
    say "active slot=${BOOT_SLOT:-none} boot images: ${BOOT_DEVS:-none}"
    for dev in $BOOT_DEVS; do
        [ -r "$dev" ] || continue
        b=${dev##*/}
        dst="$BOOT/$b.img"
        say "read-only dd $dev -> $b.img"
        # Read-only source; bounded to 512 MiB in case a by-name entry is wrong.
        dd if="$dev" of="$dst" bs=1048576 count=512 2>>"$LOG" || {
            say "FAIL dd $dev"
            rm -f "$dst"
            continue
        }
        if [ -s "$dst" ]; then
            say "boot $b.img $(wc -c < "$dst" | tr -d ' ') bytes"
            n_boot=$((n_boot + 1))
        else
            rm -f "$dst"
        fi
    done
else
    say "DUMP_BOOT=0, skip boot partitions"
fi
say "boot images: $n_boot"
[ "$n_boot" -gt 0 ] || say "WARN no readable boot images"

# --- metadata -----------------------------------------------------------
{
    date
    id
    uname -a
    getenforce 2>/dev/null
    cat /proc/version 2>/dev/null
    cat /proc/cmdline 2>/dev/null
    cat /proc/sys/kernel/random/boot_id 2>/dev/null
} > "$META/device.txt" 2>&1

for p in ro.build.fingerprint \
         ro.build.id \
         ro.build.version.release \
         ro.build.version.sdk \
         ro.product.device \
         ro.product.model \
         ro.boot.verifiedbootstate \
         ro.boot.flash.locked \
         ro.build.type \
         ro.build.tags \
         ro.vendor.build.fingerprint; do
    printf '%s=' "$p"
    getprop "$p" 2>/dev/null
done > "$META/props.txt" 2>&1

if command -v lsmod >/dev/null 2>&1; then
    lsmod > "$META/lsmod.txt" 2>&1
fi
if command -v service >/dev/null 2>&1; then
    service list > "$META/services.txt" 2>&1
fi
if command -v dumpsys >/dev/null 2>&1; then
    dumpsys package com.android.shell > "$META/shell-package.txt" 2>&1
fi
if command -v modinfo >/dev/null 2>&1; then
    : > "$META/modinfo-all.txt"
    for f in "$KO"/*.ko; do
        [ -e "$f" ] || continue
        printf '\n===== %s =====\n' "${f##*/}" >> "$META/modinfo-all.txt"
        modinfo "$f" >> "$META/modinfo-all.txt" 2>&1
    done
fi

# --- package ------------------------------------------------------------
say "tar -> $OUT"
[ -d "$TARBALL" ] && { echo "FAIL=tar_path_is_directory $TARBALL" >&2; exit 1; }
rm -f "$TARBALL"
if ! "$TAR" -czf "$TARBALL" -C "$WORK" . 2>>"$LOG"; then
    echo "FAIL=tar $TARBALL" >&2
    exit 1
fi
if ! "$TAR" -tzf "$TARBALL" >/dev/null 2>&1; then
    echo "FAIL=tar_verify $TARBALL" >&2
    exit 1
fi

rm -f "$OUT"
if ! cp -f "$TARBALL" "$OUT" 2>>"$LOG"; then
    echo "FAIL=copy_sdcard $OUT" >&2
    exit 1
fi
chmod 0644 "$OUT" 2>/dev/null || true
sync 2>/dev/null || true

ENTRIES=$("$TAR" -tzf "$OUT" 2>/dev/null | wc -l | tr -d ' ')
SIZE=$(wc -c < "$OUT" | tr -d ' ')
if command -v sha256sum >/dev/null 2>&1; then
    SHA=$(sha256sum "$OUT" 2>/dev/null)
    SHA=${SHA%% *}
    [ -n "$SHA" ] || SHA=unavailable
else
    SHA=unavailable
fi

say "done"
echo "TARBALL=$OUT"
echo "SHA256=$SHA"
echo "SIZE=$SIZE"
echo "ENTRIES=$ENTRIES"
echo "KO=$n_ko"
echo "NOTE=the tarball is on /sdcard; pull it with root or adb exec-out"

if [ -L "$WORK" ]; then
    rm -f "$WORK"
else
    rm -rf "$WORK"
fi
rm -f "$TARBALL"
exit 0
