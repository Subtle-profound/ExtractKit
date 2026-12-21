#!/system/bin/sh
# 统一收尾：载荷只负责提权到 uid 0 + permissive；装载器、管理器注册与 enforce 恢复都在这里。
# env: EXTRACTKIT_LOADER=kopatch|lateload  EXTRACTKIT_FIN_DIR  EXTRACTKIT_STAGE  EXTRACTKIT_KSUD_PATH  EXTRACTKIT_MGR_UID
D=${EXTRACTKIT_FIN_DIR:-/data/local/tmp/ekfin}
STAGE=${EXTRACTKIT_STAGE:-/data/local/tmp/extract-kit/ksu_stage.sh}
MGR=${EXTRACTKIT_MGR:-com.sukisu.ultra}
KON=${EXTRACTKIT_KO_NAME:-kernelsu}; KON=${KON%.ko}
MODE=${EXTRACTKIT_LOADER:-lateload}
case "$MODE" in kopatch|lateload) ;; *) MODE=lateload ;; esac
say() { echo "[ek-fin] $*"; }
fail() { say "mode=$MODE fail=$1"; echo "EK_FINALIZE=FAIL mode=$MODE why=$1"; exit "${2:-1}"; }
[ -f "$STAGE" ] || fail stage_missing 2
[ "$(id -u 2>/dev/null)" = 0 ] || fail not_root 3
BEST=${EXTRACTKIT_KSUD_PATH:-}
MUID=${EXTRACTKIT_MGR_UID:-}
if [ -z "$BEST" ] || [ ! -f "$BEST" ]; then
  BEST=
  LIBD=$(dirname "$(pm path "$MGR" 2>/dev/null | head -n 1 | sed "s/^package://")")/lib/arm64
  BS=0
  if [ -d "$LIBD" ]; then
    for f in "$LIBD"/*.so; do
      [ -f "$f" ] || continue
      [ "$(head -c 4 "$f" 2>/dev/null | od -An -tx1 | tr -d " \n")" = 7f454c46 ] || continue
      s=0
      grep -qa "kernelsu\.ko" "$f" 2>/dev/null && s=$((s + 6))
      grep -qa "late-load" "$f" 2>/dev/null && s=$((s + 5))
      case "${f##*/}" in *ksud*) s=$((s + 4)) ;; *kernelsu*) s=$((s + 3)) ;; *ksu*) s=$((s + 1)) ;; esac
      if [ "$s" -gt "$BS" ]; then BS=$s; BEST=$f; fi
    done
  fi
  [ "$BS" -ge 8 ] || BEST=
fi
[ -n "$MUID" ] || MUID=$(dumpsys package "$MGR" 2>/dev/null | sed -n "s/.*userId=\([0-9][0-9]*\).*/\1/p" | head -n 1)
say "mode=$MODE mgr=$MGR ksud=${BEST:-none} uid=${MUID:-?} enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null)"
if [ "$MODE" = "kopatch" ]; then
  ENGINE=$D/EK-53361
  ELOAD=$D/ek-loader
  [ -x "$ENGINE" ] || fail no_engine 4
  [ -x "$ELOAD" ] || fail no_loader 5
  [ -n "$BEST" ] || fail no_ksud 6
  REL=$(uname -r 2>/dev/null)
  [ -n "$REL" ] || fail no_release 7
  rm -f "$D/mgr.ko" "$D/mgr.patched.ko"
  "$ENGINE" extractko "$BEST" "$D" "$REL" > "$D/extractko.log" 2>&1 &
  EPID=$!
  n=0
  while [ "$n" -lt 120 ]; do
    [ -s "$D/mgr.ko" ] && break
    kill -0 "$EPID" 2>/dev/null || break
    sleep 1; n=$((n + 1))
  done
  wait "$EPID"; EXRC=$?
  if [ ! -s "$D/mgr.ko" ]; then tail -n 10 "$D/extractko.log"; fail "extractko_failed_rc_$EXRC" 8; fi
  say "extractko ok rc=$EXRC ko=$(wc -c < "$D/mgr.ko")"
  if [ -n "${EXTRACTKIT_SYMS:-}" ] && [ -s "${EXTRACTKIT_SYMS:-}" ] && [ -n "${EXTRACTKIT_SLIDE:-}" ]; then
    POUT=$("$ELOAD" patch "$D/mgr.ko" "$D/mgr.patched.ko" --syms "$EXTRACTKIT_SYMS" --slide "$EXTRACTKIT_SLIDE" --release "$REL" --no-enforce 2>&1)
  else
    POUT=$("$ELOAD" patch "$D/mgr.ko" "$D/mgr.patched.ko" --release "$REL" --no-enforce 2>&1)
  fi
  printf "%s\n" "$POUT" | sed "s/^/[kpatch] /"
  case "$POUT" in *PATCH_RC=0*) ;; *) fail kpatch_failed 9 ;; esac
  LOUT=$("$ELOAD" load "$D/mgr.patched.ko" "allow_shell=1" 2>&1)
  printf "%s\n" "$LOUT" | sed "s/^/[kload] /"
  case "$LOUT" in *LOAD_RC=0*) ;; *) fail kload_failed 10 ;; esac
  REG_ONLY=1
else
  REG_ONLY=0
fi
SOUT=$(EXTRACTKIT_MGR="$MGR" EXTRACTKIT_KO_NAME="$KON" EXTRACTKIT_KSUD_PATH="${BEST:-}" EXTRACTKIT_MGR_UID="${MUID:-}" \
  EXTRACTKIT_REGISTER_ONLY="$REG_ONLY" EXTRACTKIT_APP_ROOT="${EXTRACTKIT_APP_ROOT:-/data/app}" \
  EXTRACTKIT_STAGE="$STAGE" sh "$STAGE" 2>&1)
RC=$?
printf "%s\n" "$SOUT"
E=$(cat /sys/fs/selinux/enforce 2>/dev/null)
if [ "$E" = 0 ]; then
  echo 1 > /sys/fs/selinux/enforce 2>/dev/null
  say "enforce restored 0 -> $(cat /sys/fs/selinux/enforce 2>/dev/null)"
else
  say "enforce=$E stage_rc=$RC"
fi
if ! grep -Eq "^(kernelsu|ksu|ksud|kernelsu_lkm|kernelsu_[^ ]+|ksu_[^ ]+) " /proc/modules 2>/dev/null; then
  echo "EK_FINALIZE=FAIL mode=$MODE why=module_absent stage_rc=$RC"
  exit "${RC:-1}"
fi
if [ "$RC" != 0 ]; then echo "EK_FINALIZE=FAIL mode=$MODE why=stage_rc_$RC"; exit "$RC"; fi
if printf "%s\n" "$SOUT" | grep -qE "\[ksu\] manager registered(:| by re-load:)|\[ksu\] late-load ladder ok=1 winner=\[[^]]*--package-name"; then
  say "OK mode=$MODE mgr=$MGR"
  echo "EK_FINALIZE=OK mode=$MODE mgr=registered"
  exit 0
fi
echo "EK_FINALIZE=FAIL mode=$MODE why=mgr_unverified"
exit 11
