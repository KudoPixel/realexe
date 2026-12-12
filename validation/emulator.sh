#!/usr/bin/env bash
set -euo pipefail

case "${1:-validate}" in
  snapshot|validate) ;;
  *) exit 2 ;;
esac

adb start-server

start_emulator() {
  emulator -avd realexe-validation -port 5554 -no-window -no-audio -no-boot-anim \
    -no-snapshot-save -gpu swiftshader_indirect "$@" \
    > "$RUNNER_TEMP/emulator.log" 2>&1 &
  pid=$!
}

stop_emulator() {
  if kill -0 "$pid" 2>/dev/null; then
    timeout 15 adb emu kill >/dev/null 2>&1 || kill "$pid" 2>/dev/null || true
    local deadline=$((SECONDS + 90))
    while kill -0 "$pid" 2>/dev/null; do
      if (( SECONDS >= deadline )); then
        kill "$pid" 2>/dev/null || true
        break
      fi
      sleep 1
    done
  fi
  wait "$pid" 2>/dev/null || true
}

wait_for_boot() {
  local deadline=$((SECONDS + 300))
  while :; do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "Android Emulator exited before boot completed" >&2
      return 1
    fi
    if [[ "$(timeout 5 adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == 1 ]]; then
      return 0
    fi
    if (( SECONDS >= deadline )); then
      echo "Android boot timed out" >&2
      return 124
    fi
    sleep 2
  done
}

start_emulator
trap 'rc=$?; if [ "$rc" -ne 0 ]; then cat "$RUNNER_TEMP/emulator.log" || true; fi; stop_emulator; exit "$rc"' EXIT

if ! wait_for_boot; then
  if [[ "${1:-validate}" == snapshot ]]; then
    echo "ready=false" >> "$GITHUB_OUTPUT"
    exit 0
  fi
  cat "$RUNNER_TEMP/emulator.log"
  stop_emulator
  echo "Retrying with a cold boot"
  start_emulator -no-snapshot-load
  wait_for_boot
fi

# Boot completion does not guarantee guest networking is ready.
wait_for_network() {
  local deadline=$((SECONDS + 45))
  while (( SECONDS < deadline )); do
    if timeout 5 adb shell 'ping -c 1 -W 1 github.com' 2>&1 | grep -q '^PING github.com'; then
      return 0
    fi
    sleep 2
  done
  echo "Guest DNS not ready; application download retries remain enabled" >&2
}

if [[ "${1:-validate}" == snapshot ]]; then
  adb shell sync
  result=$(timeout 120 adb emu avd snapshot save default_boot) || result=""
  printf '%s\n' "$result"
  stop_emulator
  if [[ "$result" != *KO* && "$result" == *OK* &&
        -s "$ANDROID_AVD_HOME/realexe-validation.avd/snapshots/default_boot/snapshot.pb" ]]; then
    echo "ready=true" >> "$GITHUB_OUTPUT"
  else
    echo "ready=false" >> "$GITHUB_OUTPUT"
  fi
else
  wait_for_network
  python3 validation/validate.py run
fi
