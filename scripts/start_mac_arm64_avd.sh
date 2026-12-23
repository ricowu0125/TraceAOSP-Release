#!/usr/bin/env bash
# Boot TraceAOSP ARM64 emulator on Apple Silicon Mac, wait for boot completion,
# forward on-device trace_mcpd (default :60149; auto-fallback to :60148 on v0.1.0 images)
# to localhost (default :60149 to avoid collision with TraceChrome on :60148), and verify MCP health.
#
# Usage: ./scripts/start_mac_arm64_avd.sh [avd_name] [local_mcp_port] [gpu_mode]
# Note: gpu_mode defaults to 'swiftshader_indirect' to avoid Apple Metal QEMU I/O thread
# deadlocks triggered by heavy video-decoding apps (e.g. Douyin) under '-gpu host'.
set -euo pipefail

AVD_NAME="${1:-TraceAOSP_ARM64}"
LOCAL_PORT="${2:-60149}"
GPU_MODE="${3:-swiftshader_indirect}"
SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Library/Android/sdk}}"
EMULATOR="$SDK_ROOT/emulator/emulator"
ADB="$SDK_ROOT/platform-tools/adb"
LOG_FILE="$HOME/.android/avd/${AVD_NAME}.avd/emulator.log"

if ! pgrep -f "qemu-system-aarch64.*${AVD_NAME}" >/dev/null 2>&1; then
  echo "Starting AVD '$AVD_NAME' (gpu: $GPU_MODE, log: $LOG_FILE)..."
  python3 - "$EMULATOR" "$AVD_NAME" "$LOG_FILE" "$GPU_MODE" <<'PY'
import subprocess, sys
emu, avd, log_file, gpu_mode = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
with open(log_file, "wb") as lf:
    subprocess.Popen(
        [emu, "-avd", avd, "-no-snapshot-load", "-gpu", gpu_mode],
        stdin=subprocess.DEVNULL,
        stdout=lf,
        stderr=lf,
        start_new_session=True,
    )
PY
else
  echo "AVD '$AVD_NAME' is already running."
fi

echo "Waiting for Android boot completion (sys.boot_completed=1)..."
"$ADB" wait-for-device
for _ in $(seq 1 90); do
  BOOT="$("$ADB" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r\n' || true)"
  if [[ "$BOOT" == "1" ]]; then
    break
  fi
  sleep 2
done

if [[ "${BOOT:-}" != "1" ]]; then
  echo "ERROR: Timed out waiting for sys.boot_completed=1. Check $LOG_FILE"
  exit 1
fi

sleep 1
DEVICE_PORT=60149
"$ADB" forward "tcp:${LOCAL_PORT}" "tcp:${DEVICE_PORT}" >/dev/null
HEALTH="$(curl --noproxy 127.0.0.1 -sS -m 3 "http://127.0.0.1:${LOCAL_PORT}/mcp" 2>/dev/null || true)"
if [[ -z "$HEALTH" ]]; then
  # Backward compatibility with v0.1.0 images where trace_mcpd listened on 60148
  DEVICE_PORT=60148
  "$ADB" forward "tcp:${LOCAL_PORT}" "tcp:${DEVICE_PORT}" >/dev/null
  HEALTH="$(curl --noproxy 127.0.0.1 -sS -m 5 "http://127.0.0.1:${LOCAL_PORT}/mcp")"
fi
echo "Forwarded localhost:${LOCAL_PORT} -> device:${DEVICE_PORT}"
echo "Health check:"
echo "$HEALTH"
