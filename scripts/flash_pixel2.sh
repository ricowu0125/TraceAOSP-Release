#!/usr/bin/env bash
# Safely flash a TraceAOSP Pixel 2 (walleye) or Pixel 2 XL (taimen) bundle onto a physical phone.
# Works on macOS (Apple Silicon / Intel) and Linux.
#
# Safety guards built in:
#   1. Verifies internal per-image SHA-256 checksums before touching the phone.
#   2. Verifies connected device's `fastboot getvar product` matches the bundle (walleye vs taimen).
#   3. Verifies Bootloader is unlocked (`unlocked: yes`) before flashing.
#   4. Displays current bootloader & radio versions vs android-info.txt requirements.
#   5. Flashes with `ANDROID_PRODUCT_OUT=... fastboot flashall` (--wipe only when explicitly passed).
#
# Usage:
#   ./scripts/flash_pixel2.sh <archive.tar.gz | extracted_dir> [--wipe] [--skip-confirm] [--port 60149]
set -euo pipefail

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  echo "Usage: $0 <traceaosp-android11-pixel2-walleye.tar.gz | product_out_dir> [--wipe] [--skip-confirm] [--port 60149]"
  exit 0
fi
if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <traceaosp-android11-pixel2-walleye.tar.gz | product_out_dir> [--wipe] [--skip-confirm] [--port 60149]"
  exit 1
fi

SRC_INPUT="$1"
shift
DO_WIPE=0
SKIP_CONFIRM=0
LOCAL_PORT=60149

while [[ $# -gt 0 ]]; do
  case "$1" in
    --wipe|-w) DO_WIPE=1; shift ;;
    --skip-confirm|-y) SKIP_CONFIRM=1; shift ;;
    --port) LOCAL_PORT="$2"; shift 2 ;;
    *) echo "ERROR: Unknown argument '$1'"; exit 1 ;;
  esac
done

# Auto-locate Android SDK platform-tools (adb & fastboot) on macOS / Linux.
for candidate in \
  "${ANDROID_SDK_ROOT:-}/platform-tools" \
  "${ANDROID_HOME:-}/platform-tools" \
  "$HOME/Library/Android/sdk/platform-tools" \
  "$HOME/Android/Sdk/platform-tools"; do
  if [[ -d "$candidate" && -x "$candidate/fastboot" ]]; then
    export PATH="$candidate:$PATH"
    break
  fi
done

for tool in adb fastboot; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: '$tool' not found in PATH or Android SDK platform-tools."
    exit 1
  fi
done

STAGE=""
cleanup() {
  [[ -n "$STAGE" && -d "$STAGE" ]] && rm -rf "$STAGE"
}
trap cleanup EXIT

if [[ -f "$SRC_INPUT" ]]; then
  STAGE="$(mktemp -d)"
  echo "[1/5] Extracting $SRC_INPUT ..."
  tar -xzf "$SRC_INPUT" -C "$STAGE"
  if [[ -d "$STAGE/pixel2-walleye" ]]; then
    IMG_DIR="$STAGE/pixel2-walleye"
  elif [[ -d "$STAGE/pixel2-taimen" ]]; then
    IMG_DIR="$STAGE/pixel2-taimen"
  else
    IMG_DIR="$(find "$STAGE" -maxdepth 2 -name android-info.txt -exec dirname {} \; | head -n 1)"
  fi
elif [[ -d "$SRC_INPUT" ]]; then
  IMG_DIR="$(cd "$SRC_INPUT" && pwd)"
else
  echo "ERROR: Input path not found: $SRC_INPUT"
  exit 1
fi

if [[ -z "${IMG_DIR:-}" || ! -f "$IMG_DIR/android-info.txt" || ! -f "$IMG_DIR/system.img" ]]; then
  echo "ERROR: Invalid Pixel 2 bundle directory (missing android-info.txt or system.img): ${IMG_DIR:-<none>}"
  exit 1
fi

if [[ -f "$IMG_DIR/SHA256SUMS.images.txt" ]]; then
  echo "[2/5] Verifying per-image SHA-256 checksums ..."
  (
    cd "$IMG_DIR"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum -c SHA256SUMS.images.txt
    else
      shasum -a 256 -c SHA256SUMS.images.txt
    fi
  )
else
  echo "[2/5] Skipping per-image SHA-256 (SHA256SUMS.images.txt not present in raw out dir)."
fi

EXPECTED_BOARD="$(grep -E '^require board=' "$IMG_DIR/android-info.txt" | head -n 1 | cut -d= -f2 | tr -d '\r\n')"
echo "  Bundle target board: ${EXPECTED_BOARD:-unknown}"
echo "  android-info.txt requirements:"
sed 's/^/    /' "$IMG_DIR/android-info.txt"

echo "[3/5] Detecting Pixel 2 over USB (adb / fastboot) ..."
FB_COUNT="$(fastboot devices | awk 'NF >= 2 {c++} END {print c+0}')"
if [[ "$FB_COUNT" -eq 0 ]]; then
  ADB_SER="$(adb devices | awk 'NR>1 && $2=="device" && $1 !~ /^emulator-/ {print $1; exit}')"
  if [[ -z "$ADB_SER" ]]; then
    echo "ERROR: No physical device found in fastboot or adb."
    echo "  - Either enable USB debugging and connect Pixel 2, OR"
    echo "  - Hold Power + Volume Down to enter Bootloader (Fastboot Mode) and re-run."
    exit 1
  fi
  ADB_DEV="$(adb -s "$ADB_SER" shell getprop ro.product.device | tr -d '\r\n')"
  echo "  Found online USB device '$ADB_SER' (ro.product.device=$ADB_DEV). Rebooting into bootloader ..."
  if [[ -n "$EXPECTED_BOARD" && "$ADB_DEV" != "$EXPECTED_BOARD" ]]; then
    echo "ERROR: Refusing to flash! Connected phone is '$ADB_DEV', but bundle is for '$EXPECTED_BOARD'."
    exit 1
  fi
  adb -s "$ADB_SER" reboot bootloader
  for _ in $(seq 1 20); do
    sleep 1
    FB_COUNT="$(fastboot devices | awk 'NF >= 2 {c++} END {print c+0}')"
    [[ "$FB_COUNT" -ge 1 ]] && break
  done
fi

if [[ "$FB_COUNT" -eq 0 ]]; then
  echo "ERROR: Device did not appear in fastboot mode."
  exit 1
fi
if [[ "$FB_COUNT" -gt 1 ]]; then
  echo "ERROR: Multiple fastboot devices detected; disconnect other devices first."
  fastboot devices
  exit 1
fi

get_fb_var() {
  fastboot getvar "$1" 2>&1 | awk -F': ' -v k="$1" '$1 == k {print $2; exit}' | tr -d '\r\n'
}

PRODUCT="$(get_fb_var product)"
UNLOCKED="$(get_fb_var unlocked)"
BL_VER="$(get_fb_var version-bootloader)"
RADIO_VER="$(get_fb_var version-baseband)"
CUR_SLOT="$(get_fb_var current-slot)"

echo "  Fastboot device info:"
echo "    product:            $PRODUCT"
echo "    unlocked:           $UNLOCKED"
echo "    current-slot:       $CUR_SLOT"
echo "    version-bootloader: $BL_VER"
echo "    version-baseband:   $RADIO_VER"

if [[ -n "$EXPECTED_BOARD" && "$PRODUCT" != "$EXPECTED_BOARD" ]]; then
  echo "ERROR: Board mismatch! Connected fastboot product is '$PRODUCT', bundle expects '$EXPECTED_BOARD'."
  exit 1
fi

if [[ "$UNLOCKED" != "yes" ]]; then
  echo ""
  echo "ERROR: Bootloader is LOCKED (unlocked=$UNLOCKED)."
  echo "  1. Boot into Android -> Settings -> System -> Developer options -> Enable 'OEM unlocking'."
  echo "     (Note: Verizon carrier Pixel 2 models permanently gray out OEM unlocking and cannot be unlocked.)"
  echo "  2. Reboot to bootloader and run: fastboot flashing unlock  (WARNING: wipes all phone data!)"
  echo "  3. Confirm unlock on the phone screen with Volume + Power, then re-run this script."
  exit 1
fi

REQ_BL="$(grep -E '^require version-bootloader=' "$IMG_DIR/android-info.txt" | head -n 1 | cut -d= -f2 | tr -d '\r\n' || true)"
REQ_RADIO="$(grep -E '^require version-baseband=' "$IMG_DIR/android-info.txt" | head -n 1 | cut -d= -f2 | tr -d '\r\n' || true)"
if [[ -n "$REQ_BL" && "$REQ_BL" != *"$BL_VER"* ]] || [[ -n "$REQ_RADIO" && "$REQ_RADIO" != *"$RADIO_VER"* ]]; then
  echo ""
  echo "WARNING: Your phone's bootloader ($BL_VER) or radio ($RADIO_VER) may not match android-info.txt:"
  echo "  Required bootloader: $REQ_BL"
  echo "  Required baseband:   $REQ_RADIO"
  echo "  If fastboot flashall refuses to proceed, first flash Google's official RP1A.201005.004.A1"
  echo "  factory image bootloader & radio from: https://developers.google.com/android/images"
fi

echo ""
echo "[4/5] Ready to flash TraceAOSP onto Pixel 2 ($PRODUCT):"
echo "  Source: $IMG_DIR"
if [[ "$DO_WIPE" == "1" ]]; then
  echo "  Mode:   CLEAN FLASH (--wipe: WIPES userdata & installed apps!)"
else
  echo "  Mode:   IN-PLACE UPGRADE (preserves userdata; pass --wipe if coming from stock/different ROM)"
fi

if [[ "$SKIP_CONFIRM" != "1" ]]; then
  printf "Type 'FLASH' to continue: "
  read -r answer
  if [[ "$answer" != "FLASH" ]]; then
    echo "Aborted."
    exit 1
  fi
fi

FLASH_ARGS=(flashall)
[[ "$DO_WIPE" == "1" ]] && FLASH_ARGS+=(-w)

echo "Running: ANDROID_PRODUCT_OUT=$IMG_DIR fastboot ${FLASH_ARGS[*]} ..."
ANDROID_PRODUCT_OUT="$IMG_DIR" fastboot "${FLASH_ARGS[@]}"

echo ""
echo "[5/5] Flash completed! Phone is rebooting into TraceAOSP."
echo "Once booted:"
echo "  1. Enable Developer Options -> USB Debugging on your Pixel 2 and authorize this Mac."
echo "  2. Forward MCP port (or just call emulator_devices() from your AI Agent):"
echo "       adb forward tcp:${LOCAL_PORT} tcp:60149"
echo "       curl http://127.0.0.1:${LOCAL_PORT}/mcp"
