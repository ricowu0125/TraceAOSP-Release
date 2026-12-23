# TraceAOSP Release (`trace_android` MCP + Prebuilt Android 11 System Images)

Public binary distribution & AI Agent MCP toolkit for **TraceAOSP** — a custom-compiled Android 11 (`android-11.0.0_r25`) system with built-in zero-Frida/zero-root/zero-`ptrace` (`TracerPid: 0`) dynamic tracing, packet capture, zero-conflict Accessibility inspection, and ARM64/ARM32 instruction-level assembly tracing.

> **This repository distributes prebuilt system images (GitHub Releases) and the zero-dependency `trace_android` MCP Server + Agent Skill.**

---

## 🤖 For AI Agents: One-Command Auto-Install

If a user gives you this repository URL and asks to install `trace_android` MCP and the Android system image, execute the following steps:

### 1. Prerequisites Check (macOS Apple Silicon / Linux)
- `python3` (standard library only — **zero `pip install`** needed)
- Android SDK `platform-tools` (`adb`, `fastboot`), `emulator`, and `cmdline-tools` (for running the Mac ARM64 emulator; physical Pixel 2 only needs `platform-tools`).
  - macOS typical path: `~/Library/Android/sdk`

### 2. Clone & Install MCP + Skill + Latest Prebuilt Image
```bash
git clone https://github.com/ricowu0125/TraceAOSP-Release.git ~/TraceAOSP-Release
cd ~/TraceAOSP-Release

# Register `trace_android` Auto-Wake Stdio MCP Bridge + `trace-android` SKILL.md
# across Antigravity (agy), Claude Code, Codex CLI, and Cursor, AND download/install
# the latest prebuilt Apple Silicon ARM64 Android 11 AVD image automatically:
./scripts/setup_agent.sh --install-avd
```

- **Skip emulator image download** (e.g., if you only use a physical Pixel 2, or want the Agent to download later via `emulator_install_release()`):
  ```bash
  ./scripts/setup_agent.sh
  ```
- Start a new Agent session so the `trace_android` MCP server (58 tools) loads. Even when the emulator is powered off, the Agent sees all 58 tools and can boot `TraceAOSP_ARM64` automatically via `emulator_start()`.
- **Lifecycle rule**: Always call `emulator_stop()` when finished using the emulator so it is not left running in the background.

---

## 📱 Option A: Apple Silicon Mac Emulator (`TraceAOSP_ARM64`)

Prebuilt release asset: **`traceaosp-android11-arm64-mac.tar.gz`** (on [GitHub Releases](https://github.com/ricowu0125/TraceAOSP-Release/releases/latest)).

- **Automatic via Agent**: Call `emulator_install_release()` then `emulator_start()`.
- **Manual CLI**:
  ```bash
  curl -fL https://github.com/ricowu0125/TraceAOSP-Release/releases/latest/download/traceaosp-android11-arm64-mac.tar.gz \
    -o ~/Downloads/traceaosp-android11-arm64-mac.tar.gz
  ./scripts/install_mac_arm64_avd.sh ~/Downloads/traceaosp-android11-arm64-mac.tar.gz TraceAOSP_ARM64
  ./scripts/start_mac_arm64_avd.sh TraceAOSP_ARM64 60149
  ```
  *(Re-running `install_mac_arm64_avd.sh` for future upgrades preserves your installed apps unless `--wipe` is passed.)*

---

## 📲 Option B: Physical Google Pixel 2 (`walleye`, Full 64-bit + 32-bit Hardware)

Prebuilt release asset: **`traceaosp-android11-pixel2-walleye.tar.gz`** (full `fastboot flashall` bundle with `boot.img`, `dtbo.img`, `system.img`, `system_other.img`, `vendor.img`, `vbmeta.img`, `userdata.img`, `android-info.txt`, and internal `SHA256SUMS.images.txt`).

> **Prerequisites**: Unlocked Bootloader (Developer Options → **OEM unlocking** → `fastboot flashing unlock`; note Verizon carrier units lock OEM unlocking) and Android 11 final factory bootloader/radio (`RP1A.201005.004.A1`).

```bash
curl -fL https://github.com/ricowu0125/TraceAOSP-Release/releases/latest/download/traceaosp-android11-pixel2-walleye.tar.gz \
  -o ~/Downloads/traceaosp-android11-pixel2-walleye.tar.gz

# First-time flash (wipes userdata; verifies per-image SHA-256 & device board before flashing):
./scripts/flash_pixel2.sh ~/Downloads/traceaosp-android11-pixel2-walleye.tar.gz --wipe

# Incremental upgrades (keeps installed apps & data):
./scripts/flash_pixel2.sh ~/Downloads/traceaosp-android11-pixel2-walleye.tar.gz
```

Once booted, enable **USB debugging** and connect over USB — `trace_android_bridge.py` automatically detects and prefers your plugged-in Pixel 2, forwards port `60149`, and never attempts to launch or stop the emulator.

---

## 🛠️ Included MCP Tools (`trace_android` — 58 Tools)

| Category | Count | Highlights |
|---|---:|---|
| **Host Lifecycle & Static Analysis** | 10 | `emulator_status`, `emulator_start`, `emulator_stop`, `emulator_devices`, `emulator_install_apk`, `emulator_install_release`, `emulator_pull_artifacts`, `static_dex_search`, `static_dex_decompile` (JADX CLI), `static_so_inspect` (ELF64/32 + objdump) |
| **Discovery & Process** | 10 | `device_info`, `list_packages`, `list_processes`, `list_modules`, `list_jni_natives`, `app_launch`, `app_stop`, `wait_for`, `read_memory` (`disasm=true`), `dump_so` |
| **Phone Control, Vision & Zero-Conflict A11y** | 11 | `device_interactive_elements` (zero-conflict `UiAutomation` with `FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES`, ~6–17 ms, multi-window, live video safe, `selector_hint` + `foreground.activity`), `device_interact` (native `AccessibilityNodeInfo.performAction`), `device_screenshot`, `device_ui_tree`, `device_tap`, `device_swipe`, `device_input_text`, `device_keyevent`, `device_screen_state`, `device_open_url`, `device_set_proxy` |
| **Live Java & Native Multi-SO Hooks** | 9 | `trace_set_config`, `trace_set_gate`, `trace_add_java_hook` (up to 256, return override), `trace_add_hook` (up to 512 across multiple `.so`s, ARM64 4-byte atomic `B` + ARM32/Thumb-2, `call` / `entry_only` / `asm_trace`), `get_java_trace`, ... |
| **Packet Capture, TLS & Stealth System CA** | 11 | `net_pcap_start/stop/status`, `net_set_quic_block`, `net_diagnose_capture`, `net_get_packets`, `net_get_http_flows` (HTTP/1.x + HTTP/2 HPACK/Huffman), `get_tls_flows`, `net_add_ca_cert` (zero-root stealth CA), ... |
| **Unified Forensics & Assembly Trace** | 7 | `get_summary`, `get_records`, `search_all`, `get_call_tree`, `slice_algo_trace`, `get_asm_trace` (zero-`ptrace` ARM64 & ARM32/Thumb-2 per-instruction trace with reg diffs), `list_dumps` |

---

## 📦 Repository Contents

```text
TraceAOSP-Release/
├── README.md                          # Agent-first quickstart & flashing guide
├── mcp/
│   ├── trace_android_bridge.py        # Always-online Auto-Wake Stdio MCP Bridge (pure Python stdlib)
│   ├── static_tools.py                # Host DEX search/decompile & ELF64/32 inspector
│   └── device_tools_schema.json       # Offline schema snapshot of all 48 on-device MCP tools
├── plugins/trace-android/
│   ├── plugin.json                    # Plugin metadata
│   └── skills/trace-android/SKILL.md  # Autonomous Agent runbook & mandatory teardown rule
└── scripts/
    ├── setup_agent.sh                 # One-command setup for Antigravity / Claude Code / Codex / Cursor
    ├── install_mac_arm64_avd.sh       # Install & tune Apple Silicon ARM64 AVD
    ├── start_mac_arm64_avd.sh         # Boot AVD + forward port 60149
    └── flash_pixel2.sh                # Safe fastboot flasher for Google Pixel 2 (walleye / taimen)
```
