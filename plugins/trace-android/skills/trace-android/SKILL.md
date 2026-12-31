---
name: trace-android
description: >-
  Autonomous Android reverse-engineering, packet capture, app automation, Java/Native
  hooking, disassembly, and instruction-level assembly tracing using our custom-compiled
  TraceAOSP Android 11 system via the `trace_android` MCP server. Activate whenever the
  user asks to open/boot the Android emulator or phone, install/analyze an APK, capture
  or inspect mobile app network requests/headers, hook Java classes or native .so
  functions, dump DEX/.so files, or trace ARM64/ARM32 assembly instructions — even if
  the emulator is currently powered off or the user has no technical background.
---

# TraceAOSP Autonomous Android Analysis Runbook

This skill defines the exact workflow for operating TraceAOSP — a zero-Frida, zero-root,
zero-`ptrace` Runtime Oracle and black-box stage slicer — alongside static analysis tools
(`ida-mcp`, `rea`, JADX CLI, and built-in ELF/DEX tools).

## 0. Startup Decision Gate (When NOT to Boot the Emulator)

TraceAOSP is **not** a replacement for static decompilation (`ida-mcp` / `rea` / JADX).
Before booting the emulator, check whether static analysis alone is faster:

- **Stay Static First (Do NOT boot emulator yet)** when the user hands you a local `.apk`
  or `.so` and asks to analyze standard Java logic or unobfuscated native code:
  1. Prefer `ida-mcp` or `rea` if available for F5 pseudo-code & Xrefs.
  2. Otherwise use built-in zero-GUI host tools: `static_dex_search`,
     `static_dex_decompile`, and `static_so_inspect` (`summary`, `symbols`, `strings`,
     `crypto_constants`, `xref_rva`, `disasm`).
- **Boot TraceAOSP** when you genuinely need a Runtime Oracle:
  - Capturing real online requests/signatures behind SSL Pinning, bundled BoringSSL, QUIC,
    or anti-fraud checks (**Ground Truth**).
  - Unpacking protected DEX / in-memory `.so` (`dump_so`) or resolving dynamic
    `RegisterNatives` (`list_jni_natives`).
  - Slicing complex native algorithms (OLLVM flattening, indirect `BR Xn` jumps, whitebox
    tables, encrypted strings) into verified stage-by-stage `(input, intermediate, output)`
    snapshots.
  - Operating the UI, testing `AccessibilityService`, or resetting device identity ("一键新机").

## 1. Zero-Prerequisite Startup (Auto-Boot Our Custom System)

Whenever dynamic execution or phone control is needed:

1. **Check readiness first**: Call `emulator_status()`.
   - If `mcp_reachable == true`: ready immediately.
   - If `avd_installed == false` or `system_image_installed == false`: tell the user briefly
     and call `emulator_install_release()`, then `emulator_start()`.
   - If `avd_installed == true` and `mcp_reachable == false`: **proactively call
     `emulator_start()`** to boot `TraceAOSP_ARM64` with automatic port `60149` forwarding.
2. **Physical phone vs emulator**: If a physical TraceAOSP phone (e.g. Pixel 2 for 32-bit
   `armeabi-v7a`) is attached, call `emulator_devices()` and switch via
   `emulator_devices(select_serial=...)`.
3. **Installing a local APK**: Call `emulator_install_apk(apk_path=...)` — installs `.apk`,
   split-APK folders, `.apks`, or `.xapk` and returns the exact `package_name`.

## 2. Algorithm Reverse-Engineering 4-Level Escalation Ladder (Mandatory Discipline)

For commercial App algorithm recovery, always run the **Static + Runtime Oracle + Local Python**
closed loop in strict order — **never jump straight to `asm_trace` on a top-level entry**:

### Level 1 — Static Hypothesis Building
- Pull APK / `.so` onto host (`emulator_pull_artifacts(package="<pkg>", extract_libs=true)`
  if only installed on device).
- Use `ida-mcp` / `rea` (preferred for F5 pseudo-code & Xrefs) or built-in host tools:
  - `static_dex_search` / `static_dex_decompile` for Java wrappers and JNI entry points.
  - `static_so_inspect(action="crypto_constants")` to pinpoint AES/SM4/SHA256/MD5/ChaCha20/TEA/CRC32/Base64 tables with exact RVAs.
  - `static_so_inspect(action="xref_rva", target_rva="0x...")` to trace ARM64 `ADRP+ADD/LDR` references from strings or S-box tables back to the exact `.text` function RVAs.
- Form concrete hypotheses: candidate entry RVA, sub-functions, and descriptor struct layouts.

### Level 2 — Runtime Ground Truth & Data-Driven Anchor
- Capture real traffic passively first (`trace_set_config(target_package="<pkg>", profile="light", new_session=true)` + `net_pcap_start(target_package="<pkg>", save_pcap=true)` + `app_launch`).
- Escalate network capture **only** when `net_pcap_stop()` / `net_diagnose_capture()` flags:
  - `QUIC_BYPASS` → `net_set_quic_block(enabled=true, target_package="<pkg>")`
  - `BUNDLED_TLS_NOT_HOOKED` → `trace_set_config(auto_hook_bundled_tls=true)`
  - `UNHOOKED_BUNDLED_TLS_LIB` → targeted hooks or MITM CA (`net_add_ca_cert` + `device_set_proxy`)
- Collect `list_modules(pid)`, `list_jni_natives()`, and any unpacked DEX/`.so` (`dump_so`) to feed back into Level 1.
- Use `slice_algo_trace(pid=..., target_hex="...", target_ascii="...", target_base64="...")` to backtrack a captured signature/ciphertext across threads and locate `first_seen` (prefer data-driven `target_*` over noisy raw `sink_seq` windows!).

### Level 3 — Function-Level Black-Box Bisection (Primary Workhorse)
- Prefer `trace_add_hook(mode="call")` with **synchronous** `follow_ptrs` and `dump_mem_bytes_per_arg` (up to `65536B`) to capture complete paired `(pre_input, post_output, ret_mem, ptr_dumps[])` on candidate sub-functions in a single call — **zero `SIGSTOP` and zero `asm_trace` slowdown**:
  - Example: `trace_add_hook(so_name="libsign.so", offset="0x2a47c4", mode="call", dump_mem_bytes=4096, dump_mem_bytes_per_arg=[64, 65536], follow_ptrs=[{"arg": 0, "offset": 16, "bytes": 1024, "len_offset": 12}])`
- Use `mode="entry_only"` (zero-register-clobber) + `sample_rate` / `count_only=true` for hot loops or mid-function probes.
- Bisect the pipeline stage by stage (serialization → compression → salting → encryption → encoding) until every intermediate buffer is verified.

### Level 4 — Instruction-Level `asm_trace` (Last Resort, Narrow Scope Only)
- **ONLY** enable `mode="asm_trace"` on a narrowed core crypto / OLLVM-flattened / indirect-jump (`BR Xn`) sub-function — **NEVER** on a top-level business wrapper or huge UI/network entrypoint!
- Safe emulator budget: `max_hits=1..20`, `max_instructions=5000..50000`, `max_duration_ms=2000`, `follow_calls="same_so"` (protected automatically by persistent W^X slot caching + 4000ms/10s duty-cycle throttle).
- For S-box / table-lookup / whitebox routines, pass **`asm_trace_mem=true`** to capture exact `LDR`/`STR`/`LDP`/`STP`/`LDR Qn` effective addresses, values, and `.rodata`/`.data` static table offsets!

### Hard Red Line for Large Traces (Summarize/Denoise First, Then Inspect Raw Slices!)
- **NEVER** page sequentially through `get_asm_trace(format="text")` when a trace has **`> 500` instructions** (reading thousands of raw assembly lines floods LLM context and induces hallucination).
- **Mandatory 2-step workflow** (preserves full raw-instruction accuracy for precision reading while preventing blind paging):
  1. Call **`get_asm_trace(format="summary")`** first — inspects `total_instructions`, `is_complete` / `truncated_warning`, `ext_calls`, `hot_pcs` (OLLVM dispatchers/loops), `crypto_windows`, and `mem_table_reads` in one compact JSON response. For heavily OLLVM-flattened traces, pull locally (`emulator_pull_artifacts(session_dumps=true)`) and run **`re_deobf_asm_trace(file=...)`** (or `python3 scripts/analyze_asm_trace.py <trace.jsonl>`) to strip flattening dispatchers and fold loops into a 50–150 line data-transform skeleton.
  2. Once the exact hot range (`start_i..end_i`) is isolated, read the exact raw instructions & register diffs with `get_asm_trace(format="text"|"json", cursor=<start_i>, limit=120)`.

### Anti-False-Negative Guardrail (Never Misread Empty Results)
Whenever `get_records`, `get_java_trace`, `follow_ptrs`, or `get_asm_trace` returns **0 records or empty fields**, **DO NOT conclude** *"the function was not called / pointer is null / algorithm is elsewhere"*! Always verify:
1. Read the auto-attached `diagnostic` block in `get_records` / `get_java_trace` / `get_asm_trace`.
2. Call `trace_list_hooks()` / `trace_list_java_hooks()` — check `status`, `armed_pids`, `alive_pids`, `hits_logged`, `exhausted` (`max_hits` reached), and `failed_reasons`.
3. Call `list_processes()` — confirm whether the target app spawned a sibling/child process or restarted under a new PID.
4. Check `use_gate` (is `.gate` open?), `truncated_at` / `truncated_mem`, and `asm_trace_throttled` events.

### Complex Algorithm Discipline (External Ledger, Dual-Sample Diff & Per-Stage Gate)
For multi-layer obfuscated algorithms (e.g. `x-mini`, `x-s`, `x-medusa`, `x-argus`, whitebox/OLLVM):
1. **Controlled-Variable Dual-Sample Start (`re_diff_samples`)**: Before touching assembly, capture at least **2 live requests differing in a single input field** (e.g. only query/body or only timestamp) and call **`re_diff_samples(samples=[...])`** to deterministically map outer encoding (Base64/custom Base64/zlib/Protobuf), Shannon entropy, fixed headers, monotonic counters, and avalanche regions.
2. **Auto-Unpack C++ Descriptors (`re_inspect_cpp_buffer`)**: Never guess `libc++ std::string` SSO vs heap layouts by eye — pass captured `arg*_pre`/`arg*_post` hex into **`re_inspect_cpp_buffer(hex=..., arg_index=...)`** to decode inline SSO strings or generate exact copy-pasteable `follow_ptrs` JSON automatically.
3. **External Reverse-Engineering Ledger (`algo_ledger.md`)**: After each completed milestone (JNI entry found, outer layer peeled, sub-function I/O confirmed, hypothesis ruled out), record confirmed facts (RVAs, struct offsets, sample hexes, verification status) and ruled-out hypotheses in `./algo_ledger.md`. Re-read `algo_ledger.md` before starting each new stage so long sessions never drift or repeat work.
4. **Per-Stage Byte-Exact Verification Gate (`verify_stageN.py`)**: Every time you peel a single layer (even just an outer custom Base64 or an inner CRC/XOR helper), immediately write and run a local `verify_stageN.py` that matches **at least 2 distinct real samples with 0-byte error** before descending to the next layer. Do **not** guess the whole algorithm end-to-end without passing stage gates; if even 1 byte differs, bisect down to the next inner sub-function via Level 1 + Level 3.

## 3. Passive Packet Capture & Visual Driving Reference

- `net_get_http_flows()`: decodes HTTP/1.x + HTTP/2 HPACK/Huffman + gzip/deflate. On large sessions use `summary_only=true`, `header_filter=["x-argus","authorization"]`, `fields=[...]`, or `max_body_bytes=0`.
- `get_tls_flows()`: reads across auto-rotated `net/tls_flows*.jsonl` (`max_tls_log_mb=64` MB default) with `start_line`/`end_line`/`tail=true`, or pull slices via `emulator_pull_artifacts(remote_path=..., tail_lines=...)`.
- `device_screenshot()`: compact JPEG (`max_width=720`) inline by default; pass `return_image=false` for path-only or `format="png", max_width=0` for full-res lossless.
- `device_interactive_elements()` + `device_interact()` (prefer over legacy `device_ui_tree`): zero-conflict Accessibility daemon (~5–40 ms), multi-window, live-video safe.
- `read_memory(pid, address|so_name+offset, length=..., disasm=true)`: reads up to `65536B` live runtime memory with Android 11 TBI (`0xb4...`) untagging; for static disk `.so` analysis prefer `ida-mcp`/`rea` or `static_so_inspect`.

## 4. One-Click New Device ("一键新机") Workflow

When testing device registration, risk control, anti-fraud, or escaping a device ban without reinstalling the OS or APKs:
1. Optional: `device_profile_list_presets()` (12 Android 11 presets, 9 regions, 15 carriers) or `device_profile_get()`.
2. Switch identity: `device_new_identity(preset="xiaomi_mi11", region="CN", clean_packages=["com.target.app"], save_as="device_a", reboot=true)` (applies from early `init` `/dev/__properties__` + `bionic/libc` + `frameworks/base`, rotates SSAID/Widevine/IMEI/MAC/GPS, wipes target app markers while preserving APKs & CAs, reboots and auto-reconnects).
3. Snapshot management: `device_profile_manage(action="save"|"load"|"list"|"delete", name=...)` or `device_profile_reset(reboot=true)`.

## 5. AccessibilityService Development Workflow

1. Call `device_interactive_elements(all_windows=true)` (`FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES`).
2. Inspect `selector_hint`, `actions`, `clickable_ancestor_id`, and `foreground` (`package`/`activity`).
3. Verify native actions via `device_interact(resource_id="...", action="click", fallback_tap=false)`: `action_result == true` proves `performAction` works natively; `false` indicates custom view requiring `dispatchGesture`.

## 6. Mandatory Teardown Rule (Do Not Leave Emulator Running)

- Clean up hooks (`trace_remove_hook(clear_all=true)`, `trace_remove_java_hook(clear_all=true)`) and stop any active pcap (`net_pcap_stop`).
- **MANDATORY**: Call `emulator_stop()` before sending your final answer so the emulator is never left running in the background (skip only if the user explicitly asked to keep it open, or when using a physical USB phone).

## 7. Communicating With Users

- Do **not** ask non-technical users to manually run `adb` or Android Studio when host MCP tools can handle it.
- Lead with concrete verified findings (captured endpoints/headers, verified input→output pairs, byte-exact verification status) before low-level hex/register dumps.
