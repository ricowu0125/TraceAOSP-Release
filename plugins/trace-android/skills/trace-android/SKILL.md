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
     `crypto_constants`, `tls_signatures`, `xref_rva`, `disasm`).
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

## 1.5 Mandatory Host-Side Analysis Rule (NEVER Analyze Logs or Captures on Device!)

**STRICT RULE — ZERO EXCEPTIONS**:
- **NEVER** read, search, parse, or analyze trace logs (`asm_trace_*.jsonl`, `native/`, `java/`, `modules.jsonl`, `jni_map.jsonl`) or network/packet captures (`net/tls_flows*.jsonl`, `net/packets.jsonl`, `*.pcap`) directly on the Android phone/emulator (neither via on-device `get_asm_trace`/`get_records`/`get_java_trace`/`get_tls_flows`/`net_get_packets`/`net_get_http_flows`/`search_all`/`slice_algo_trace`/`get_call_tree` nor via `adb shell`).
- Commercial app traces routinely reach **hundreds of MB to 10+ GB**; on-device parsing wastes phone CPU/RAM and `get_asm_trace` automatically blocks files > 4 MB with `pull_required=true`.
- **Mandatory 3-step pipeline for ALL captures and traces**:
  1. **Record on device**: Configure hooks/capture (`trace_set_config`, `net_pcap_start`, `trace_add_hook`), trigger target action, stop capture/app (`net_pcap_stop`, `app_stop`), and check lightweight inventory ONLY (`get_summary`, `list_dumps`).
  2. **Pull to current working directory**: Call **`emulator_pull_artifacts(session_logs=true, dest_dir="<current_working_dir>/trace_artifacts")`** (defaults to `./trace_artifacts/<label>/session/`, NEVER `~/TraceAOSP_Artifacts/`; pulls `native/`, `java/`, `net/` `.pcap`+`packets.jsonl`+`tls_flows*.jsonl`, `dumps/` `asm_trace_*.jsonl`+`.bin`+`.dex`, `modules.jsonl`, `jni_map.jsonl`) or **`emulator_pull_artifacts(remote_path="...", dest_dir="<current_working_dir>/trace_artifacts", delete_after_pull=true)`** for individual multi-GB trace files.
  3. **Analyze 100% locally on host**: Run O(1)-RAM host analyzers (`scripts/analyze_asm_trace.py`, `scripts/taint_asm_trace.py`, `re_taint_trace`, `re_deobf_asm_trace`, `re_diff_samples`, `re_inspect_cpp_buffer`, local Python / `rg` / `tshark` / Wireshark).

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

### Level 2 — Runtime Ground Truth Capture → Pull to Host
- Capture real traffic passively on device first (`trace_set_config(target_package="<pkg>", profile="light", new_session=true)` + `net_pcap_start(target_package="<pkg>", save_pcap=true, host_exclude=[...])` + `app_launch`).
  - **Multi-host filtering & disk control**: `net_pcap_start` supports `host_include: [...]`, `host_exclude: [...]` (drop video/CDN floods before counting), `save_jsonl=false` (saves ONLY `.pcap` in `LINKTYPE_LINUX_SLL=113` with ~40% less disk I/O), `max_packets` (default `0`=unlimited), and `max_bytes_mb` (default `512`). UDP/QUIC flows auto-sniff gQUIC `CHLO` `SNI` even when DNS is cached.
  - **Truncation check**: Always check `stop_reason` (`manual | max_packets | max_bytes | disk_full`) and `truncated` on `net_pcap_stop()` / `net_pcap_status()` / `get_summary().pcap_status`.
- Escalate network capture **only** when `net_pcap_stop()` / `net_diagnose_capture()` flags:
  - `QUIC_BYPASS` (system BoringSSL app only) → `net_set_quic_block(enabled=true, target_package="<pkg>")`. **WARNING**: Do NOT block QUIC if `undecrypted_tcp_hosts` or stripped bundled TLS/gQUIC libraries are also flagged — blocking QUIC drops QUIC capture while TCP fallback still bypasses `trace_tls`!
  - `BUNDLED_TLS_NOT_HOOKED` (exported symbols) → `trace_set_config(auto_hook_bundled_tls=true)`.
  - `UNHOOKED_BUNDLED_TLS_LIB` / `UNDECRYPTED_TLS_TRAFFIC` (stripped static BoringSSL/gQUIC, e.g. `detection_source="binary_fingerprint"`) → pull the `.so` and run `static_so_inspect(path=..., action="tls_signatures")` on host to locate `CryptoUtils::DeriveKeys` / TLS keylog / `SSL_read` RVAs, hook via `trace_add_hook`, keep QUIC unblocked, pull `.pcap` + `native/` logs to `./trace_artifacts/`, and decrypt offline with **`python3 scripts/decrypt_pcap_quic.py decrypt-gquic <capture.pcap> --hooks <native_trace.jsonl>`** (or `inspect-sll` for LINKTYPE_LINUX_SLL=113 parsing and `decode-hpack` for RFC 7541 HPACK).
- Collect `list_modules(pid)`, `list_jni_natives()`, and any unpacked DEX/`.so` (`dump_so`) to feed back into Level 1.
- **Pull ALL captures & logs to host first**: Call `emulator_pull_artifacts(session_logs=true)` and inspect `session/net/tls_flows*.jsonl`, `session/net/packets.jsonl`, `session/net/*.pcap`, `session/java/`, and `session/native/` **locally on the host**.
  - **`tls_flows.jsonl` encoding**: `text` is a sanitized printable-ASCII preview (non-printable/gzip/binary bytes replaced with `.` and flagged `text_sanitized=true`/`has_binary=true`); **`hex` ALWAYS holds the exact unmodified raw bytes** (`captured_bytes`) — decode `hex` for chunked+gzip, protobuf, or binary bodies.

### Level 3 — Function-Level Black-Box Bisection → Pull to Host (Primary Workhorse)
- Prefer `trace_add_hook(mode="call")` with **synchronous** `follow_ptrs`, `dump_mem_bytes_per_arg` (up to `65536B`), and **`dump_len_from_arg`** (e.g. `dump_len_from_arg={"5": 6}` clamps `arg5`'s dump to `min(cap, args[6])` to avoid blind over-reads) to record complete paired `(pre_input, post_output, ret_mem, ptr_dumps[])` in a single call — **zero `SIGSTOP` and zero `asm_trace` slowdown**:
  - Example: `trace_add_hook(so_name="libsign.so", offset="0x2a47c4", mode="call", dump_mem_bytes=4096, dump_mem_bytes_per_arg=[64, 65536], dump_len_from_arg={"1": 2}, follow_ptrs=[{"arg": 0, "offset": 16, "bytes": 1024, "len_offset": 12}])`
- **ARM64 mid-function `BL`/`BLR` call-site safety**: `mode="call"` safely wraps ARM64 `BL`/`BLR` call sites via callee tail-jump (restoring exact original SP before resuming `target_addr + 4`, logged with `callsite_bl_hook=true`); for non-call mid-function probes or hot loops use `mode="entry_only"` (zero-register-clobber) + `sample_rate` / `count_only=true`.
- **Crash visibility**: Always check `get_summary().target_process` (`target_alive`, `target_crashed`, `recent_exit_info`, `dead_traced_pids`) if hooks stop firing or an app exits unexpectedly.
- **Multi-agent isolation**: When sharing a device across parallel tasks, pass `session_owner="<task_id>"` to `trace_set_config` and `owner="<task_id>"` to `trace_add_hook` / `trace_remove_hook(clear_all=true, owner="<task_id>")` so cleanup only removes your own hooks.
- After triggering the target action, call `emulator_pull_artifacts(session_logs=true)` and analyze `session/native/trace_pid_*.jsonl` **locally on the host** to bisect each stage (serialization → compression → salting → encryption → encoding).

### Level 4 — Instruction-Level `asm_trace` (Last Resort, Narrow Scope Only)
- **ONLY** enable `mode="asm_trace"` on a narrowed core crypto / OLLVM-flattened / VM-interpreter / indirect-jump (`BR Xn`) sub-function — **NEVER** on a top-level business wrapper or huge UI/network entrypoint!
- **Zero artificial window ceiling (multi-GB / 100M+ instruction ready)**: omits safe defaults (`max_instructions=20000`, `max_duration_ms=2000`), OR pass **`max_instructions=0`** (or any 64-bit count), **`max_duration_ms=0`** (unlimited wall-clock — also disables the duty-cycle throttle), and **`max_bytes_mb=0`** (unlimited file size — streams via 1 MB write buffer + 2 MB W^X exec pool with up to 8 pool resets / ~838K unique PCs, and stops cleanly with `stop_reason="disk_full"` only if Android storage returns `ENOSPC`). On any finite budget stop, `footer`/`asm_trace_done` emits exact `resume_pc` + `resume_offset`. All offline analyzers (`get_asm_trace(format="summary")`, `re_taint_trace`, `re_deobf_asm_trace`, `analyze_asm_trace.py`) run in **O(1) bounded memory** on 10 GB+ files.
- System-level in-core AOSP tracing advantages (zero Frida, zero root, zero `ptrace`, strict `W^X` — never RWX):
  - **`asm_trace_mem=true`**: captures exact GPR + NEON `Q/D/S` Load/Store effective addresses, values, and automatic **`stack`/`module`/`heap` memory region classification** + `.rodata`/`.data` static table RVAs.
  - **Precise window slicing**: `stop_offset="0x..."` stops immediately upon reaching a target RVA and resumes natively; `log_range={"start_offset":"0x...","end_offset":"0x..."}` steps faithfully everywhere while serializing JSONL only inside the target code window.
  - **Full SIMD `q0..q31` register diffs**, **Linux ARM64 `SVC #0` syscall decoding** (name, args, path, ret), and **automatic ELF `.dynsym` + Android JNI `JNINativeInterface` vtable symbol resolution** with readable libc/JNI arg string & hex previews.
  - **Thread & instance isolation**: `filter_tid`, `lock_first_tid=true`, and `reg_filter={"reg":"x24","min":"0x...","max":"0x..."}` prevent multi-thread / multi-WASM-instance interleaving.
  - **Periodic & dispatch memory snapshots**: `mem_samples=[{"reg":"x24","offset":0,"len":64,"at_offset":"0x7d7158"}]` + `ring_buffer_size` (tail-of-execution RAM ring up to `65536` insns) + `dump_mem_bytes`/`follow_ptrs` entry memory (`type="entry_mem"`).
  - **Mid-function `BL` return site safe**: automatically handles `lr == target_addr` (`lr_equals_entry`) without stopping at 1 instruction!

### Hard Red Line for Large Traces (Pull to Host First → Summarize/Denoise/Taint Locally!)
- **NEVER** analyze `asm_trace_*.jsonl` on the Android device (never page through on-device `get_asm_trace`!).
- **Mandatory 2-step host workflow** (O(1) RAM even on 10–20 GB traces):
  1. **Pull to host first**: Call `emulator_pull_artifacts(session_logs=true)` (or `emulator_pull_artifacts(remote_path="<trace_path>", delete_after_pull=true)` after checking `list_dumps()`).
  2. **Summarize / Taint / Deobfuscate locally on host**, then inspect narrow local slices:
     - **`python3 scripts/analyze_asm_trace.py <local_trace.jsonl> --json`**: O(1)-RAM digest of `total_instructions`, `is_complete`, `ext_calls` (with resolved ELF/JNI symbols), `hot_pcs`, `crypto_windows`, `basic_block_loops`, and `mem_table_reads` (or `--export-compact out.log` for single-line logs).
     - **`re_taint_trace(file="<local_trace.jsonl>", target="x0"|"mem:0x...:16", direction="backward"|"forward")`** (or CLI `python3 scripts/taint_asm_trace.py`): O(1)-RAM streaming forward & reverse-chunked backward ARM64 taint slicing (tracks GPR + SIMD + region-tagged memory + S-box lookup index taint + `memcpy`/JNI/SVC!).
     - **`re_deobf_asm_trace(file="<local_trace.jsonl>")`**: two-pass bounded-RAM OLLVM dispatcher stripping + RLE loop folding into a 50–150 line skeleton.
     - Once the exact step window (`start_i..end_i`) is isolated, inspect ONLY those narrow lines locally on the host.

### Anti-False-Negative Guardrail (Never Misread Empty Results)
Whenever `get_records`, `get_java_trace`, `follow_ptrs`, or `get_asm_trace` returns **0 records or empty fields**, **DO NOT conclude** *"the function was not called / pointer is null / algorithm is elsewhere"*! Always verify:
1. Read the auto-attached `diagnostic` block in `get_records` / `get_java_trace` / `get_asm_trace` (includes `recent_exit_info` to surface `APP CRASH(NATIVE)`).
2. Call `trace_list_hooks(compact=true)` / `trace_list_java_hooks(compact=true)` (or filter with `hook_id=` / `status=` / `fields=[...]`) — check `status`, `armed_now`, `dead_armed_pids`, `hits_by_pid`, `hits_alive`, `hits_logged_total`, `target_addr_by_pid`, `exhausted` (`per_pid` / `lifetime`), `failed_reasons`, and `pending_reason`. Clean up finished hooks between stages with `trace_remove_hook(clear_exhausted=true)` / `trace_remove_java_hook(clear_exhausted=true)` (or set `max_lifetime_hits` / `disable_only=true`) so old hooks never pollute restarted processes.
3. Call `list_processes()` — confirm whether the target app spawned a sibling/child process or restarted under a new PID.
4. Check `use_gate` (is `.gate` open?), `truncated_at` / `truncated_mem`, and `asm_trace_throttled` events.

### Complex Algorithm Discipline (External Ledger, Dual-Sample Diff & Per-Stage Gate)
For multi-layer obfuscated algorithms (e.g. `x-mini`, `x-s`, `x-medusa`, `x-argus`, whitebox/OLLVM):
1. **Controlled-Variable Dual-Sample Start (`re_diff_samples`)**: Before touching assembly, capture at least **2 live requests differing in a single input field** (e.g. only query/body or only timestamp) and call **`re_diff_samples(samples=[...])`** to deterministically map outer encoding (Base64/custom Base64/zlib/Protobuf), Shannon entropy, fixed headers, monotonic counters, and avalanche regions.
2. **Auto-Unpack C++ Descriptors (`re_inspect_cpp_buffer`)**: Never guess `libc++ std::string` SSO vs heap layouts by eye — pass captured `arg*_pre`/`arg*_post` hex into **`re_inspect_cpp_buffer(hex=..., arg_index=...)`** to decode inline SSO strings or generate exact copy-pasteable `follow_ptrs` JSON automatically.
3. **External Reverse-Engineering Ledger (`algo_ledger.md`)**: After each completed milestone (JNI entry found, outer layer peeled, sub-function I/O confirmed, hypothesis ruled out), record confirmed facts (RVAs, struct offsets, sample hexes, verification status) and ruled-out hypotheses in `./algo_ledger.md`. Re-read `algo_ledger.md` before starting each new stage so long sessions never drift or repeat work.
4. **Per-Stage Byte-Exact Verification Gate (`verify_stageN.py`)**: Every time you peel a single layer (even just an outer custom Base64 or an inner CRC/XOR helper), immediately write and run a local `verify_stageN.py` that matches **at least 2 distinct real samples with 0-byte error** before descending to the next layer. Do **not** guess the whole algorithm end-to-end without passing stage gates; if even 1 byte differs, bisect down to the next inner sub-function via Level 1 + Level 3.

## 3. Passive Packet Capture & Visual Driving Reference

- **Packet/TLS Capture → Pull to Host**: Record via `trace_set_config(profile="light")` + `net_pcap_start(save_pcap=true)` → stop via `net_pcap_stop()` → **ALWAYS call `emulator_pull_artifacts(session_logs=true)`** to pull `net/*.pcap`, `net/packets.jsonl`, and `net/tls_flows*.jsonl` onto host disk, then analyze locally (Python / `tshark` / Wireshark). Do NOT run `net_get_http_flows`, `net_get_packets`, or `get_tls_flows` to analyze traffic on the Android device.
- `device_screenshot()`: compact JPEG (`max_width=720`) inline by default; pass `return_image=false` for path-only or `format="png", max_width=0` for full-res lossless.
- `device_interactive_elements()` + `device_interact()` (prefer over legacy `device_ui_tree`): zero-conflict Accessibility daemon (~5–40 ms), multi-window, live-video safe.
- `read_memory(pid, address|so_name+offset, length=..., disasm=true)`: inline reads up to `65536B` live runtime memory with Android 11 TBI (`0xb4...`) untagging; pass **`pattern_hex` / `pattern_ascii`** to search up to **`16 MB`** (e.g. WASM linear memory) returning compact match addresses + previews, or **`save_to_file=true`** to dump up to `16 MB` raw binary to `<session>/dumps/`. For static disk `.so` analysis prefer `ida-mcp`/`rea` or `static_so_inspect`.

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
