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

This skill enables you to serve users who only know how to talk to an AI Agent — they do
not need to manually boot the emulator, run `adb`, or know Android reverse-engineering
jargon.

## 1. Zero-Prerequisite Startup (Auto-Boot Our Custom System)

Whenever the user asks to operate an Android phone, test an app, install an APK, capture
packets, or reverse-engineer an app:

1. **Check readiness first**: Call `emulator_status()`.
   - If `mcp_reachable == true`: you are ready immediately.
   - If `avd_installed == false` or `system_image_installed == false`: tell the user briefly
     and call `emulator_install_release()` to download and install the latest TraceAOSP
     image automatically, then call `emulator_start()`.
   - If `avd_installed == true` and `mcp_reachable == false`: **proactively call
     `emulator_start()`** to boot our custom-compiled `TraceAOSP_ARM64` system (with
     `swiftshader_indirect` GPU on Apple Silicon and automatic port `60149` forwarding).
     *(Note: calling any on-device tool also triggers Auto-Wake, but calling
     `emulator_start()` explicitly lets you report clear progress to the user.)*
2. **Physical phone vs emulator**: If the user connected a real TraceAOSP phone (e.g.
   Pixel 2 for 32-bit `armeabi-v7a` apps), call `emulator_devices()` and switch via
   `emulator_devices(select_serial=...)`.
3. **Installing a local APK**: If the user provides an `.apk`, split-APK folder, `.apks`,
   or `.xapk`, call `emulator_install_apk(apk_path=...)` — it installs the app and returns
   the exact `package_name` ready for tracing.

## 2. Standard Reverse-Engineering Workflow (Passive-First, Zero App-Specific Hacks)

Always follow this clean, generalizable pipeline so you never interfere with unknown apps:

### Phase A — Passive Packet Capture & Visual Driving
1. Configure target in **passive mode** (`auto_hook_bundled_tls=false` by default; zero
   code patching of third-party `.so` files):
   - `trace_set_config(target_package="<pkg>", profile="light", new_session=true)`
   - `net_pcap_start(target_package="<pkg>", save_pcap=true)`
2. Launch and interact visually (or via zero-conflict Accessibility inspection):
   - `app_launch(package="<pkg>")`
   - Prefer `device_interactive_elements()` to fetch all live interactive elements across
     windows (`id`, `label`, `resource_id` + uniqueness count, `actions`, `tree_path`,
     `clickable_ancestor_id`, `selector_hint`, `foreground.activity`) in ~5–40 ms without
     suppressing any running user `AccessibilityService` or failing on animated/video screens.
   - Use `device_interact(element_id="e1", action="click"|"long_click"|"set_text"|"scroll_forward")`
     (or selector `resource_id`/`text`/`content_desc`, optional `fallback_tap=true`) to test
     native `AccessibilityNodeInfo.performAction(...)` directly, or combine `device_screenshot()`
     + `device_tap` / `device_swipe` / `device_input_text` / `device_keyevent`.
3. Inspect captured HTTP/HTTPS traffic & check blind spots:
   - `net_get_http_flows()` (decodes HTTP/1.x + HTTP/2 HPACK/Huffman + gzip/deflate; binary protobuf/zstd bodies are UTF-8 safe)
   - `net_pcap_stop()` automatically returns compact capture `diagnostics` (`quic_packets`, `undecrypted_tcp_hosts`, `truncated_tls_records`, `warnings`) — great quick check right after stopping capture; use `net_diagnose_capture()` for the full per-host + `bundled_tls_candidates` breakdown.
   - `get_tls_flows()` returns raw plaintext TLS records with `captured_bytes` and `truncated_at`; adjust `max_tls_bytes` (up to `65536`) via `trace_set_config(max_tls_bytes=65536)` when large bodies are truncated.

### Phase B — Explicit Escalation Only When Diagnostics Flag Blind Spots
Read `warnings` from `net_diagnose_capture()` and act on the exact evidence:
- **`QUIC_BYPASS`**: App uses UDP:443 QUIC. Call
  `net_set_quic_block(enabled=true, target_package="<pkg>")` (forces clean fallback to
  TCP HTTP/2), interact again, and re-check `net_get_http_flows()`.
- **`BUNDLED_TLS_NOT_HOOKED`**: App uses its own bundled TLS `.so` exporting standard
  `SSL_write`/`SSL_read`/`mbedtls_ssl_*`/`wolfSSL_*`/`gnutls_record_*`. Escalate via
  `trace_set_config(auto_hook_bundled_tls=true)` (or a targeted `trace_add_hook`),
  re-trigger traffic, and re-read `net_get_http_flows()`.
- **`UNHOOKED_BUNDLED_TLS_LIB`** (stripped/custom TLS): Locate symbols/offsets via
  `list_modules`, `list_jni_natives`, `read_memory(disasm=true)` and add targeted Java or
  native hooks — or route through a MITM proxy using `net_add_ca_cert` + `device_set_proxy`.

### Phase C — Live Java & Native Multi-Function Hooking (~150ms Hot-Arm, Zero Restart)
- **Discover targets**: `list_processes(filter=...)` → `list_modules(pid=...)` →
  `list_jni_natives()`.
- **Batch Java Hooks (up to 256 rules)**:
  `trace_add_java_hook(hooks=[{"class_name": "...", "methods": ["m1", "m2"], "max_hits": 10}, ...])`
  Supports return override (`override_mode="after_call"|"short_circuit"`). Read via
  `get_java_trace()`.
- **Batch Native Multi-`.so` Inline Hooks (up to 512 slots, ARM64 & 32-bit ARM/Thumb-2)**:
  `trace_add_hook(hooks=[{"so_name": "liba.so", "offsets": ["0x1000", "0x2000"], "max_hits": 5}, {"so_name": "libb.so", "symbols": ["foo", "bar"], "max_hits": 5}])`
  - Supports `arg_count` up to `10` (ARM64 `x0..x9`, so `arg_count=9` captures `x8` indirect-result/output pointers) and synchronous `dump_mem_bytes` up to `4096` bytes across all pointer args (`arg_ptr_mask` auto-defaults to `(1<<arg_count)-1` when omitted) + `ret_mem`.
  - For inner-loop or mid-function hooks, use `mode="entry_only"` (zero-stack-leak tail-jump preserving exact `SP`, `LR`, `NZCV`, `x0..x15`, `q0..q31`) combined with `sample_rate=N` or `count_only=true`.
  - Duplicate `(so_name, offset/symbol)` hooks replace the existing rule cleanly and report `replaced_hook_ids` + `warnings` (only one inline hook occupies a given address).
  - On 32-bit ARM (`armeabi-v7a`), symbol hooks preserve the Thumb bit automatically; for
    raw Thumb offsets, passing an odd offset (e.g. `0x1235`) explicitly selects Thumb mode.
  - Always set a reasonable `max_hits` (e.g. `3..20`) on hot functions to avoid log spam.
  - Read via `get_records(channel="native", hook_id=7)` (JSONL stores `hook_id` as an integer — prefer the `hook_id` param over raw `contains`), `get_call_tree()`, `slice_algo_trace()`.

### Phase D — Hybrid Static + Dynamic Analysis (Zero Manual JADX / IDA GUI!)
When you need to understand obfuscated logic, locate unexported `.so` offsets, find
cross-references (Xrefs), or read Java/C pseudo-code before hooking:

1. **Pull artifacts onto the host**:
   - Call `emulator_pull_artifacts(package="<pkg>", extract_libs=true, session_dumps=true)`
     to pull the installed APK(s), extracted `.so` libraries, and any unpacked in-memory
     `dumps/dex/*.dex` or `dumps/*.bin` onto `~/TraceAOSP_Artifacts/<pkg>/`.
2. **If the `rea` MCP server is available in your toolset (Preferred for F5 Pseudo-code & Xrefs)**:
   - **Java / APK**: call `rea` tools (`inspect_android_package`, `search_android_classes`,
     `inspect_android_class`, `inspect_android_method`, `trace_android_references`,
     `inspect_android_jni_bindings`) on the pulled APK or unpacked DEX.
   - **Native `.so` (F5 pseudo-code & Xrefs)**: call `rea` tools (`open_binary`,
     `inspect_native_exports`, `search_strings`, `find_xrefs_to_name`, `xrefs`,
     `procedure_pseudo_code`, `analyze_function`) on the pulled/dumped `.so` to recover
     decompiled C pseudo-code and exact function RVAs.
3. **If `rea` is NOT available (Built-in Free Static Tools — Zero GUI, Zero IDA Needed)**:
   - **Fast DEX class / method / string search**:
     `static_dex_search(path=".../base.apk", query="X-Argus")` (or point at `session_dumps/dumps/dex/`).
   - **Fast single-class Java decompilation (1–2s via JADX CLI)**:
     `static_dex_decompile(path=".../base.apk", class_name="com.example.SignUtil", method_filter="sign")`.
   - **Native `.so` ELF64/ELF32 symbols, strings & disassembly**:
     - `static_so_inspect(path=".../libsign.so", action="summary")` (or pass `path=".../base.apk", so_name="libsign.so"`)
     - `static_so_inspect(path=".../libsign.so", action="symbols", filter="Java_")`
     - `static_so_inspect(path=".../libsign.so", action="strings", filter="sig")`
     - `static_so_inspect(path=".../libsign.so", action="disasm", offset="0x1234", length=160)`
4. **Close the loop back on TraceAOSP (Dynamic Verification & Instruction Trace)**:
   - Feed discovered Java methods into `trace_add_java_hook` and discovered `.so` offsets
     into `trace_add_hook` (or `read_memory(pid, so_name, offset, disasm=true)`).
   - For deep crypto/obfuscated native algorithms, run **zero-`ptrace` instruction-level
     assembly execution trace (Unidbg style)**:
     `trace_add_hook(so_name="libfoo.so", offset="0x1234", mode="asm_trace", max_hits=1, max_instructions=20000, follow_calls="same_so")`
     → trigger on device → `get_asm_trace(format="text", limit=200)` (or `contains="CALL_EXT"`).
5. **Clean up hooks AND shut down the emulator** when finished:
   - Remove active hooks (`trace_remove_hook(clear_all=true)`,
     `trace_remove_java_hook(clear_all=true)`) and stop any active pcap (`net_pcap_stop`)
     so the target app stays clean.
   - **MANDATORY**: Call `emulator_stop()` before delivering your final answer so the
     emulator is never left running in the background (unless the user explicitly asked
     to keep the emulator open).

## 3. AccessibilityService Development Workflow

When the user is building or debugging an Android `AccessibilityService`:
1. Call `device_interactive_elements(all_windows=true)` to inspect every interactive node
   across app windows, dialogs, popups, and IME without disturbing the user's own running
   `AccessibilityService` (`FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES`).
2. Check each element's `selector_hint` (`view_id` + `resource_id_count == 1`, `content_desc`,
   `child_text_then_parent`, or `tree_path`), `actions` (`ACTION_CLICK`, `ACTION_SET_TEXT`,
   `ACTION_SCROLL_FORWARD`, etc.), `clickable_ancestor_id`, and `foreground` (`package`/`activity`
   for `TYPE_WINDOW_STATE_CHANGED` filtering).
3. Verify selectors live using `device_interact(resource_id="...", action="click")` (with
   `fallback_tap=false` first!): if `action_result == true`, `node.performAction(ACTION_CLICK)`
   works natively in their `AccessibilityService`; if `action_result == false`, tell the user
   the custom view ignores semantic click and requires `dispatchGesture` at `(center_x, center_y)`.
4. If target elements live inside a WebView/Flutter/Compose container that isn't marked important,
   pass `include_not_important=true` or `include_non_interactive=true`.

## 4. Mandatory Teardown Rule (Do Not Leave Emulator Running)

- Every time you finish using the Android emulator for a task (testing, packet capture,
  hooking, APK pulling, tracing), you **MUST** call `emulator_stop()` before finishing
  your reply so host CPU/RAM are freed.
- Only skip `emulator_stop()` if the user explicitly asks to keep the emulator open (or
  when operating on a physical USB phone rather than an emulator).

## 5. Communicating With Non-Technical Users

- Do **not** ask the user to manually open Android Studio, run `adb forward`, or type
  terminal commands when a host MCP tool (`emulator_start`, `emulator_install_apk`,
  `emulator_install_release`) can do it automatically.
- Summarize findings in plain, concrete language (e.g. actual captured URLs/headers,
  parameters passed into signing functions, key algorithmic operations observed in the
  assembly trace) before diving into low-level hex/register details.
