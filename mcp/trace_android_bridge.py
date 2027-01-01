#!/usr/bin/env python3
"""
TraceAOSP Host Auto-Wake Stdio MCP Bridge (pure Python 3 standard library, zero pip deps).

Why this bridge exists:
  On-device `trace_mcpd` runs inside the Android emulator/device on 127.0.0.1:60149/mcp.
  If a user starts their AI Agent BEFORE launching the emulator (or if `adb forward` drops),
  a direct HTTP MCP config fails to connect and exposes 0 tools.

  This always-online local Stdio MCP server:
    1. Immediately exposes 14 host lifecycle/static/RE-macro tools (emulator_*, static_*,
       re_diff_samples, re_inspect_cpp_buffer, re_deobf_asm_trace, re_taint_trace) plus all
       53 on-device TraceAOSP tools (= 67 tools total in default TRACEAOSP_TOOL_PROFILE=full)
       from an offline schema snapshot (refreshed automatically whenever the device connects).
    2. Optional opt-in TRACEAOSP_TOOL_PROFILE=re|automation narrows tools/list exposure
       for smaller/weaker models while keeping default 'full' 100% intact for frontier LLMs
       (tools/call always allows every tool regardless of profile).
    3. Self-heals `adb forward tcp:<port> tcp:60149` transparently when a device is online.
    4. Auto-wakes our custom TraceAOSP AVD automatically if the Agent invokes any on-device
       tool while the emulator is closed (controlled by TRACEAOSP_AUTO_START=1).
"""

import base64
import hashlib
import http.client
import io
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import static_tools  # noqa: E402

REPO_DIR = Path(os.environ.get("TRACEAOSP_REPO", str(SCRIPT_DIR.parent))).resolve()
SCHEMA_PATH = SCRIPT_DIR / "device_tools_schema.json"

DEFAULT_AVD = os.environ.get("TRACEAOSP_AVD", "TraceAOSP_ARM64")
DEFAULT_PORT = int(os.environ.get("TRACEAOSP_PORT", "60149"))
DEFAULT_GPU = os.environ.get(
    "TRACEAOSP_GPU",
    "swiftshader_indirect" if platform.system() == "Darwin" else "host",
)
AUTO_START = os.environ.get("TRACEAOSP_AUTO_START", "1") != "0"
AUTO_STOP_ON_EXIT = os.environ.get("TRACEAOSP_AUTO_STOP_ON_EXIT", "1") != "0"
TOOL_PROFILE = os.environ.get("TRACEAOSP_TOOL_PROFILE", "full").strip().lower() or "full"
GITHUB_REPO = os.environ.get("TRACEAOSP_GITHUB_REPO", "ricowu0125/TraceAOSP-Release")

# Optional opt-in tool view profiles applied ONLY to tools/list (default 'full' exposes 100% of tools;
# tools/call NEVER blocks any tool regardless of profile!).
_PROFILE_RE_ALLOW = {
    # Host lifecycle & static/RE macro tools (13)
    "emulator_status",
    "emulator_start",
    "emulator_stop",
    "emulator_devices",
    "emulator_install_apk",
    "emulator_install_release",
    "emulator_pull_artifacts",
    "static_dex_search",
    "static_dex_decompile",
    "static_so_inspect",
    "re_diff_samples",
    "re_inspect_cpp_buffer",
    "re_deobf_asm_trace",
    "re_taint_trace",
    # On-device RE core (~25): discovery, hooks, forensics, capture, essential UI + anti-fraud reset
    "device_info",
    "list_processes",
    "list_modules",
    "list_jni_natives",
    "app_launch",
    "app_stop",
    "wait_for",
    "read_memory",
    "dump_so",
    "trace_set_config",
    "trace_set_gate",
    "trace_add_hook",
    "trace_remove_hook",
    "trace_list_hooks",
    "trace_add_java_hook",
    "trace_remove_java_hook",
    "trace_list_java_hooks",
    "get_java_trace",
    "get_summary",
    "get_records",
    "slice_algo_trace",
    "get_asm_trace",
    "list_dumps",
    "net_pcap_start",
    "net_pcap_stop",
    "net_set_quic_block",
    "net_diagnose_capture",
    "net_get_http_flows",
    "get_tls_flows",
    "device_screenshot",
    "device_interactive_elements",
    "device_interact",
    "device_tap",
    "device_input_text",
    "device_keyevent",
    "device_new_identity",
}

_PROFILE_AUTOMATION_ALLOW = {
    "emulator_status",
    "emulator_start",
    "emulator_stop",
    "emulator_devices",
    "emulator_install_apk",
    "emulator_install_release",
    "device_info",
    "list_packages",
    "list_processes",
    "app_launch",
    "app_stop",
    "device_screenshot",
    "device_interactive_elements",
    "device_interact",
    "device_ui_tree",
    "device_tap",
    "device_swipe",
    "device_input_text",
    "device_keyevent",
    "device_screen_state",
    "device_open_url",
    "device_set_proxy",
    "device_new_identity",
    "device_profile_get",
    "device_profile_list_presets",
    "device_profile_manage",
    "device_profile_reset",
    "net_pcap_start",
    "net_pcap_stop",
    "net_get_http_flows",
    "net_add_ca_cert",
    "net_list_ca_certs",
    "net_remove_ca_cert",
}


def filter_tools_for_profile(
    tools: List[Dict[str, Any]], profile: Optional[str] = None
) -> List[Dict[str, Any]]:
    prof = (profile if profile is not None else TOOL_PROFILE).strip().lower()
    if not prof or prof == "full":
        return tools
    if prof == "re":
        return [t for t in tools if t.get("name") in _PROFILE_RE_ALLOW]
    if prof == "automation":
        return [t for t in tools if t.get("name") in _PROFILE_AUTOMATION_ALLOW]
    return tools


def check_skill_sync_drift() -> None:
    """Warn gently on stderr if repo SKILL.md differs from installed ~/.gemini/config/skills copy."""
    repo_skill = REPO_DIR / "plugins" / "trace-android" / "skills" / "trace-android" / "SKILL.md"
    installed_skill = Path.home() / ".gemini" / "config" / "skills" / "trace-android" / "SKILL.md"
    if not repo_skill.is_file() or not installed_skill.is_file():
        return
    try:
        h_repo = hashlib.sha256(repo_skill.read_bytes()).hexdigest()[:12]
        h_inst = hashlib.sha256(installed_skill.read_bytes()).hexdigest()[:12]
        if h_repo != h_inst:
            log_err(
                f"Notice: installed SKILL.md ({h_inst}) differs from repo ({h_repo}); "
                "run `./scripts/setup_agent.sh --sync-skill` to sync."
            )
    except Exception:
        pass

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_ACTIVE_SERIAL: Optional[str] = os.environ.get("TRACEAOSP_SERIAL") or None
_CACHED_DEVICE_TOOLS: Optional[List[Dict[str, Any]]] = None
_CACHED_DEVICE_INSTRUCTIONS: str = ""
_LIVE_SCHEMA_REFRESHED: bool = False
_EMULATOR_STARTED_AVD: Optional[str] = None
_REMINDER_SHOWN: bool = False


def _maybe_add_reminder(out: Dict[str, Any]) -> None:
    """Emit the emulator_stop lifecycle reminder at most once per bridge session."""
    global _REMINDER_SHOWN
    if not _REMINDER_SHOWN:
        _REMINDER_SHOWN = True
        out["reminder"] = (
            "MANDATORY: Call emulator_stop() once you finish using the emulator "
            "so it is not left running in the background."
        )


def log_err(msg: str) -> None:
    sys.stderr.write(f"[trace_android_bridge] {msg}\n")
    sys.stderr.flush()


def find_sdk_root() -> Optional[Path]:
    candidates = [
        os.environ.get("ANDROID_SDK_ROOT"),
        os.environ.get("ANDROID_HOME"),
        str(Path.home() / "Library" / "Android" / "sdk"),
        str(Path.home() / "Android" / "Sdk"),
    ]
    for c in candidates:
        if c and Path(c).is_dir():
            return Path(c)
    adb_bin = shutil.which("adb")
    if adb_bin:
        p = Path(adb_bin).resolve()
        if p.parent.name == "platform-tools":
            return p.parent.parent
    return None


def find_adb() -> Optional[str]:
    sdk = find_sdk_root()
    if sdk:
        cand = sdk / "platform-tools" / "adb"
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return shutil.which("adb")


def find_emulator() -> Optional[str]:
    sdk = find_sdk_root()
    if sdk:
        cand = sdk / "emulator" / "emulator"
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return shutil.which("emulator")


def run_cmd(
    cmd: List[str], timeout: float = 30.0, env: Optional[Dict[str, str]] = None
) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            env=env,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout}s: {' '.join(cmd)}"
    except FileNotFoundError as e:
        return 127, "", str(e)


_TRANSIENT_ADB_ERRORS = (
    "error: closed",
    "device offline",
    "protocol fault",
    "connection reset",
    "cannot connect to daemon",
    "broken pipe",
    "transport closed",
    "closed\n",
)


def _is_transient_adb_error(rc: int, out: str, err: str) -> bool:
    """Detect transient adb transport drops (e.g. `error: closed` immediately after `adb root`
    restarts adbd on the emulator/device)."""
    if rc == 0:
        return False
    combined = ((err or "") + "\n" + (out or "")).strip().lower()
    if combined == "closed" or combined.endswith("error: closed"):
        return True
    return any(tok in combined for tok in _TRANSIENT_ADB_ERRORS)


def run_adb_cmd(
    adb: str,
    adb_args: List[str],
    serial: Optional[str] = None,
    timeout: float = 30.0,
    retries: int = 3,
    wait_on_retry: bool = True,
) -> Tuple[int, str, str]:
    """Execute an adb command with automatic backoff + `adb wait-for-device` recovery when
    transient transport drops (`error: closed`, `device offline`, `protocol fault`) occur."""
    base_cmd = [adb] + (["-s", serial] if serial else [])
    full_cmd = base_cmd + adb_args
    attempts = max(1, int(retries))
    last_rc, last_out, last_err = 1, "", ""
    for attempt in range(attempts):
        rc, out, err = run_cmd(full_cmd, timeout=timeout)
        last_rc, last_out, last_err = rc, out, err
        if rc == 0 or not _is_transient_adb_error(rc, out, err) or attempt + 1 >= attempts:
            return rc, out, err
        delay = 0.4 * (attempt + 1)
        log_err(
            f"Transient adb error on {' '.join(adb_args[:3])} (attempt {attempt + 1}/{attempts}): "
            f"{(err or out).strip()!r}; waiting {delay:.1f}s and retrying..."
        )
        time.sleep(delay)
        if wait_on_retry and serial:
            run_cmd([adb, "-s", serial, "wait-for-device"], timeout=4.0)
    return last_rc, last_out, last_err


def avd_paths(avd_name: str) -> Tuple[Path, Optional[Path]]:
    avd_cfg = Path.home() / ".android" / "avd" / f"{avd_name}.avd" / "config.ini"
    sdk = find_sdk_root()
    sys_img = (
        sdk / "system-images" / "android-30" / "default" / "arm64-v8a" / "system.img"
        if sdk
        else None
    )
    return avd_cfg, sys_img


def list_adb_devices() -> List[Dict[str, str]]:
    adb = find_adb()
    if not adb:
        return []
    rc, out, _ = run_adb_cmd(adb, ["devices", "-l"], timeout=8.0, retries=2, wait_on_retry=False)
    if rc != 0:
        return []
    devices: List[Dict[str, str]] = []
    for line in out.splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        meta: Dict[str, str] = {"serial": serial, "state": state}
        for tok in parts[2:]:
            if ":" in tok:
                k, v = tok.split(":", 1)
                meta[k] = v
        devices.append(meta)
    return devices


def is_emulator_serial(serial: Optional[str]) -> bool:
    return bool(serial and serial.startswith("emulator-"))


def pick_active_serial(devices: Optional[List[Dict[str, str]]] = None) -> Optional[str]:
    global _ACTIVE_SERIAL
    if devices is None:
        devices = list_adb_devices()
    online = [d["serial"] for d in devices if d.get("state") == "device"]
    if not online:
        return None
    if _ACTIVE_SERIAL and _ACTIVE_SERIAL in online:
        return _ACTIVE_SERIAL
    # Prefer a plugged-in physical TraceAOSP USB phone (e.g. Pixel 2) over an emulator when unpinned.
    for s in online:
        if not is_emulator_serial(s):
            _ACTIVE_SERIAL = s
            return s
    _ACTIVE_SERIAL = online[0]
    return _ACTIVE_SERIAL


def check_mcp_health(port: int = DEFAULT_PORT, timeout: float = 1.2) -> Optional[Dict[str, Any]]:
    url = f"http://127.0.0.1:{port}/mcp"
    req = urllib.request.Request(url, method="GET")
    try:
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            data = json.loads(raw)
            if isinstance(data, dict) and data.get("ok"):
                return data
    except Exception:
        return None
    return None


def forward_mcp_port(
    serial: str, local_port: int = DEFAULT_PORT, health_timeout: float = 2.0
) -> Optional[Dict[str, Any]]:
    adb = find_adb()
    if not adb:
        return None
    for device_port in (60149, 60148):
        rc, _, _ = run_adb_cmd(
            adb,
            ["forward", f"tcp:{local_port}", f"tcp:{device_port}"],
            serial=serial,
            timeout=6.0,
            retries=3,
        )
        if rc == 0:
            health = check_mcp_health(local_port, timeout=health_timeout)
            if health:
                return health
    return None


def is_qemu_running(avd_name: str) -> bool:
    rc, _, _ = run_cmd(["pgrep", "-f", f"qemu-system.*{avd_name}"], timeout=3.0)
    return rc == 0


def load_offline_device_schema() -> Tuple[List[Dict[str, Any]], str]:
    global _CACHED_DEVICE_TOOLS, _CACHED_DEVICE_INSTRUCTIONS
    if _CACHED_DEVICE_TOOLS is not None:
        return _CACHED_DEVICE_TOOLS, _CACHED_DEVICE_INSTRUCTIONS
    if SCHEMA_PATH.is_file():
        try:
            data = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
            _CACHED_DEVICE_TOOLS = data.get("tools", [])
            _CACHED_DEVICE_INSTRUCTIONS = data.get("instructions", "")
            return _CACHED_DEVICE_TOOLS, _CACHED_DEVICE_INSTRUCTIONS
        except Exception as e:
            log_err(f"failed to load offline schema {SCHEMA_PATH}: {e}")
    _CACHED_DEVICE_TOOLS = []
    _CACHED_DEVICE_INSTRUCTIONS = ""
    return _CACHED_DEVICE_TOOLS, _CACHED_DEVICE_INSTRUCTIONS


def maybe_refresh_live_schema(port: int = DEFAULT_PORT) -> None:
    global _CACHED_DEVICE_TOOLS, _CACHED_DEVICE_INSTRUCTIONS, _LIVE_SCHEMA_REFRESHED
    if _LIVE_SCHEMA_REFRESHED:
        return
    if not check_mcp_health(port, timeout=0.6):
        return
    try:
        body = json.dumps({"jsonrpc": "2.0", "id": 99991, "method": "tools/list", "params": {}}).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/mcp",
            data=body,
            headers={"Content-Type": "application/json"},
        )
        with _NO_PROXY_OPENER.open(req, timeout=4.0) as resp:
            d = json.loads(resp.read().decode("utf-8", errors="replace"))
            tools = d.get("result", {}).get("tools")
            if isinstance(tools, list) and tools:
                _CACHED_DEVICE_TOOLS = tools
                _LIVE_SCHEMA_REFRESHED = True
    except Exception:
        pass


# ======================== Host Lifecycle Tool Implementations ========================


def tool_emulator_status(args: Dict[str, Any]) -> Dict[str, Any]:
    avd_name = args.get("avd_name") or DEFAULT_AVD
    sdk = find_sdk_root()
    adb = find_adb()
    emu = find_emulator()
    avd_cfg, sys_img = avd_paths(avd_name)
    avd_installed = avd_cfg.is_file()
    sys_img_installed = bool(sys_img and sys_img.is_file())
    devices = list_adb_devices()
    serial = pick_active_serial(devices)
    qemu_up = is_qemu_running(avd_name)

    health = check_mcp_health(DEFAULT_PORT, timeout=1.0)
    if not health and serial:
        health = forward_mcp_port(serial, DEFAULT_PORT)

    device_kind = None
    device_model = None
    device_abi = None
    if serial:
        device_kind = "emulator" if is_emulator_serial(serial) else "physical"
        if adb:
            _, m_out, _ = run_adb_cmd(adb, ["shell", "getprop", "ro.product.model"], serial=serial, timeout=4.0, retries=2)
            _, a_out, _ = run_adb_cmd(adb, ["shell", "getprop", "ro.product.cpu.abilist"], serial=serial, timeout=4.0, retries=2)
            device_model = m_out.strip() or None
            device_abi = a_out.strip() or None

    if health:
        next_action = "ready"
    elif not adb or (not emu and device_kind != "physical"):
        next_action = "Android SDK platform-tools/emulator not found; install Android SDK first."
    elif device_kind == "physical":
        next_action = f"Physical device '{serial}' ({device_model or 'unknown'}) is connected via adb but trace_mcpd is not responding on 60149."
    elif not avd_installed or not sys_img_installed:
        next_action = "TraceAOSP AVD image not installed yet; call emulator_install_release()."
    elif not serial:
        next_action = f"AVD '{avd_name}' is installed but not running; call emulator_start()."
    else:
        next_action = "Device is connected via adb but trace_mcpd is not responding; wait for boot or call emulator_start()."

    out_st = {
        "platform": f"{platform.system()}/{platform.machine()}",
        "repo_dir": str(REPO_DIR),
        "sdk_root": str(sdk) if sdk else None,
        "adb_path": adb,
        "emulator_path": emu,
        "avd_name": avd_name,
        "avd_installed": avd_installed,
        "system_image_installed": sys_img_installed,
        "qemu_running": qemu_up,
        "connected_devices": devices,
        "active_serial": serial,
        "device_kind": device_kind,
        "device_model": device_model,
        "device_abi": device_abi,
        "local_port": DEFAULT_PORT,
        "auto_start_enabled": AUTO_START,
        "mcp_reachable": bool(health),
        "mcp_health": health,
        "next_action": next_action,
    }
    if isinstance(health, dict) and health.get("active_session"):
        out_st["session_note"] = (
            "mcp_health.active_session reflects the last persisted session_dir from config.json on device; "
            "call trace_set_config(target_package=..., new_session=true) to start a fresh session."
        )
    return out_st


def tool_emulator_start(args: Dict[str, Any]) -> Dict[str, Any]:
    global _ACTIVE_SERIAL, _EMULATOR_STARTED_AVD
    avd_name = args.get("avd_name") or DEFAULT_AVD
    gpu_mode = args.get("gpu_mode") or DEFAULT_GPU
    wait_seconds = int(args.get("wait_seconds") or 120)
    auto_install = bool(args.get("auto_install_if_missing", False))

    # Fast path: device (physical Pixel 2 or emulator) already running and MCP healthy.
    health = check_mcp_health(DEFAULT_PORT, timeout=1.0)
    if health:
        serial = pick_active_serial()
        maybe_refresh_live_schema(DEFAULT_PORT)
        kind = "emulator" if is_emulator_serial(serial) else ("physical" if serial else None)
        out: Dict[str, Any] = {
            "ok": True,
            "already_running": True,
            "device_kind": kind,
            "avd_name": avd_name if kind == "emulator" else None,
            "serial": serial,
            "local_port": DEFAULT_PORT,
            "mcp_health": health,
        }
        if kind == "emulator":
            _maybe_add_reminder(out)
        return out

    # Check if an online adb device (e.g. USB Pixel 2) just needs port forwarding.
    serial = pick_active_serial()
    if serial:
        health = forward_mcp_port(serial, DEFAULT_PORT, health_timeout=2.5)
        if health:
            maybe_refresh_live_schema(DEFAULT_PORT)
            kind = "emulator" if is_emulator_serial(serial) else "physical"
            out = {
                "ok": True,
                "already_running": True,
                "reconnected_forward": True,
                "device_kind": kind,
                "avd_name": avd_name if kind == "emulator" else None,
                "serial": serial,
                "local_port": DEFAULT_PORT,
                "mcp_health": health,
            }
            if kind == "emulator":
                _maybe_add_reminder(out)
            return out
        if not is_emulator_serial(serial):
            return {
                "ok": False,
                "device_kind": "physical",
                "serial": serial,
                "error": f"Physical device '{serial}' is connected via adb, but trace_mcpd is not responding on port 60149/60148.",
                "hint": "Check USB connection / wait for boot, or run emulator_status(). (AVD emulator start skipped because a physical phone is attached.)",
            }

    adb = find_adb()
    emu = find_emulator()
    if not adb or not emu:
        return {
            "ok": False,
            "error": "Android SDK 'adb' or 'emulator' not found.",
            "hint": "Set ANDROID_SDK_ROOT or install Android SDK platform-tools & emulator.",
        }

    avd_cfg, sys_img = avd_paths(avd_name)
    if not avd_cfg.is_file() or not (sys_img and sys_img.is_file()):
        if auto_install:
            inst = tool_emulator_install_release({"avd_name": avd_name})
            if not inst.get("ok"):
                return inst
        else:
            return {
                "ok": False,
                "error": f"TraceAOSP AVD '{avd_name}' or system image is not installed yet.",
                "avd_installed": avd_cfg.is_file(),
                "system_image_installed": bool(sys_img and sys_img.is_file()),
                "hint": "Call emulator_install_release() to download and install the latest TraceAOSP image automatically.",
            }

    log_file = Path.home() / ".android" / "avd" / f"{avd_name}.avd" / "emulator.log"
    if not is_qemu_running(avd_name):
        log_file.parent.mkdir(parents=True, exist_ok=True)
        with open(log_file, "wb") as lf:
            subprocess.Popen(
                [emu, "-avd", avd_name, "-no-snapshot-load", "-gpu", gpu_mode],
                stdin=subprocess.DEVNULL,
                stdout=lf,
                stderr=lf,
                start_new_session=True,
            )
        _EMULATOR_STARTED_AVD = avd_name

    deadline = time.time() + max(wait_seconds, 30)
    booted_serial: Optional[str] = None
    while time.time() < deadline:
        devices = list_adb_devices()
        cand = pick_active_serial(devices)
        if cand:
            rc, out, _ = run_cmd([adb, "-s", cand, "shell", "getprop", "sys.boot_completed"], timeout=5.0)
            if rc == 0 and out.strip() == "1":
                booted_serial = cand
                break
        time.sleep(2.0)

    if not booted_serial:
        return {
            "ok": False,
            "error": f"Timed out waiting for AVD '{avd_name}' boot (sys.boot_completed=1).",
            "log_file": str(log_file),
        }

    _ACTIVE_SERIAL = booted_serial
    mcp_deadline = time.time() + 30.0
    health = None
    while time.time() < mcp_deadline:
        health = forward_mcp_port(booted_serial, DEFAULT_PORT)
        if health:
            break
        time.sleep(1.0)

    if not health:
        return {
            "ok": False,
            "error": f"AVD '{avd_name}' ({booted_serial}) booted, but trace_mcpd did not respond on port 60149/60148.",
            "serial": booted_serial,
            "log_file": str(log_file),
        }

    maybe_refresh_live_schema(DEFAULT_PORT)
    res_boot: Dict[str, Any] = {
        "ok": True,
        "already_running": False,
        "avd_name": avd_name,
        "gpu_mode": gpu_mode,
        "serial": booted_serial,
        "local_port": DEFAULT_PORT,
        "mcp_health": health,
    }
    if isinstance(health, dict) and health.get("active_session"):
        res_boot["session_note"] = (
            "mcp_health.active_session is carried over from the previous boot's persisted config.json; "
            "call trace_set_config(target_package=..., new_session=true) to create a fresh session directory."
        )
    _maybe_add_reminder(res_boot)
    return res_boot


def tool_emulator_stop(args: Dict[str, Any]) -> Dict[str, Any]:
    global _EMULATOR_STARTED_AVD, _REMINDER_SHOWN
    _REMINDER_SHOWN = False
    adb = find_adb()
    avd_name = args.get("avd_name") or DEFAULT_AVD
    req_serial = args.get("serial")
    devices = list_adb_devices()
    targets = [req_serial] if req_serial else [d["serial"] for d in devices if d["serial"].startswith("emulator-")]

    killed: List[str] = []
    if adb:
        for s in targets:
            run_cmd([adb, "-s", s, "emu", "kill"], timeout=8.0)
            killed.append(s)

    for _ in range(15):
        if not is_qemu_running(avd_name):
            break
        time.sleep(1.0)

    still_running = is_qemu_running(avd_name)
    if still_running:
        run_cmd(["pkill", "-f", f"qemu-system.*{avd_name}"], timeout=5.0)
        time.sleep(1.0)
        still_running = is_qemu_running(avd_name)

    if not still_running and _EMULATOR_STARTED_AVD == avd_name:
        _EMULATOR_STARTED_AVD = None

    physical = [d["serial"] for d in devices if d.get("state") == "device" and not is_emulator_serial(d["serial"])]
    res: Dict[str, Any] = {
        "ok": not still_running,
        "killed_serials": killed,
        "qemu_still_running": still_running,
    }
    if physical:
        res["skipped_physical_devices"] = physical
    return res


def tool_emulator_devices(args: Dict[str, Any]) -> Dict[str, Any]:
    global _ACTIVE_SERIAL
    adb = find_adb()
    select_serial = args.get("select_serial")
    devices = list_adb_devices()
    enriched: List[Dict[str, Any]] = []
    for d in devices:
        item = dict(d)
        if adb and d.get("state") == "device":
            _, model, _ = run_cmd([adb, "-s", d["serial"], "shell", "getprop", "ro.product.model"], timeout=4.0)
            _, abi, _ = run_cmd([adb, "-s", d["serial"], "shell", "getprop", "ro.product.cpu.abilist"], timeout=4.0)
            item["model"] = model.strip()
            item["abi"] = abi.strip()
        enriched.append(item)

    health = None
    if select_serial:
        online = [d["serial"] for d in devices if d.get("state") == "device"]
        if select_serial not in online:
            return {"ok": False, "error": f"Serial '{select_serial}' not online.", "devices": enriched}
        _ACTIVE_SERIAL = select_serial
        health = forward_mcp_port(select_serial, DEFAULT_PORT)
    else:
        pick_active_serial(devices)
        health = check_mcp_health(DEFAULT_PORT, timeout=1.5)
        if not health and _ACTIVE_SERIAL:
            health = forward_mcp_port(_ACTIVE_SERIAL, DEFAULT_PORT, health_timeout=2.0)

    return {
        "ok": True,
        "active_serial": _ACTIVE_SERIAL,
        "local_port": DEFAULT_PORT,
        "mcp_reachable": bool(health),
        "mcp_health": health,
        "devices": enriched,
    }


def list_third_party_packages(adb: str, serial: str) -> set:
    rc, out, _ = run_adb_cmd(adb, ["shell", "pm", "list", "packages", "-3"], serial=serial, timeout=10.0, retries=3)
    pkgs = set()
    if rc == 0:
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("package:"):
                pkgs.add(line[len("package:") :])
    return pkgs


def tool_emulator_install_apk(args: Dict[str, Any]) -> Dict[str, Any]:
    apk_raw = (args.get("apk_path") or "").strip()
    if not apk_raw:
        return {"ok": False, "error": "apk_path is required"}
    apk_path = Path(os.path.expanduser(apk_raw)).resolve()
    if not apk_path.exists():
        return {"ok": False, "error": f"APK path does not exist: {apk_path}"}

    grant = bool(args.get("grant_permissions", True))
    reinstall = bool(args.get("reinstall", True))

    ready, err = ensure_device_ready(auto_start=AUTO_START)
    if not ready:
        return {"ok": False, "error": err}

    adb = find_adb()
    serial = pick_active_serial()
    if not adb or not serial:
        return {"ok": False, "error": "No online adb device found after wake."}

    before_pkgs = list_third_party_packages(adb, serial)
    flags = []
    if reinstall:
        flags.append("-r")
    if grant:
        flags.append("-g")

    tmp_dir: Optional[str] = None
    try:
        apk_files: List[str] = []
        if apk_path.is_dir():
            apk_files = sorted(str(p) for p in apk_path.glob("*.apk"))
        elif apk_path.suffix.lower() in (".apks", ".xapk", ".zip"):
            tmp_dir = tempfile.mkdtemp(prefix="traceaosp_apks_")
            with zipfile.ZipFile(apk_path, "r") as zf:
                for name in zf.namelist():
                    if name.lower().endswith(".apk") and not name.startswith("__MACOSX"):
                        extracted = zf.extract(name, tmp_dir)
                        apk_files.append(extracted)
            apk_files.sort()
        else:
            apk_files = [str(apk_path)]

        if not apk_files:
            return {"ok": False, "error": f"No .apk files found in {apk_path}"}

        if len(apk_files) == 1:
            adb_install_args = ["install"] + flags + [apk_files[0]]
        else:
            adb_install_args = ["install-multiple"] + flags + apk_files

        rc, out, err_s = run_adb_cmd(adb, adb_install_args, serial=serial, timeout=180.0, retries=2)
        after_pkgs = list_third_party_packages(adb, serial)
        new_pkgs = sorted(after_pkgs - before_pkgs)

        # Fallback: try aapt2 dump badging on first apk to identify package name on reinstalls.
        parsed_pkg: Optional[str] = None
        sdk = find_sdk_root()
        if sdk and apk_files:
            bt_dir = sdk / "build-tools"
            if bt_dir.is_dir():
                aapts = sorted(bt_dir.glob("*/aapt2"))
                if aapts:
                    arc, aout, _ = run_cmd([str(aapts[-1]), "dump", "packagename", apk_files[0]], timeout=10.0)
                    if arc == 0 and aout.strip():
                        parsed_pkg = aout.strip().splitlines()[0].strip()

        return {
            "ok": rc == 0 and "Success" in out,
            "serial": serial,
            "apk_files_count": len(apk_files),
            "package_name": parsed_pkg or (new_pkgs[0] if new_pkgs else None),
            "newly_installed_packages": new_pkgs,
            "stdout": out.strip(),
            "stderr": err_s.strip(),
        }
    finally:
        if tmp_dir:
            shutil.rmtree(tmp_dir, ignore_errors=True)


def _resolve_github_token() -> Optional[str]:
    tok = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GITHUB_PERSONAL_ACCESS_TOKEN") or "").strip()
    if tok:
        return tok
    gh = shutil.which("gh")
    if gh:
        rc, out, _ = run_cmd([gh, "auth", "token"], timeout=5.0)
        if rc == 0 and out.strip():
            return out.strip().splitlines()[0].strip()
    git = shutil.which("git")
    if git:
        try:
            env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
            proc = subprocess.run(
                [git, "credential", "fill"],
                input="protocol=https\nhost=github.com\n\n",
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=5.0,
                env=env,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    if line.startswith("password="):
                        val = line.split("=", 1)[1].strip()
                        if val:
                            return val
        except Exception:
            pass
    return None


def tool_emulator_install_release(args: Dict[str, Any]) -> Dict[str, Any]:
    tag = (args.get("tag") or "").strip()
    avd_name = args.get("avd_name") or DEFAULT_AVD
    wipe = bool(args.get("wipe", False))
    archive_raw = (args.get("archive_path") or "").strip()

    install_script = REPO_DIR / "scripts" / "install_mac_arm64_avd.sh"
    if not install_script.is_file():
        return {"ok": False, "error": f"Install script not found: {install_script}"}

    def file_sha256(p: Path) -> str:
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest().lower()

    expected_sha: Optional[str] = None
    rel_tag = tag or "local"

    if archive_raw:
        archive = Path(os.path.expanduser(archive_raw)).resolve()
        if not archive.is_file():
            return {"ok": False, "error": f"archive_path does not exist: {archive}"}
    else:
        api_url = (
            f"https://api.github.com/repos/{GITHUB_REPO}/releases/tags/{tag}"
            if tag
            else f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
        )
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "TraceAOSP-Bridge"}
        gh_tok = _resolve_github_token()
        if gh_tok:
            headers["Authorization"] = f"Bearer {gh_tok}"

        rel: Optional[Dict[str, Any]] = None
        last_err = ""
        try:
            req = urllib.request.Request(api_url, headers=headers)
            with urllib.request.urlopen(req, timeout=20.0) as resp:
                rel = json.loads(resp.read().decode("utf-8"))
        except Exception as e:
            last_err = str(e)
            gh = shutil.which("gh")
            if gh:
                cmd = [gh, "release", "view"] + ([tag] if tag else []) + [
                    "-R", GITHUB_REPO, "--json", "tagName,body,assets"
                ]
                rc, out, err_s = run_cmd(cmd, timeout=20.0)
                if rc == 0 and out.strip():
                    raw_rel = json.loads(out)
                    rel = {
                        "tag_name": raw_rel.get("tagName"),
                        "body": raw_rel.get("body", ""),
                        "assets": [
                            {
                                "name": a.get("name"),
                                "browser_download_url": a.get("url"),
                                "url": a.get("apiUrl") or a.get("url"),
                            }
                            for a in raw_rel.get("assets", [])
                        ],
                    }
                else:
                    last_err = f"{last_err}; gh fallback failed: {err_s.strip()}"

        if not rel:
            return {
                "ok": False,
                "error": f"Failed to query GitHub release ({api_url}): {last_err}",
                "hint": "For private repos, set GITHUB_TOKEN, run 'gh auth login', or pass local archive_path.",
            }

        rel_tag = rel.get("tag_name") or tag or "latest"
        body = rel.get("body") or ""
        sha_match = re.search(r"([0-9a-fA-F]{64})\s+traceaosp-android11-arm64-mac\.tar\.gz", body)
        expected_sha = sha_match.group(1).lower() if sha_match else None

        asset_browser_url = None
        asset_api_url = None
        for a in rel.get("assets", []):
            if a.get("name") == "traceaosp-android11-arm64-mac.tar.gz":
                asset_browser_url = a.get("browser_download_url")
                asset_api_url = a.get("url")
                break
        if not asset_browser_url and not asset_api_url:
            return {"ok": False, "error": f"Release '{rel_tag}' has no traceaosp-android11-arm64-mac.tar.gz asset."}

        dl_dir = Path.home() / "Downloads"
        dl_dir.mkdir(parents=True, exist_ok=True)
        archive = dl_dir / f"traceaosp-android11-arm64-mac-{rel_tag}.tar.gz"

        need_dl = True
        if archive.is_file() and expected_sha and file_sha256(archive) == expected_sha:
            need_dl = False

        if need_dl:
            downloaded = False
            dl_err = ""
            if gh_tok and asset_api_url:
                # Private GitHub release assets require the API URL with Accept: application/octet-stream
                # and curl --location-trusted=off (default) so Authorization isn't leaked to S3 redirect.
                rc, _, derr = run_cmd(
                    [
                        "curl", "-sSfL",
                        "-H", f"Authorization: Bearer {gh_tok}",
                        "-H", "Accept: application/octet-stream",
                        asset_api_url,
                        "-o", str(archive),
                    ],
                    timeout=600.0,
                )
                if rc == 0:
                    downloaded = True
                else:
                    dl_err = derr.strip()
            if not downloaded and asset_browser_url:
                rc, _, derr = run_cmd(["curl", "-sSfL", asset_browser_url, "-o", str(archive)], timeout=600.0)
                if rc == 0:
                    downloaded = True
                else:
                    dl_err = derr.strip()
            if not downloaded:
                gh = shutil.which("gh")
                if gh:
                    rc, _, derr = run_cmd(
                        [
                            gh, "release", "download", rel_tag,
                            "-R", GITHUB_REPO,
                            "-p", "traceaosp-android11-arm64-mac.tar.gz",
                            "-O", str(archive), "--clobber",
                        ],
                        timeout=600.0,
                    )
                    if rc == 0:
                        downloaded = True
                    else:
                        dl_err = derr.strip()
            if not downloaded:
                return {"ok": False, "error": f"Failed to download release asset for '{rel_tag}': {dl_err}"}

    actual_sha = file_sha256(archive)
    if expected_sha and actual_sha != expected_sha:
        return {
            "ok": False,
            "error": f"SHA-256 mismatch for {archive}: expected {expected_sha}, got {actual_sha}",
        }

    # Stop running emulator before swapping system image.
    if is_qemu_running(avd_name):
        tool_emulator_stop({"avd_name": avd_name})

    cmd = ["bash", str(install_script), str(archive), avd_name]
    if wipe:
        cmd.append("--wipe")
    rc, out, err = run_cmd(cmd, timeout=300.0)
    return {
        "ok": rc == 0,
        "tag": rel_tag,
        "archive": str(archive),
        "sha256": actual_sha,
        "sha256_verified": bool(expected_sha),
        "avd_name": avd_name,
        "output_tail": "\n".join(out.splitlines()[-15:]),
        "stderr": err.strip() if rc != 0 else "",
    }


HOST_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "emulator_status",
        "description": (
            "Check TraceAOSP host & device readiness: whether Android SDK and the custom TraceAOSP_ARM64 AVD "
            "image are installed, whether the emulator or a real TraceAOSP device is running, and whether on-device "
            "trace_mcpd (port 60149) is healthy. Always works even when the emulator is powered off."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "avd_name": {
                    "type": "string",
                    "description": f"AVD name to inspect (default '{DEFAULT_AVD}')",
                }
            },
        },
    },
    {
        "name": "emulator_start",
        "description": (
            "Proactively boot our custom-compiled TraceAOSP Android 11 emulator (TraceAOSP_ARM64), wait for "
            "sys.boot_completed=1, forward localhost:60149 -> device:60149, and verify trace_mcpd is ready. "
            "Safe to call if already running (returns immediately). "
            "MANDATORY: After finishing your task with the emulator, you MUST call emulator_stop() to shut it down "
            "unless the user explicitly asks to keep it running."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "avd_name": {
                    "type": "string",
                    "description": f"AVD name to start (default '{DEFAULT_AVD}')",
                },
                "gpu_mode": {
                    "type": "string",
                    "description": f"Emulator GPU mode (default '{DEFAULT_GPU}', avoids Apple Metal video-decode hangs)",
                },
                "wait_seconds": {
                    "type": "integer",
                    "description": "Max seconds to wait for Android boot (default 120)",
                },
                "auto_install_if_missing": {
                    "type": "boolean",
                    "description": "If true and the TraceAOSP AVD is not installed yet, download and install the latest GitHub Release first (default false)",
                },
            },
        },
    },
    {
        "name": "emulator_stop",
        "description": (
            "Gracefully power off the running TraceAOSP Android emulator. "
            "REQUIRED at the end of every task that started or used the emulator so it is not left running "
            "in the background (unless the user explicitly asked to keep it open)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "serial": {"type": "string", "description": "Optional emulator serial (e.g. 'emulator-5554')"},
                "avd_name": {"type": "string", "description": f"AVD name (default '{DEFAULT_AVD}')"},
            },
        },
    },
    {
        "name": "emulator_devices",
        "description": (
            "List all connected Android emulators and physical TraceAOSP devices (e.g. Pixel 2) via adb, "
            "with model & ABI info, and optionally select which serial receives port 60149 MCP forwarding."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "select_serial": {
                    "type": "string",
                    "description": "Optional adb serial to switch active target and re-forward port 60149",
                }
            },
        },
    },
    {
        "name": "emulator_install_apk",
        "description": (
            "Install a local Android .apk, split-APK directory, or .apks/.xapk bundle onto the TraceAOSP emulator/device "
            "(auto-starts the emulator if powered off) and return the installed package name so you can launch/trace it."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {
                    "type": "string",
                    "description": "Absolute or ~/ path to an .apk file, directory of split .apk files, or .apks/.xapk bundle",
                },
                "grant_permissions": {
                    "type": "boolean",
                    "description": "Auto-grant runtime permissions via adb install -g (default true)",
                },
                "reinstall": {
                    "type": "boolean",
                    "description": "Replace existing app keeping data via adb install -r (default true)",
                },
            },
            "required": ["apk_path"],
        },
    },
    {
        "name": "emulator_install_release",
        "description": (
            "Download the latest (or specified tag) TraceAOSP Android 11 ARM64 system image from GitHub Releases, "
            "verify SHA-256, and install/upgrade the TraceAOSP_ARM64 AVD (preserving installed apps unless wipe=true)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tag": {"type": "string", "description": "Optional release tag (e.g. 'v0.3.1'); defaults to latest release"},
                "archive_path": {"type": "string", "description": "Optional local path to an already-downloaded traceaosp-android11-arm64-mac*.tar.gz archive"},
                "avd_name": {"type": "string", "description": f"AVD name (default '{DEFAULT_AVD}')"},
                "wipe": {"type": "boolean", "description": "Recreate AVD and wipe userdata (default false, keeps installed apps)"},
            },
        },
    },
]

def _handle_pull_artifacts(args: Dict[str, Any]) -> Dict[str, Any]:
    ready, err = ensure_device_ready(auto_start=AUTO_START)
    if not ready:
        return {"ok": False, "error": err}
    health = check_mcp_health(DEFAULT_PORT, timeout=1.5) or {}
    return static_tools.tool_emulator_pull_artifacts(
        args,
        adb=find_adb(),
        serial=pick_active_serial(),
        active_session=health.get("active_session"),
        mcp_port=DEFAULT_PORT,
    )


def _handle_static_so_inspect(args: Dict[str, Any]) -> Dict[str, Any]:
    return static_tools.tool_static_so_inspect(args, sdk_root=find_sdk_root())


HOST_TOOLS = HOST_TOOLS + static_tools.STATIC_HOST_TOOLS

HOST_DISPATCH = {
    "emulator_status": tool_emulator_status,
    "emulator_start": tool_emulator_start,
    "emulator_stop": tool_emulator_stop,
    "emulator_devices": tool_emulator_devices,
    "emulator_install_apk": tool_emulator_install_apk,
    "emulator_install_release": tool_emulator_install_release,
    "emulator_pull_artifacts": _handle_pull_artifacts,
    "static_dex_search": static_tools.tool_static_dex_search,
    "static_dex_decompile": static_tools.tool_static_dex_decompile,
    "static_so_inspect": _handle_static_so_inspect,
    "re_diff_samples": static_tools.tool_re_diff_samples,
    "re_inspect_cpp_buffer": static_tools.tool_re_inspect_cpp_buffer,
    "re_deobf_asm_trace": static_tools.tool_re_deobf_asm_trace,
    "re_taint_trace": static_tools.tool_re_taint_trace,
}


# ======================== Auto-Wake Device Proxy ========================


def ensure_device_ready(auto_start: bool = AUTO_START) -> Tuple[bool, str]:
    # 1. Fast path: already connected & healthy (~2ms).
    if check_mcp_health(DEFAULT_PORT, timeout=1.5):
        return True, ""

    # 2. Self-heal adb forward if a booted physical device or emulator is online.
    devices = list_adb_devices()
    serial = pick_active_serial(devices)
    if serial:
        is_phys = not is_emulator_serial(serial)
        for attempt in range(2):
            if forward_mcp_port(serial, DEFAULT_PORT, health_timeout=2.5):
                return True, ""
            if attempt == 0:
                time.sleep(0.5)
        if is_phys:
            # Never fall through to AVD auto-wake / "AVD not installed" when a physical phone is connected!
            return (
                False,
                f"Physical TraceAOSP device '{serial}' is connected via adb, but trace_mcpd did not respond on port {DEFAULT_PORT} (it may be busy or restarting). Retry or call emulator_status().",
            )

    # 2b. Guard against transient USB/ADB hiccups on a physical phone (offline / unauthorized / reconnecting).
    phys_any = [d for d in devices if not is_emulator_serial(d.get("serial"))]
    prev_was_phys = bool(_ACTIVE_SERIAL and not is_emulator_serial(_ACTIVE_SERIAL))
    if phys_any or prev_was_phys:
        time.sleep(1.0)
        devices2 = list_adb_devices()
        serial2 = pick_active_serial(devices2)
        if serial2 and not is_emulator_serial(serial2):
            if forward_mcp_port(serial2, DEFAULT_PORT, health_timeout=2.5):
                return True, ""
            return (
                False,
                f"Physical TraceAOSP device '{serial2}' is connected via adb, but trace_mcpd did not respond on port {DEFAULT_PORT}. Retry or call emulator_status().",
            )
        phys_any2 = [d for d in devices2 if not is_emulator_serial(d.get("serial"))]
        if phys_any2:
            d0 = phys_any2[0]
            return (
                False,
                f"Physical device '{d0.get('serial')}' is currently in adb state '{d0.get('state')}' (not ready). Check USB connection or unlock/authorize the phone, then retry.",
            )

    # 3. Auto-Wake: if no physical device is attached and emulator is powered off, boot AVD if installed!
    if auto_start:
        avd_cfg, sys_img = avd_paths(DEFAULT_AVD)
        if avd_cfg.is_file() and sys_img and sys_img.is_file():
            log_err(f"On-device trace_mcpd unreachable; auto-waking AVD '{DEFAULT_AVD}'...")
            res = tool_emulator_start({"avd_name": DEFAULT_AVD})
            if res.get("ok"):
                return True, ""
            return False, f"Auto-wake of AVD '{DEFAULT_AVD}' failed: {res.get('error', 'unknown error')}"
        if prev_was_phys:
            return (
                False,
                f"Previously active physical device '{_ACTIVE_SERIAL}' is no longer visible via adb and no local AVD is installed. Reconnect USB or run emulator_devices().",
            )
        return (
            False,
            f"No TraceAOSP physical device is connected via adb and AVD '{DEFAULT_AVD}' is not installed yet. Connect a TraceAOSP phone via USB, or call emulator_install_release() + emulator_start().",
        )

    return (
        False,
        f"TraceAOSP device MCP is unreachable on 127.0.0.1:{DEFAULT_PORT}. Call emulator_status() or emulator_start() first.",
    )


_REBOOT_PROFILE_TOOLS = {
    "device_new_identity",
    "device_profile_manage",
    "device_profile_reset",
}


def _wait_for_device_reboot_and_reconnect(
    serial: Optional[str], timeout_sec: float = 120.0
) -> Dict[str, Any]:
    """Wait for a reboot-scheduled TraceAOSP device (emulator or USB Pixel 2) to reboot,
    finish sys.boot_completed=1, re-forward port 60149, and return live post-boot props."""
    adb = find_adb()
    if not adb:
        return {"reboot_completed": False, "reconnect_error": "adb not found on host"}

    start = time.monotonic()
    target_serial = serial or pick_active_serial()
    saw_down = False
    issued_fallback_reboot = False

    # Phase 1: Confirm the device actually begins rebooting (up to 15s).
    while time.monotonic() - start < 15.0:
        time.sleep(0.8)
        health = check_mcp_health(DEFAULT_PORT, timeout=0.8)
        if health is None:
            saw_down = True
            break
        if target_serial:
            rc, out, _ = run_cmd(
                [adb, "-s", target_serial, "shell", "getprop", "sys.boot_completed"],
                timeout=3.0,
            )
            if rc != 0 or out.strip() != "1":
                saw_down = True
                break
        if not issued_fallback_reboot and (time.monotonic() - start) >= 4.0 and target_serial:
            # Fallback in case svc power reboot was delayed on a headless emulator
            log_err(f"Issuing fallback `adb -s {target_serial} reboot` for device profile switch...")
            run_cmd([adb, "-s", target_serial, "reboot"], timeout=10.0)
            issued_fallback_reboot = True

    # Phase 2: Wait for adb online + sys.boot_completed=1 + trace_mcpd health.
    deadline = start + timeout_sec
    last_err = "timed out waiting for device reboot"
    did_cold_restart = False
    while time.monotonic() < deadline:
        time.sleep(1.5)
        # On Android Emulator (QEMU), warm `svc power reboot` / `adb reboot` can occasionally hang
        # inside QEMU reset. If still not booted after 35s, perform a clean cold QEMU restart.
        if (
            not did_cold_restart
            and is_emulator_serial(target_serial)
            and (time.monotonic() - start) >= 35.0
        ):
            did_cold_restart = True
            log_err(f"Emulator '{target_serial}' warm reboot stalled after 35s; performing clean cold restart...")
            tool_emulator_stop({"serial": target_serial, "avd_name": DEFAULT_AVD})
            boot_res = tool_emulator_start({"avd_name": DEFAULT_AVD, "wait_seconds": 90})
            if boot_res.get("ok"):
                cur_serial = boot_res.get("serial") or target_serial
                props: Dict[str, str] = {}
                for k in (
                    "ro.product.brand",
                    "ro.product.manufacturer",
                    "ro.product.model",
                    "ro.product.device",
                    "ro.build.fingerprint",
                    "ro.serialno",
                    "ro.build.tags",
                    "ro.build.type",
                    "persist.sys.timezone",
                    "persist.sys.locale",
                ):
                    prc, pout, _ = run_cmd(
                        [adb, "-s", cur_serial, "shell", "getprop", k],
                        timeout=3.0,
                    )
                    if prc == 0:
                        props[k] = pout.strip()
                return {
                    "reboot_completed": True,
                    "saw_reboot_transition": True,
                    "used_cold_emulator_restart": True,
                    "boot_elapsed_sec": round(time.monotonic() - start, 1),
                    "serial": cur_serial,
                    "post_boot_live_props": props,
                }
            last_err = f"cold emulator restart failed: {boot_res.get('error', 'unknown')}"
            break

        devices = list_adb_devices()
        online = [d["serial"] for d in devices if d.get("state") == "device"]
        cur_serial = None
        if target_serial and target_serial in online:
            cur_serial = target_serial
        elif online:
            cur_serial = online[0]
        if not cur_serial:
            last_err = "device offline during reboot"
            continue

        rc, out, _ = run_cmd(
            [adb, "-s", cur_serial, "shell", "getprop", "sys.boot_completed"],
            timeout=5.0,
        )
        if rc != 0 or out.strip() != "1":
            last_err = "waiting for sys.boot_completed=1"
            continue

        health = forward_mcp_port(cur_serial, DEFAULT_PORT, health_timeout=2.5)
        if health:
            props: Dict[str, str] = {}
            for k in (
                "ro.product.brand",
                "ro.product.manufacturer",
                "ro.product.model",
                "ro.product.device",
                "ro.build.fingerprint",
                "ro.serialno",
                "ro.build.tags",
                "ro.build.type",
                "persist.sys.timezone",
                "persist.sys.locale",
            ):
                prc, pout, _ = run_cmd(
                    [adb, "-s", cur_serial, "shell", "getprop", k],
                    timeout=3.0,
                )
                if prc == 0:
                    props[k] = pout.strip()
            return {
                "reboot_completed": True,
                "saw_reboot_transition": saw_down,
                "boot_elapsed_sec": round(time.monotonic() - start, 1),
                "serial": cur_serial,
                "post_boot_live_props": props,
            }
        last_err = "device booted; waiting for trace_mcpd on port 60149"

    return {
        "reboot_completed": False,
        "boot_elapsed_sec": round(time.monotonic() - start, 1),
        "reconnect_error": last_err,
    }


def _transcode_inline_image(
    png_bytes: bytes,
    fmt: str,
    max_width: int,
    quality: int,
) -> Optional[Tuple[bytes, str]]:
    """Transcode/resize inline PNG screenshot on host (macOS `sips` or Pillow fallback) to keep
    MCP image responses compact (~40-80 KB JPEG instead of 1.5-1.9 MB PNG)."""
    fmt_l = fmt.lower()
    if fmt_l == "jpg":
        fmt_l = "jpeg"
    if fmt_l not in ("jpeg", "png"):
        fmt_l = "jpeg"
    quality = max(30, min(95, quality))

    # Fast path: macOS built-in `sips` (zero pip dependencies, ~25ms).
    sips = shutil.which("sips")
    if sips:
        tmp_dir = tempfile.mkdtemp(prefix="traceaosp_shot_")
        try:
            src_p = Path(tmp_dir) / "in.png"
            dst_ext = "jpg" if fmt_l == "jpeg" else "png"
            dst_p = Path(tmp_dir) / f"out.{dst_ext}"
            src_p.write_bytes(png_bytes)
            cmd = [sips]
            if max_width > 0:
                cmd += ["--resampleWidth", str(max_width)]
            if fmt_l == "jpeg":
                cmd += ["-s", "format", "jpeg", "-s", "formatOptions", str(quality)]
            else:
                cmd += ["-s", "format", "png"]
            cmd += [str(src_p), "--out", str(dst_p)]
            rc, _, _ = run_cmd(cmd, timeout=10.0)
            if rc == 0 and dst_p.is_file() and dst_p.stat().st_size > 0:
                return dst_p.read_bytes(), f"image/{fmt_l}"
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    # Portable fallback: Pillow (if installed in Python environment).
    try:
        from PIL import Image  # type: ignore

        im = Image.open(io.BytesIO(png_bytes))
        if max_width > 0 and im.width > max_width:
            new_h = max(1, int(round(im.height * (max_width / float(im.width)))))
            im = im.resize((max_width, new_h), Image.LANCZOS)
        buf = io.BytesIO()
        if fmt_l == "jpeg":
            if im.mode != "RGB":
                im = im.convert("RGB")
            im.save(buf, format="JPEG", quality=quality, optimize=True)
        else:
            im.save(buf, format="PNG", optimize=True)
        return buf.getvalue(), f"image/{fmt_l}"
    except Exception:
        return None


def _optimize_screenshot_result(result: Dict[str, Any], arguments: Dict[str, Any]) -> None:
    if not isinstance(result, dict) or result.get("isError"):
        return
    content = result.get("content")
    if not isinstance(content, list) or len(content) < 2:
        return
    fmt_raw = arguments.get("format")
    fmt = (str(fmt_raw).strip().lower() if fmt_raw else "jpeg")
    if fmt == "jpg":
        fmt = "jpeg"
    if "max_width" in arguments and arguments.get("max_width") is not None:
        max_width = int(arguments.get("max_width") or 0)
    else:
        max_width = 720 if fmt == "jpeg" else 0
    quality = int(arguments.get("quality") or 75)

    # If user explicitly asked for untouched full-res PNG, skip transcode.
    if fmt == "png" and max_width <= 0:
        return

    img_block = None
    txt_block = None
    for blk in content:
        if isinstance(blk, dict):
            if blk.get("type") == "image" and blk.get("data"):
                img_block = blk
            elif blk.get("type") == "text" and txt_block is None:
                txt_block = blk
    if not img_block:
        return

    try:
        raw_png = base64.b64decode(img_block["data"])
    except Exception:
        return

    out = _transcode_inline_image(raw_png, fmt=fmt, max_width=max_width, quality=quality)
    if not out:
        return
    new_bytes, new_mime = out
    img_block["mimeType"] = new_mime
    img_block["data"] = base64.b64encode(new_bytes).decode("ascii")

    if txt_block:
        try:
            meta = json.loads(txt_block.get("text", "{}"))
            if isinstance(meta, dict):
                meta["inline_format"] = new_mime
                meta["inline_bytes"] = len(new_bytes)
                if max_width > 0:
                    meta["inline_max_width"] = max_width
                txt_block["text"] = json.dumps(meta, ensure_ascii=False)
        except Exception:
            pass


def _is_transient_http_transport_error(exc: Exception) -> bool:
    """True when the local adb-forwarded TCP tunnel dropped (e.g. adbd restarted after `adb root`)
    rather than a slow RPC timeout."""
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return False
    if isinstance(exc, urllib.error.URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, (socket.timeout, TimeoutError)):
            return False
        return True
    return isinstance(
        exc,
        (
            http.client.RemoteDisconnected,
            http.client.BadStatusLine,
            http.client.IncompleteRead,
            ConnectionResetError,
            ConnectionRefusedError,
            BrokenPipeError,
        ),
    )


def forward_device_tool_call(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    ready, err = ensure_device_ready(auto_start=AUTO_START)
    if not ready:
        return {
            "isError": True,
            "content": [{"type": "text", "text": json.dumps({"error": err}, ensure_ascii=False)}],
        }

    pre_serial = pick_active_serial()
    payload = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": int(time.time() * 1000) & 0x7FFFFFFF,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    ).encode("utf-8")

    last_exc: Optional[Exception] = None
    for attempt in range(2):
        req = urllib.request.Request(
            f"http://127.0.0.1:{DEFAULT_PORT}/mcp",
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        try:
            with _NO_PROXY_OPENER.open(req, timeout=120.0) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                if "result" in data:
                    result = data["result"]
                    if name == "device_screenshot":
                        _optimize_screenshot_result(result, arguments)
                    if (
                        name in _REBOOT_PROFILE_TOOLS
                        and arguments.get("wait_for_boot", True) is not False
                        and isinstance(result, dict)
                        and not result.get("isError")
                        and isinstance(result.get("content"), list)
                        and result["content"]
                    ):
                        first = result["content"][0]
                        if isinstance(first, dict) and first.get("type") == "text":
                            try:
                                parsed = json.loads(first.get("text", ""))
                                if isinstance(parsed, dict) and parsed.get("reboot_scheduled") is True:
                                    log_err(
                                        f"Tool '{name}' scheduled reboot; waiting for device to boot and reconnecting..."
                                    )
                                    boot_info = _wait_for_device_reboot_and_reconnect(pre_serial)
                                    parsed.update(boot_info)
                                    first["text"] = json.dumps(parsed, ensure_ascii=False, indent=2)
                            except Exception:
                                pass
                    return result
                if "error" in data:
                    return {
                        "isError": True,
                        "content": [{"type": "text", "text": json.dumps(data["error"], ensure_ascii=False)}],
                    }
                return {
                    "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
                }
        except Exception as e:
            last_exc = e
            if attempt == 0 and _is_transient_http_transport_error(e):
                # Self-heal adb forward drop (e.g. external `adb root` restarted adbd) and retry once.
                log_err(f"Transient MCP tunnel error on '{name}': {e}; re-forwarding adb port and retrying...")
                time.sleep(0.5)
                ser = pre_serial or pick_active_serial()
                adb = find_adb()
                if adb and ser:
                    run_cmd([adb, "-s", ser, "wait-for-device"], timeout=5.0)
                    if forward_mcp_port(ser, DEFAULT_PORT, health_timeout=2.5):
                        continue
            break

    return {
        "isError": True,
        "content": [
            {
                "type": "text",
                "text": json.dumps(
                    {
                        "error": f"Failed to invoke on-device tool '{name}': {last_exc}",
                        "hint": "Call emulator_status() to check emulator health or emulator_start() to reconnect.",
                    },
                    ensure_ascii=False,
                ),
            }
        ],
    }


# ======================== MCP Stdio JSON-RPC Loop ========================


def build_instructions() -> str:
    _, dev_instr = load_offline_device_schema()
    host_prefix = (
        "TraceAOSP Host Auto-Wake Bridge is active (always-online even before the emulator boots).\n"
        "MANDATORY HOST-SIDE ANALYSIS RULE (NEVER ANALYZE LOGS OR PACKET CAPTURES ON DEVICE):\n"
        "  - NEVER read, grep, parse, or analyze trace logs (asm_trace_*.jsonl, native/, java/, modules.jsonl, jni_map.jsonl) "
        "or packet/TLS captures (net/tls_flows*.jsonl, net/packets.jsonl, *.pcap) directly on the Android device "
        "(neither via on-device get_asm_trace/get_records/get_java_trace/get_tls_flows/net_get_packets/net_get_http_flows/search_all/slice_algo_trace/get_call_tree nor via adb shell).\n"
        "  - ALWAYS pull ALL trace logs, instruction traces, and network captures into the CURRENT WORKING DIRECTORY FIRST via "
        "emulator_pull_artifacts(session_logs=true, dest_dir='<current_working_dir>/trace_artifacts') (or omit dest_dir to default to ./trace_artifacts/<label>/ — NEVER pull to ~/TraceAOSP_Artifacts/), then run ALL log/packet/HTTP/TLS/OLLVM/taint analysis locally on the host "
        "(re_taint_trace, re_deobf_asm_trace, scripts/analyze_asm_trace.py, scripts/taint_asm_trace.py, local Python/ripgrep/tshark/Wireshark).\n"
        "Host lifecycle & pull tools:\n"
        "  - Call emulator_status() to check whether our custom TraceAOSP_ARM64 emulator/device is running.\n"
        "  - Call emulator_start() to proactively boot our custom-compiled TraceAOSP Android 11 system and forward port 60149 "
        "(calling any on-device tool also auto-wakes TraceAOSP_ARM64 automatically when installed).\n"
        "  - Call emulator_install_release() if the TraceAOSP system image is not installed or needs an upgrade.\n"
        "  - Call emulator_install_apk(apk_path=...) to install any local .apk / .apks / .xapk onto the phone.\n"
        "  - Call emulator_pull_artifacts(session_logs=true, dest_dir='<current_working_dir>/trace_artifacts') to pull the ENTIRE active session (native/, java/, net/ pcaps+tls+packets, dumps/ asm_trace+so+dex, modules.jsonl, jni_map.jsonl) into the current working directory BEFORE any analysis, or emulator_pull_artifacts(package=..., extract_libs=true, dest_dir='<current_working_dir>/trace_artifacts') for APKs/.so.\n"
        "  - For static analysis of pulled APKs/DEX/.so: if the `rea` MCP server is available, prefer `rea` for F5 pseudo-code & Xrefs; otherwise use built-in static_dex_search, static_dex_decompile (JADX CLI single-class), and static_so_inspect (ELF64/ELF32 symbols/strings/objdump) with zero GUI.\n"
        "  - Call emulator_devices(select_serial=...) to switch between an emulator and a physical TraceAOSP phone (e.g. Pixel 2).\n"
        "MANDATORY LIFECYCLE RULE:\n"
        "  - Whenever you finish using the Android emulator for the user's task, you MUST clean up hooks/pcap and call emulator_stop() BEFORE sending your final response so the emulator is never left running in the background (skip emulator_stop() ONLY if the user explicitly asks to keep the emulator open).\n\n"
    )
    return host_prefix + dev_instr


def handle_rpc(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    # Notifications have no id and require no response.
    if msg_id is None:
        return None

    if method == "initialize":
        proto = params.get("protocolVersion") or "2025-03-26"
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "trace_android", "version": "1.3.0-bridge"},
                "instructions": build_instructions(),
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"resources": []}}

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"prompts": []}}

    if method == "tools/list":
        maybe_refresh_live_schema(DEFAULT_PORT)
        dev_tools, _ = load_offline_device_schema()
        all_tools = filter_tools_for_profile(HOST_TOOLS + dev_tools)
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"tools": all_tools},
        }

    if method == "tools/call":
        name = params.get("name", "")
        arguments = params.get("arguments") or {}
        if name in HOST_DISPATCH:
            try:
                res = HOST_DISPATCH[name](arguments)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "isError": not res.get("ok", True),
                        "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                    },
                }
            except Exception as e:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(e)})}],
                    },
                }
        res = forward_device_tool_call(name, arguments)
        return {"jsonrpc": "2.0", "id": msg_id, "result": res}

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def read_mcp_message(stdin_buf) -> Tuple[Optional[Dict[str, Any]], bool]:
    """Reads one MCP JSON-RPC message; supports both newline-delimited JSON and Content-Length framing."""
    while True:
        line = stdin_buf.readline()
        if not line:
            return None, False
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = stdin_buf.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stdin_buf.read(length)
            return json.loads(body.decode("utf-8")), True
        return json.loads(stripped.decode("utf-8")), False


def write_mcp_message(stdout_buf, msg: Dict[str, Any], use_content_length: bool) -> None:
    raw = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if use_content_length:
        header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        stdout_buf.write(header + raw)
    else:
        stdout_buf.write(raw + b"\n")
    stdout_buf.flush()


def main() -> None:
    check_skill_sync_drift()
    stdin_buf = sys.stdin.buffer
    stdout_buf = sys.stdout.buffer
    try:
        while True:
            try:
                msg, use_cl = read_mcp_message(stdin_buf)
            except Exception as e:
                log_err(f"parse error: {e}")
                continue
            if msg is None:
                break
            resp = handle_rpc(msg)
            if resp is not None:
                write_mcp_message(stdout_buf, resp, use_cl)
    finally:
        if AUTO_STOP_ON_EXIT and _EMULATOR_STARTED_AVD and is_qemu_running(_EMULATOR_STARTED_AVD):
            log_err(f"MCP session ended; auto-stopping emulator '{_EMULATOR_STARTED_AVD}'...")
            try:
                tool_emulator_stop({"avd_name": _EMULATOR_STARTED_AVD})
            except Exception as e:
                log_err(f"auto-stop failed: {e}")


if __name__ == "__main__":
    main()
