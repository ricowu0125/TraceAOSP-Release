#!/usr/bin/env bash
# One-command setup for AI Agent users (Antigravity / agy, Claude Code, Cursor, Codex):
#   1. Registers the always-online Auto-Wake Stdio MCP Bridge (`mcp/trace_android_bridge.py`)
#      so the Agent sees all 67 tools (14 host/static/RE-macro + 53 on-device TraceAOSP tools,
#      or a focused subset when TRACEAOSP_TOOL_PROFILE=re|automation is explicitly configured)
#      even BEFORE the emulator is running, and can proactively boot TraceAOSP_ARM64!
#   2. Installs/syncs the `trace-android` Agent Skill (`SKILL.md`) across Antigravity,
#      Claude Code, Cursor, and Codex (`~/.agents/skills`).
#
# Usage: ./scripts/setup_agent.sh [--avd TraceAOSP_ARM64] [--port 60149] [--profile full|re|automation] [--install-avd] [--sync-skill]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BRIDGE_PY="$ROOT_DIR/mcp/trace_android_bridge.py"
SKILL_SRC="$ROOT_DIR/plugins/trace-android/skills/trace-android/SKILL.md"
AVD_NAME="TraceAOSP_ARM64"
LOCAL_PORT="60149"
TOOL_PROFILE="full"
INSTALL_AVD=0
SYNC_SKILL_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --avd) AVD_NAME="$2"; shift 2 ;;
    --port) LOCAL_PORT="$2"; shift 2 ;;
    --profile) TOOL_PROFILE="$2"; shift 2 ;;
    --install-avd) INSTALL_AVD=1; shift ;;
    --sync-skill) SYNC_SKILL_ONLY=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--avd TraceAOSP_ARM64] [--port 60149] [--profile full|re|automation] [--install-avd] [--sync-skill]"
      exit 0
      ;;
    *) echo "Unknown argument: $1"; exit 1 ;;
  esac
done

sync_skill_copies() {
  mkdir -p "$HOME/.gemini/config/skills/trace-android"
  cp "$SKILL_SRC" "$HOME/.gemini/config/skills/trace-android/SKILL.md"
  echo "  Synced Skill -> ~/.gemini/config/skills/trace-android/SKILL.md"

  mkdir -p "$HOME/.agents/skills/trace-android"
  cp "$SKILL_SRC" "$HOME/.agents/skills/trace-android/SKILL.md"
  echo "  Synced Skill -> ~/.agents/skills/trace-android/SKILL.md"

  if [[ -d "$HOME/.claude" || -f "$HOME/.claude.json" ]]; then
    mkdir -p "$HOME/.claude/skills/trace-android"
    cp "$SKILL_SRC" "$HOME/.claude/skills/trace-android/SKILL.md"
    echo "  Synced Skill -> ~/.claude/skills/trace-android/SKILL.md"
  fi
  if [[ -d "$HOME/.cursor" ]]; then
    mkdir -p "$HOME/.cursor/skills/trace-android"
    cp "$SKILL_SRC" "$HOME/.cursor/skills/trace-android/SKILL.md"
    echo "  Synced Skill -> ~/.cursor/skills/trace-android/SKILL.md"
  fi
}

if [[ "$SYNC_SKILL_ONLY" == "1" ]]; then
  echo "Syncing trace-android SKILL.md from repository..."
  sync_skill_copies
  exit 0
fi

PYTHON_BIN="$(command -v python3 || true)"
if [[ -z "$PYTHON_BIN" ]]; then
  echo "ERROR: python3 is required."
  exit 1
fi
chmod +x "$BRIDGE_PY"

echo "[1/4] Configuring Antigravity (agy) MCP Bridge & Skill (~/.gemini/config/) ..."
mkdir -p "$HOME/.gemini/config/skills/trace-android"
cp "$SKILL_SRC" "$HOME/.gemini/config/skills/trace-android/SKILL.md"

"$PYTHON_BIN" - "$HOME/.gemini/config/mcp_config.json" "$PYTHON_BIN" "$BRIDGE_PY" "$AVD_NAME" "$LOCAL_PORT" "$TOOL_PROFILE" <<'PY'
import json, os, sys
cfg_path, py_bin, bridge_py, avd_name, port, profile = sys.argv[1:7]
cfg = {}
if os.path.isfile(cfg_path):
    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
srvs = cfg.setdefault("mcpServers", {})
srvs["trace_android"] = {
    "command": py_bin,
    "args": [bridge_py],
    "env": {
        "TRACEAOSP_AVD": avd_name,
        "TRACEAOSP_PORT": str(port),
        "TRACEAOSP_AUTO_START": "1",
        "TRACEAOSP_TOOL_PROFILE": profile,
    },
    "timeoutSeconds": 180,
}
os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
with open(cfg_path, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
    f.write("\n")
print(f"  Updated {cfg_path} (trace_android -> Auto-Wake Stdio Bridge)")
PY

echo "[2/4] Configuring additional AI clients (Claude Code / Codex / Cursor / ~/.agents) ..."
# Universal ~/.agents/skills (used by Codex CLI & cross-agent skill loaders)
mkdir -p "$HOME/.agents/skills/trace-android"
cp "$SKILL_SRC" "$HOME/.agents/skills/trace-android/SKILL.md"
echo "  Installed Skill -> ~/.agents/skills/trace-android/SKILL.md"

if [[ -d "$HOME/.claude" || -f "$HOME/.claude.json" ]]; then
  mkdir -p "$HOME/.claude/skills/trace-android"
  cp "$SKILL_SRC" "$HOME/.claude/skills/trace-android/SKILL.md"
  echo "  Installed Skill -> ~/.claude/skills/trace-android/SKILL.md"
  "$PYTHON_BIN" - "$HOME/.claude.json" "$PYTHON_BIN" "$BRIDGE_PY" "$AVD_NAME" "$LOCAL_PORT" <<'PY'
import json, os, sys
cfg_path, py_bin, bridge_py, avd_name, port = sys.argv[1:6]
cfg = {}
if os.path.isfile(cfg_path):
    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
srvs = cfg.setdefault("mcpServers", {})
srvs["trace_android"] = {
    "type": "stdio",
    "command": py_bin,
    "args": [bridge_py],
    "env": {
        "TRACEAOSP_AVD": avd_name,
        "TRACEAOSP_PORT": str(port),
        "TRACEAOSP_AUTO_START": "1",
    },
}
with open(cfg_path, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
    f.write("\n")
print(f"  Updated {cfg_path} (Claude Code trace_android -> Auto-Wake Stdio Bridge)")
PY
fi

if [[ -d "$HOME/.cursor" ]]; then
  mkdir -p "$HOME/.cursor/skills/trace-android"
  cp "$SKILL_SRC" "$HOME/.cursor/skills/trace-android/SKILL.md"
  "$PYTHON_BIN" - "$HOME/.cursor/mcp.json" "$PYTHON_BIN" "$BRIDGE_PY" "$AVD_NAME" "$LOCAL_PORT" <<'PY'
import json, os, sys
cfg_path, py_bin, bridge_py, avd_name, port = sys.argv[1:6]
cfg = {}
if os.path.isfile(cfg_path):
    try:
        cfg = json.load(open(cfg_path, "r", encoding="utf-8"))
    except Exception:
        cfg = {}
srvs = cfg.setdefault("mcpServers", {})
srvs["trace_android"] = {
    "command": py_bin,
    "args": [bridge_py],
    "env": {
        "TRACEAOSP_AVD": avd_name,
        "TRACEAOSP_PORT": str(port),
        "TRACEAOSP_AUTO_START": "1",
    },
}
with open(cfg_path, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
    f.write("\n")
print(f"  Updated {cfg_path} (Cursor trace_android -> Auto-Wake Stdio Bridge)")
PY
fi

if [[ -f "$HOME/.codex/config.toml" ]]; then
  "$PYTHON_BIN" - "$HOME/.codex/config.toml" "$PYTHON_BIN" "$BRIDGE_PY" "$AVD_NAME" "$LOCAL_PORT" <<'PY'
import re, sys, tomllib
cfg_path, py_bin, bridge_py, avd_name, port = sys.argv[1:6]
with open(cfg_path, "r", encoding="utf-8") as f:
    txt = f.read()

# Remove existing [mcp_servers.trace_android] and [mcp_servers.trace_android.env] sections cleanly
# (stop only at the next top-level `[table]` header at column 0, not at `args = [...]`).
txt = re.sub(r'(?ms)^\[mcp_servers\.trace_android(?:\.env)?\]\r?\n.*?(?=^\[|\Z)', '', txt)
txt = txt.rstrip() + "\n\n"
block = (
    "[mcp_servers.trace_android]\n"
    f'command = "{py_bin}"\n'
    f'args = ["{bridge_py}"]\n'
    "tool_timeout_sec = 180\n\n"
    "[mcp_servers.trace_android.env]\n"
    f'TRACEAOSP_AVD = "{avd_name}"\n'
    f'TRACEAOSP_PORT = "{port}"\n'
    'TRACEAOSP_AUTO_START = "1"\n'
)
new_txt = txt + block
# Validate TOML before writing!
parsed = tomllib.loads(new_txt)
assert parsed["mcp_servers"]["trace_android"]["command"] == py_bin
with open(cfg_path, "w", encoding="utf-8") as f:
    f.write(new_txt)
print(f"  Updated {cfg_path} (Codex CLI trace_android -> Auto-Wake Stdio Bridge, TOML validated)")
PY
fi

echo "[3/4] Running offline Stdio Bridge self-test ..."
"$PYTHON_BIN" - "$PYTHON_BIN" "$BRIDGE_PY" <<'PY'
import json, subprocess, sys
py_bin, bridge_py = sys.argv[1], sys.argv[2]
p = subprocess.Popen(
    [py_bin, bridge_py],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
)
reqs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "setup-check", "version": "1.0"}}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
]
raw_in = "".join(json.dumps(r) + "\n" for r in reqs).encode("utf-8")
out, err = p.communicate(raw_in, timeout=10)
lines = [l for l in out.decode("utf-8").splitlines() if l.strip()]
assert len(lines) == 2, f"Expected 2 responses, got {len(lines)}: stderr={err.decode()}"
init_r = json.loads(lines[0])["result"]
tools = json.loads(lines[1])["result"]["tools"]
host_tools = [t["name"] for t in tools if t["name"].startswith(("emulator_", "static_", "re_"))]
print(f"  Bridge OK: server={init_r['serverInfo']} total_tools={len(tools)} host_tools={host_tools}")
assert len(host_tools) == 14 and len(tools) >= 67
PY

echo "[4/4] Checking TraceAOSP AVD image status ..."
if [[ "$INSTALL_AVD" == "1" ]]; then
  "$PYTHON_BIN" - "$BRIDGE_PY" "$AVD_NAME" <<'PY'
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("bridge", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
st = mod.tool_emulator_status({"avd_name": sys.argv[2]})
if not st["avd_installed"] or not st["system_image_installed"]:
    print("  AVD not installed yet — downloading latest TraceAOSP release...")
    res = mod.tool_emulator_install_release({"avd_name": sys.argv[2]})
    print(json.dumps(res, indent=2))
    if not res.get("ok"):
        sys.exit(1)
else:
    print(f"  AVD '{sys.argv[2]}' is already installed.")
PY
else
  "$PYTHON_BIN" - "$BRIDGE_PY" "$AVD_NAME" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("bridge", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
st = mod.tool_emulator_status({"avd_name": sys.argv[2]})
print(f"  avd_installed={st['avd_installed']} system_image_installed={st['system_image_installed']} next_action={st['next_action']}")
PY
fi

echo ""
echo "Setup complete! Start a new Agent session and simply say:"
echo "  \"打开手机，帮我装一下桌面的 xxx.apk，抓包分析它的登录请求\""
echo "(Even with the emulator closed, the Agent will proactively boot TraceAOSP_ARM64 and run everything!)"
