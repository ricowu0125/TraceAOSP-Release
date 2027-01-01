#!/usr/bin/env python3
"""
Host-side artifact pulling and static analysis helpers for TraceAOSP MCP Bridge.

Provides 4 zero-GUI static/artifact tools (pure Python 3 stdlib + optional jadx/objdump):
  - emulator_pull_artifacts : pull installed APK(s), session dumped DEX/.so/asm_trace/pcap, or any remote path
  - static_dex_search       : pure-Python fast DEX class/method/string indexer across APK or unpacked DEX files
  - static_dex_decompile    : fast single-class Java decompilation via `jadx --no-res --single-class` (targeted DEX extraction!)
  - static_so_inspect       : pure-Python ELF64 & ELF32 parser (summary, symbols/JNI, strings with RVAs) + objdump disasm
"""

import base64
import collections
import gzip
import hashlib
import json
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile
import zlib
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _find_jadx() -> Optional[str]:
    for cand in (
        shutil.which("jadx"),
        "/opt/homebrew/bin/jadx",
        "/usr/local/bin/jadx",
    ):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def _find_objdump(sdk_root: Optional[Path]) -> Optional[str]:
    if sdk_root:
        ndk_dir = sdk_root / "ndk"
        if ndk_dir.is_dir():
            # Pick newest NDK llvm-objdump (supports ARM64, ARM32, Thumb-2, x86_64, x86 cleanly).
            cands = sorted(ndk_dir.glob("*/toolchains/llvm/prebuilt/*/bin/llvm-objdump"))
            if cands:
                return str(cands[-1])
    for name in ("llvm-objdump", "objdump", "aarch64-linux-gnu-objdump"):
        w = shutil.which(name)
        if w:
            return w
    return None


def _run(cmd: List[str], timeout: float = 120.0) -> Tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s"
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
)


def _is_transient_adb_error(rc: int, out: str, err: str) -> bool:
    if rc == 0:
        return False
    combined = ((err or "") + "\n" + (out or "")).strip().lower()
    if combined == "closed" or combined.endswith("error: closed"):
        return True
    return any(tok in combined for tok in _TRANSIENT_ADB_ERRORS)


def _run_adb(
    adb: str,
    serial: str,
    adb_args: List[str],
    timeout: float = 120.0,
    retries: int = 3,
) -> Tuple[int, str, str]:
    cmd = [adb, "-s", serial] + adb_args
    attempts = max(1, int(retries))
    rc, out, err = 1, "", ""
    for attempt in range(attempts):
        rc, out, err = _run(cmd, timeout=timeout)
        if rc == 0 or not _is_transient_adb_error(rc, out, err) or attempt + 1 >= attempts:
            return rc, out, err
        time.sleep(0.4 * (attempt + 1))
        _run([adb, "-s", serial, "wait-for-device"], timeout=4.0)
    return rc, out, err


def _run_adb_bytes(
    adb: str,
    serial: str,
    adb_args: List[str],
    timeout: float = 180.0,
    retries: int = 3,
) -> Tuple[int, bytes, str]:
    cmd = [adb, "-s", serial] + adb_args
    attempts = max(1, int(retries))
    rc, out_b, err_s = 1, b"", ""
    for attempt in range(attempts):
        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
            rc = proc.returncode
            out_b = proc.stdout
            err_s = proc.stderr.decode("utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            return 124, b"", f"timed out after {timeout}s"
        except Exception as exc:
            return 1, b"", str(exc)
        if rc == 0 or not _is_transient_adb_error(rc, "", err_s) or attempt + 1 >= attempts:
            return rc, out_b, err_s
        time.sleep(0.4 * (attempt + 1))
        _run([adb, "-s", serial, "wait-for-device"], timeout=4.0)
    return rc, out_b, err_s


def _norm_class_to_dot(name: str) -> str:
    s = name.strip()
    if s.startswith("L") and s.endswith(";"):
        s = s[1:-1]
    return s.replace("/", ".")


def _norm_class_to_desc(name: str) -> str:
    s = name.strip()
    if s.startswith("L") and s.endswith(";"):
        return s
    return "L" + s.replace(".", "/") + ";"


# ======================== Pure-Python DEX Binary Parser ========================


def _read_uleb128(data: bytes, off: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while off < len(data):
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return result, off


def _parse_dex_strings(data: bytes) -> List[str]:
    if len(data) < 0x70 or data[:4] != b"dex\n":
        return []
    str_size, str_off = struct.unpack_from("<II", data, 56)
    if str_off + str_size * 4 > len(data):
        return []
    out: List[str] = []
    for i in range(str_size):
        s_data_off = struct.unpack_from("<I", data, str_off + i * 4)[0]
        if s_data_off >= len(data):
            out.append("")
            continue
        _, pos = _read_uleb128(data, s_data_off)
        end = data.find(b"\x00", pos)
        if end < 0:
            end = len(data)
        out.append(data[pos:end].decode("utf-8", errors="replace"))
    return out


def _parse_dex_types(data: bytes, strings: List[str]) -> List[str]:
    type_size, type_off = struct.unpack_from("<II", data, 64)
    if type_off + type_size * 4 > len(data):
        return []
    out: List[str] = []
    n_str = len(strings)
    for i in range(type_size):
        idx = struct.unpack_from("<I", data, type_off + i * 4)[0]
        out.append(strings[idx] if idx < n_str else "")
    return out


def _parse_dex_defined_classes(data: bytes, types: List[str]) -> List[str]:
    cls_size, cls_off = struct.unpack_from("<II", data, 96)
    if cls_off + cls_size * 32 > len(data):
        return []
    out: List[str] = []
    n_typ = len(types)
    for i in range(cls_size):
        t_idx = struct.unpack_from("<I", data, cls_off + i * 32)[0]
        if t_idx < n_typ:
            out.append(types[t_idx])
    return out


def _iter_dex_sources(path: Path) -> List[Tuple[str, Callable[[], bytes]]]:
    """Returns list of (dex_label, loader_fn) from an .apk, single .dex, or directory of .dex files."""
    sources: List[Tuple[str, Callable[[], bytes]]] = []
    if path.is_dir():
        for p in sorted(path.rglob("*.dex")):
            sources.append((p.name, lambda p=p: p.read_bytes()))
        return sources
    if path.suffix.lower() == ".dex":
        sources.append((path.name, lambda: path.read_bytes()))
        return sources
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path, "r") as zf:
            dex_names = sorted(
                n for n in zf.namelist()
                if n.lower().endswith(".dex") and "/" not in n
            )
            if not dex_names:
                dex_names = sorted(n for n in zf.namelist() if n.lower().endswith(".dex"))
        for dn in dex_names:
            def _load(zpath=path, member=dn) -> bytes:
                with zipfile.ZipFile(zpath, "r") as zf2:
                    return zf2.read(member)
            sources.append((dn, _load))
        return sources
    # Raw file fallback if it starts with dex\n
    try:
        if path.read_bytes()[:4] == b"dex\n":
            sources.append((path.name, lambda: path.read_bytes()))
    except Exception:
        pass
    return sources


def tool_static_dex_search(args: Dict[str, Any]) -> Dict[str, Any]:
    raw_path = (args.get("path") or "").strip()
    query = (args.get("query") or "").strip()
    scope = (args.get("scope") or "auto").strip().lower()
    limit = int(args.get("limit") or 40)
    if limit <= 0:
        limit = 40
    if limit > 200:
        limit = 200

    if not raw_path or not query:
        return {"ok": False, "error": "Both 'path' (.apk/.dex/dir) and 'query' are required."}
    target = Path(os.path.expanduser(raw_path)).resolve()
    if not target.exists():
        return {"ok": False, "error": f"Path does not exist: {target}"}

    sources = _iter_dex_sources(target)
    if not sources:
        return {"ok": False, "error": f"No DEX files found in {target}"}

    q_low = query.lower()
    q_slash = q_low.replace(".", "/")
    want_classes = scope in ("auto", "classes", "all")
    want_methods = scope in ("auto", "methods", "all")
    want_strings = scope in ("auto", "strings", "all")

    matched_classes: List[Dict[str, str]] = []
    matched_methods: List[Dict[str, str]] = []
    matched_strings: List[Dict[str, str]] = []
    seen_cls = set()
    seen_mth = set()
    seen_str = set()

    for dex_name, loader in sources:
        try:
            data = loader()
        except Exception:
            continue
        if len(data) < 0x70 or data[:4] != b"dex\n":
            continue
        strings = _parse_dex_strings(data)
        types = _parse_dex_types(data, strings)

        if want_classes and len(matched_classes) < limit:
            for desc in _parse_dex_defined_classes(data, types):
                dot = _norm_class_to_dot(desc)
                if q_low in dot.lower() or q_slash in desc.lower():
                    if dot not in seen_cls:
                        seen_cls.add(dot)
                        matched_classes.append({"class": dot, "dex": dex_name})
                        if len(matched_classes) >= limit:
                            break

        if want_methods and len(matched_methods) < limit:
            m_size, m_off = struct.unpack_from("<II", data, 88)
            n_typ = len(types)
            n_str = len(strings)
            if m_off + m_size * 8 <= len(data):
                for i in range(m_size):
                    c_idx, _p_idx, name_idx = struct.unpack_from("<HHI", data, m_off + i * 8)
                    if name_idx >= n_str or c_idx >= n_typ:
                        continue
                    mname = strings[name_idx]
                    cdesc = types[c_idx]
                    if q_low in mname.lower() or (scope == "methods" and q_low in cdesc.lower()):
                        dot = _norm_class_to_dot(cdesc)
                        key = f"{dot}.{mname}"
                        if key not in seen_mth:
                            seen_mth.add(key)
                            matched_methods.append({"class": dot, "method": mname, "dex": dex_name})
                            if len(matched_methods) >= limit:
                                break

        if want_strings and len(matched_strings) < limit:
            for s in strings:
                if len(s) > 512:
                    continue
                if q_low in s.lower():
                    if s not in seen_str:
                        seen_str.add(s)
                        matched_strings.append({"value": s, "dex": dex_name})
                        if len(matched_strings) >= limit:
                            break

        if (
            (not want_classes or len(matched_classes) >= limit)
            and (not want_methods or len(matched_methods) >= limit)
            and (not want_strings or len(matched_strings) >= limit)
        ):
            break

    return {
        "ok": True,
        "path": str(target),
        "dex_files_scanned": len(sources),
        "query": query,
        "scope": scope,
        "classes": matched_classes,
        "methods": matched_methods,
        "strings": matched_strings,
        "jadx_available": bool(_find_jadx()),
        "hint": "Call static_dex_decompile(path=..., class_name=...) to read Java source code of any matched class.",
    }


def tool_static_dex_decompile(args: Dict[str, Any]) -> Dict[str, Any]:
    raw_path = (args.get("path") or "").strip()
    class_name = _norm_class_to_dot(args.get("class_name") or "")
    method_filter = (args.get("method_filter") or "").strip()
    start_line = max(1, int(args.get("start_line") or 1))
    max_lines = int(args.get("max_lines") or 250)
    if max_lines <= 0:
        max_lines = 250
    if max_lines > 800:
        max_lines = 800

    if not raw_path or not class_name:
        return {"ok": False, "error": "Both 'path' (.apk/.dex/dir) and 'class_name' are required."}
    target = Path(os.path.expanduser(raw_path)).resolve()
    if not target.exists():
        return {"ok": False, "error": f"Path does not exist: {target}"}

    jadx_bin = _find_jadx()
    if not jadx_bin:
        return {
            "ok": False,
            "error": "jadx CLI is not installed on host.",
            "hint": "Install jadx (`brew install jadx` on macOS or download from github.com/skylot/jadx), or use `rea` MCP `inspect_android_class` if available.",
        }

    # Fast path: locate the EXACT classesN.dex defining `class_name` so jadx only loads 1 DEX (~1-2s even on Douyin!).
    want_desc = _norm_class_to_desc(class_name)
    sources = _iter_dex_sources(target)
    if not sources:
        return {"ok": False, "error": f"No DEX files found in {target}"}

    chosen_dex_label: Optional[str] = None
    chosen_dex_bytes: Optional[bytes] = None
    for dex_label, loader in sources:
        try:
            data = loader()
        except Exception:
            continue
        if len(data) < 0x70 or data[:4] != b"dex\n":
            continue
        strings = _parse_dex_strings(data)
        types = _parse_dex_types(data, strings)
        if want_desc in _parse_dex_defined_classes(data, types):
            chosen_dex_label = dex_label
            chosen_dex_bytes = data
            break

    if chosen_dex_bytes is None:
        return {
            "ok": False,
            "error": f"Class '{class_name}' not found in {len(sources)} DEX file(s) of {target}.",
            "hint": "Use static_dex_search(path=..., query=...) to verify the exact class name.",
        }

    # Cache decompiled single-class Java output by (dex_sha256[:16], class_name).
    dex_hash = hashlib.sha256(chosen_dex_bytes).hexdigest()[:16]
    cache_dir = Path.home() / ".cache" / "traceaosp" / "jadx" / dex_hash
    cache_dir.mkdir(parents=True, exist_ok=True)
    safe_cls = re.sub(r"[^A-Za-z0-9_.-]+", "_", class_name)
    out_java = cache_dir / f"{safe_cls}.java"

    if not out_java.is_file() or out_java.stat().st_size == 0:
        tmp_dex = cache_dir / f"src_{chosen_dex_label}"
        if not tmp_dex.is_file():
            tmp_dex.write_bytes(chosen_dex_bytes)
        cmd = [
            jadx_bin,
            "--no-res",
            "--no-imports",
            "--single-class",
            class_name,
            "--single-class-output",
            str(out_java),
            str(tmp_dex),
        ]
        rc, out, err = _run(cmd, timeout=90.0)
        if not out_java.is_file() or out_java.stat().st_size == 0:
            # Fallback without --no-imports if older jadx rejects it
            cmd2 = [
                jadx_bin,
                "--no-res",
                "--single-class",
                class_name,
                "--single-class-output",
                str(out_java),
                str(tmp_dex),
            ]
            rc, out, err = _run(cmd2, timeout=90.0)
        if not out_java.is_file() or out_java.stat().st_size == 0:
            return {
                "ok": False,
                "error": f"jadx failed to decompile '{class_name}' (rc={rc}).",
                "stdout": out[-500:],
                "stderr": err[-500:],
            }

    lines = out_java.read_text(encoding="utf-8", errors="replace").splitlines()
    total_lines = len(lines)

    if method_filter:
        mf_low = method_filter.lower()
        hits = [i for i, ln in enumerate(lines) if mf_low in ln.lower()]
        if hits:
            first_hit = hits[0]
            s_idx = max(0, first_hit - 3)
            e_idx = min(total_lines, s_idx + max_lines)
            slice_lines = [f"{idx + 1:4d}: {lines[idx]}" for idx in range(s_idx, e_idx)]
            return {
                "ok": True,
                "class_name": class_name,
                "dex": chosen_dex_label,
                "cached_file": str(out_java),
                "total_lines": total_lines,
                "method_filter": method_filter,
                "matched_lines": [h + 1 for h in hits[:20]],
                "start_line": s_idx + 1,
                "end_line": e_idx,
                "code": "\n".join(slice_lines),
            }

    s_idx = min(total_lines, start_line - 1)
    e_idx = min(total_lines, s_idx + max_lines)
    slice_lines = [f"{idx + 1:4d}: {lines[idx]}" for idx in range(s_idx, e_idx)]
    return {
        "ok": True,
        "class_name": class_name,
        "dex": chosen_dex_label,
        "cached_file": str(out_java),
        "total_lines": total_lines,
        "start_line": s_idx + 1,
        "end_line": e_idx,
        "has_more": e_idx < total_lines,
        "code": "\n".join(slice_lines),
    }


# ======================== Pure-Python ELF64 & ELF32 Inspector ========================


def _resolve_so_file(raw_path: str, so_name: str) -> Tuple[Optional[Path], Optional[str], Optional[str]]:
    """Returns (local_so_path, extracted_from_apk_member, error)."""
    target = Path(os.path.expanduser(raw_path)).resolve()
    if not target.exists():
        return None, None, f"Path does not exist: {target}"

    if target.is_file() and zipfile.is_zipfile(target):
        if not so_name:
            with zipfile.ZipFile(target, "r") as zf:
                libs = sorted(n for n in zf.namelist() if n.endswith(".so"))
            return None, None, f"'{target.name}' is an APK/ZIP containing {len(libs)} .so libraries; pass so_name (e.g. {', '.join(libs[:8])})."
        with zipfile.ZipFile(target, "r") as zf:
            matches = [n for n in zf.namelist() if n.endswith(".so") and so_name in n]
            if not matches:
                return None, None, f"No .so matching '{so_name}' inside {target.name}"
            # Prefer arm64-v8a over armeabi-v7a when both exist unless caller passed abi path.
            matches.sort(key=lambda n: (0 if "arm64-v8a" in n else (1 if "armeabi-v7a" in n else 2), n))
            member = matches[0]
            raw = zf.read(member)
        h = hashlib.sha256(raw).hexdigest()[:16]
        cache_dir = Path.home() / ".cache" / "traceaosp" / "elf" / h
        cache_dir.mkdir(parents=True, exist_ok=True)
        out_so = cache_dir / Path(member).name
        if not out_so.is_file():
            out_so.write_bytes(raw)
        return out_so, member, None

    return target, None, None


def _parse_elf(data: bytes) -> Dict[str, Any]:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return {"error": "Not a valid ELF file (missing \\x7fELF magic)."}

    ei_class = data[4]
    is_64 = ei_class == 2
    if ei_class not in (1, 2):
        return {"error": f"Unsupported ELF class: {ei_class}"}

    if is_64:
        e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _fl, _ehsz, e_phentsz, e_phnum, e_shentsz, e_shnum, e_shstrndx = struct.unpack_from(
            "<HHIQQQIHHHHHH", data, 16
        )
    else:
        e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _fl, _ehsz, e_phentsz, e_phnum, e_shentsz, e_shnum, e_shstrndx = struct.unpack_from(
            "<HHIIIIIHHHHHH", data, 16
        )

    arch_map = {183: "arm64", 40: "arm32", 62: "x86_64", 3: "x86"}
    arch = arch_map.get(e_machine, f"machine_{e_machine}")

    # Program headers (PT_LOAD + hardening flags)
    loads: List[Tuple[int, int, int, int]] = []  # (p_offset, p_vaddr, p_filesz, p_flags)
    nx = False
    relro = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsz
        if off + e_phentsz > len(data):
            break
        if is_64:
            p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = struct.unpack_from("<IIQQQQQQ", data, off)
        else:
            p_type, p_offset, p_vaddr, _paddr, p_filesz, _memsz, p_flags, _align = struct.unpack_from("<IIIIIIII", data, off)
        if p_type == 1:  # PT_LOAD
            loads.append((p_offset, p_vaddr, p_filesz, p_flags))
        elif p_type == 0x6474E551:  # PT_GNU_STACK
            nx = (p_flags & 1) == 0
        elif p_type == 0x6474E552:  # PT_GNU_RELRO
            relro = True

    def file_off_to_va(foff: int) -> Optional[int]:
        for po, pv, pf, _ in loads:
            if po <= foff < po + pf:
                return pv + (foff - po)
        return None

    # Section headers
    raw_secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsz
        if off + e_shentsz > len(data):
            break
        if is_64:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _info, _align, sh_entsize = struct.unpack_from(
                "<IIQQQQIIQQ", data, off
            )
        else:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _info, _align, sh_entsize = struct.unpack_from(
                "<IIIIIIIIII", data, off
            )
        raw_secs.append(
            {
                "name_off": sh_name,
                "type": sh_type,
                "flags": sh_flags,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "entsize": sh_entsize,
            }
        )

    shstr = b""
    if 0 <= e_shstrndx < len(raw_secs):
        s = raw_secs[e_shstrndx]
        shstr = data[s["offset"] : s["offset"] + s["size"]]

    def read_cstr(blob: bytes, idx: int) -> str:
        if idx < 0 or idx >= len(blob):
            return ""
        end = blob.find(b"\x00", idx)
        if end < 0:
            end = len(blob)
        return blob[idx:end].decode("utf-8", errors="replace")

    sections: List[Dict[str, Any]] = []
    for s in raw_secs:
        s["name"] = read_cstr(shstr, s["name_off"])
        sections.append(s)

    # Parse symbols (.dynsym & .symtab)
    symbols: List[Dict[str, Any]] = []
    needed: List[str] = []
    dyn_strtab = b""
    for s in sections:
        if s["name"] == ".dynstr" or s["type"] == 3:
            if s["name"] == ".dynstr":
                dyn_strtab = data[s["offset"] : s["offset"] + s["size"]]

    for s in sections:
        if s["type"] == 6:  # SHT_DYNAMIC
            ent_sz = 16 if is_64 else 8
            fmt = "<qQ" if is_64 else "<iI"
            for off in range(s["offset"], min(len(data), s["offset"] + s["size"]), ent_sz):
                if off + ent_sz > len(data):
                    break
                d_tag, d_val = struct.unpack_from(fmt, data, off)
                if d_tag == 0:
                    break
                if d_tag == 1 and dyn_strtab:  # DT_NEEDED
                    needed.append(read_cstr(dyn_strtab, d_val))
        elif s["type"] in (2, 11):  # SHT_SYMTAB, SHT_DYNSYM
            if not (0 <= s["link"] < len(sections)):
                continue
            str_sec = sections[s["link"]]
            strtab = data[str_sec["offset"] : str_sec["offset"] + str_sec["size"]]
            ent_sz = s["entsize"] or (24 if is_64 else 16)
            src_tbl = "dynsym" if s["type"] == 11 else "symtab"
            for off in range(s["offset"], min(len(data), s["offset"] + s["size"]), ent_sz):
                if off + ent_sz > len(data):
                    break
                if is_64:
                    st_name, st_info, _other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", data, off)
                else:
                    st_name, st_value, st_size, st_info, _other, st_shndx = struct.unpack_from("<IIIBBH", data, off)
                if st_name == 0:
                    continue
                nm = read_cstr(strtab, st_name)
                if not nm:
                    continue
                st_type = st_info & 0xF
                st_bind = st_info >> 4
                symbols.append(
                    {
                        "name": nm,
                        "value": st_value,
                        "size": st_size,
                        "defined": st_shndx != 0 and st_value != 0,
                        "is_func": st_type == 2,
                        "bind": {0: "LOCAL", 1: "GLOBAL", 2: "WEAK"}.get(st_bind, str(st_bind)),
                        "table": src_tbl,
                    }
                )

    return {
        "arch": arch,
        "bits": 64 if is_64 else 32,
        "pie": e_type == 3,
        "nx": nx,
        "relro": relro,
        "needed": needed,
        "sections": sections,
        "symbols": symbols,
        "file_off_to_va": file_off_to_va,
    }


def _scan_crypto_constants(data: bytes, elf: Dict[str, Any], filt: str, limit: int) -> List[Dict[str, Any]]:
    """Pure-Python scan of .rodata/.data/.text for standard crypto tables, IVs, and Base64 alphabets."""
    signatures: List[Tuple[str, str, str, bytes]] = [
        ("AES", "AES S-box", "bytes", bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")),
        ("AES", "AES Inv S-box", "bytes", bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")),
        ("AES", "AES Rcon", "bytes", bytes.fromhex("01020408102040801b36")),
        ("SM4", "SM4 S-box", "bytes", bytes.fromhex("d690e9fecce13db716b614c228fb2c05")),
        ("SM4", "SM4 FK (LE)", "le32", struct.pack("<4I", 0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC)),
        ("SM4", "SM4 FK (BE)", "be32", struct.pack(">4I", 0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC)),
        ("SM4", "SM4 CK (LE)", "le32", struct.pack("<4I", 0x00070E15, 0x1C232A31, 0x383F464D, 0x545B6269)),
        ("SHA-256", "SHA-256 K table (LE)", "le32", struct.pack("<4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)),
        ("SHA-256", "SHA-256 K table (BE)", "be32", struct.pack(">4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)),
        ("SHA-256", "SHA-256 IV (LE)", "le32", struct.pack("<4I", 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A)),
        ("SHA-256", "SHA-256 IV (BE)", "be32", struct.pack(">4I", 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A)),
        ("MD5/SHA-1", "MD5/SHA-1 IV (LE)", "le32", struct.pack("<4I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)),
        ("MD5/SHA-1", "MD5/SHA-1 IV (BE)", "be32", struct.pack(">4I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)),
        ("SM3", "SM3 IV (LE)", "le32", struct.pack("<4I", 0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600)),
        ("SM3", "SM3 IV (BE)", "be32", struct.pack(">4I", 0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600)),
        ("ChaCha20/Salsa20", "ChaCha20 256-bit constant", "ascii", b"expand 32-byte k"),
        ("ChaCha20/Salsa20", "ChaCha20 128-bit constant", "ascii", b"expand 16-byte k"),
        ("TEA/XXTEA", "TEA/XXTEA delta 0x9e3779b9 (LE)", "le32", struct.pack("<I", 0x9E3779B9)),
        ("TEA/XXTEA", "TEA/XXTEA delta 0x9e3779b9 (BE)", "be32", struct.pack(">I", 0x9E3779B9)),
        ("CRC32", "IEEE CRC32 table (LE)", "le32", struct.pack("<4I", 0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA)),
    ]

    scan_secs = [
        s for s in elf["sections"]
        if s["name"] in (".rodata", ".data", ".data.rel.ro", ".text") and s["size"] > 0
    ]
    if not scan_secs:
        scan_secs = [{"name": "file", "offset": 0, "size": len(data), "addr": 0}]

    f_low = filt.lower()
    hits: List[Dict[str, Any]] = []
    seen = set()

    for s in scan_secs:
        chunk = data[s["offset"] : s["offset"] + s["size"]]
        for algo, name, kind, pat in signatures:
            if f_low and f_low not in algo.lower() and f_low not in name.lower():
                continue
            if len(pat) == 4 and s["name"] == ".text" and not f_low:
                continue
            pos = 0
            while len(hits) < limit:
                idx = chunk.find(pat, pos)
                if idx < 0:
                    break
                foff = s["offset"] + idx
                va = (s["addr"] + idx) if s["addr"] else elf["file_off_to_va"](foff)
                key = (name, va if va is not None else foff)
                if key not in seen:
                    seen.add(key)
                    hits.append(
                        {
                            "algo": algo,
                            "name": name,
                            "encoding": kind,
                            "section": s["name"],
                            "rva": hex(va) if va is not None else hex(foff),
                            "file_offset": hex(foff),
                        }
                    )
                pos = idx + len(pat)

        if s["name"] != ".text" and (not f_low or "base64" in f_low or "b64" in f_low):
            for m in re.finditer(rb"[A-Za-z0-9+/=_\-!@#$%^&*]{64,}", chunk):
                run = m.group(0)
                # Slide window across contiguous printable runs (handles adjacent strings without NUL)
                off_in_run = 0
                while off_in_run + 64 <= len(run) and len(hits) < limit:
                    cand = run[off_in_run : off_in_run + 64]
                    if (
                        len(set(cand)) == 64
                        and any(65 <= b <= 90 for b in cand)
                        and any(97 <= b <= 122 for b in cand)
                        and any(48 <= b <= 57 for b in cand)
                    ):
                        foff = s["offset"] + m.start() + off_in_run
                        va = (s["addr"] + m.start() + off_in_run) if s["addr"] else elf["file_off_to_va"](foff)
                        sval = cand.decode("ascii", errors="ignore")
                        is_std = sval in (
                            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
                            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
                        )
                        label = "Standard Base64 alphabet" if is_std else "Custom Base64 alphabet"
                        key = (label, va if va is not None else foff)
                        if key not in seen:
                            seen.add(key)
                            hits.append(
                                {
                                    "algo": "Base64",
                                    "name": label,
                                    "encoding": "ascii",
                                    "section": s["name"],
                                    "rva": hex(va) if va is not None else hex(foff),
                                    "file_offset": hex(foff),
                                    "preview": sval,
                                }
                            )
                        off_in_run += 64
                    else:
                        off_in_run += 1
        if len(hits) >= limit:
            break
    return hits


def _scan_arm64_xrefs(data: bytes, elf: Dict[str, Any], target_rva: int, limit: int) -> List[Dict[str, Any]]:
    """Lightweight ARM64 PC-relative Xref scanner: ADRP+(ADD/LDR/STR), ADR, and LDR literal -> target_rva."""
    target_page = target_rva & ~0xFFF
    target_poff = target_rva & 0xFFF

    func_syms = sorted(
        [(s["value"], s["name"]) for s in elf["symbols"] if s["defined"] and s["value"] > 0],
        key=lambda x: x[0],
    )

    def nearest_sym(rva: int) -> Tuple[Optional[str], Optional[int]]:
        lo, hi = 0, len(func_syms) - 1
        best = -1
        while lo <= hi:
            mid = (lo + hi) // 2
            if func_syms[mid][0] <= rva:
                best = mid
                lo = mid + 1
            else:
                hi = mid - 1
        if best >= 0 and (rva - func_syms[best][0]) < 0x100000:
            return func_syms[best][1], rva - func_syms[best][0]
        return None, None

    def sxt(val: int, bits: int) -> int:
        sign = 1 << (bits - 1)
        return (val & (sign - 1)) - (val & sign)

    exec_secs = [
        s for s in elf["sections"]
        if (s["flags"] & 0x4) != 0 and s["size"] >= 4
    ]
    if not exec_secs:
        exec_secs = [s for s in elf["sections"] if s["name"] == ".text" and s["size"] >= 4]

    hits: List[Dict[str, Any]] = []
    for s in exec_secs:
        sec_off = s["offset"]
        sec_va = s["addr"] if s["addr"] else (elf["file_off_to_va"](sec_off) or 0)
        n_insns = min(s["size"], len(data) - sec_off) // 4
        if n_insns <= 0:
            continue
        words = struct.unpack_from(f"<{n_insns}I", data, sec_off)
        for idx, insn in enumerate(words):
            pc = sec_va + idx * 4
            if (insn & 0x9F000000) == 0x90000000:
                imm21 = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 0x3)
                page = (pc & ~0xFFF) + (sxt(imm21, 21) << 12)
                if page != target_page:
                    continue
                xd = insn & 0x1F
                if xd == 31:
                    continue
                matched_pair = False
                for step in range(1, min(9, n_insns - idx)):
                    w2 = words[idx + step]
                    pc2 = pc + step * 4
                    if (w2 & 0x7C000000) == 0x14000000 or (w2 & 0xFE000000) == 0xD6000000:
                        break
                    if (w2 & 0xFFC00000) == 0x91000000:
                        rn = (w2 >> 5) & 0x1F
                        imm12 = (w2 >> 10) & 0xFFF
                        if rn == xd and imm12 == target_poff:
                            sym, soff = nearest_sym(pc)
                            rec: Dict[str, Any] = {
                                "rva": hex(pc),
                                "pair_rva": hex(pc2),
                                "kind": "adrp+add",
                                "reg": f"x{xd}",
                                "section": s["name"],
                            }
                            if sym:
                                rec["nearest_symbol"] = sym
                                rec["symbol_offset"] = hex(soff or 0)
                            hits.append(rec)
                            matched_pair = True
                            break
                    if (w2 & 0x3B000000) == 0x39000000:
                        rn = (w2 >> 5) & 0x1F
                        if rn == xd:
                            size = (w2 >> 30) & 0x3
                            is_v = (w2 >> 26) & 0x1
                            opc = (w2 >> 22) & 0x3
                            scale = 4 if (is_v and size == 0 and (opc & 2)) else size
                            imm12 = (w2 >> 10) & 0xFFF
                            if (imm12 << scale) == target_poff:
                                sym, soff = nearest_sym(pc)
                                is_load = (opc & 1) != 0 or (not is_v and opc >= 2)
                                rec = {
                                    "rva": hex(pc),
                                    "pair_rva": hex(pc2),
                                    "kind": "adrp+ldr" if is_load else "adrp+str",
                                    "reg": f"x{xd}",
                                    "section": s["name"],
                                }
                                if sym:
                                    rec["nearest_symbol"] = sym
                                    rec["symbol_offset"] = hex(soff or 0)
                                hits.append(rec)
                                matched_pair = True
                                break
                    if (w2 & 0x9F000000) == 0x90000000 and (w2 & 0x1F) == xd:
                        break
                if matched_pair and len(hits) >= limit:
                    return hits
            elif (insn & 0x9F000000) == 0x10000000:
                imm21 = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 0x3)
                ea = pc + sxt(imm21, 21)
                if ea == target_rva:
                    sym, soff = nearest_sym(pc)
                    rec = {"rva": hex(pc), "kind": "adr", "reg": f"x{insn & 0x1F}", "section": s["name"]}
                    if sym:
                        rec["nearest_symbol"] = sym
                        rec["symbol_offset"] = hex(soff or 0)
                    hits.append(rec)
                    if len(hits) >= limit:
                        return hits
            elif (insn & 0x3B000000) == 0x18000000:
                imm19 = (insn >> 5) & 0x7FFFF
                ea = pc + (sxt(imm19, 19) << 2)
                if ea == target_rva:
                    sym, soff = nearest_sym(pc)
                    rec = {"rva": hex(pc), "kind": "ldr_lit", "reg": f"r{insn & 0x1F}", "section": s["name"]}
                    if sym:
                        rec["nearest_symbol"] = sym
                        rec["symbol_offset"] = hex(soff or 0)
                    hits.append(rec)
                    if len(hits) >= limit:
                        return hits
    return hits


def _estimate_arm64_func_entry(data: bytes, elf: Dict[str, Any], code_rva: int) -> Optional[int]:
    """Walk backward up to 256 ARM64 instructions to locate the enclosing function prologue RVA."""
    for s in elf["sections"]:
        if (s["flags"] & 0x4) == 0 or s["size"] < 8:
            continue
        sec_off = s["offset"]
        sec_va = s["addr"] if s["addr"] else (elf["file_off_to_va"](sec_off) or 0)
        if not (sec_va <= code_rva < sec_va + s["size"]):
            continue
        rel = (code_rva - sec_va) & ~3
        max_back = min(256, rel // 4)
        for step in range(0, max_back + 1):
            cur_rel = rel - step * 4
            if sec_off + cur_rel + 4 > len(data):
                break
            w = struct.unpack_from("<I", data, sec_off + cur_rel)[0]
            # PACIASP / PACIBSP / BTI c / BTI jc
            is_pac_bti = w in (0xD503233F, 0xD503237F, 0xD503245F, 0xD50324DF)
            # SUB SP, SP, #imm (0xD10003FF mask 0xFF8003FF)
            is_sub_sp = (w & 0xFF8003FF) == 0xD10003FF
            # STP Xt1, Xt2, [SP, #-imm]! (pre-indexed store pair to SP: 0xA98003E0 mask 0xFFC003E0, imm7 negative)
            is_stp_pre = (w & 0xFFC003E0) == 0xA98003E0 and ((w >> 21) & 1) == 1
            if not (is_pac_bti or is_sub_sp or is_stp_pre):
                continue
            if cur_rel == 0:
                return sec_va
            prev = struct.unpack_from("<I", data, sec_off + cur_rel - 4)[0]
            prev_is_term = (
                (prev & 0xFFFFFC1F) == 0xD65F0000  # RET / RETAA / RETAB
                or (prev & 0xFC000000) == 0x14000000  # B (tail call)
                or (prev & 0xFFFFFC1F) == 0xD61F0000  # BR
                or (prev & 0xFFE0001F) == 0xD4200000  # BRK
                or prev == 0xD503201F  # NOP
                or prev == 0x00000000  # UDF / alignment padding
            )
            if prev_is_term:
                return sec_va + cur_rel
        break
    return None


def _scan_tls_signatures(data: bytes, elf: Dict[str, Any], filt: str, limit: int) -> Dict[str, Any]:
    """Scan stripped bundled TLS/gQUIC .so files for BoringSSL/OpenSSL/gQUIC/mbedTLS/wolfSSL
    anchor strings, exported symbols, and ARM64 xref + estimated function entry RVAs."""
    tls_sym_names = {
        "SSL_write", "SSL_read", "SSL_write_ex", "SSL_read_ex", "SSL_do_handshake",
        "SSL_get_servername", "SSL_CTX_set_keylog_callback", "SSL_new", "SSL_CTX_new",
        "mbedtls_ssl_write", "mbedtls_ssl_read", "mbedtls_ssl_handshake",
        "wolfSSL_write", "wolfSSL_read", "wolfSSL_connect",
        "gnutls_record_send", "gnutls_record_recv",
    }
    exported = [
        {"name": s["name"], "rva": hex(s["value"]), "size": s["size"], "table": s["table"]}
        for s in elf["symbols"]
        if s["defined"] and (s["name"] in tls_sym_names or "DeriveKeys" in s["name"] or "ssl_log_secret" in s["name"])
    ]

    anchors: List[Tuple[str, str, bytes, str]] = [
        ("gQUIC", "CryptoUtils::DeriveKeys (initial)", b"QUIC key expansion",
         "Hook enclosing function entry (arg0=premaster, arg2=client_nonce, arg3=server_nonce) + pull .pcap -> scripts/decrypt_pcap_quic.py"),
        ("gQUIC", "CryptoUtils::DeriveKeys (forward-secure)", b"QUIC forward secure key expansion",
         "Same DeriveKeys function (2nd hit per connection holds forward-secure premaster)"),
        ("gQUIC", "QUIC key diversification", b"QUIC key diversification",
         "QuicHKDF / DiversifyKey anchor in Chromium/Cronet gQUIC"),
        ("TLS 1.3 Keylog", "CLIENT_HANDSHAKE_TRAFFIC_SECRET", b"CLIENT_HANDSHAKE_TRAFFIC_SECRET",
         "Hook ssl_log_secret enclosing function to dump SSLKEYLOGFILE secrets for TLS 1.3 TCP:443"),
        ("TLS 1.3 Keylog", "SERVER_HANDSHAKE_TRAFFIC_SECRET", b"SERVER_HANDSHAKE_TRAFFIC_SECRET",
         "BoringSSL/OpenSSL TLS 1.3 handshake keylog anchor"),
        ("TLS 1.3 Keylog", "CLIENT_TRAFFIC_SECRET_0", b"CLIENT_TRAFFIC_SECRET_0",
         "BoringSSL/OpenSSL TLS 1.3 application traffic keylog anchor"),
        ("TLS 1.3 Keylog", "SERVER_TRAFFIC_SECRET_0", b"SERVER_TRAFFIC_SECRET_0",
         "BoringSSL/OpenSSL TLS 1.3 server traffic keylog anchor"),
        ("TLS 1.2 Keylog", "CLIENT_RANDOM", b"CLIENT_RANDOM",
         "BoringSSL/OpenSSL TLS 1.2 master-secret keylog anchor"),
        ("BoringSSL", "ssl/ssl_lib.cc (SSL_read/SSL_write)", b"ssl/ssl_lib.cc",
         "BoringSSL core SSL_read/SSL_write compilation unit"),
        ("BoringSSL", "ssl/tls13_both.cc", b"ssl/tls13_both.cc",
         "BoringSSL TLS 1.3 handshake compilation unit"),
        ("BoringSSL", "ssl/t1_lib.cc", b"ssl/t1_lib.cc",
         "BoringSSL TLS extension/SNI compilation unit"),
        ("BoringSSL", "third_party/boringssl", b"third_party/boringssl",
         "Embedded BoringSSL tree path"),
        ("mbedTLS", "mbedtls_ssl_handshake", b"mbedtls_ssl_handshake",
         "Embedded mbedTLS handshake anchor"),
        ("wolfSSL", "wolfSSL_connect", b"wolfSSL_connect",
         "Embedded wolfSSL handshake anchor"),
    ]

    scan_secs = [
        s for s in elf["sections"]
        if s["name"] in (".rodata", ".data", ".data.rel.ro") and s["size"] > 0
    ]
    if not scan_secs:
        scan_secs = [{"name": "file", "offset": 0, "size": len(data), "addr": 0}]

    f_low = filt.lower()
    matches: List[Dict[str, Any]] = []
    seen = set()

    for s in scan_secs:
        chunk = data[s["offset"] : s["offset"] + s["size"]]
        for family, role, pat, advice in anchors:
            if f_low and f_low not in family.lower() and f_low not in role.lower() and f_low not in pat.decode("ascii", "ignore").lower():
                continue
            pos = 0
            while len(matches) < limit:
                idx = chunk.find(pat, pos)
                if idx < 0:
                    break
                foff = s["offset"] + idx
                va = (s["addr"] + idx) if s["addr"] else elf["file_off_to_va"](foff)
                key = (role, va if va is not None else foff)
                if key not in seen:
                    seen.add(key)
                    rec: Dict[str, Any] = {
                        "family": family,
                        "role": role,
                        "string": pat.decode("ascii", errors="ignore"),
                        "section": s["name"],
                        "string_rva": hex(va) if va is not None else hex(foff),
                        "file_offset": hex(foff),
                        "advice": advice,
                    }
                    if elf["arch"] == "arm64" and va is not None:
                        xrefs = _scan_arm64_xrefs(data, elf, va, limit=6)
                        enriched_xrefs = []
                        for xr in xrefs:
                            xpc = int(xr["rva"], 16)
                            ent = _estimate_arm64_func_entry(data, elf, xpc)
                            xitem = dict(xr)
                            if ent is not None:
                                xitem["estimated_func_entry_rva"] = hex(ent)
                            enriched_xrefs.append(xitem)
                        rec["xrefs"] = enriched_xrefs
                    matches.append(rec)
                pos = idx + len(pat)
        if len(matches) >= limit:
            break

    return {
        "exported_tls_symbols": exported[:40],
        "anchor_matches_count": len(matches),
        "anchor_matches": matches,
        "detected_stacks": sorted({m["family"] for m in matches}),
    }


def tool_static_so_inspect(args: Dict[str, Any], sdk_root: Optional[Path]) -> Dict[str, Any]:
    raw_path = (args.get("path") or "").strip()
    so_name = (args.get("so_name") or "").strip()
    action = (args.get("action") or "summary").strip().lower()
    filt = (args.get("filter") or "").strip()
    limit = int(args.get("limit") or 60)
    if limit <= 0:
        limit = 60
    if limit > 300:
        limit = 300

    if not raw_path:
        return {"ok": False, "error": "'path' (.so file or .apk with so_name) is required."}

    so_path, apk_member, err = _resolve_so_file(raw_path, so_name)
    if err or not so_path:
        return {"ok": False, "error": err or "failed to resolve .so"}

    data = so_path.read_bytes()
    elf = _parse_elf(data)
    if "error" in elf:
        return {"ok": False, "error": elf["error"], "path": str(so_path)}

    base_meta = {
        "ok": True,
        "path": str(so_path),
        "extracted_from": apk_member,
        "size": len(data),
        "arch": elf["arch"],
        "bits": elf["bits"],
    }

    if action == "summary":
        exports = [s for s in elf["symbols"] if s["defined"] and s["table"] == "dynsym"]
        imports = [s for s in elf["symbols"] if not s["defined"] and s["table"] == "dynsym"]
        jni_exports = [
            {"name": s["name"], "offset": hex(s["value"]), "size": s["size"]}
            for s in exports
            if s["name"].startswith("Java_") or s["name"] in ("JNI_OnLoad", "JNI_OnUnload")
        ]
        tls_exports = [
            {"name": s["name"], "offset": hex(s["value"]), "size": s["size"]}
            for s in exports
            if s["name"] in (
                "SSL_write", "SSL_read", "SSL_write_ex", "SSL_read_ex", "SSL_get_servername",
                "mbedtls_ssl_write", "mbedtls_ssl_read", "wolfSSL_write", "wolfSSL_read",
            )
        ]
        sec_list = [
            {"name": s["name"], "va": hex(s["addr"]), "offset": hex(s["offset"]), "size": s["size"]}
            for s in elf["sections"]
            if s["name"]
        ]
        base_meta.update(
            {
                "pie": elf["pie"],
                "nx": elf["nx"],
                "relro": elf["relro"],
                "needed": elf["needed"],
                "exported_symbols_count": len(exports),
                "imported_symbols_count": len(imports),
                "jni_exports": jni_exports[:50],
                "tls_exports": tls_exports,
                "sections": sec_list[:30],
                "objdump_available": bool(_find_objdump(sdk_root)),
            }
        )
        return base_meta

    if action == "symbols":
        jni_only = bool(args.get("jni_only", False))
        include_imports = bool(args.get("include_imports", False))
        f_low = filt.lower()
        rows = []
        seen = set()
        for s in elf["symbols"]:
            if not include_imports and not s["defined"]:
                continue
            if jni_only and not (s["name"].startswith("Java_") or s["name"].startswith("JNI_")):
                continue
            if f_low and f_low not in s["name"].lower():
                continue
            key = (s["name"], s["value"], s["defined"])
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                {
                    "name": s["name"],
                    "offset": hex(s["value"]),
                    "size": s["size"],
                    "defined": s["defined"],
                    "is_func": s["is_func"],
                    "thumb": (elf["arch"] == "arm32" and (s["value"] & 1) == 1),
                    "table": s["table"],
                }
            )
            if len(rows) >= limit:
                break
        base_meta["count"] = len(rows)
        base_meta["symbols"] = rows
        return base_meta

    if action == "strings":
        min_len = max(4, int(args.get("min_len") or 5))
        f_low = filt.lower()
        ro_secs = [s for s in elf["sections"] if s["name"] in (".rodata", ".data", ".data.rel.ro")]
        if not ro_secs:
            ro_secs = [{"name": "file", "offset": 0, "size": len(data), "addr": 0}]
        pat = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",256}")
        hits = []
        for s in ro_secs:
            chunk = data[s["offset"] : s["offset"] + s["size"]]
            for m in pat.finditer(chunk):
                txt = m.group(0).decode("ascii", errors="ignore")
                if f_low and f_low not in txt.lower():
                    continue
                foff = s["offset"] + m.start()
                va = (s["addr"] + m.start()) if s["addr"] else elf["file_off_to_va"](foff)
                hits.append(
                    {
                        "section": s["name"],
                        "offset": hex(va) if va is not None else hex(foff),
                        "file_offset": hex(foff),
                        "value": txt,
                    }
                )
                if len(hits) >= limit:
                    break
            if len(hits) >= limit:
                break
        base_meta["count"] = len(hits)
        base_meta["strings"] = hits
        return base_meta

    if action == "disasm":
        objdump = _find_objdump(sdk_root)
        if not objdump:
            return {
                "ok": False,
                "error": "No llvm-objdump/objdump found on host.",
                "hint": "Use on-device read_memory(pid, so_name, offset, disasm=true) or rea MCP open_binary().",
            }
        sym_name = (args.get("symbol") or "").strip()
        off_raw = args.get("offset")
        length = int(args.get("length") or 160)
        if length <= 0:
            length = 160
        if length > 2048:
            length = 2048

        start_va: Optional[int] = None
        stop_va: Optional[int] = None
        if sym_name:
            for s in elf["symbols"]:
                if s["defined"] and s["name"] == sym_name:
                    start_va = s["value"] & ~1
                    sz = s["size"] if 0 < s["size"] <= 2048 else length
                    stop_va = start_va + sz
                    break
            if start_va is None:
                return {"ok": False, "error": f"Exported symbol '{sym_name}' not found in {so_path.name}."}
        elif off_raw is not None:
            start_va = (int(str(off_raw), 0) if isinstance(off_raw, str) else int(off_raw)) & ~1
            stop_va = start_va + length
        else:
            return {"ok": False, "error": "Provide either 'symbol' or 'offset' for action='disasm'."}

        cmd = [
            objdump,
            "-d",
            f"--start-address={hex(start_va)}",
            f"--stop-address={hex(stop_va)}",
            str(so_path),
        ]
        rc, out, derr = _run(cmd, timeout=30.0)
        if rc != 0:
            return {"ok": False, "error": f"objdump failed (rc={rc}): {derr.strip()}"}
        base_meta["start_offset"] = hex(start_va)
        base_meta["stop_offset"] = hex(stop_va)
        base_meta["disasm"] = out.strip()
        return base_meta

    if action == "crypto_constants":
        hits = _scan_crypto_constants(data, elf, filt, limit)
        base_meta["count"] = len(hits)
        base_meta["constants"] = hits
        if hits:
            base_meta["hint"] = (
                "Use action='xref_rva' with target_rva='<rva>' (on ARM64) or ida-mcp/rea xrefs "
                "to jump directly to the functions referencing these tables."
            )
        return base_meta

    if action == "xref_rva":
        if elf["arch"] != "arm64":
            return {
                "ok": False,
                "error": f"action='xref_rva' currently supports ARM64 .so files (got arch={elf['arch']}); use ida-mcp/rea for {elf['arch']} xrefs.",
            }
        raw_t = args.get("target_rva")
        if raw_t is None:
            raw_t = args.get("offset")
        if raw_t is None:
            return {"ok": False, "error": "Provide 'target_rva' (or 'offset', e.g. '0x12340') for action='xref_rva'."}
        target_rva = int(str(raw_t), 0) if isinstance(raw_t, str) else int(raw_t)
        hits = _scan_arm64_xrefs(data, elf, target_rva, limit)
        base_meta["target_rva"] = hex(target_rva)
        base_meta["count"] = len(hits)
        base_meta["xrefs"] = hits
        return base_meta

    if action == "tls_signatures":
        res = _scan_tls_signatures(data, elf, filt, limit)
        base_meta.update(res)
        base_meta["hint"] = (
            "For stripped BoringSSL/gQUIC libraries, inspect anchor_matches[].xrefs[].estimated_func_entry_rva "
            "(verify prologue via action='disasm'), then hook the function entry via trace_add_hook(mode='call', "
            "dump_len_from_arg=...) and pull .pcap + native logs to host for scripts/decrypt_pcap_quic.py."
        )
        return base_meta

    return {
        "ok": False,
        "error": f"Unknown action '{action}'. Use 'summary', 'symbols', 'strings', 'crypto_constants', 'tls_signatures', 'xref_rva', or 'disasm'.",
    }


# ======================== Host Artifact Puller ========================


def _http_pull_trace_path(
    mcp_port: int,
    remote_path: str,
    local_dst: Path,
    start_line: Optional[int] = None,
    end_line: Optional[int] = None,
    tail_lines: Optional[int] = None,
) -> Tuple[List[str], Optional[str]]:
    """Fallback artifact pull over localhost trace_mcpd /fs/list + /fs/read (root-privileged,
    strictly restricted to /data/local/trace_aosp/) when adb pull hits app-owned 0700 subdirs."""
    if not remote_path.startswith("/data/local/trace_aosp"):
        return [], "HTTP fallback only applies to /data/local/trace_aosp paths"

    base_url = f"http://127.0.0.1:{mcp_port}"
    has_slice = (start_line is not None) or (end_line is not None) or (tail_lines is not None)

    if has_slice:
        q: Dict[str, Any] = {"path": remote_path}
        if tail_lines is not None:
            q["tail_lines"] = max(1, int(tail_lines))
        else:
            if start_line is not None:
                q["start_line"] = max(1, int(start_line))
            if end_line is not None:
                q["end_line"] = max(1, int(end_line))
        url = f"{base_url}/fs/read?{urllib.parse.urlencode(q)}"
        try:
            with _NO_PROXY_OPENER.open(url, timeout=180.0) as resp:
                data = resp.read()
            local_dst.parent.mkdir(parents=True, exist_ok=True)
            local_dst.write_bytes(data)
            return [str(local_dst)], None
        except Exception as exc:
            return [], f"HTTP fallback read {remote_path} failed: {exc}"

    list_url = f"{base_url}/fs/list?{urllib.parse.urlencode({'path': remote_path})}"
    try:
        with _NO_PROXY_OPENER.open(list_url, timeout=30.0) as resp:
            meta = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception as exc:
        return [], f"HTTP fallback list {remote_path} failed: {exc}"

    if not meta.get("ok"):
        return [], f"HTTP fallback list {remote_path} failed: {meta.get('error', 'unknown')}"

    entries = meta.get("entries") or []
    is_dir = meta.get("type") == "dir"
    pulled_files: List[str] = []
    chunk_bytes = 8 * 1024 * 1024  # 8 MB O(1)-RAM chunks so 10GB+ trace files pull cleanly
    for ent in entries:
        epath = ent.get("path")
        erel = ent.get("rel") or Path(epath).name
        esize = int(ent.get("size") or 0)
        if not epath:
            continue
        target_local = (local_dst / erel) if is_dir else local_dst
        target_local.parent.mkdir(parents=True, exist_ok=True)
        try:
            if esize > chunk_bytes:
                with open(target_local, "wb") as out_fh:
                    off = 0
                    while off < esize:
                        read_url = f"{base_url}/fs/read?{urllib.parse.urlencode({'path': epath, 'offset': off, 'length': chunk_bytes})}"
                        with _NO_PROXY_OPENER.open(read_url, timeout=300.0) as resp:
                            part = resp.read()
                        if not part:
                            break
                        out_fh.write(part)
                        off += len(part)
            else:
                read_url = f"{base_url}/fs/read?{urllib.parse.urlencode({'path': epath})}"
                with _NO_PROXY_OPENER.open(read_url, timeout=300.0) as resp:
                    with open(target_local, "wb") as out_fh:
                        while True:
                            buf = resp.read(1024 * 1024)
                            if not buf:
                                break
                            out_fh.write(buf)
            pulled_files.append(str(target_local))
        except Exception as exc:
            return pulled_files, f"HTTP fallback read {epath} failed: {exc}"
    return pulled_files, None


def _resolve_remote_local_dst(dest_dir: Path, remote_path: str, suffix: str = "") -> Path:
    """Resolve a collision-free local destination path for remote_path.

    Preserves relative subpaths under /data/local/trace_aosp/sessions/<sid>/<rel> so pulling
    java/trace_pid_7512.jsonl and native/trace_pid_7512.jsonl into the same dest_dir NEVER
    overwrites one with the other (e.g. dest_dir/java/trace_pid_7512.jsonl vs
    dest_dir/native/trace_pid_7512.jsonl).
    """
    norm = remote_path.rstrip("/")
    m = re.match(r"^/data/local/trace_aosp/sessions/[^/]+/(.+)$", norm)
    if m:
        rel_parts = [p for p in Path(m.group(1)).parts if p not in ("", ".", "..")]
        if rel_parts:
            if suffix:
                rel_parts[-1] = rel_parts[-1] + suffix
            return dest_dir.joinpath(*rel_parts)
    base_name = Path(norm).name or "artifact"
    return dest_dir / (base_name + suffix)


def tool_emulator_pull_artifacts(
    args: Dict[str, Any],
    adb: Optional[str],
    serial: Optional[str],
    active_session: Optional[str],
    mcp_port: int = 60149,
) -> Dict[str, Any]:
    if not adb or not serial:
        return {"ok": False, "error": "No online adb device/emulator found."}

    package = (args.get("package") or "").strip()
    pull_session_logs = bool(args.get("session_logs", False))
    pull_session = bool(args.get("session_dumps", False))
    remote_path = (args.get("remote_path") or "").strip()
    extract_libs = bool(args.get("extract_libs", False))
    delete_after_pull = bool(args.get("delete_after_pull", False))
    dest_raw = (args.get("dest_dir") or "").strip()

    label = package or (Path(active_session).name if active_session else "device")
    label = re.sub(r"[^A-Za-z0-9_.-]+", "_", label)
    if dest_raw:
        dest_dir = Path(os.path.expanduser(dest_raw)).resolve()
    else:
        cwd = Path.cwd().resolve()
        # Default directly inside the current working directory (./trace_artifacts/<label>/)
        # rather than ~/TraceAOSP_Artifacts/, keeping pulled logs/pcaps/traces inside the active workspace.
        base_root = cwd if (str(cwd) != "/" and os.access(cwd, os.W_OK)) else Path.home()
        dest_dir = base_root / "trace_artifacts" / label
    dest_dir.mkdir(parents=True, exist_ok=True)

    pulled: List[str] = []
    extracted_sos: List[str] = []
    errors: List[str] = []
    deleted_remote: List[str] = []
    used_http_fallback = False

    def _pull_remote_item(rpath: str, local_target: Path, timeout_s: float = 1800.0) -> bool:
        nonlocal used_http_fallback
        local_target.parent.mkdir(parents=True, exist_ok=True)
        # Avoid adb pull nesting dir/dir when re-pulling into an already-existing directory.
        adb_dst = local_target.parent if local_target.is_dir() else local_target
        prc, pout, perr = _run_adb(adb, serial, ["pull", rpath, str(adb_dst)], timeout=timeout_s)
        if prc == 0:
            if local_target.is_dir():
                for p in sorted(local_target.rglob("*")):
                    if p.is_file():
                        pulled.append(str(p))
            elif local_target.is_file():
                pulled.append(str(local_target))
            return True
        if rpath.startswith("/data/local/trace_aosp"):
            hpulled, herr = _http_pull_trace_path(mcp_port, rpath, local_target)
            if hpulled:
                used_http_fallback = True
                pulled.extend(hpulled)
                return True
            if herr and "not_found" not in herr and "stat_failed" not in herr:
                errors.append(f"pull {rpath} failed: {(perr or pout).strip()}; {herr}")
            return False
        errors.append(f"pull {rpath} failed: {(perr or pout).strip()}")
        return False

    if package:
        rc, out, err = _run_adb(adb, serial, ["shell", "pm", "path", package], timeout=15.0)
        if rc != 0 or not out.strip():
            errors.append(f"pm path {package} failed: {err.strip()}")
        else:
            apk_dir = dest_dir / "apk"
            apk_dir.mkdir(parents=True, exist_ok=True)
            for line in out.splitlines():
                line = line.strip()
                if not line.startswith("package:"):
                    continue
                rpath = line[len("package:") :].strip()
                local_apk = apk_dir / Path(rpath).name
                prc, _, perr = _run_adb(adb, serial, ["pull", rpath, str(local_apk)], timeout=300.0)
                if prc == 0 and local_apk.is_file():
                    pulled.append(str(local_apk))
                    if extract_libs and zipfile.is_zipfile(local_apk):
                        lib_dir = dest_dir / "lib"
                        with zipfile.ZipFile(local_apk, "r") as zf:
                            for m in zf.namelist():
                                if m.startswith("lib/") and m.endswith(".so"):
                                    out_so = lib_dir / m[len("lib/") :]
                                    out_so.parent.mkdir(parents=True, exist_ok=True)
                                    out_so.write_bytes(zf.read(m))
                                    extracted_sos.append(str(out_so))
                else:
                    errors.append(f"pull {rpath} failed: {perr.strip()}")

    if pull_session_logs:
        sdir = (args.get("session_dir") or active_session or "").strip()
        if not sdir:
            errors.append("No active session_dir found to pull session logs from.")
        else:
            sess_local = dest_dir / "session"
            sess_local.mkdir(parents=True, exist_ok=True)
            for sub in ("native", "java", "net", "dumps"):
                _pull_remote_item(f"{sdir}/{sub}", sess_local / sub, timeout_s=1800.0)
            for top_f in ("modules.jsonl", "jni_map.jsonl"):
                _pull_remote_item(f"{sdir}/{top_f}", sess_local / top_f, timeout_s=600.0)

    if pull_session and not pull_session_logs:
        sdir = (args.get("session_dir") or active_session or "").strip()
        if not sdir:
            errors.append("No active session_dir found to pull dumps from.")
        else:
            dumps_local = dest_dir / "session_dumps"
            dumps_local.mkdir(parents=True, exist_ok=True)
            for sub in ("dumps", "net"):
                _pull_remote_item(f"{sdir}/{sub}", dumps_local / sub, timeout_s=1800.0)

    if remote_path:
        start_line = args.get("start_line")
        end_line = args.get("end_line")
        tail_lines = args.get("tail_lines")
        has_slice = (start_line is not None) or (end_line is not None) or (tail_lines is not None)
        if has_slice:
            # Incremental line-range pull over `adb exec-out` (avoids pulling hundreds of MB of JSONL!).
            safe_rpath = "'" + remote_path.replace("'", "'\\''") + "'"
            if tail_lines is not None:
                n = max(1, int(tail_lines))
                shell_cmd = f"tail -n {n} {safe_rpath}"
                suffix = f".tail{n}"
            else:
                s = max(1, int(start_line or 1))
                if end_line is not None:
                    e = max(s, int(end_line))
                    shell_cmd = f"sed -n '{s},{e}p;{e + 1}q' {safe_rpath}"
                    suffix = f".L{s}-{e}"
                else:
                    shell_cmd = f"tail -n +{s} {safe_rpath}"
                    suffix = f".L{s}-end"
            local_dst = _resolve_remote_local_dst(dest_dir, remote_path, suffix=suffix)
            local_dst.parent.mkdir(parents=True, exist_ok=True)
            adb_ok = False
            adb_err = ""
            brc, bout, berr = _run_adb_bytes(adb, serial, ["exec-out", "sh", "-c", shell_cmd], timeout=300.0)
            if brc == 0 and (bout or not berr):
                local_dst.write_bytes(bout)
                pulled.append(str(local_dst))
                adb_ok = True
            else:
                adb_err = berr.strip()

            if not adb_ok:
                if remote_path.startswith("/data/local/trace_aosp"):
                    hpulled, herr = _http_pull_trace_path(
                        mcp_port, remote_path, local_dst,
                        start_line=start_line, end_line=end_line, tail_lines=tail_lines,
                    )
                    if hpulled:
                        used_http_fallback = True
                        pulled.extend(hpulled)
                    else:
                        errors.append(f"incremental pull {remote_path} failed: {adb_err}; {herr}")
                else:
                    errors.append(f"incremental pull {remote_path} failed: {adb_err}")
        else:
            local_dst = _resolve_remote_local_dst(dest_dir, remote_path)
            if _pull_remote_item(remote_path, local_dst, timeout_s=1800.0):
                if delete_after_pull and remote_path.startswith("/data/local/trace_aosp/sessions/") and ".." not in remote_path:
                    safe_del = "'" + remote_path.replace("'", "'\\''") + "'"
                    drc, _, _ = _run_adb(adb, serial, ["shell", "rm", "-rf", safe_del], timeout=30.0)
                    if drc == 0:
                        deleted_remote.append(remote_path)

    if not package and not pull_session and not pull_session_logs and not remote_path:
        return {
            "ok": False,
            "error": "Specify at least one of: 'session_logs=true', 'session_dumps=true', 'package', or 'remote_path'.",
        }

    out_res: Dict[str, Any] = {
        "ok": len(pulled) > 0 or not errors,
        "serial": serial,
        "dest_dir": str(dest_dir),
        "pulled_count": len(pulled),
        "pulled_files": pulled[:80],
        "extracted_so_count": len(extracted_sos),
        "extracted_sos": extracted_sos[:60],
        "errors": errors,
        "hint": (
            "Files are now on the local host. Perform ALL trace log, asm_trace, TLS, and packet analysis LOCALLY on host: "
            "scripts/analyze_asm_trace.py, scripts/taint_asm_trace.py, re_taint_trace, re_deobf_asm_trace, local Python/tshark/Wireshark, "
            "or static tools (rea / static_dex_* / static_so_inspect). Do NOT analyze logs on the Android device."
        ),
    }
    if deleted_remote:
        out_res["deleted_remote"] = deleted_remote
    if used_http_fallback:
        out_res["transport"] = "trace_mcpd_http_fallback"
    return out_res


# ======================== Phase 5: Host Deterministic RE Macro Tools ========================

_STD_B64_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_URL_B64_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = float(len(data))
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 3)


def _decode_custom_b64(text: str, alphabet: str) -> Optional[bytes]:
    if len(alphabet) != 64 or len(set(alphabet)) != 64:
        return None
    cleaned = re.sub(r"\s+", "", text)
    pad_stripped = cleaned.rstrip("=")
    if not pad_stripped:
        return None
    trans = str.maketrans(alphabet, _STD_B64_ALPHA)
    mapped = pad_stripped.translate(trans)
    if any(ch not in _STD_B64_ALPHA for ch in mapped):
        return None
    rem = len(mapped) % 4
    if rem == 1:
        return None
    if rem:
        mapped += "=" * (4 - rem)
    try:
        return base64.b64decode(mapped, validate=True)
    except Exception:
        return None


def _try_decode_sample(
    raw: str, input_encoding: str = "auto", custom_alphabet: str = ""
) -> Tuple[bytes, str]:
    s = raw.strip()
    enc = (input_encoding or "auto").strip().lower()
    if custom_alphabet:
        dec = _decode_custom_b64(s, custom_alphabet)
        if dec is not None:
            return dec, "custom_base64"
    if enc == "hex":
        hx = re.sub(r"[\s:_-]+", "", s[2:] if s.lower().startswith("0x") else s)
        return bytes.fromhex(hx), "hex"
    if enc in ("base64", "b64"):
        dec = _decode_custom_b64(s, _STD_B64_ALPHA)
        if dec is not None:
            return dec, "base64"
    if enc in ("urlsafe_base64", "b64url"):
        dec = _decode_custom_b64(s, _URL_B64_ALPHA)
        if dec is not None:
            return dec, "urlsafe_base64"
    if enc == "utf8":
        return s.encode("utf-8"), "utf8"

    # Auto-detect outer encoding cleanly
    hx_cand = re.sub(r"[\s:_-]+", "", s[2:] if s.lower().startswith("0x") else s)
    if len(hx_cand) >= 8 and len(hx_cand) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", hx_cand):
        return bytes.fromhex(hx_cand), "hex"
    if "%" in s and re.search(r"%[0-9a-fA-F]{2}", s):
        unq = urllib.parse.unquote(s)
        if unq != s:
            b, inner = _try_decode_sample(unq, "auto", custom_alphabet)
            return b, f"url+{inner}"
    if len(s) >= 8 and re.fullmatch(r"[A-Za-z0-9+/]+=*", s):
        dec = _decode_custom_b64(s, _STD_B64_ALPHA)
        if dec is not None:
            return dec, "base64"
    if len(s) >= 8 and re.fullmatch(r"[A-Za-z0-9_\-]+=*", s) and ("-" in s or "_" in s):
        dec = _decode_custom_b64(s, _URL_B64_ALPHA)
        if dec is not None:
            return dec, "urlsafe_base64"
    return s.encode("utf-8"), "utf8"


def _probe_inner_layers(data: bytes) -> List[Dict[str, Any]]:
    layers: List[Dict[str, Any]] = []
    cur = data
    # 1. Compression probe (gzip / zlib / raw deflate)
    decomp_attempts: List[Tuple[str, Callable[[bytes], bytes]]] = []
    if len(cur) >= 2 and cur[:2] == b"\x1f\x8b":
        decomp_attempts.append(("gzip", gzip.decompress))
    if len(cur) >= 2 and cur[0] == 0x78 and cur[1] in (0x01, 0x5E, 0x9C, 0xDA):
        decomp_attempts.append(("zlib", zlib.decompress))
    decomp_attempts.append(("raw_deflate", lambda b: zlib.decompress(b, -15)))

    for name, fn in decomp_attempts:
        try:
            out = fn(cur)
            if out and len(out) <= 4 * 1024 * 1024:
                layers.append(
                    {
                        "layer": name,
                        "size": len(out),
                        "entropy": _shannon_entropy(out),
                        "hex_prefix": out[:64].hex(),
                        "ascii_preview": "".join(chr(c) if 32 <= c < 127 else "." for c in out[:96]),
                    }
                )
                cur = out
                break
        except Exception:
            pass

    # 2. JSON / printable text probe
    if cur and cur[:1] in (b"{", b"["):
        try:
            txt = cur.decode("utf-8")
            json.loads(txt)
            layers.append({"layer": "json", "size": len(cur), "preview": txt[:160]})
            return layers
        except Exception:
            pass

    # 3. Heuristic Protobuf wire-format probe
    pos = 0
    pb_fields: List[Dict[str, Any]] = []
    pb_ok = len(cur) >= 2
    while pb_ok and pos < len(cur) and len(pb_fields) < 16:
        tag = 0
        shift = 0
        while pos < len(cur) and shift < 35:
            b = cur[pos]
            pos += 1
            tag |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                break
            shift += 7
        else:
            pb_ok = False
            break
        fnum = tag >> 3
        wtype = tag & 7
        if fnum == 0 or fnum > 2048:
            pb_ok = False
            break
        if wtype == 0:  # varint
            val = 0
            shift = 0
            while pos < len(cur) and shift < 70:
                b = cur[pos]
                pos += 1
                val |= (b & 0x7F) << shift
                if (b & 0x80) == 0:
                    break
                shift += 7
            else:
                pb_ok = False
                break
            pb_fields.append({"field": fnum, "wire": "varint", "val": val})
        elif wtype == 1:
            if pos + 8 > len(cur):
                pb_ok = False
                break
            pb_fields.append({"field": fnum, "wire": "fixed64", "hex": cur[pos : pos + 8].hex()})
            pos += 8
        elif wtype == 2:
            ln = 0
            shift = 0
            while pos < len(cur) and shift < 35:
                b = cur[pos]
                pos += 1
                ln |= (b & 0x7F) << shift
                if (b & 0x80) == 0:
                    break
                shift += 7
            else:
                pb_ok = False
                break
            if pos + ln > len(cur):
                pb_ok = False
                break
            chunk = cur[pos : pos + ln]
            pos += ln
            pb_fields.append(
                {
                    "field": fnum,
                    "wire": "bytes",
                    "len": ln,
                    "hex_prefix": chunk[:24].hex(),
                    "ascii": "".join(chr(c) if 32 <= c < 127 else "." for c in chunk[:32]),
                }
            )
        elif wtype == 5:
            if pos + 4 > len(cur):
                pb_ok = False
                break
            pb_fields.append({"field": fnum, "wire": "fixed32", "hex": cur[pos : pos + 4].hex()})
            pos += 4
        else:
            pb_ok = False
            break
    if pb_ok and pos == len(cur) and pb_fields:
        layers.append({"layer": "protobuf_wire", "fields_count": len(pb_fields), "fields": pb_fields})

    return layers


def tool_re_diff_samples(args: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministic multi-sample differential & outer-structure analyzer (Phase 5 Task 5.1)."""
    raw_samples = args.get("samples")
    if not isinstance(raw_samples, list) or len(raw_samples) < 2:
        return {"ok": False, "error": "Provide 'samples' as an array of 2..10 strings (hex, Base64, custom Base64, or raw tokens)."}
    if len(raw_samples) > 10:
        raw_samples = raw_samples[:10]
    enc = str(args.get("input_encoding") or "auto")
    custom_alpha = str(args.get("custom_alphabet") or "")

    decoded: List[bytes] = []
    meta_list: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_samples):
        s = str(item)
        try:
            b, det_enc = _try_decode_sample(s, enc, custom_alpha)
        except Exception as exc:
            return {"ok": False, "error": f"Failed to decode sample[{idx}]: {exc}"}
        decoded.append(b)
        ent = _shannon_entropy(b)
        charset = sorted(set(s))
        meta_list.append(
            {
                "index": idx,
                "raw_len": len(s),
                "decoded_len": len(b),
                "detected_encoding": det_enc,
                "unique_chars": len(charset),
                "entropy_bits_per_byte": ent,
                "entropy_hint": (
                    "high_entropy_encrypted_or_compressed"
                    if ent >= 7.2
                    else ("structured_or_encoded" if ent >= 4.5 else "low_entropy_plaintext_or_sparse")
                ),
                "hex_prefix": b[:32].hex(),
                "inner_layers": _probe_inner_layers(b),
            }
        )

    lengths = [len(b) for b in decoded]
    min_len = min(lengths)
    max_len = max(lengths)

    # Common prefix & suffix
    cp = 0
    while cp < min_len and len({b[cp] for b in decoded}) == 1:
        cp += 1
    cs = 0
    while cs < (min_len - cp) and len({b[len(b) - 1 - cs] for b in decoded}) == 1:
        cs += 1

    # Classify each byte position in [0, min_len)
    pos_kind: List[str] = []
    changed_positions: List[int] = []
    for i in range(min_len):
        vals = [b[i] for b in decoded]
        if len(set(vals)) == 1:
            pos_kind.append("C")  # constant
        else:
            changed_positions.append(i)
            deltas = [vals[k + 1] - vals[k] for k in range(len(vals) - 1)]
            if len(vals) >= 3 and (all(0 < d <= 16 for d in deltas) or all(-16 <= d < 0 for d in deltas)):
                pos_kind.append("M")  # monotonic
            else:
                pos_kind.append("X")  # variable

    # Collapse contiguous runs into structured regions
    regions: List[Dict[str, Any]] = []
    i = 0
    while i < min_len:
        k = pos_kind[i]
        j = i + 1
        while j < min_len and pos_kind[j] == k:
            j += 1
        run_len = j - i
        if k == "C":
            label = "constant"
        elif k == "M":
            label = "monotonic"
        else:
            label = "avalanche" if run_len >= 8 else "local_diff"
        regions.append(
            {
                "start": i,
                "end": j,
                "length": run_len,
                "kind": label,
                "sample0_hex": decoded[0][i:min(j, i + 24)].hex(),
                "sample1_hex": decoded[1][i:min(j, i + 24)].hex(),
            }
        )
        i = j

    # Compact ASCII mask (C=constant, M=monotonic, .=changed)
    mask_str = "".join("C" if c == "C" else ("M" if c == "M" else ".") for c in pos_kind[:256])

    return {
        "ok": True,
        "sample_count": len(decoded),
        "same_length": min_len == max_len,
        "min_decoded_len": min_len,
        "max_decoded_len": max_len,
        "common_prefix_bytes": cp,
        "common_suffix_bytes": cs,
        "changed_bytes": len(changed_positions),
        "changed_ratio": round(len(changed_positions) / float(max(1, min_len)), 4),
        "stability_mask_first_256B": mask_str,
        "regions": regions[:40],
        "samples": meta_list,
    }


def _untag_arm64_ptr(val: int) -> int:
    if (val & 0xFF00000000000000) != 0 and (val & 0x00FF000000000000) == 0:
        return val & 0x00FFFFFFFFFFFFFF
    return val


def _is_plausible_user_ptr(val: int, is_64: bool = True) -> bool:
    if is_64:
        u = _untag_arm64_ptr(val)
        # Android ARM64 user VAs typically live in 0x00000010_00000000 .. 0x00000080_00000000
        # (including mmap/linker/stack/Scudo heap 0xb400007...)
        return 0x0000000100000000 <= u <= 0x000000FFFFFFFFFF
    return 0x10000000 <= val <= 0xF0000000


def tool_re_inspect_cpp_buffer(args: Dict[str, Any]) -> Dict[str, Any]:
    """Automatic NDK libc++ std::string / std::vector / {ptr,len} descriptor inspector + follow_ptrs generator."""
    raw_hex = str(args.get("hex") or "").strip()
    if not raw_hex:
        return {"ok": False, "error": "'hex' (captured arg*_pre / arg*_post hex string) is required."}
    arg_idx = int(args.get("arg_index") or 0)
    arch = str(args.get("arch") or "arm64").strip().lower()
    is_64 = arch != "arm32"

    hx = re.sub(r"[\s:_-]+", "", raw_hex[2:] if raw_hex.lower().startswith("0x") else raw_hex)
    try:
        buf = bytes.fromhex(hx)
    except ValueError as exc:
        return {"ok": False, "error": f"Invalid hex input: {exc}"}

    findings: List[Dict[str, Any]] = []
    follow_ptrs: List[Dict[str, Any]] = []

    # 1. ARM64 Android NDK libc++ std::string (default ABI v1, 24 bytes: [tag/cap@0, len@8, ptr@16])
    if is_64 and len(buf) >= 24:
        b0 = buf[0]
        if (b0 & 1) == 0:
            sso_len = b0 >> 1
            if 1 <= sso_len <= 22 and buf[1 + sso_len] == 0:
                payload = buf[1 : 1 + sso_len]
                printable = sum(1 for c in payload if 32 <= c < 127 or c in (9, 10, 13))
                if printable * 10 >= sso_len * 7:
                    findings.append(
                        {
                            "layout": "libcxx_std_string_sso_v1",
                            "confidence": "high",
                            "length": sso_len,
                            "inline_text": payload.decode("utf-8", errors="replace"),
                            "inline_hex": payload.hex(),
                            "note": "Short string stored inline (SSO) inside the 24B std::string object; no follow_ptrs needed.",
                        }
                    )
        else:
            q0, q1, q2 = struct.unpack_from("<QQQ", buf, 0)
            cap = q0 & ~1
            if _is_plausible_user_ptr(q2, True) and 0 < q1 <= 64 * 1024 * 1024 and q1 <= cap <= 64 * 1024 * 1024:
                want = min(max(int(q1), 64), 65536)
                fp = {
                    "arg": arg_idx,
                    "offset": 16,
                    "bytes": want,
                    "len_offset": 8,
                    "len_size": 8,
                }
                findings.append(
                    {
                        "layout": "libcxx_std_string_long_v1",
                        "confidence": "high",
                        "capacity": cap,
                        "length": q1,
                        "data_ptr": hex(q2),
                        "untagged_ptr": hex(_untag_arm64_ptr(q2)),
                        "follow_ptr": fp,
                    }
                )
                follow_ptrs.append(fp)

        # 1b. Alternate libc++ ABI v2 ([ptr@0, len@8, cap@16] with MSB cap flag, or SSO byte 23)
        q0, q1, q2 = struct.unpack_from("<QQQ", buf, 0)
        if _is_plausible_user_ptr(q0, True) and 0 < q1 <= 64 * 1024 * 1024:
            cap_v2 = q2 & ((1 << 63) - 1)
            if (q2 & (1 << 63)) != 0 and q1 <= cap_v2 <= 64 * 1024 * 1024:
                want = min(max(int(q1), 64), 65536)
                fp = {"arg": arg_idx, "offset": 0, "bytes": want, "len_offset": 8, "len_size": 8}
                findings.append(
                    {
                        "layout": "libcxx_std_string_long_v2",
                        "confidence": "high",
                        "data_ptr": hex(q0),
                        "length": q1,
                        "capacity": cap_v2,
                        "follow_ptr": fp,
                    }
                )
                if fp not in follow_ptrs:
                    follow_ptrs.append(fp)

        # 2. libc++ std::vector<T> ([begin@0, end@8, cap_end@16])
        if (
            _is_plausible_user_ptr(q0, True)
            and _is_plausible_user_ptr(q1, True)
            and _is_plausible_user_ptr(q2, True)
        ):
            u0, u1, u2 = _untag_arm64_ptr(q0), _untag_arm64_ptr(q1), _untag_arm64_ptr(q2)
            if u0 < u1 <= u2 and (u2 - u0) <= 64 * 1024 * 1024:
                byte_len = u1 - u0
                fp = {"arg": arg_idx, "offset": 0, "bytes": min(max(int(byte_len), 64), 65536)}
                findings.append(
                    {
                        "layout": "libcxx_std_vector",
                        "confidence": "high",
                        "begin": hex(q0),
                        "end": hex(q1),
                        "cap_end": hex(q2),
                        "byte_size": byte_len,
                        "follow_ptr": fp,
                    }
                )
                if fp not in follow_ptrs:
                    follow_ptrs.append(fp)

    # 3. Generic descriptor scanner (e.g. {vtable@0, cap@8, len@12, data_ptr@16}, {ptr@0, len@8}, etc.)
    ptr_stride = 8 if is_64 else 4
    ptr_fmt = "<Q" if is_64 else "<I"
    scanned_ptrs: List[Tuple[int, int]] = []
    for off in range(0, min(len(buf), 128) - ptr_stride + 1, ptr_stride):
        val = struct.unpack_from(ptr_fmt, buf, off)[0]
        if _is_plausible_user_ptr(val, is_64):
            scanned_ptrs.append((off, val))

    # Pair each discovered pointer slot with nearest plausible 32-bit/64-bit length field
    for poff, pval in scanned_ptrs:
        best_len = None
        for loff in (poff - 4, poff - 8, poff + ptr_stride, poff + ptr_stride + 4):
            if loff < 0 or loff + 4 > len(buf) or loff == poff:
                continue
            v32 = struct.unpack_from("<I", buf, loff)[0]
            if 4 <= v32 <= 65536:
                best_len = (loff, 4, v32)
                break
        fp: Dict[str, Any] = {
            "arg": arg_idx,
            "offset": poff,
            "bytes": min(max(best_len[2] if best_len else 1024, 64), 65536),
        }
        if best_len is not None:
            fp["len_offset"] = best_len[0]
            fp["len_size"] = best_len[1]
        if not any(f.get("offset") == poff for f in follow_ptrs):
            follow_ptrs.append(fp)
            findings.append(
                {
                    "layout": "generic_pointer_descriptor",
                    "confidence": "medium" if best_len else "low",
                    "ptr_offset": poff,
                    "ptr": hex(pval),
                    "untagged_ptr": hex(_untag_arm64_ptr(pval)) if is_64 else hex(pval),
                    "paired_len_offset": best_len[0] if best_len else None,
                    "paired_len_value": best_len[2] if best_len else None,
                    "follow_ptr": fp,
                }
            )

    # 4. Plain ASCII/UTF-8 buffer check
    nul = buf.find(b"\x00")
    head = buf[:nul] if nul > 0 else buf[:128]
    if head and sum(1 for c in head if 32 <= c < 127 or c in (9, 10, 13)) * 10 >= len(head) * 8:
        findings.append(
            {
                "layout": "plain_text_buffer",
                "confidence": "medium",
                "preview": head[:128].decode("utf-8", errors="replace"),
            }
        )

    return {
        "ok": True,
        "buffer_bytes": len(buf),
        "arg_index": arg_idx,
        "arch": arch,
        "detected_layouts": findings,
        "recommended_follow_ptrs": follow_ptrs[:8],
    }


def _arm64_classify_skeleton(op: int) -> str:
    """Classify an ARM64 32-bit opcode for OLLVM trace denoising: crypto/const/alu/dispatch/mem/other."""
    # Branches / conditional select / CMP (OLLVM dispatcher signature)
    if (op & 0xFE000000) == 0xD6000000:  # BR / BLR / RET
        return "dispatch"
    if (op & 0xFF000010) == 0x54000000 or (op & 0x7E000000) in (0x34000000, 0x36000000):  # B.cond / CBZ / TBZ
        return "dispatch"
    if (op & 0x1FE00000) == 0x1A800000:  # CSEL / CSINC / CSINV / CSNEG
        return "dispatch"
    if (op & 0x7F20001F) == 0x6B00001F or (op & 0x7F80001F) == 0x7100001F:  # CMP (SUBS XZR)
        return "dispatch"
    # Crypto / bitwise / shift / rotate / mul / AES / SHA / CRC / NEON EOR/TBL
    if (
        (op & 0x1F000000) == 0x0A000000
        or (op & 0x1F800000) == 0x12000000
        or (op & 0x1F800000) in (0x13000000, 0x13800000)
        or (op & 0x5FE00000) in (0x1AC00000, 0x5AC00000)
        or (op & 0x1F000000) == 0x1B000000
        or (op & 0xFF3E0C00) == 0x4E280800
        or (op & 0xFF000000) == 0x5E000000
        or (op & 0xBF20FC00) in (0x2E201C00, 0x0E201C00)
        or (op & 0xBF209C00) == 0x0E000000
    ):
        return "crypto"
    # Constant loads (MOVZ/MOVK/MOVN, ADR/ADRP, LDR literal)
    if (op & 0x1F800000) == 0x12800000 or (op & 0x1F000000) == 0x10000000 or (op & 0x3B000000) == 0x18000000:
        return "const"
    # Add/Sub
    if (op & 0x1F000000) in (0x0B000000, 0x11000000):
        return "alu"
    # Load/Store
    if (op & 0x3B000000) in (0x39000000, 0x38000000) or (op & 0x3A000000) == 0x28000000:
        return "mem"
    return "other"


def tool_re_deobf_asm_trace(args: Dict[str, Any]) -> Dict[str, Any]:
    """Two-pass bounded-RAM OLLVM dispatcher stripper, loop RLE folder & high-SNR data-transform skeletonizer."""
    raw_file = str(args.get("file") or "").strip()
    if not raw_file:
        return {"ok": False, "error": "'file' (local path to pulled asm_trace_*.jsonl) is required."}
    path = Path(os.path.expanduser(raw_file)).resolve()
    if not path.is_file():
        return {"ok": False, "error": f"Trace file not found: {path}"}

    max_lines = max(20, min(400, int(args.get("max_skeleton_lines") or 120)))
    fold_loops = bool(args.get("fold_loops", True))
    drop_dispatchers = bool(args.get("drop_dispatchers", True))
    start_step = int(args["start_step"]) if args.get("start_step") is not None else None
    end_step = int(args["end_step"]) if args.get("end_step") is not None else None

    header: Dict[str, Any] = {}
    footer: Dict[str, Any] = {}
    raw_insns = 0
    pc_counts: collections.Counter = collections.Counter()
    pc_kinds: Dict[int, str] = {}

    # Pass 1: O(unique_pcs) streaming scan for header/footer and PC histogram (safe on 10GB+ traces)
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            if '"type":"entry_mem"' in line or '"type":"mem_sample"' in line:
                continue
            try:
                row = json.loads(line)
            except Exception:
                continue
            typ = row.get("type")
            if typ == "header":
                header = row
            elif typ == "footer":
                footer = row
            elif typ == "insn":
                step_i = int(row.get("i") or 0)
                if start_step is not None and step_i < start_step:
                    continue
                if end_step is not None and step_i > end_step:
                    continue
                raw_insns += 1
                pc_s = str(row.get("pc") or "0")
                pc = int(pc_s, 0) if pc_s else 0
                pc_counts[pc] += 1
                if pc not in pc_kinds:
                    op_s = str(row.get("op") or "0")
                    op = int(op_s, 16) if op_s else 0
                    pc_kinds[pc] = _arm64_classify_skeleton(op)

    arch = str(header.get("arch") or "arm64")

    # 1. Identify OLLVM flattening dispatcher PCs: hot PCs (>=5 hits) of dispatch kind
    dispatcher_pcs = set()
    if drop_dispatchers and arch == "arm64":
        for pc, cnt in pc_counts.items():
            if cnt >= 5 and pc_kinds.get(pc) == "dispatch":
                dispatcher_pcs.add(pc)

    # 2. Pass 2: stream high-SNR events into a strictly bounded RLE window (prevents OOM on multi-GB traces)
    kept_cap = max(16384, max_lines * 256)
    kept: List[Dict[str, Any]] = []
    kept_total = 0
    dropped_dispatcher_events = 0
    mem_table_reads: collections.Counter = collections.Counter()
    ext_calls: List[Dict[str, Any]] = []

    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            if '"type":"header"' in line or '"type":"footer"' in line or '"type":"entry_mem"' in line or '"type":"mem_sample"' in line:
                continue
            try:
                ev = json.loads(line)
            except Exception:
                continue
            typ = ev.get("type")
            if typ not in ("insn", "ext_call"):
                continue
            step_i = int(ev.get("i") or 0)
            if start_step is not None and step_i < start_step:
                continue
            if end_step is not None and step_i > end_step:
                break
            if typ == "ext_call":
                kept_total += 1
                if len(kept) < kept_cap:
                    kept.append(ev)
                if len(ext_calls) < 30:
                    ext_calls.append(
                        {
                            "i": ev.get("i"),
                            "loc": f"{ev.get('so','')}+{ev.get('off','')}" if ev.get("so") else ev.get("target"),
                            "arg0": ev.get("x0") or ev.get("r0"),
                            "ret": ev.get("ret"),
                        }
                    )
                continue
            pc = int(str(ev.get("pc") or "0"), 0)
            if pc in dispatcher_pcs:
                dropped_dispatcher_events += 1
                continue
            kind = pc_kinds.get(pc, "other")
            mem = ev.get("mem")
            has_mem = isinstance(mem, dict)
            if has_mem and mem.get("op") == "R":
                maddr = int(str(mem.get("addr") or "0"), 0)
                if maddr >= 0x10000:
                    pg = maddr & ~0xFFF
                    mem_table_reads[(hex(pg), str(mem.get("so") or ""))] += 1
            if kind in ("crypto", "const") or has_mem:
                kept_total += 1
                if len(kept) < kept_cap:
                    ev["_kind"] = "mem" if has_mem else kind
                    kept.append(ev)

    # 3. Run-Length Encoding (RLE) loop folding over PC sequences (period 1..48)
    folded_loops: List[Dict[str, Any]] = []
    skeleton_lines: List[str] = []

    def fmt_ev(ev: Dict[str, Any]) -> str:
        i = ev.get("i", 0)
        if ev.get("type") == "ext_call":
            loc = f"{ev.get('so','')}+{ev.get('off','')}" if ev.get("so") else str(ev.get("target"))
            return f"[{i:06d}] CALL_EXT {loc} (arg0={ev.get('x0') or ev.get('r0')}) -> {ev.get('ret')}"
        loc = f"{ev.get('so','')}+{ev.get('off','')}" if ev.get("so") else str(ev.get("pc"))
        tag = ev.get("_kind", "op").upper()
        chg = ev.get("chg") or {}
        chg_s = ", ".join(f"{k}:{v}" for k, v in list(chg.items())[:4])
        mem = ev.get("mem")
        mem_s = ""
        if isinstance(mem, dict):
            mso = f" ({mem['so']}+{mem['off']})" if mem.get("so") and mem.get("off") else ""
            mem_s = f" [MEM_{mem.get('op','R')} {mem.get('addr')}{mso} sz={mem.get('sz')} val={mem.get('val')}]"
        return f"[{i:06d}] {tag:6s} {loc:26s} [{ev.get('op','')}] {chg_s}{mem_s}".rstrip()

    if fold_loops and kept:
        sig_seq = [
            ("EXT", ev.get("so"), ev.get("off")) if ev.get("type") == "ext_call" else ("PC", ev.get("pc"))
            for ev in kept
        ]
        idx = 0
        n = len(kept)
        while idx < n and len(skeleton_lines) < max_lines:
            best_p = 0
            best_reps = 1
            for p in range(1, min(49, (n - idx) // 2 + 1)):
                pat = sig_seq[idx : idx + p]
                reps = 1
                while idx + (reps + 1) * p <= n and sig_seq[idx + reps * p : idx + (reps + 1) * p] == pat:
                    reps += 1
                if reps >= 3 and reps * p > best_reps * max(1, best_p):
                    best_p = p
                    best_reps = reps
            if best_p > 0:
                first_i = kept[idx].get("i", 0)
                last_i = kept[idx + best_reps * best_p - 1].get("i", 0)
                folded_loops.append(
                    {"start_i": first_i, "end_i": last_i, "period_events": best_p, "repetitions": best_reps}
                )
                skeleton_lines.append(
                    f"=== LOOP x{best_reps} (period={best_p} ops, steps i={first_i}..{last_i}) ==="
                )
                for k in range(min(best_p, 8)):
                    if len(skeleton_lines) >= max_lines:
                        break
                    skeleton_lines.append("  " + fmt_ev(kept[idx + k]))
                if best_p > 8 and len(skeleton_lines) < max_lines:
                    skeleton_lines.append(f"  ... ({best_p - 8} more ops per iteration)")
                idx += best_reps * best_p
            else:
                skeleton_lines.append(fmt_ev(kept[idx]))
                idx += 1
    else:
        for ev in kept[:max_lines]:
            skeleton_lines.append(fmt_ev(ev))

    stop_reason = str(footer.get("stop_reason") or "unknown")
    is_complete = stop_reason in ("returned", "returned_mid_fn", "tail_call_returned", "ret")

    return {
        "ok": True,
        "file": str(path),
        "arch": arch,
        "so_name": header.get("so_name"),
        "entry_offset": header.get("offset"),
        "raw_instructions": raw_insns,
        "kept_high_snr_events": kept_total,
        "rle_window_truncated": kept_total > len(kept),
        "dispatcher_pcs_count": len(dispatcher_pcs),
        "dispatcher_events_dropped": dropped_dispatcher_events,
        "folded_loops_count": len(folded_loops),
        "folded_loops": folded_loops[:15],
        "skeleton_lines_count": len(skeleton_lines),
        "compression_ratio": round(raw_insns / float(max(1, len(skeleton_lines))), 1),
        "stop_reason": stop_reason,
        "is_complete": is_complete,
        "ext_calls": ext_calls[:30],
        "mem_table_reads": [
            {"page": pg, "so": so, "reads": cnt}
            for (pg, so), cnt in mem_table_reads.most_common(12)
        ],
        "skeleton_text": "\n".join(skeleton_lines),
    }


def tool_re_taint_trace(args: Dict[str, Any]) -> Dict[str, Any]:
    """Host MCP wrapper around scripts/taint_asm_trace.py (forward & backward ARM64 taint analysis)."""
    raw_file = str(args.get("file") or "").strip()
    target = str(args.get("target") or "").strip()
    if not raw_file or not target:
        return {"ok": False, "error": "'file' (local pulled asm_trace_*.jsonl) and 'target' (e.g. 'x0' or 'mem:0x...:16') are required."}
    path = Path(os.path.expanduser(raw_file)).resolve()
    if not path.is_file():
        return {"ok": False, "error": f"Trace file not found: {path}"}

    import sys

    scripts_dir = Path(__file__).resolve().parent.parent / "scripts"
    if str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))
    import taint_asm_trace  # type: ignore

    return taint_asm_trace.taint_asm_trace_file(
        path,
        target=target,
        direction=str(args.get("direction") or "backward"),
        start_step=int(args["start_step"]) if args.get("start_step") is not None else None,
        start_offset=str(args["start_offset"]) if args.get("start_offset") else None,
        end_step=int(args["end_step"]) if args.get("end_step") is not None else None,
        propagate_addr_taint=bool(args.get("propagate_addr_taint", True)),
        max_events=int(args.get("max_events") or 200),
    )


STATIC_HOST_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "emulator_pull_artifacts",
        "description": (
            "[MANDATORY BEFORE ANY LOG / TRACE / PACKET ANALYSIS] Pull ALL active TraceAOSP session logs & captures "
            "(session_logs=true: native/, java/, net/ .pcap+packets.jsonl+tls_flows*.jsonl, dumps/ asm_trace_*.jsonl+.bin+.dex, "
            "modules.jsonl, jni_map.jsonl), installed APK(s), or any multi-GB trace file into the CURRENT WORKING DIRECTORY "
            "(pass dest_dir='<current_working_dir>/trace_artifacts'; defaults to ./trace_artifacts/<label>/, NEVER ~/TraceAOSP_Artifacts/). "
            "NEVER read or analyze trace logs or packet captures on the Android device — ALWAYS pull them to the current working directory first!"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_logs": {"type": "boolean", "description": "RECOMMENDED: Pull the ENTIRE active TraceAOSP session (native/, java/, net/ pcaps+tls+packets, dumps/ asm_trace+so+dex, modules.jsonl, jni_map.jsonl) onto dest_dir/session/ for local host analysis (default false)"},
                "package": {"type": "string", "description": "Optional Android package name (e.g. 'com.example.app') to pull its APK(s)"},
                "extract_libs": {"type": "boolean", "description": "When pulling package APK(s), also extract lib/*/*.so to dest_dir/lib/ (default false)"},
                "session_dumps": {"type": "boolean", "description": "Pull active TraceAOSP session dumps/ (unpacked DEX, .so, asm_trace) and net/ pcaps (default false; prefer session_logs=true to also include native/java/modules/jni_map)"},
                "session_dir": {"type": "string", "description": "Optional explicit on-device session_dir (defaults to active session)"},
                "remote_path": {"type": "string", "description": "Optional arbitrary on-device file or directory path to pull (supports multi-GB O(1)-RAM chunked transfer; preserves session channel subdirs java/native/net/dumps)"},
                "delete_after_pull": {"type": "boolean", "description": "Optional: delete remote_path under /data/local/trace_aosp/sessions/ after successful pull to reclaim Android storage (default false)"},
                "start_line": {"type": "integer", "description": "Optional 1-based inclusive start line for fast incremental pull of remote_path (uses adb exec-out without pulling the full file)"},
                "end_line": {"type": "integer", "description": "Optional 1-based inclusive end line for incremental pull of remote_path"},
                "tail_lines": {"type": "integer", "description": "Optional last N lines to pull incrementally from remote_path (e.g. last 2000 lines of net/tls_flows.jsonl)"},
                "dest_dir": {"type": "string", "description": "Local output directory inside the CURRENT WORKING DIRECTORY (RECOMMENDED: pass '<current_working_dir>/trace_artifacts'; defaults to ./trace_artifacts/<label>/, NOT ~/TraceAOSP_Artifacts/)"},
            },
        },
    },
    {
        "name": "static_dex_search",
        "description": (
            "Fast pure-Python static search across an .apk, single .dex, or directory of unpacked .dex files "
            "(zero GUI, works without JADX/IDA). Searches DEX class names, method names, and constant strings in seconds."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local path to .apk, .dex, or directory containing .dex files"},
                "query": {"type": "string", "description": "Case-insensitive substring to search (class, method, or string literal like 'X-Argus')"},
                "scope": {"type": "string", "description": "'auto' (default: classes+methods+strings) | 'classes' | 'methods' | 'strings'"},
                "limit": {"type": "integer", "description": "Max matches per category (default 40, max 200)"},
            },
            "required": ["path", "query"],
        },
    },
    {
        "name": "static_dex_decompile",
        "description": (
            "Decompile a specific Java class from an .apk or .dex file into readable Java source via JADX CLI "
            "(automatically extracts only the exact classesN.dex defining that class so single-class decompilation "
            "finishes in ~1-2s even on massive multi-DEX apps). Cached locally."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local path to .apk, .dex, or directory of .dex files"},
                "class_name": {"type": "string", "description": "Fully-qualified Java class name (e.g. 'com.bytedance.keva.KevaImpl' or DEX descriptor)"},
                "method_filter": {"type": "string", "description": "Optional method name substring to jump directly to that method"},
                "start_line": {"type": "integer", "description": "1-based start line for pagination (default 1)"},
                "max_lines": {"type": "integer", "description": "Max lines to return (default 250, max 800)"},
            },
            "required": ["path", "class_name"],
        },
    },
    {
        "name": "static_so_inspect",
        "description": (
            "Pure-Python ELF64 & ELF32 static analyzer (+ optional objdump disassembler) for any local .so file "
            "or a .so inside an .apk. Supports: 'summary' (hardening/JNI/TLS exports), 'symbols' (hookable RVAs), "
            "'strings' (.rodata/.data strings with RVAs), 'crypto_constants' (AES/SM4/SHA256/MD5/ChaCha20/TEA/CRC32/Base64 table RVAs), "
            "'tls_signatures' (pinpoints stripped BoringSSL/OpenSSL/gQUIC DeriveKeys/keylog/SSL_read anchor RVAs + ARM64 xrefs + estimated function entry RVAs), "
            "'xref_rva' (ARM64 ADRP+ADD/LDR/ADR/literal cross-references to target_rva), and 'disasm'."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local path to a .so file (or an .apk file when so_name is provided)"},
                "so_name": {"type": "string", "description": "Optional .so basename/substring to auto-extract when path is an .apk"},
                "action": {"type": "string", "description": "'summary' (default) | 'symbols' | 'strings' | 'crypto_constants' | 'tls_signatures' | 'xref_rva' | 'disasm'"},
                "filter": {"type": "string", "description": "Optional substring filter for action='symbols', 'strings', 'crypto_constants', or 'tls_signatures'"},
                "target_rva": {"type": "string", "description": "Target hex RVA (e.g. from strings or crypto_constants) for action='xref_rva'"},
                "jni_only": {"type": "boolean", "description": "For action='symbols', return only Java_* / JNI_* exports (default false)"},
                "include_imports": {"type": "boolean", "description": "For action='symbols', include undefined imported symbols (default false)"},
                "symbol": {"type": "string", "description": "Exported symbol name for action='disasm'"},
                "offset": {"type": "string", "description": "Hex RVA offset (e.g. '0x14818') for action='disasm' (or alias for target_rva)"},
                "length": {"type": "integer", "description": "Bytes to disassemble for action='disasm' (default 160, max 2048)"},
                "min_len": {"type": "integer", "description": "Minimum string length for action='strings' (default 5)"},
                "limit": {"type": "integer", "description": "Max items for symbols/strings/crypto_constants/xref_rva (default 60, max 300)"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "re_diff_samples",
        "description": (
            "Deterministic multi-sample differential & outer-structure analyzer (pure Python on host). "
            "Feed 2..10 captured signature/ciphertext/buffer samples (hex, Base64, URL-safe Base64, custom Base64, or UTF-8) "
            "to automatically compute byte stability masks (constant/monotonic/local_diff/avalanche regions), Shannon entropy, "
            "gzip/zlib/deflate decompression probes, and Protobuf wire-format field detection."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "samples": {"type": "array", "description": "2..10 captured sample strings to compare (e.g. two x-mini/x-s tokens or arg*_post hex buffers)"},
                "input_encoding": {"type": "string", "description": "'auto' (default) | 'hex' | 'base64' | 'urlsafe_base64' | 'utf8'"},
                "custom_alphabet": {"type": "string", "description": "Optional 64-character custom Base64 alphabet to decode before diffing"},
            },
            "required": ["samples"],
        },
    },
    {
        "name": "re_inspect_cpp_buffer",
        "description": (
            "Deterministic NDK libc++ buffer/descriptor unpacker (pure Python on host). Feed an arg*_pre/arg*_post hex dump "
            "to automatically decode ARM64 libc++ std::string (SSO inline text OR long heap string), std::vector<T>, or generic "
            "{ptr, len} descriptors (handling Android 11 0xb4... TBI heap pointers) and emit copy-pasteable follow_ptrs JSON."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "hex": {"type": "string", "description": "Hex dump string (e.g. arg0_pre from get_records)"},
                "arg_index": {"type": "integer", "description": "Argument index 0..9 used when generating follow_ptrs JSON (default 0)"},
                "arch": {"type": "string", "description": "'arm64' (default) | 'arm32'"},
            },
            "required": ["hex"],
        },
    },
    {
        "name": "re_deobf_asm_trace",
        "description": (
            "Deterministic offline OLLVM trace denoiser & loop folder (pure Python on host). Reads a local pulled "
            "asm_trace_*.jsonl file, strips high-frequency OLLVM flattening dispatcher blocks, RLE-folds repeated loops "
            "(LOOP xN), and outputs a 50..150 line high-SNR data-transform skeleton (constants, crypto/bitwise ops, CALL_EXT, "
            "and .rodata table reads) so LLMs can reason without drowning in 50k raw instructions."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string", "description": "Local filesystem path to pulled asm_trace_*.jsonl"},
                "max_skeleton_lines": {"type": "integer", "description": "Max skeleton output lines (default 120, max 400)"},
                "fold_loops": {"type": "boolean", "description": "RLE-fold repeated basic-block cycles (default true)"},
                "drop_dispatchers": {"type": "boolean", "description": "Strip hot OLLVM flattening dispatcher PCs (default true)"},
            },
            "required": ["file"],
        },
    },
    {
        "name": "re_taint_trace",
        "description": (
            "Offline ARM64 Forward & Backward Taint Analysis Engine over a pulled asm_trace_*.jsonl file "
            "(system-level region-tagged byte-accurate memory & S-box lookup index taint). Tracks GPRs (x0..x30/w0..w30/sp/nzcv), "
            "SIMD (q0..q31), memory byte ranges (mem:0xADDR[:LEN] via asm_trace_mem=true), memcpy/memmove/memset/JNI ext_calls, "
            "and SVC syscalls to isolate the exact instruction slice computing any output register or ciphertext buffer."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string", "description": "Local filesystem path to pulled asm_trace_*.jsonl"},
                "target": {"type": "string", "description": "Taint seed(s), comma-separated: e.g. 'x0', 'x0,x1', 'q0', or 'mem:0x7904800100:16'"},
                "direction": {"type": "string", "description": "'backward' (default: trace sink back to input origins) | 'forward' (trace input forward to outputs/branches)"},
                "start_step": {"type": "integer", "description": "Optional instruction step index i to start taint from (defaults to last step for backward, 0 for forward)"},
                "start_offset": {"type": "string", "description": "Optional hex RVA offset (e.g. '0x7d7158') to anchor taint start"},
                "end_step": {"type": "integer", "description": "Optional step index boundary to stop propagation"},
                "propagate_addr_taint": {"type": "boolean", "description": "Propagate taint across S-box/lookup-table index registers in LDR/LDRB (default true)"},
                "max_events": {"type": "integer", "description": "Max taint slice events to return (default 200, max 1000)"},
            },
            "required": ["file", "target"],
        },
    },
]
