#!/usr/bin/env python3
"""
Host-side artifact pulling and static analysis helpers for TraceAOSP MCP Bridge.

Provides 4 zero-GUI static/artifact tools (pure Python 3 stdlib + optional jadx/objdump):
  - emulator_pull_artifacts : pull installed APK(s), session dumped DEX/.so/asm_trace/pcap, or any remote path
  - static_dex_search       : pure-Python fast DEX class/method/string indexer across APK or unpacked DEX files
  - static_dex_decompile    : fast single-class Java decompilation via `jadx --no-res --single-class` (targeted DEX extraction!)
  - static_so_inspect       : pure-Python ELF64 & ELF32 parser (summary, symbols/JNI, strings with RVAs) + objdump disasm
"""

import hashlib
import json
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

    return {"ok": False, "error": f"Unknown action '{action}'. Use 'summary', 'symbols', 'strings', or 'disasm'."}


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
    for ent in entries:
        epath = ent.get("path")
        erel = ent.get("rel") or Path(epath).name
        if not epath:
            continue
        target_local = (local_dst / erel) if is_dir else local_dst
        read_url = f"{base_url}/fs/read?{urllib.parse.urlencode({'path': epath})}"
        try:
            with _NO_PROXY_OPENER.open(read_url, timeout=180.0) as resp:
                data = resp.read()
            target_local.parent.mkdir(parents=True, exist_ok=True)
            target_local.write_bytes(data)
            pulled_files.append(str(target_local))
        except Exception as exc:
            return pulled_files, f"HTTP fallback read {epath} failed: {exc}"
    return pulled_files, None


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
    pull_session = bool(args.get("session_dumps", False))
    remote_path = (args.get("remote_path") or "").strip()
    extract_libs = bool(args.get("extract_libs", False))
    dest_raw = (args.get("dest_dir") or "").strip()

    label = package or (Path(active_session).name if active_session else "device")
    label = re.sub(r"[^A-Za-z0-9_.-]+", "_", label)
    dest_dir = Path(os.path.expanduser(dest_raw)).resolve() if dest_raw else (Path.home() / "TraceAOSP_Artifacts" / label)
    dest_dir.mkdir(parents=True, exist_ok=True)

    pulled: List[str] = []
    extracted_sos: List[str] = []
    errors: List[str] = []
    used_http_fallback = False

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
                prc, _, perr = _run_adb(adb, serial, ["pull", rpath, str(local_apk)], timeout=180.0)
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

    if pull_session:
        sdir = (args.get("session_dir") or active_session or "").strip()
        if not sdir:
            errors.append("No active session_dir found to pull dumps from.")
        else:
            dumps_local = dest_dir / "session_dumps"
            dumps_local.mkdir(parents=True, exist_ok=True)
            for sub in ("dumps", "net"):
                rsub = f"{sdir}/{sub}"
                prc, _, _ = _run_adb(adb, serial, ["pull", rsub, str(dumps_local)], timeout=180.0)
                if prc == 0 and (dumps_local / sub).exists():
                    for p in sorted((dumps_local / sub).rglob("*")):
                        if p.is_file():
                            pulled.append(str(p))
                elif rsub.startswith("/data/local/trace_aosp"):
                    hpulled, _ = _http_pull_trace_path(mcp_port, rsub, dumps_local / sub)
                    if hpulled:
                        used_http_fallback = True
                        pulled.extend(hpulled)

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
            local_dst = dest_dir / (Path(remote_path).name + suffix)
            adb_ok = False
            adb_err = ""
            brc, bout, berr = _run_adb_bytes(adb, serial, ["exec-out", "sh", "-c", shell_cmd], timeout=180.0)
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
            local_dst = dest_dir / Path(remote_path).name
            prc, pout, perr = _run_adb(adb, serial, ["pull", remote_path, str(local_dst)], timeout=180.0)
            if prc == 0:
                if local_dst.is_dir():
                    for p in sorted(local_dst.rglob("*")):
                        if p.is_file():
                            pulled.append(str(p))
                elif local_dst.is_file():
                    pulled.append(str(local_dst))
            elif remote_path.startswith("/data/local/trace_aosp"):
                hpulled, herr = _http_pull_trace_path(mcp_port, remote_path, local_dst)
                if hpulled:
                    used_http_fallback = True
                    pulled.extend(hpulled)
                else:
                    adb_msg = (perr or pout).strip()
                    errors.append(f"pull {remote_path} failed: {adb_msg}; {herr}")
            else:
                errors.append(f"pull {remote_path} failed: {(perr or pout).strip()}")

    if not package and not pull_session and not remote_path:
        return {
            "ok": False,
            "error": "Specify at least one of: 'package', 'session_dumps=true', or 'remote_path'.",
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
            "Local files are now ready for static analysis: prefer `rea` MCP (inspect_android_package / open_binary / "
            "procedure_pseudo_code) if available, or use static_dex_search / static_dex_decompile / static_so_inspect."
        ),
    }
    if used_http_fallback:
        out_res["transport"] = "trace_mcpd_http_fallback"
    return out_res


STATIC_HOST_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "emulator_pull_artifacts",
        "description": (
            "Pull installed APK(s), active TraceAOSP session dumps (unpacked DEX, dumped .so, asm_trace_*.jsonl, .pcap), "
            "or any device file/directory onto the host filesystem so static analysis tools (`rea`, `static_dex_*`, "
            "`static_so_inspect`) can inspect them."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string", "description": "Optional Android package name (e.g. 'com.example.app') to pull its APK(s)"},
                "extract_libs": {"type": "boolean", "description": "When pulling package APK(s), also extract lib/*/*.so to dest_dir/lib/ (default false)"},
                "session_dumps": {"type": "boolean", "description": "Pull active TraceAOSP session dumps/ (unpacked DEX, .so, asm_trace) and net/ pcaps (default false)"},
                "session_dir": {"type": "string", "description": "Optional explicit on-device session_dir (defaults to active session)"},
                "remote_path": {"type": "string", "description": "Optional arbitrary on-device file or directory path to pull"},
                "start_line": {"type": "integer", "description": "Optional 1-based inclusive start line for fast incremental pull of remote_path (uses adb exec-out without pulling the full file)"},
                "end_line": {"type": "integer", "description": "Optional 1-based inclusive end line for incremental pull of remote_path"},
                "tail_lines": {"type": "integer", "description": "Optional last N lines to pull incrementally from remote_path (e.g. last 2000 lines of net/tls_flows.jsonl)"},
                "dest_dir": {"type": "string", "description": "Optional local output directory (defaults to ~/TraceAOSP_Artifacts/<label>/)"},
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
            "or a .so inside an .apk. Inspects hardening/JNI/TLS exports (action='summary'), searches exported/imported "
            "symbols with exact hookable RVAs (action='symbols'), searches .rodata/.data strings with RVAs (action='strings'), "
            "or disassembles a function by symbol or offset (action='disasm')."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local path to a .so file (or an .apk file when so_name is provided)"},
                "so_name": {"type": "string", "description": "Optional .so basename/substring to auto-extract when path is an .apk"},
                "action": {"type": "string", "description": "'summary' (default) | 'symbols' | 'strings' | 'disasm'"},
                "filter": {"type": "string", "description": "Optional substring filter for action='symbols' or action='strings'"},
                "jni_only": {"type": "boolean", "description": "For action='symbols', return only Java_* / JNI_* exports (default false)"},
                "include_imports": {"type": "boolean", "description": "For action='symbols', include undefined imported symbols (default false)"},
                "symbol": {"type": "string", "description": "Exported symbol name for action='disasm'"},
                "offset": {"type": "string", "description": "Hex RVA offset (e.g. '0x14818') for action='disasm'"},
                "length": {"type": "integer", "description": "Bytes to disassemble for action='disasm' (default 160, max 2048)"},
                "min_len": {"type": "integer", "description": "Minimum string length for action='strings' (default 5)"},
                "limit": {"type": "integer", "description": "Max items for symbols/strings (default 60, max 300)"},
            },
            "required": ["path"],
        },
    },
]
