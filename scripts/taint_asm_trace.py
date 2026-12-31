#!/usr/bin/env python3
"""
Fast zero-dependency offline ARM64 Forward & Backward Taint Analysis Engine
for TraceAOSP `asm_trace_*.jsonl` traces (system-level region-tagged memory & S-box index taint).

Tracks taint across:
  - ARM64 GPRs (`x0..x30`, `w0..w30`, `sp`, `fp`, `lr`, `nzcv`)
  - ARM64 SIMD/FP registers (`q0..q31` / `v0..v31` / `d0..d31` / `s0..s31`)
  - Byte-accurate memory addresses (`mem:0xADDR[:LEN]`) via `asm_trace_mem=true` Load/Store records
  - S-box / lookup-table index taint propagation (`LDRB Wt, [Xn, Xm]` propagates index `Xm` -> `Wt`)
  - External calls (`memcpy`/`memmove`/`memset`/`memcmp`/`strlen`/libc/JNI ABI propagation)
  - Linux ARM64 syscalls (`SVC #0`)

CLI usage:
  python3 scripts/taint_asm_trace.py trace.jsonl --direction backward --target x0
  python3 scripts/taint_asm_trace.py trace.jsonl --direction forward --target mem:0x7904800100:16 --start-step 0
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


def _parse_int(val: Any) -> int:
    if isinstance(val, int):
        return val
    if isinstance(val, str) and val:
        try:
            return int(val, 0)
        except ValueError:
            try:
                return int(val, 16)
            except ValueError:
                return 0
    return 0


def _untag_va(addr: int) -> int:
    if (addr & 0xFF00000000000000) != 0 and (addr & 0x00FF000000000000) == 0:
        return addr & 0x00FFFFFFFFFFFFFF
    return addr


def normalize_reg(name: str) -> Optional[str]:
    s = name.strip().lower()
    if not s:
        return None
    if s in ("sp", "wsp"):
        return "sp"
    if s == "fp":
        return "x29"
    if s == "lr":
        return "x30"
    if s in ("nzcv", "flags", "cpsr"):
        return "nzcv"
    if s in ("xzr", "wzr"):
        return None
    m = re.fullmatch(r"([xw])(\d+)", s)
    if m:
        idx = int(m.group(2))
        if 0 <= idx <= 30:
            return f"x{idx}"
        return None
    m = re.fullmatch(r"([qvdshb])(\d+)", s)
    if m:
        idx = int(m.group(2))
        if 0 <= idx <= 31:
            return f"q{idx}"
        return None
    return None


def parse_taint_target(spec: str) -> Tuple[Set[str], Set[int]]:
    """Parse target spec (comma-separated regs or mem:0xADDR[:LEN]) -> (reg_set, mem_byte_set)."""
    regs: Set[str] = set()
    mem_bytes: Set[int] = set()
    for raw in spec.split(","):
        tok = raw.strip()
        if not tok:
            continue
        low = tok.lower()
        if low.startswith("mem:") or low.startswith("0x"):
            body = low[4:] if low.startswith("mem:") else low
            parts = body.split(":")
            addr = _untag_va(_parse_int(parts[0]))
            length = _parse_int(parts[1]) if len(parts) > 1 else 8
            length = max(1, min(65536, length))
            if addr >= 0x1000:
                for b in range(addr, addr + length):
                    mem_bytes.add(b)
        else:
            nr = normalize_reg(tok)
            if nr:
                regs.add(nr)
    return regs, mem_bytes


def _bits(v: int, hi: int, lo: int) -> int:
    return (v >> lo) & ((1 << (hi - lo + 1)) - 1)


def _gpr(r: int, sp_is_31: bool = False) -> Optional[str]:
    if r == 31:
        return "sp" if sp_is_31 else None
    return f"x{r}"


def decode_arm64_rw(
    op: int,
    chg: Optional[Dict[str, Any]],
    mem: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Decode read/write registers, memory byte ranges, and semantics for one ARM64 instruction.

    Returns dict:
      read_regs: Set[str]
      write_regs: Set[str]
      read_mem: Set[int]
      write_mem: Set[int]
      partial_write: bool (True if Rd value before insn also contributes, e.g. MOVK/BFI/AESE)
      kills_write: bool (True if pure constant overwrite, e.g. MOVZ/ADRP/EOR x,x,x)
      index_regs: Set[str] (address index registers for S-box / table lookup taint)
      is_branch: bool
    """
    read_regs: Set[str] = set()
    write_regs: Set[str] = set()
    read_mem: Set[int] = set()
    write_mem: Set[int] = set()
    index_regs: Set[str] = set()
    partial_write = False
    kills_write = False
    is_branch = False

    rd = op & 0x1F
    rn = (op >> 5) & 0x1F
    rm = (op >> 16) & 0x1F
    ra = (op >> 10) & 0x1F

    def add_r(reg: Optional[str]) -> None:
        if reg:
            read_regs.add(reg)

    def add_w(reg: Optional[str]) -> None:
        if reg:
            write_regs.add(reg)

    matched = False

    # 1. Branch instructions
    if (op & 0xFF000010) == 0x54000000:  # B.cond
        read_regs.add("nzcv")
        is_branch = True
        matched = True
    elif (op & 0x7E000000) in (0x34000000, 0x36000000):  # CBZ/CBNZ/TBZ/TBNZ
        add_r(_gpr(rd))
        is_branch = True
        matched = True
    elif (op & 0x7C000000) == 0x14000000:  # B / BL
        if (op >> 31) != 0:
            write_regs.add("x30")
            kills_write = True
        is_branch = True
        matched = True
    elif (op & 0xFE000000) == 0xD6000000:  # BR / BLR / RET
        opc = _bits(op, 24, 21)
        add_r(_gpr(rn))
        if opc in (1, 9):
            write_regs.add("x30")
            kills_write = True
        is_branch = True
        matched = True

    # 2. PC-rel ADR / ADRP (constant)
    elif (op & 0x1F000000) == 0x10000000:
        add_w(_gpr(rd))
        kills_write = True
        matched = True

    # 3. ADD/ADDS/SUB/SUBS (immediate)
    elif (op & 0x1F000000) == 0x11000000:
        s_bit = (op >> 29) & 1
        add_r(_gpr(rn, sp_is_31=True))
        if s_bit:
            add_w(_gpr(rd, sp_is_31=False))
            write_regs.add("nzcv")
        else:
            add_w(_gpr(rd, sp_is_31=True))
        matched = True

    # 4. Logical (immediate): AND/ORR/EOR/ANDS
    elif (op & 0x1F800000) == 0x12000000:
        opc = _bits(op, 30, 29)
        add_r(_gpr(rn, sp_is_31=False))
        if opc == 3:
            add_w(_gpr(rd, sp_is_31=False))
            write_regs.add("nzcv")
        else:
            add_w(_gpr(rd, sp_is_31=True))
        if rn == 31:
            kills_write = True
        matched = True

    # 5. Move wide (immediate): MOVN / MOVZ / MOVK
    elif (op & 0x1F800000) == 0x12800000:
        opc = _bits(op, 30, 29)
        w = _gpr(rd)
        add_w(w)
        if opc == 3:  # MOVK preserves other 48 bits
            add_r(w)
            partial_write = True
        else:
            kills_write = True
        matched = True

    # 6. Bitfield: SBFM / BFM / UBFM (LSL/LSR/ASR/UBFX/BFI/UXTB/SXTW)
    elif (op & 0x1F800000) == 0x13000000:
        opc = _bits(op, 30, 29)
        add_r(_gpr(rn))
        w = _gpr(rd)
        add_w(w)
        if opc == 1:  # BFM/BFI merges into existing Rd
            add_r(w)
            partial_write = True
        matched = True

    # 7. Extract: EXTR / ROR
    elif (op & 0x1F800000) == 0x13800000:
        add_r(_gpr(rn))
        add_r(_gpr(rm))
        add_w(_gpr(rd))
        matched = True

    # 8. Logical (shifted register): AND/BIC/ORR/ORN/EOR/EON/ANDS/BICS
    elif (op & 0x1F000000) == 0x0A000000:
        opc = _bits(op, 30, 29)
        n_bit = (op >> 21) & 1
        imm6 = _bits(op, 15, 10)
        # Self-canceling EOR Rd, Rn, Rn (#0) -> constant zero!
        if opc == 2 and n_bit == 0 and rn == rm and imm6 == 0:
            add_w(_gpr(rd))
            kills_write = True
        else:
            add_r(_gpr(rn))
            add_r(_gpr(rm))
            add_w(_gpr(rd))
        if opc == 3:
            write_regs.add("nzcv")
        matched = True

    # 9. Add/Sub (shifted or extended register)
    elif (op & 0x1F000000) == 0x0B000000:
        s_bit = (op >> 29) & 1
        is_ext = ((op >> 21) & 1) == 1
        if is_ext:
            add_r(_gpr(rn, sp_is_31=True))
            add_r(_gpr(rm, sp_is_31=False))
            add_w(_gpr(rd, sp_is_31=(s_bit == 0)))
        else:
            add_r(_gpr(rn))
            add_r(_gpr(rm))
            add_w(_gpr(rd))
            if (op >> 30) & 1 and rn == rm and _bits(op, 15, 10) == 0:
                read_regs.clear()
                kills_write = True
        if s_bit:
            write_regs.add("nzcv")
        matched = True

    # 10. ADC / ADCS / SBC / SBCS
    elif (op & 0x1FE00000) == 0x1A000000:
        s_bit = (op >> 29) & 1
        add_r(_gpr(rn))
        add_r(_gpr(rm))
        read_regs.add("nzcv")
        add_w(_gpr(rd))
        if s_bit:
            write_regs.add("nzcv")
        matched = True

    # 11. CCMP / CCMN
    elif (op & 0x1FE00000) == 0x1A400000:
        is_imm = ((op >> 11) & 1) == 1
        add_r(_gpr(rn))
        if not is_imm:
            add_r(_gpr(rm))
        read_regs.add("nzcv")
        write_regs.add("nzcv")
        matched = True

    # 12. CSEL / CSINC / CSINV / CSNEG
    elif (op & 0x1FE00000) == 0x1A800000:
        add_r(_gpr(rn))
        add_r(_gpr(rm))
        read_regs.add("nzcv")
        add_w(_gpr(rd))
        matched = True

    # 13. Data-processing 2-source (UDIV/SDIV/LSLV/LSRV/ASRV/RORV/CRC32*)
    elif (op & 0x5FE00000) == 0x1AC00000:
        add_r(_gpr(rn))
        add_r(_gpr(rm))
        add_w(_gpr(rd))
        matched = True

    # 14. Data-processing 1-source (RBIT/REV16/REV32/REV/CLZ/CLS)
    elif (op & 0x5FE00000) == 0x5AC00000:
        add_r(_gpr(rn))
        add_w(_gpr(rd))
        matched = True

    # 15. Data-processing 3-source (MADD/MSUB/SMADDL/UMADDL/SMULH/UMULH)
    elif (op & 0x1F000000) == 0x1B000000:
        add_r(_gpr(rn))
        add_r(_gpr(rm))
        add_r(_gpr(ra))
        add_w(_gpr(rd))
        matched = True

    # 16a. ARMv8.1 LSE Atomic RMW Ops: LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN/SWP (+ ST* aliases)
    elif (op & 0x3F200C00) == 0x38200000 and (((op >> 15) & 1) == 0 or _bits(op, 14, 12) == 0):
        matched = True
        rs = rm  # bits[20:16]
        rt = rd  # bits[4:0]
        add_r(_gpr(rs))
        add_w(_gpr(rt))  # receives old memory value (skipped if XZR/WZR)
        base_r = _gpr(rn, sp_is_31=True)
        if base_r and base_r != "sp":
            index_regs.add(base_r)
        if isinstance(mem, dict):
            maddr = _untag_va(_parse_int(mem.get("addr")))
            msz = max(1, min(64, int(mem.get("sz") or (1 << _bits(op, 31, 30)))))
            if maddr >= 0x1000:
                for b in range(maddr, maddr + msz):
                    read_mem.add(b)
                    write_mem.add(b)

    # 16b. Loads & Stores (all ARM64 families + Exclusive + Ordered LDAR/STLR + ARMv8.1 LSE CAS/CASP)
    elif (
        (op & 0x3B000000) in (0x18000000, 0x39000000)
        or (op & 0x3B200000) == 0x38000000
        or (op & 0x3B200C00) == 0x38200800
        or (op & 0x3A000000) == 0x28000000
        or (op & 0x3F000000) == 0x08000000
    ):
        matched = True
        is_pair = False
        is_fp = False
        is_write = False
        is_rmw = False
        rt1 = rd
        rt2 = ra
        # Detect register-offset index register (e.g. S-box `ldrb w0, [x8, x9]`)
        if (op & 0x3B200C00) == 0x38200800:
            is_fp = ((op >> 26) & 1) != 0
            opc = _bits(op, 23, 22)
            is_write = ((opc & 1) == 0) if is_fp else (opc == 0)
            idx_r = _gpr(rm)
            if idx_r:
                index_regs.add(idx_r)
        elif (op & 0x3B000000) == 0x18000000:  # Literal load
            is_fp = ((op >> 26) & 1) != 0
            is_write = False
        elif (op & 0x3F000000) == 0x08000000:  # Exclusive / Ordered / CAS / CASP
            size_f = _bits(op, 31, 30)
            o2 = (op >> 23) & 1
            l_bit = (op >> 22) & 1
            o1 = (op >> 21) & 1
            if o2 == 0 and (o1 == 0 or (size_f & 2) != 0):
                # Single/Pair Exclusive: LDXR/LDAXR/STXR/STLXR/LDXP/LDAXP/STXP/STLXP
                is_write = (l_bit == 0)
                is_pair = (o1 != 0)
                if is_write:
                    add_w(_gpr(rm))  # status register Rs
            elif o2 == 0 and o1 == 1 and (size_f & 2) == 0 and ra == 31:
                # ARMv8.1 LSE CASP
                is_rmw = True
                is_pair = True
                add_r(_gpr(rm))
                add_r(_gpr((rm + 1) & 31))
                add_r(_gpr(rd))
                add_r(_gpr((rd + 1) & 31))
                add_w(_gpr(rm))
                add_w(_gpr((rm + 1) & 31))
            elif o2 == 1 and o1 == 1 and ra == 31:
                # ARMv8.1 LSE CAS
                is_rmw = True
                add_r(_gpr(rm))
                add_r(_gpr(rd))
                add_w(_gpr(rm))
            else:
                # Ordered LDAR/STLR/LDLAR/STLLR
                is_write = (l_bit == 0)
        elif (op & 0x3A000000) == 0x28000000:  # LDP/STP
            is_pair = True
            is_fp = ((op >> 26) & 1) != 0
            is_write = ((op >> 22) & 1) == 0
        else:  # Unsigned imm or unscaled/pre/post
            is_fp = ((op >> 26) & 1) != 0
            opc = _bits(op, 23, 22)
            is_write = ((opc & 1) == 0) if is_fp else (opc == 0)

        def reg_for_t(ridx: int) -> Optional[str]:
            return f"q{ridx}" if is_fp else _gpr(ridx)

        if not is_rmw:
            if is_write:
                add_r(reg_for_t(rt1))
                if is_pair:
                    add_r(reg_for_t(rt2))
            else:
                add_w(reg_for_t(rt1))
                if is_pair:
                    add_w(reg_for_t(rt2))
                base_r = _gpr(rn, sp_is_31=True)
                if base_r and base_r != "sp":
                    index_regs.add(base_r)
        else:
            base_r = _gpr(rn, sp_is_31=True)
            if base_r and base_r != "sp":
                index_regs.add(base_r)

        if isinstance(mem, dict):
            maddr = _untag_va(_parse_int(mem.get("addr")))
            msz = max(1, min(64, int(mem.get("sz") or 8)))
            total_sz = msz * 2 if (is_pair or "val2" in mem) else msz
            if maddr >= 0x1000:
                mop = mem.get("op")
                if is_rmw or mop == "RW":
                    for b in range(maddr, maddr + total_sz):
                        read_mem.add(b)
                        write_mem.add(b)
                else:
                    target_set = write_mem if (mop == "W" or is_write) else read_mem
                    for b in range(maddr, maddr + total_sz):
                        target_set.add(b)

    # 17. ARMv8 Crypto (AES/SHA) & NEON SIMD
    elif (op & 0xFF3E0C00) == 0x4E280800:  # AESE / AESD / AESMC / AESIMC
        read_regs.add(f"q{rd}")
        read_regs.add(f"q{rn}")
        write_regs.add(f"q{rd}")
        matched = True
    elif (op & 0xFF000000) == 0x5E000000:  # SHA1 / SHA256
        read_regs.add(f"q{rd}")
        read_regs.add(f"q{rn}")
        read_regs.add(f"q{rm}")
        write_regs.add(f"q{rd}")
        matched = True
    elif (op & 0x1F200000) == 0x0E200000 or (op & 0x1F200000) == 0x0E000000:
        # Broad NEON vector ops (EOR, AND, ORR, BSL, ADD, SUB, TBL, UMOV, INS, DUP)
        if (op & 0xBF20FC00) == 0x0E003C00:  # UMOV Wd/Xd, Vn.T[idx] (SIMD -> GPR)
            read_regs.add(f"q{rn}")
            add_w(_gpr(rd))
        elif (op & 0xBF20FC00) == 0x0E001C00 and ((op >> 30) & 1) == 1:  # INS Vd.T[idx], Rn (GPR -> SIMD)
            add_r(_gpr(rn))
            read_regs.add(f"q{rd}")
            write_regs.add(f"q{rd}")
            partial_write = True
        elif (op & 0xBF20FC00) == 0x0E000C00:  # DUP Vd, Rn (GPR -> SIMD)
            add_r(_gpr(rn))
            write_regs.add(f"q{rd}")
        else:
            read_regs.add(f"q{rn}")
            read_regs.add(f"q{rm}")
            write_regs.add(f"q{rd}")
        matched = True
    elif (op & 0x5F200000) == 0x1E200000:  # Scalar FP / FMOV GPR <-> FP
        # FMOV Wd/Xd, Sn/Dn or FMOV Sd/Dd, Wn/Xn
        if (op & 0xFF3FFC00) in (0x1E260000, 0x9E660000):  # FP -> GPR
            read_regs.add(f"q{rn}")
            add_w(_gpr(rd))
        elif (op & 0xFF3FFC00) in (0x1E270000, 0x9E670000):  # GPR -> FP
            add_r(_gpr(rn))
            write_regs.add(f"q{rd}")
        else:
            read_regs.add(f"q{rn}")
            read_regs.add(f"q{rm}")
            write_regs.add(f"q{rd}")
        matched = True

    # Augment/fallback with observed `chg` diffs for any exotic opcode not covered above
    if not matched and isinstance(chg, dict):
        for k in chg.keys():
            nr = normalize_reg(k)
            if nr:
                write_regs.add(nr)
        for cand in (_gpr(rn), _gpr(rm)):
            if cand and cand not in write_regs:
                read_regs.add(cand)

    return {
        "read_regs": read_regs,
        "write_regs": write_regs,
        "read_mem": read_mem,
        "write_mem": write_mem,
        "index_regs": index_regs,
        "partial_write": partial_write,
        "kills_write": kills_write,
        "is_branch": is_branch,
    }


def _iter_lines_reverse(path: Path, chunk_size: int = 4 * 1024 * 1024):
    """Yield lines from EOF back to BOF in O(chunk_size) RAM so 10GB+ traces never OOM."""
    with open(path, "rb") as fh:
        fh.seek(0, 2)
        pos = fh.tell()
        carry = b""
        while pos > 0:
            read_sz = min(chunk_size, pos)
            pos -= read_sz
            fh.seek(pos)
            buf = fh.read(read_sz) + carry
            lines = buf.split(b"\n")
            carry = lines[0]
            for raw in reversed(lines[1:]):
                if raw:
                    yield raw.decode("utf-8", errors="replace")
        if carry:
            yield carry.decode("utf-8", errors="replace")


def taint_asm_trace_file(
    path: Path,
    target: str,
    direction: str = "backward",
    start_step: Optional[int] = None,
    start_offset: Optional[str] = None,
    end_step: Optional[int] = None,
    propagate_addr_taint: bool = True,
    max_events: int = 200,
) -> Dict[str, Any]:
    """Run O(1)-RAM streaming forward or reverse-chunked backward taint over a local asm_trace_*.jsonl file."""
    direction = direction.strip().lower()
    if direction not in ("forward", "backward"):
        return {"ok": False, "error": "direction must be 'forward' or 'backward'"}

    init_regs, init_mem = parse_taint_target(target)
    if not init_regs and not init_mem:
        return {
            "ok": False,
            "error": (
                f"Invalid taint target '{target}'. Examples: 'x0', 'x0,x1', 'q0', "
                "'mem:0x7904800100:16'."
            ),
        }

    max_events = max(10, min(1000, int(max_events)))
    start_off_int = _parse_int(start_offset) if start_offset else None

    tainted_regs: Set[str] = set(init_regs)
    tainted_mem: Set[int] = set(init_mem)
    addr_regions: Dict[int, str] = {}
    matched_steps: List[Dict[str, Any]] = []
    tainted_branches: List[Dict[str, Any]] = []
    tainted_ext_calls: List[Dict[str, Any]] = []
    tainted_syscalls: List[Dict[str, Any]] = []
    total_matched = 0
    total_events_scanned = 0
    anchor_step: Optional[int] = None
    anchored = False

    def format_step(ev: Dict[str, Any], reason: str, cur_regs: Set[str], cur_mem_cnt: int) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "i": ev.get("i", 0),
            "type": ev.get("type"),
            "so": ev.get("so", ""),
            "off": ev.get("off", ""),
            "pc": ev.get("pc", ""),
            "reason": reason,
            "tainted_regs_after": sorted(cur_regs)[:16],
            "tainted_mem_bytes": cur_mem_cnt,
        }
        if ev.get("type") == "insn":
            entry["op"] = ev.get("op", "")
            if ev.get("chg"):
                entry["chg"] = ev["chg"]
            if ev.get("mem"):
                entry["mem"] = ev["mem"]
        elif ev.get("type") == "ext_call":
            if ev.get("sym"):
                entry["sym"] = ev["sym"]
            entry["x0"] = ev.get("x0")
            entry["x1"] = ev.get("x1")
            entry["ret"] = ev.get("ret")
        elif ev.get("type") == "svc":
            entry["nr"] = ev.get("nr")
            entry["name"] = ev.get("name", "")
            entry["ret"] = ev.get("ret")
        return entry

    def record_region(ev: Dict[str, Any]) -> None:
        m = ev.get("mem")
        if isinstance(m, dict) and m.get("region"):
            ma = _untag_va(_parse_int(m.get("addr")))
            if ma >= 0x1000:
                addr_regions[ma & ~0xFFF] = str(m["region"])

    if direction == "forward":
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
                if typ not in ("insn", "ext_call", "svc"):
                    continue
                total_events_scanned += 1
                step_i = int(ev.get("i", total_events_scanned - 1))

                if not anchored:
                    if start_step is not None:
                        if step_i < start_step:
                            continue
                    elif start_off_int is not None:
                        if typ != "insn" or _parse_int(ev.get("off")) != start_off_int:
                            continue
                    anchored = True
                    anchor_step = step_i

                if end_step is not None and step_i > end_step:
                    break

                record_region(ev)
                if typ == "ext_call":
                    sym = str(ev.get("sym") or "")
                    a0 = _untag_va(_parse_int(ev.get("x0")))
                    a1 = _untag_va(_parse_int(ev.get("x1")))
                    a2 = _parse_int(ev.get("x2"))
                    hit = False
                    reason = ""
                    if sym in ("memcpy", "memmove", "__memcpy_chk") and a0 >= 0x1000 and a1 >= 0x1000 and 0 < a2 <= 65536:
                        copied = 0
                        for off in range(a2):
                            if (a1 + off) in tainted_mem:
                                tainted_mem.add(a0 + off)
                                copied += 1
                            else:
                                tainted_mem.discard(a0 + off)
                        if copied > 0:
                            hit = True
                            reason = f"{sym} propagated {copied} tainted bytes {hex(a1)}->{hex(a0)}"
                    elif sym == "memset" and a0 >= 0x1000 and 0 < a2 <= 65536:
                        if "x1" in tainted_regs:
                            for off in range(a2):
                                tainted_mem.add(a0 + off)
                            hit = True
                            reason = f"memset tainted {a2} bytes at {hex(a0)}"
                        else:
                            cleared = sum(1 for off in range(a2) if (a0 + off) in tainted_mem)
                            if cleared > 0:
                                for off in range(a2):
                                    tainted_mem.discard(a0 + off)
                                hit = True
                                reason = f"memset cleared {cleared} tainted bytes at {hex(a0)}"
                    else:
                        src_reg_hits = sorted({"x0", "x1", "x2", "x3"} & tainted_regs)
                        src_mem_hit = any(
                            a >= 0x1000 and any((a + k) in tainted_mem for k in range(64))
                            for a in (a0, a1)
                        )
                        if src_reg_hits or src_mem_hit:
                            tainted_regs.add("x0")
                            hit = True
                            reason = f"ext_call {sym or ev.get('off')} tainted via {src_reg_hits or ['mem']} -> x0"
                    if hit:
                        total_matched += 1
                        item = format_step(ev, reason, tainted_regs, len(tainted_mem))
                        tainted_ext_calls.append(item)
                        if len(matched_steps) < max_events:
                            matched_steps.append(item)
                    continue

                if typ == "svc":
                    if {"x0", "x1", "x2", "x3"} & tainted_regs:
                        tainted_regs.add("x0")
                        total_matched += 1
                        item = format_step(ev, f"svc {ev.get('name') or ev.get('nr')}", tainted_regs, len(tainted_mem))
                        tainted_syscalls.append(item)
                        if len(matched_steps) < max_events:
                            matched_steps.append(item)
                    continue

                op = int(str(ev.get("op") or "0"), 16)
                info = decode_arm64_rw(op, ev.get("chg"), ev.get("mem"))
                r_regs: Set[str] = info["read_regs"]
                w_regs: Set[str] = info["write_regs"]
                r_mem: Set[int] = info["read_mem"]
                w_mem: Set[int] = info["write_mem"]
                idx_regs: Set[str] = info["index_regs"]

                reg_src = r_regs & tainted_regs
                mem_src = r_mem & tainted_mem
                idx_src = (idx_regs & tainted_regs) if propagate_addr_taint else set()
                is_tainted_src = bool(reg_src or mem_src or idx_src)

                if info["is_branch"]:
                    if reg_src:
                        total_matched += 1
                        item = format_step(ev, f"tainted branch on {sorted(reg_src)}", tainted_regs, len(tainted_mem))
                        if len(tainted_branches) < 50:
                            tainted_branches.append(item)
                        if len(matched_steps) < max_events:
                            matched_steps.append(item)
                    continue

                if is_tainted_src:
                    tainted_regs.update(w_regs)
                    tainted_mem.update(w_mem)
                    total_matched += 1
                    parts = []
                    if reg_src:
                        parts.append("regs:" + ",".join(sorted(reg_src)))
                    if mem_src:
                        parts.append(f"mem:{hex(min(mem_src))}({len(mem_src)}B)")
                    if idx_src and not reg_src and not mem_src:
                        parts.append("table_idx:" + ",".join(sorted(idx_src)))
                    dst_s = ",".join(sorted(w_regs)) or (f"mem:{hex(min(w_mem))}" if w_mem else "")
                    if len(matched_steps) < max_events:
                        matched_steps.append(
                            format_step(ev, f"{'+'.join(parts)} -> {dst_s}", tainted_regs, len(tainted_mem))
                        )
                else:
                    if not info["partial_write"]:
                        tainted_regs.difference_update(w_regs)
                    tainted_mem.difference_update(w_mem)
    else:
        # Backward taint: stream in reverse from EOF in 4 MB chunks (constant RAM on 10GB+ traces!)
        for line in _iter_lines_reverse(path):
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
            if typ not in ("insn", "ext_call", "svc"):
                continue
            total_events_scanned += 1
            step_i = int(ev.get("i", 0))

            if not anchored:
                if start_step is not None:
                    if step_i > start_step:
                        continue
                elif start_off_int is not None:
                    if typ != "insn" or _parse_int(ev.get("off")) != start_off_int:
                        continue
                anchored = True
                anchor_step = step_i

            if end_step is not None and step_i < end_step:
                break
            if not tainted_regs and not tainted_mem:
                break

            record_region(ev)
            if typ == "ext_call":
                sym = str(ev.get("sym") or "")
                a0 = _untag_va(_parse_int(ev.get("x0")))
                a1 = _untag_va(_parse_int(ev.get("x1")))
                a2 = _parse_int(ev.get("x2"))
                hit = False
                reason = ""
                if sym in ("memcpy", "memmove", "__memcpy_chk") and a0 >= 0x1000 and a1 >= 0x1000 and 0 < a2 <= 65536:
                    moved = 0
                    for off in range(a2):
                        if (a0 + off) in tainted_mem:
                            tainted_mem.discard(a0 + off)
                            tainted_mem.add(a1 + off)
                            moved += 1
                    if moved > 0:
                        hit = True
                        reason = f"backward {sym}: {moved}B {hex(a0)} <- {hex(a1)}"
                elif "x0" in tainted_regs:
                    tainted_regs.discard("x0")
                    tainted_regs.update({"x0", "x1", "x2"})
                    hit = True
                    reason = f"backward ext_call {sym or ev.get('off')}: ret x0 <- args"
                if hit:
                    total_matched += 1
                    item = format_step(ev, reason, tainted_regs, len(tainted_mem))
                    tainted_ext_calls.append(item)
                    if len(matched_steps) < max_events:
                        matched_steps.append(item)
                continue

            if typ == "svc":
                if "x0" in tainted_regs:
                    tainted_regs.discard("x0")
                    tainted_regs.update({"x0", "x1", "x2"})
                    total_matched += 1
                    item = format_step(ev, f"backward svc {ev.get('name') or ev.get('nr')}", tainted_regs, len(tainted_mem))
                    tainted_syscalls.append(item)
                    if len(matched_steps) < max_events:
                        matched_steps.append(item)
                continue

            op = int(str(ev.get("op") or "0"), 16)
            info = decode_arm64_rw(op, ev.get("chg"), ev.get("mem"))
            r_regs = info["read_regs"]
            w_regs = info["write_regs"]
            r_mem = info["read_mem"]
            w_mem = info["write_mem"]
            idx_regs = info["index_regs"]

            hit_regs = w_regs & tainted_regs
            hit_mem = w_mem & tainted_mem
            if not hit_regs and not hit_mem:
                continue

            if not info["partial_write"]:
                tainted_regs.difference_update(hit_regs)
            tainted_mem.difference_update(hit_mem)

            if not info["kills_write"]:
                tainted_regs.update(r_regs)
                tainted_mem.update(r_mem)
                if propagate_addr_taint and idx_regs:
                    tainted_regs.update(idx_regs)

            total_matched += 1
            sink_parts = []
            if hit_regs:
                sink_parts.append("regs:" + ",".join(sorted(hit_regs)))
            if hit_mem:
                sink_parts.append(f"mem:{hex(min(hit_mem))}({len(hit_mem)}B)")
            src_parts = []
            if info["kills_write"]:
                src_parts.append("CONST")
            else:
                if r_regs:
                    src_parts.append("regs:" + ",".join(sorted(r_regs)))
                if r_mem:
                    src_parts.append(f"mem:{hex(min(r_mem))}({len(r_mem)}B)")
                if propagate_addr_taint and idx_regs:
                    src_parts.append("idx:" + ",".join(sorted(idx_regs)))
            reason = f"{'+'.join(sink_parts)} <- {'+'.join(src_parts) or 'none'}"
            if len(matched_steps) < max_events:
                matched_steps.append(format_step(ev, reason, tainted_regs, len(tainted_mem)))

    if not anchored:
        return {
            "ok": False,
            "error": "Could not locate start_step / start_offset in trace (or trace has no events).",
            "events_scanned": total_events_scanned,
        }

    if direction == "backward":
        matched_steps.reverse()

    mem_ranges: List[Dict[str, Any]] = []
    if tainted_mem:
        s_addrs = sorted(tainted_mem)
        r_start = s_addrs[0]
        r_prev = s_addrs[0]
        for a in s_addrs[1:]:
            if a == r_prev + 1:
                r_prev = a
            else:
                item: Dict[str, Any] = {"start": hex(r_start), "end": hex(r_prev), "bytes": r_prev - r_start + 1}
                reg_lbl = addr_regions.get(r_start & ~0xFFF)
                if reg_lbl:
                    item["region"] = reg_lbl
                mem_ranges.append(item)
                r_start = r_prev = a
        last_item: Dict[str, Any] = {"start": hex(r_start), "end": hex(r_prev), "bytes": r_prev - r_start + 1}
        reg_lbl = addr_regions.get(r_start & ~0xFFF)
        if reg_lbl:
            last_item["region"] = reg_lbl
        mem_ranges.append(last_item)

    return {
        "ok": True,
        "file": str(path),
        "direction": direction,
        "target": target,
        "anchor_step": anchor_step,
        "events_scanned": total_events_scanned,
        "total_trace_events": total_events_scanned,
        "matched_taint_steps": total_matched,
        "returned_steps": len(matched_steps),
        "truncated": total_matched > len(matched_steps),
        "final_tainted_regs": sorted(tainted_regs),
        "final_tainted_mem_ranges": mem_ranges[:32],
        "tainted_ext_calls": tainted_ext_calls[:30],
        "tainted_syscalls": tainted_syscalls[:20],
        "tainted_branches": tainted_branches[:30],
        "slice": matched_steps,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Offline ARM64 Forward/Backward Taint Engine for TraceAOSP")
    ap.add_argument("trace_file", help="Path to asm_trace_*.jsonl")
    ap.add_argument("--target", required=True, help="Target register(s) or mem:0xADDR[:LEN], e.g. 'x0' or 'mem:0x7904800100:16'")
    ap.add_argument("--direction", choices=["forward", "backward"], default="backward")
    ap.add_argument("--start-step", type=int, default=None)
    ap.add_argument("--start-offset", type=str, default=None)
    ap.add_argument("--end-step", type=int, default=None)
    ap.add_argument("--no-addr-taint", action="store_true", help="Disable S-box/table index register taint propagation")
    ap.add_argument("--max-events", type=int, default=200)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    p = Path(args.trace_file).expanduser().resolve()
    if not p.is_file():
        sys.stderr.write(f"ERROR: file not found: {p}\n")
        return 1
    res = taint_asm_trace_file(
        p,
        target=args.target,
        direction=args.direction,
        start_step=args.start_step,
        start_offset=args.start_offset,
        end_step=args.end_step,
        propagate_addr_taint=not args.no_addr_taint,
        max_events=args.max_events,
    )
    if args.json or not res.get("ok"):
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    print(
        f"=== TraceAOSP Taint ({res['direction']}) target={res['target']} anchor_i={res['anchor_step']} ===\n"
        f"Matched: {res['matched_taint_steps']} / {res['events_scanned']} scanned events | "
        f"Final regs: {res['final_tainted_regs']} | Mem ranges: {len(res['final_tainted_mem_ranges'])}"
    )
    for st in res["slice"]:
        loc = f"{st['so']}+{st['off']}" if st.get("so") else st.get("pc", "")
        print(f"  [{int(st['i']):06d}] {loc:26s} {st['reason']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
