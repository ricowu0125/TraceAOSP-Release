#!/usr/bin/env python3
"""
Fast zero-dependency offline analyzer for large TraceAOSP `asm_trace_*.jsonl` files.

Digests multi-GB / 100M+ instruction JSONL traces in constant O(1) memory on the host so LLMs never need
to manually page through raw assembly lines:
  - Trace metadata & completion status (header/footer, stop_reason, truncated_warning)
  - Chronological & grouped external calls (`CALL_EXT`)
  - Top-N hot PCs (loops & OLLVM control-flow flattening dispatchers)
  - 256-instruction bucketed bitwise/crypto density windows (`crypto_windows`)
  - Basic-block run-length loop folding (`basic_block_loops`)
  - Static table memory read hotspots (`mem_table_reads`, when `asm_trace_mem=true`)

Usage:
  python3 scripts/analyze_asm_trace.py /path/to/asm_trace_libfoo_0x1234.jsonl [--json] [--top 20] [--bucket 256]
"""

import argparse
import collections
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def is_arm64_crypto_or_bitwise(op: int) -> bool:
    """Fast pure-bitmask classifier for ARM64 bitwise, shift, rotate, multiply, CRC, AES/SHA opcodes."""
    # Logical (shifted register): AND/ORR/ORN/EOR/EON/BIC/ANDS/BICS
    if (op & 0x1F000000) == 0x0A000000:
        return True
    # Logical (immediate): AND/ORR/EOR/ANDS
    if (op & 0x1F800000) == 0x12000000:
        return True
    # Bitfield / Extract: SBFM/BFM/UBFM (LSL/LSR/ASR/BFI/UBFX), EXTR (ROR)
    if (op & 0x1F800000) == 0x13000000 or (op & 0x1F800000) == 0x13800000:
        return True
    # Data-processing (2 source): UDIV/SDIV/LSLV/LSRV/ASRV/RORV/CRC32*
    if (op & 0x5FE00000) == 0x1AC00000:
        return True
    # Data-processing (1 source): RBIT/REV16/REV32/REV/CLZ/CLS
    if (op & 0x5FE00000) == 0x5AC00000:
        return True
    # Data-processing (3 source): MADD/MSUB/SMADDL/UMADDL/SMULH/UMULH
    if (op & 0x1F000000) == 0x1B000000:
        return True
    # ARMv8 Crypto extensions: AESE/AESD/AESMC/AESIMC (0x4E284800..), SHA1/SHA256 (0x5E000000..)
    if (op & 0xFF3E0C00) == 0x4E280800 or (op & 0xFF000000) == 0x5E000000:
        return True
    # NEON bitwise / EOR / BSL / SHL / USHR / PMULL / TBL
    if (op & 0xBF20FC00) == 0x2E201C00:  # EOR Vd, Vn, Vm
        return True
    if (op & 0xBF20FC00) == 0x0E201C00:  # AND/BIC/ORR/ORN/BIT/BIF/BSL vector
        return True
    if (op & 0xBF209C00) == 0x0E000000:  # TBL/TBX vector lookup
        return True
    return False


def is_arm32_crypto_or_bitwise(op: int, isa: str) -> bool:
    """Fast bitmask classifier for ARM32 (A32) and Thumb-16/32 bitwise/shift/mul instructions."""
    if isa == "t16":
        top5 = (op >> 11) & 0x1F
        if top5 in (0x00, 0x01, 0x02):  # LSL/LSR/ASR imm
            return True
        if (op & 0xFC00) == 0x4000:  # AND/EOR/LSL/LSR/ASR/ROR/MUL/BIC/ORR
            return True
        if (op & 0xFF00) == 0xBA00:  # REV/REV16/REVSH
            return True
        return False
    if isa == "t32":
        hw1 = (op >> 16) & 0xFFFF
        if (hw1 & 0xFBE0) in (0xF000, 0xF020, 0xF040, 0xF080):  # AND/BIC/ORR/EOR imm
            return True
        if (hw1 & 0xFFE0) in (0xEA00, 0xEA20, 0xEA40, 0xEA80):  # AND/BIC/ORR/EOR reg
            return True
        if (hw1 & 0xFF80) == 0xFB00 or (hw1 & 0xFF80) == 0xFB80:  # MUL/MLA/UMULL
            return True
        return False
    # A32 data-processing AND/EOR/ORR/BIC (opc 0,1,12,14) or MUL/MLA
    if (op & 0x0C000000) == 0x00000000:
        opc = (op >> 21) & 0xF
        if opc in (0, 1, 12, 14):
            return True
        if (op & 0x0FC000F0) == 0x00000090 or (op & 0x0F8000F0) == 0x00800090:
            return True
    return False


def _parse_hex(val: Any) -> int:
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


def analyze_asm_trace_file(
    path: Path,
    top_n: int = 20,
    bucket_size: int = 256,
) -> Dict[str, Any]:
    bucket_size = max(32, int(bucket_size))
    top_n = max(5, min(100, int(top_n)))

    header: Dict[str, Any] = {}
    footer: Dict[str, Any] = {}
    arch = "arm64"
    mod_base = 0
    mod_so = ""

    total_insns = 0
    pc_counts: collections.Counter = collections.Counter()
    pc_meta: Dict[int, Tuple[str, int, str, str]] = {}  # pc -> (so, off, op_hex, isa)

    ext_grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}
    ext_timeline: List[Dict[str, Any]] = []

    # Bucketed crypto/bitwise density tracking
    cur_bucket_idx = 0
    cur_bucket_total = 0
    cur_bucket_bitwise = 0
    cur_bucket_pcs: set = set()
    cur_bucket_sample: str = ""
    buckets: List[Dict[str, Any]] = []

    # Basic-block loop folding: detect back-edges (next_pc <= prev_pc within same module)
    prev_pc: Optional[int] = None
    prev_so: str = ""
    prev_off: int = 0
    back_edges: collections.Counter = collections.Counter()  # (from_loc, to_loc) -> trip_count

    # Memory read/write page/table aggregation (when asm_trace_mem=true)
    mem_reads_total = 0
    mem_writes_total = 0
    mem_page_reads: collections.Counter = collections.Counter()  # (page_addr, so_hint) -> count
    mem_page_bounds: Dict[Tuple[int, str], List[int]] = {}  # -> [min_addr, max_addr]

    def flush_bucket() -> None:
        nonlocal cur_bucket_total, cur_bucket_bitwise, cur_bucket_pcs, cur_bucket_sample
        if cur_bucket_total > 0 and cur_bucket_bitwise >= 16:
            ratio = round(cur_bucket_bitwise / float(cur_bucket_total), 3)
            item = {
                "start_i": cur_bucket_idx * bucket_size,
                "end_i": cur_bucket_idx * bucket_size + cur_bucket_total,
                "bitwise_ops": cur_bucket_bitwise,
                "bitwise_ratio": ratio,
                "unique_pcs": len(cur_bucket_pcs),
                "sample_loc": cur_bucket_sample,
            }
            # Keep strictly bounded top-32 buckets in RAM so 10GB+ traces stay O(1) memory.
            if len(buckets) < 32:
                buckets.append(item)
            else:
                min_idx = min(range(len(buckets)), key=lambda idx: (buckets[idx]["bitwise_ratio"], buckets[idx]["bitwise_ops"]))
                if (ratio, cur_bucket_bitwise) > (buckets[min_idx]["bitwise_ratio"], buckets[min_idx]["bitwise_ops"]):
                    buckets[min_idx] = item
        cur_bucket_total = 0
        cur_bucket_bitwise = 0
        cur_bucket_pcs = set()
        cur_bucket_sample = ""

    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except Exception:
                continue
            typ = row.get("type")
            if typ == "header":
                header = row
                arch = str(row.get("arch") or "arm64")
                mod_base = _parse_hex(row.get("module_base") or row.get("mod_base"))
                mod_so = str(row.get("so_name") or "")
                continue
            if typ == "footer":
                footer = row
                continue
            if typ == "ext_call":
                so = str(row.get("so") or "")
                off = str(row.get("off") or row.get("target") or "")
                sym = str(row.get("sym") or "")
                step_i = int(row.get("i") or 0)
                key = (so, sym or off)
                g = ext_grouped.get(key)
                if g is None:
                    g = {
                        "so": so,
                        "off": off,
                        "sym": sym,
                        "count": 0,
                        "first_i": step_i,
                        "last_i": step_i,
                        "sample_arg0": row.get("x0") or row.get("r0"),
                        "sample_ret": row.get("ret"),
                    }
                    ext_grouped[key] = g
                g["count"] += 1
                g["last_i"] = step_i
                if len(ext_timeline) < 60:
                    ext_timeline.append(
                        {
                            "i": step_i,
                            "d": row.get("d", 0),
                            "loc": f"{sym} ({so}+{off})" if sym else (f"{so}+{off}" if so else off),
                            "arg0": row.get("x0") or row.get("r0"),
                            "arg1": row.get("x1") or row.get("r1"),
                            "ret": row.get("ret"),
                        }
                    )
                continue
            if typ != "insn":
                continue

            step_i = int(row.get("i") or total_insns)
            pc = _parse_hex(row.get("pc"))
            so = str(row.get("so") or "")
            off = _parse_hex(row.get("off"))
            op_hex = str(row.get("op") or "")
            isa = str(row.get("isa") or ("a32" if arch == "arm32" else "a64"))
            op = int(op_hex, 16) if op_hex else 0

            bidx = total_insns // bucket_size
            if bidx != cur_bucket_idx:
                flush_bucket()
                cur_bucket_idx = bidx

            total_insns += 1
            pc_counts[pc] += 1
            if pc not in pc_meta:
                pc_meta[pc] = (so, off, op_hex, isa)

            cur_bucket_total += 1
            cur_bucket_pcs.add(pc)
            if not cur_bucket_sample:
                cur_bucket_sample = f"{so}+{hex(off)}" if so else hex(pc)

            is_crypto = (
                is_arm32_crypto_or_bitwise(op, isa)
                if arch == "arm32"
                else is_arm64_crypto_or_bitwise(op)
            )
            if is_crypto:
                cur_bucket_bitwise += 1

            # Back-edge loop detection within same module
            if prev_pc is not None and so and so == prev_so and pc <= prev_pc and (prev_pc - pc) <= 0x4000:
                back_edges[(f"{prev_so}+{hex(prev_off)}", f"{so}+{hex(off)}")] += 1
            prev_pc = pc
            prev_so = so
            prev_off = off

            # Optional memory access tracking (from Phase 3 asm_trace_mem=true)
            mem = row.get("mem")
            if isinstance(mem, dict):
                mop = mem.get("op")
                maddr = _parse_hex(mem.get("addr"))
                if mop in ("R", "RW"):
                    mem_reads_total += 1
                    if maddr >= 0x10000:
                        page = maddr & ~0xFFF
                        so_hint = str(mem.get("so") or "")
                        if not so_hint and mod_base and mod_base <= maddr < mod_base + 0x10000000:
                            so_hint = mod_so
                        pkey = (page, so_hint)
                        mem_page_reads[pkey] += 1
                        b = mem_page_bounds.get(pkey)
                        if b is None:
                            mem_page_bounds[pkey] = [maddr, maddr]
                        else:
                            if maddr < b[0]:
                                b[0] = maddr
                            if maddr > b[1]:
                                b[1] = maddr
                if mop in ("W", "RW"):
                    mem_writes_total += 1

    flush_bucket()

    stop_reason = str(footer.get("stop_reason") or "unknown")
    is_complete = stop_reason in ("returned", "returned_mid_fn", "tail_call_returned", "ret")

    hot_pcs = []
    for pc, cnt in pc_counts.most_common(top_n):
        so, off, op_hex, isa = pc_meta[pc]
        hot_pcs.append(
            {
                "loc": f"{so}+{hex(off)}" if so else hex(pc),
                "pc": hex(pc),
                "op": op_hex,
                "isa": isa,
                "count": cnt,
            }
        )

    crypto_windows = sorted(
        [b for b in buckets if b["bitwise_ops"] >= 16],
        key=lambda b: (b["bitwise_ratio"], b["bitwise_ops"]),
        reverse=True,
    )[:12]

    loop_edges = [
        {"from": src, "to": dst, "trips": cnt}
        for (src, dst), cnt in back_edges.most_common(top_n)
        if cnt >= 2
    ]

    mem_table_reads = []
    for (page, so_hint), cnt in mem_page_reads.most_common(top_n):
        lo, hi = mem_page_bounds[(page, so_hint)]
        entry: Dict[str, Any] = {
            "page": hex(page),
            "min_addr": hex(lo),
            "max_addr": hex(hi),
            "span_bytes": hi - lo + 1,
            "reads": cnt,
        }
        if so_hint:
            entry["so"] = so_hint
            if mod_base and so_hint == mod_so and lo >= mod_base:
                entry["rva_start"] = hex(lo - mod_base)
                entry["rva_end"] = hex(hi - mod_base)
        mem_table_reads.append(entry)

    out: Dict[str, Any] = {
        "file": str(path),
        "arch": arch,
        "so_name": mod_so,
        "entry_offset": header.get("offset"),
        "total_instructions": total_insns,
        "unique_pcs": len(pc_counts),
        "stop_reason": stop_reason,
        "is_complete": is_complete,
        "dur_us": footer.get("dur_us"),
        "ret": footer.get("ret"),
        "ext_calls_grouped": sorted(ext_grouped.values(), key=lambda x: x["first_i"]),
        "ext_calls_timeline": ext_timeline,
        "hot_pcs": hot_pcs,
        "crypto_windows": crypto_windows,
        "basic_block_loops": loop_edges,
    }
    if not is_complete:
        out["truncated_warning"] = (
            f"Trace stopped early ({stop_reason}) after {total_insns} instructions; "
            "logic after this step was NOT captured."
        )
    if mem_reads_total > 0 or mem_writes_total > 0:
        out["mem_reads_total"] = mem_reads_total
        out["mem_writes_total"] = mem_writes_total
        out["mem_table_reads"] = mem_table_reads
    return out


def format_text_report(rep: Dict[str, Any]) -> str:
    lines = [
        f"=== TraceAOSP ASM Trace Analysis: {Path(rep['file']).name} ===",
        f"Target: {rep.get('so_name')}+{rep.get('entry_offset')} ({rep.get('arch')})",
        f"Instructions: {rep['total_instructions']} | Unique PCs: {rep['unique_pcs']} | "
        f"Stop: {rep['stop_reason']} (complete={rep['is_complete']}) | ret={rep.get('ret')}",
    ]
    if rep.get("truncated_warning"):
        lines.append(f"WARNING: {rep['truncated_warning']}")
    if rep.get("ext_calls_grouped"):
        lines.append("\n--- External Calls (grouped) ---")
        for c in rep["ext_calls_grouped"][:25]:
            loc = f"{c['so']}+{c['off']}" if c["so"] else c["off"]
            lines.append(
                f"  {loc:32s} x{c['count']:<5d} [i={c['first_i']}..{c['last_i']}] "
                f"arg0={c['sample_arg0']} -> ret={c['sample_ret']}"
            )
    if rep.get("crypto_windows"):
        lines.append("\n--- High Bitwise/Crypto Density Windows ---")
        for w in rep["crypto_windows"]:
            lines.append(
                f"  i=[{w['start_i']:6d}..{w['end_i']:6d}] bitwise={w['bitwise_ratio']*100:5.1f}% "
                f"({w['bitwise_ops']} ops, {w['unique_pcs']} unique PCs) sample={w['sample_loc']}"
            )
    if rep.get("basic_block_loops"):
        lines.append("\n--- Basic-Block Loop Back-Edges (RLE folded) ---")
        for lp in rep["basic_block_loops"][:15]:
            lines.append(f"  {lp['from']} -> {lp['to']}  ({lp['trips']} trips)")
    if rep.get("hot_pcs"):
        lines.append("\n--- Top Hot PCs ---")
        for hp in rep["hot_pcs"][:15]:
            lines.append(f"  {hp['loc']:32s} [{hp['op']}] x{hp['count']}")
    if rep.get("mem_table_reads"):
        lines.append(
            f"\n--- Memory Accesses (R={rep.get('mem_reads_total', 0)}, W={rep.get('mem_writes_total', 0)}) — Hot Read Pages/Tables ---"
        )
        for mt in rep["mem_table_reads"][:15]:
            rva_part = f" ({mt['so']}+{mt['rva_start']}..{mt['rva_end']})" if mt.get("rva_start") else ""
            lines.append(
                f"  page={mt['page']} span={mt['span_bytes']}B reads={mt['reads']}{rva_part}"
            )
    return "\n".join(lines)


def export_compact_trace_file(src_path: Path, dst_path: Path) -> int:
    """Convert a TraceAOSP asm_trace_*.jsonl file into a concise single-line instruction log."""
    written = 0
    with open(src_path, "r", encoding="utf-8", errors="replace") as fin, open(
        dst_path, "w", encoding="utf-8"
    ) as fout:
        for line in fin:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except Exception:
                continue
            typ = row.get("type")
            if typ == "insn":
                so = row.get("so") or "unknown"
                pc = row.get("pc") or "0x0"
                off = row.get("off") or pc
                op = row.get("op") or ""
                asm_s = row.get("asm") or f"op:{op}"
                ann_parts: List[str] = []
                chg = row.get("chg")
                if isinstance(chg, dict):
                    for k, v in chg.items():
                        ann_parts.append(f"{k}={v}")
                mem = row.get("mem")
                if isinstance(mem, dict):
                    raw_op = mem.get("op")
                    mop = "mem_rw" if raw_op == "RW" else ("mem_w" if raw_op == "W" else "mem_r")
                    mp = f"{mop}[{mem.get('addr')}:{mem.get('sz')}]"
                    if "old" in mem:
                        mp += f"={mem['old']}->{mem.get('val', '')}"
                    elif "val" in mem:
                        mp += f"={mem['val']}"
                    if "val2" in mem:
                        mp += f",{mem['val2']}"
                    ann_parts.append(mp)
                ann = ("; " + " ".join(ann_parts)) if ann_parts else ""
                fout.write(f"[{so}] {pc}!{off} {asm_s}{ann}\n")
                written += 1
            elif typ == "ext_call":
                so = row.get("so") or "unknown"
                off = row.get("off") or row.get("target") or "0x0"
                sym = row.get("sym") or ""
                lbl = f"{sym} ({so}!{off})" if sym else f"{so}!{off}"
                extra = []
                for fk in ("a0_str", "a1_str", "a2_str", "a3_str", "out_str", "ret_str"):
                    if row.get(fk):
                        extra.append(f'{fk}="{row[fk]}"')
                ex_s = (" " + " ".join(extra)) if extra else ""
                fout.write(
                    f"[CALL] {lbl} (x0={row.get('x0') or row.get('r0')}, "
                    f"x1={row.get('x1') or row.get('r1')}) -> ret={row.get('ret')}{ex_s}\n"
                )
                written += 1
            elif typ == "svc":
                sname = row.get("name") or "syscall"
                spath = f' path="{row["path"]}"' if row.get("path") else ""
                fout.write(
                    f"[SVC] #{row.get('nr')} {sname}(x0={row.get('x0')}, x1={row.get('x1')}, "
                    f"x2={row.get('x2')}) -> ret={row.get('ret')}{spath}\n"
                )
                written += 1
            elif typ == "mem_sample":
                fout.write(
                    f"[MEM_SAMPLE] i={row.get('i')} {row.get('reg')}{int(row.get('offset', 0)):+d} "
                    f"@{row.get('addr')} ({row.get('len')}B) = {row.get('hex')}\n"
                )
                written += 1
    return written


def main() -> int:
    ap = argparse.ArgumentParser(description="Offline analyzer for TraceAOSP asm_trace_*.jsonl")
    ap.add_argument("trace_file", help="Path to local asm_trace_*.jsonl file")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    ap.add_argument("--top", type=int, default=20, help="Top-N entries for hotspots/loops/tables")
    ap.add_argument("--bucket", type=int, default=256, help="Instruction window size for crypto density")
    ap.add_argument("--export-compact", type=str, default="", help="Export concise single-line instruction trace log")
    args = ap.parse_args()

    p = Path(args.trace_file).expanduser().resolve()
    if not p.is_file():
        sys.stderr.write(f"ERROR: file not found: {p}\n")
        return 1
    if args.export_compact:
        out_p = Path(args.export_compact).expanduser().resolve()
        cnt = export_compact_trace_file(p, out_p)
        print(f"Exported {cnt} compact trace lines to {out_p}")
        return 0
    rep = analyze_asm_trace_file(p, top_n=args.top, bucket_size=args.bucket)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        print(format_text_report(rep))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
