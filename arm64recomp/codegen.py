"""ARM64 -> C++ code generator for recompiled ELF functions."""
from __future__ import annotations

from .analysis import Analysis, Function
from .arm64 import Insn

VERSION = "0.1.0"

LOGIC_OP = {"and": 0, "bic": 1, "orr": 2, "orn": 3, "eor": 4, "eon": 5, "ands": 6, "bics": 7}
CSEL_OP = {"csel": 0, "csinc": 1, "csinv": 2, "csneg": 3}
SHIFT_OP = {"lslv": 0, "lsrv": 1, "asrv": 2, "rorv": 3}


def hx(v: int) -> str:
    return f"0x{v:X}ULL"


def rg(n: int, sp: bool = False) -> str:
    return f"a64::rget(c, {n}, {'true' if sp else 'false'})"


def rs(n: int, val: str, sp: bool = False) -> str:
    return f"a64::rset(c, {n}, {val}, {'true' if sp else 'false'});"


def fn_label(addr: int) -> str:
    return f"fn_{addr:016X}"


def emit_mem_addr(ins: Insn, out: list[str], addr_var: str = "addr", base_var: str = "base") -> None:
    if ins.kind == "ldst_reg":
        out.append(f"uint64_t {addr_var} = a64::rget(c, {ins.rn}, true) + "
                   f"a64::extend_v64(a64::rget(c, {ins.rm}, false), {ins.option}, {ins.shift_amt});")
    elif ins.kind in ("ldst_pre",):
        out.append(f"uint64_t {base_var} = a64::rget(c, {ins.rn}, true) + (int64_t)({ins.imm});")
        out.append(f"uint64_t {addr_var} = {base_var};")
    elif ins.kind in ("ldst_post",):
        out.append(f"uint64_t {addr_var} = a64::rget(c, {ins.rn}, true);")
        out.append(f"uint64_t {base_var} = {addr_var} + (int64_t)({ins.imm});")
    else:
        out.append(f"uint64_t {addr_var} = a64::rget(c, {ins.rn}, true) + (int64_t)({ins.imm});")


def emit_load_value(ins: Insn, size: int, signed: bool, sf: int, addr: str, dest_expr: str,
                    out: list[str], extra: str = "") -> None:
    out.append(f"uint64_t v = c->read({addr}, {size});")
    if signed:
        out.append(f"v = a64::trunc_sf(a64::sign_extend(v, {size * 8}), {sf});")
    else:
        out.append(f"v = a64::trunc_sf(v, {sf});")
    out.append(rs(dest_expr if False else ins.rd, "v"))


def emit_insn(fn: Function, ins: Insn, next_pc: int, out: list[str]) -> None:
    k = ins.kind
    w = ins.word
    at = hx(ins.addr)

    def go(next_addr: int) -> None:
        # Linear emission: execution falls through to the next instruction.
        del next_addr

    def unsupported() -> None:
        out.append(f'c->unimplemented({at}, 0x{w:08X}u, "{ins.name}");')
        go(next_pc)

    if k == "nop":
        go(next_pc)
        return
    if k == "svc":
        unsupported()
        return
    if k == "unsupported" or not ins.supported:
        unsupported()
        return

    if k in ("adr", "adrp"):
        out.append(rs(ins.rd, hx(ins.target & 0xFFFFFFFFFFFFFFFF)))
        go(next_pc)
        return

    if k in ("add_imm", "adds_imm", "sub_imm", "subs_imm"):
        a = rg(ins.rn, ins.sp_rn)
        fn_name = "add_op" if k.startswith("add") else "sub_op"
        setf = "true" if ins.setflags else "false"
        out.append(f"uint64_t r = a64::{fn_name}({a}, {hx(ins.imm)}, {ins.sf}, &c->flags, {setf});")
        out.append(rs(ins.rd, "r", ins.sp_rd))
        go(next_pc)
        return

    if k in ("and_imm", "orr_imm", "eor_imm", "ands_imm"):
        op = LOGIC_OP[k[:-4]]
        out.append(f"uint64_t a = {rg(ins.rn, True)};")
        out.append(f"uint64_t r = a64::logic_op(a, {hx(ins.imm)}, {op}, {ins.sf}, &c->flags);")
        out.append(rs(ins.rd, "r", ins.sp_rd))
        go(next_pc)
        return

    if k == "movz":
        out.append(rs(ins.rd, f"a64::trunc_sf({hx(ins.imm)} << {ins.shift_amt}, {ins.sf})"))
        go(next_pc)
        return
    if k == "movn":
        out.append(rs(ins.rd, f"a64::trunc_sf(~({hx(ins.imm)} << {ins.shift_amt}), {ins.sf})"))
        go(next_pc)
        return
    if k == "movk":
        out.append(f"uint64_t a = {rg(ins.rd)};")
        out.append(f"uint64_t r = (a & ~(0xFFFFULL << {ins.shift_amt})) | ({hx(ins.imm)} << {ins.shift_amt});")
        out.append(rs(ins.rd, f"a64::trunc_sf(r, {ins.sf})"))
        go(next_pc)
        return

    if k in ("sbfm", "bfm", "ubfm"):
        opc = {"sbfm": 0, "bfm": 1, "ubfm": 2}[k]
        out.append(f"uint64_t r = a64::bfm_op({rg(ins.rd)}, {rg(ins.rn)}, {ins.ram}u, {opc}, {ins.sf});")
        out.append(rs(ins.rd, "r"))
        go(next_pc)
        return

    if k == "extr":
        out.append(f"uint64_t r = a64::extr_op({rg(ins.rn)}, {rg(ins.rm)}, {ins.imm}, {ins.sf});")
        out.append(rs(ins.rd, "r"))
        go(next_pc)
        return

    # ---- control flow -----------------------------------------------------
    def target_label(addr: int) -> str:
        return f"L_{addr:X}"

    if k == "b":
        if ins.target in fn.insns:
            out.append(f"goto {target_label(ins.target)};")
        else:
            out.append(f"call_function(c, {hx(ins.target)});")
            out.append("return;")
        return
    if k == "bl":
        out.append(rs(30, hx(next_pc)))
        out.append(f"call_function(c, {hx(ins.target)});")
        go(next_pc)
        return
    if k == "bcond":
        cond = ins.cond
        internal = ins.target in fn.insns
        taken = f"goto {target_label(ins.target)};" if internal else \
                f"{{ call_function(c, {hx(ins.target)}); return; }}"
        if cond >= 14:
            out.append(taken)
        else:
            out.append(f"if (a64::cond_ok(c->flags, {cond})) {taken}")
        go(next_pc)
        return
    if k in ("cbz", "cbnz"):
        val = f"({rg(ins.rd)})"
        if ins.sf == 0:
            val = f"(uint32_t){val}"
        cmp = "==" if k == "cbz" else "!="
        taken = f"goto {target_label(ins.target)};" if ins.target in fn.insns else \
                f"{{ call_function(c, {hx(ins.target)}); return; }}"
        out.append(f"if ({val} {cmp} 0) {taken}")
        go(next_pc)
        return
    if k in ("tbz", "tbnz"):
        val = f"(({rg(ins.rd)} >> {ins.imm}) & 1ULL)"
        cmp = "== 0" if k == "tbz" else "!= 0"
        taken = f"goto {target_label(ins.target)};" if ins.target in fn.insns else \
                f"{{ call_function(c, {hx(ins.target)}); return; }}"
        out.append(f"if ({val} {cmp}) {taken}")
        go(next_pc)
        return
    if k == "br":
        out.append(f"uint64_t t = {rg(ins.rn)};")
        out.append("call_function(c, t);")
        out.append("return;")
        return
    if k == "blr":
        out.append(f"uint64_t t = {rg(ins.rn)};")
        out.append(rs(30, hx(next_pc)))
        out.append("call_function(c, t);")
        go(next_pc)
        return
    if k == "ret":
        if ins.rn == 30:
            out.append("return;")
        else:
            out.append(f"uint64_t t = {rg(ins.rn)};")
            out.append("if (t == 0) return;")
            out.append("call_function(c, t);")
            out.append("return;")
        return

    # ---- arithmetic / logical --------------------------------------------
    if k in ("add_reg", "adds_reg", "sub_reg", "subs_reg"):
        out.append(f"uint64_t a = {rg(ins.rn)};")
        out.append(f"uint64_t b = a64::shift_val({rg(ins.rm)}, {ins.shift_type}, {ins.shift_amt}, {ins.sf});")
        fn_name = "add_op" if k.startswith("add") else "sub_op"
        out.append(f"uint64_t r = a64::{fn_name}(a, b, {ins.sf}, &c->flags, {'true' if ins.setflags else 'false'});")
        out.append(rs(ins.rd, "r"))
        go(next_pc)
        return

    if k in ("add_ext", "adds_ext", "sub_ext", "subs_ext"):
        out.append(f"uint64_t a = {rg(ins.rn, ins.sp_rn)};")
        out.append(f"uint64_t b = a64::extend_val({rg(ins.rm)}, {ins.option}, {ins.shift_amt}, {ins.sf});")
        fn_name = "add_op" if k.startswith("add") else "sub_op"
        out.append(f"uint64_t r = a64::{fn_name}(a, b, {ins.sf}, &c->flags, {'true' if ins.setflags else 'false'});")
        out.append(rs(ins.rd, "r", ins.sp_rd))
        go(next_pc)
        return

    if k.endswith("_reg") and k[:-4] in LOGIC_OP:
        base = k[:-4]
        op = LOGIC_OP[base]
        out.append(f"uint64_t a = {rg(ins.rn)};")
        out.append(f"uint64_t b = a64::shift_val({rg(ins.rm)}, {ins.shift_type}, {ins.shift_amt}, {ins.sf});")
        out.append(f"uint64_t r = a64::logic_op(a, b, {op}, {ins.sf}, &c->flags);")
        out.append(rs(ins.rd, "r"))
        go(next_pc)
        return

    if k in ("adc", "adcs", "sbc", "sbcs"):
        fn_name = "adc_op" if k.startswith("adc") else "sbc_op"
        out.append(f"uint64_t r = a64::{fn_name}({rg(ins.rn)}, {rg(ins.rm)}, {ins.sf}, &c->flags, "
                   f"{'true' if ins.setflags else 'false'});")
        out.append(rs(ins.rd, "r"))
        go(next_pc)
        return

    if k == "ccmp":
        out.append(f"uint64_t a = {rg(ins.rn)};")
        if ins.option == 1:
            out.append(f"uint64_t b = {hx(ins.rm)};")
        else:
            out.append(f"uint64_t b = {rg(ins.rm)};")
        out.append(f"a64::ccmp_op(c, a, b, {ins.cond}, {ins.imm}, {ins.sf}, "
                   f"{'true' if ins.name == 'ccmp' else 'false'}, {ins.option == 1});")
        go(next_pc)
        return

    if k in CSEL_OP:
        out.append(f"uint64_t r = a64::csel_op(c, {CSEL_OP[k]}, {rg(ins.rn)}, {rg(ins.rm)}, {ins.cond}, {ins.sf});")
        out.append(rs(ins.rd, "r"))
        go(next_pc)
        return

    if k in ("udiv", "sdiv"):
        fn_name = "udiv_op" if k == "udiv" else "sdiv_op"
        out.append(f"uint64_t r = a64::{fn_name}({rg(ins.rn)}, {rg(ins.rm)}, {ins.sf});")
        out.append(rs(ins.rd, "r"))
        go(next_pc)
        return

    if k in SHIFT_OP:
        out.append(f"uint64_t r = a64::shift_val({rg(ins.rn)}, {SHIFT_OP[k]}, (unsigned){rg(ins.rm)}, {ins.sf});")
        out.append(rs(ins.rd, "r"))
        go(next_pc)
        return

    if k in ("rbit", "rev16", "rev32", "rev", "clz", "cls"):
        out.append(f"uint64_t r = a64::{k}_op({rg(ins.rn)}, {ins.sf});")
        out.append(rs(ins.rd, "r"))
        go(next_pc)
        return

    if k in ("madd", "msub"):
        fn_name = "madd_op" if k == "madd" else "msub_op"
        out.append(f"uint64_t r = a64::{fn_name}({rg(ins.rn)}, {rg(ins.rm)}, {rg(ins.ra)}, {ins.sf});")
        out.append(rs(ins.rd, "r"))
        go(next_pc)
        return
    if k in ("smaddl", "smsubl", "umaddl", "umsubl"):
        fn_name = {"smaddl": "smaddl_op", "smsubl": "smsubl_op",
                   "umaddl": "umaddl_op", "umsubl": "umsubl_op"}[k]
        out.append(f"uint64_t r = a64::{fn_name}({rg(ins.rn)}, {rg(ins.rm)}, {rg(ins.ra)});")
        out.append(rs(ins.rd, "r"))
        go(next_pc)
        return
    if k in ("smulh", "umulh"):
        out.append(f"uint64_t r = a64::{k}_op({rg(ins.rn)}, {rg(ins.rm)});")
        out.append(rs(ins.rd, "r"))
        go(next_pc)
        return

    # ---- thread pointer and atomics ---------------------------------------
    if k == "mrs_tpidr":
        out.append(rs(ins.rd, "c->tpidr"))
        go(next_pc)
        return
    if k == "msr_tpidr":
        out.append(f"c->tpidr = {rg(ins.rd)};")
        go(next_pc)
        return
    if k in ("ldxr", "ldaxr", "ldar"):
        out.append(f"uint64_t v = c->read({rg(ins.rn, True)}, {ins.size});")
        out.append(rs(ins.rd, f"a64::trunc_sf(v, {ins.sf})"))
        go(next_pc)
        return
    if k in ("stxr", "stlxr"):
        out.append(f"c->write({rg(ins.rn, True)}, {rg(ins.rd)}, {ins.size});")
        out.append(rs(ins.rm, "0"))  # status: store succeeded
        go(next_pc)
        return
    if k == "stlr":
        out.append(f"c->write({rg(ins.rn, True)}, {rg(ins.rd)}, {ins.size});")
        go(next_pc)
        return

    # ---- memory -----------------------------------------------------------
    if k in ("ldst_u", "ldur", "ldst_pre", "ldst_post", "ldst_reg"):
        emit_mem_addr(ins, out)
        is_store = ins.name.startswith("st")
        if is_store:
            out.append(f"c->write(addr, {rg(ins.rd)}, {ins.size});")
        else:
            out.append(f"uint64_t v = c->read(addr, {ins.size});")
            if ins.signed:
                out.append(f"v = a64::trunc_sf(a64::sign_extend(v, {ins.size * 8}), {ins.sf});")
            else:
                out.append(f"v = a64::trunc_sf(v, {ins.sf});")
            out.append(rs(ins.rd, "v"))
        if ins.wback:
            out.append(rs(ins.rn, "base", True))
        go(next_pc)
        return

    if k == "ldr_lit":
        out.append(f"uint64_t v = c->read({hx(ins.target)}, {ins.size});")
        if ins.signed:
            out.append(f"v = a64::trunc_sf(a64::sign_extend(v, {ins.size * 8}), {ins.sf});")
        else:
            out.append(f"v = a64::trunc_sf(v, {ins.sf});")
        out.append(rs(ins.rd, "v"))
        go(next_pc)
        return

    if k in ("ldp", "stp"):
        if ins.wback == 2:  # post-index
            out.append(f"uint64_t addr = a64::rget(c, {ins.rn}, true);")
            out.append(f"uint64_t newbase = addr + (int64_t)({ins.imm});")
        elif ins.wback == 1:  # pre-index
            out.append(f"uint64_t newbase = a64::rget(c, {ins.rn}, true) + (int64_t)({ins.imm});")
            out.append("uint64_t addr = newbase;")
        else:
            out.append(f"uint64_t addr = a64::rget(c, {ins.rn}, true) + (int64_t)({ins.imm});")
        is_store = ins.name.startswith("st")
        if is_store:
            out.append(f"c->write(addr, {rg(ins.rd)}, {ins.size});")
            out.append(f"c->write(addr + {ins.size}, {rg(ins.rt2)}, {ins.size});")
        else:
            for idx, reg in enumerate((ins.rd, ins.rt2)):
                off = idx * ins.size
                out.append(f"uint64_t v{idx} = c->read(addr + {off}, {ins.size});")
                if ins.signed:
                    out.append(f"v{idx} = a64::sign_extend(v{idx}, {ins.size * 8});")
                else:
                    out.append(f"v{idx} = a64::trunc_sf(v{idx}, {ins.sf});")
                out.append(rs(reg, f"v{idx}"))
        if ins.wback:
            out.append(rs(ins.rn, "newbase", True))
        go(next_pc)
        return

    unsupported()


def emit_function(fn: Function) -> str:
    """Emit one function as straight-line C++ with goto for internal branches."""
    lines: list[str] = []
    label = fn_label(fn.start)
    sym = f"  // symbol: {fn.name}" if fn.name else ""
    lines.append(f"// {label}{sym}")
    lines.append(f"static void {label}(a64::Context* c, uint64_t entry_pc) {{")

    # Labels are needed for the function start and every internal branch target.
    targets = {fn.start}
    for ins in fn.insns.values():
        if ins.is_direct_branch and ins.target in fn.insns:
            targets.add(ins.target)
    entry_targets = sorted(t for t in targets if t != fn.start)
    if entry_targets:
        lines.append(f"    if (entry_pc != {hx(fn.start)}) {{")
        lines.append("        switch (entry_pc) {")
        for a in entry_targets:
            lines.append(f"            case {hx(a)}: goto L_{a:X};")
        lines.append("        default: return;")
        lines.append("        }")
        lines.append("    }")
    lines.append(f"    goto L_{fn.start:X};")

    for addr in sorted(fn.insns):
        ins = fn.insns[addr]
        if addr in targets:
            lines.append(f"L_{addr:X}:")
        lines.append("    {")
        body: list[str] = []
        emit_insn(fn, ins, addr + 4, body)
        for stmt in body:
            lines.append("        " + stmt)
        lines.append("    }")
    lines.append("    (void)entry_pc;")
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


def _emit_bytes(data: bytes) -> str:
    rows = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        rows.append("    " + ", ".join(f"0x{b:02X}" for b in chunk) + ",")
    return "\n".join(rows)


def generate(analysis: Analysis, embed_image: bool = True, image_limit: int = 8 * 1024 * 1024) -> tuple[str, list[str]]:
    elf = analysis.elf
    warnings: list[str] = []
    funcs = analysis.sorted_functions()

    lines: list[str] = []
    lines.append(f"// Generated by ARM64Recomp {VERSION} from {elf.path}")
    lines.append("// Do not edit. Regenerate with: arm64recomp recompile <lib.so> -o <out.cpp>")
    lines.append('#include "arm64_runtime.hpp"')
    lines.append("#include <cstdint>")
    lines.append("")
    lines.append("namespace arm64recomp {")
    lines.append("")
    lines.append("bool call_function(a64::Context* c, uint64_t addr);")
    for fn in funcs:
        lines.append(f"static void {fn_label(fn.start)}(a64::Context* c, uint64_t entry_pc);")
    lines.append("")

    # Embedded ELF image so global data, literal pools and GOT entries exist.
    segs = [s for s in elf.segments if s.filesz > 0]
    total = sum(s.filesz for s in segs)
    if embed_image and total <= image_limit:
        for idx, seg in enumerate(segs):
            lines.append(f"static const uint8_t kSegment{idx}[] = {{")
            lines.append(_emit_bytes(seg.data))
            lines.append("};")
        lines.append("struct ImageSegment { uint64_t addr; const uint8_t* data; size_t size; };")
        lines.append("static const ImageSegment kImage[] = {")
        for idx, seg in enumerate(segs):
            lines.append(f"    {{ {hx(seg.vaddr)}, kSegment{idx}, sizeof(kSegment{idx}) }},")
        lines.append("};")
        lines.append("")
    else:
        if embed_image and total > image_limit:
            warnings.append(f"image is {total} bytes (limit {image_limit}); embedded image skipped")
        lines.append("struct ImageSegment { uint64_t addr; const uint8_t* data; size_t size; };")
        lines.append("static const ImageSegment kImage[] = { { 0, nullptr, 0 } };")
        lines.append("")

    for fn in funcs:
        unsup = fn.unsupported()
        if unsup:
            names = sorted({i.name for i in unsup})
            warnings.append(f"{fn.name or hex(fn.start)}: {len(unsup)} unsupported instruction(s): "
                            + ", ".join(names[:8]))
        lines.append(emit_function(fn))

    lines.append("struct FunctionEntry { uint64_t lo; uint64_t hi; uint64_t entry; "
                 "void (*fn)(a64::Context*, uint64_t); };")
    lines.append("static const size_t kFunctionCount = " + str(len(funcs)) + ";")
    lines.append("static const FunctionEntry kFunctions[] = {")
    for fn in funcs:
        lines.append(f"    {{ {hx(fn.lo)}, {hx(fn.hi)}, {hx(fn.start)}, &{fn_label(fn.start)} }},")
    lines.append("};")
    lines.append("")
    imports = sorted(elf.plt_imports.items())
    lines.append("struct ImportEntry { uint64_t addr; const char* name; };")
    lines.append("static const size_t kImportCount = " + str(len(imports)) + ";")
    if imports:
        lines.append("static const ImportEntry kImports[] = {")
        for addr, name in imports:
            safe = name.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'    {{ {hx(addr)}, "{safe}" }},')
        lines.append("};")
    else:
        lines.append("static const ImportEntry kImports[] = { { 0, nullptr } };")
    lines.append("")
    lines.append("void load_image(a64::Context* c) {")
    lines.append("    for (const auto& seg : kImage) {")
    lines.append("        if (seg.data && seg.size) c->map_range(seg.addr, seg.data, seg.size);")
    lines.append("    }")
    lines.append("}")
    lines.append("")
    lines.append("bool call_function(a64::Context* c, uint64_t addr) {")
    lines.append("    // Binary search in sorted tables: O(log n) per call.")
    lines.append("    size_t ilo = 0, ihi = kImportCount;")
    lines.append("    while (ilo < ihi) {")
    lines.append("        size_t mid = (ilo + ihi) >> 1;")
    lines.append("        if (addr < kImports[mid].addr) ihi = mid;")
    lines.append("        else if (addr > kImports[mid].addr) ilo = mid + 1;")
    lines.append("        else { c->call_import(addr, kImports[mid].name); return true; }")
    lines.append("    }")
    lines.append("    size_t lo = 0, hi = kFunctionCount;")
    lines.append("    while (lo < hi) {")
    lines.append("        size_t mid = (lo + hi) >> 1;")
    lines.append("        if (addr < kFunctions[mid].lo) hi = mid;")
    lines.append("        else if (addr >= kFunctions[mid].hi) lo = mid + 1;")
    lines.append("        else { kFunctions[mid].fn(c, addr); return true; }")
    lines.append("    }")
    lines.append("    c->unimplemented_call(addr);")
    lines.append("    return false;")
    lines.append("}")
    lines.append("")
    lines.append("} // namespace arm64recomp")
    lines.append("")
    return "\n".join(lines), warnings
