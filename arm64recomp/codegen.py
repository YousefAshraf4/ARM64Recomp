"""ARM64 -> C++ code generator for recompiled ELF functions."""
from __future__ import annotations

from .analysis import Analysis, Function
from .arm64 import Insn

VERSION = "0.1.0"

LOGIC_OP = {"and": 0, "bic": 1, "orr": 2, "orn": 3, "eor": 4, "eon": 5, "ands": 6, "bics": 7}
CSEL_OP = {"csel": 0, "csinc": 1, "csinv": 2, "csneg": 3}
SHIFT_OP = {"lslv": 0, "lsrv": 1, "asrv": 2, "rorv": 3}
FP2_OP = {"fmul": 0, "fdiv": 1, "fadd": 2, "fsub": 3, "fmax": 4, "fmin": 5,
         "fmaxnm": 6, "fminnm": 7, "fnmul": 8}
FP1_OP = {"fmov": 0, "fabs": 1, "fneg": 2, "fsqrt": 3, "frintn": 8, "frintp": 9,
         "frintm": 10, "frintz": 11, "frinta": 12, "frintx": 13, "frinti": 14}
FP3_OP = {"fmadd": 0, "fmsub": 1, "fnmadd": 2, "fnmsub": 3}
VEC_LOGIC_OP = {"and": 0, "bic": 1, "orr": 2, "orn": 3, "eor": 4, "bsl": 5, "bit": 6, "bif": 7}
VEC_MUL_OP = {"mul": 0, "mla": 1, "mls": 2}
VEC_CMP_OP = {"cmeq": 0, "cmtst": 1, "cmgt": 2, "cmge": 3, "cmhi": 4, "cmhs": 5}
VEC_MINMAX_OP = {"smax": 0, "smin": 1, "umax": 2, "umin": 3}
VEC_MISC_OP = {"not": 0, "cnt": 1, "rev64": 2, "rev32": 3, "rev16": 4, "cls": 5,
               "clz": 6, "abs": 7, "neg": 8, "cmeq_zero": 9, "cmgt_zero": 10,
               "cmge_zero": 11, "cmle_zero": 12, "cmlt_zero": 13,
               "sqabs": 14, "sqneg": 15}
VEC_SAT_OP = {"sqadd": 0, "uqadd": 1, "sqsub": 2, "uqsub": 3}
VEC_ABD_OP = {"sabd": 0, "uabd": 1, "saba": 2, "uaba": 3}
VEC_SATNARROW_OP = {"sqxtn": 0, "uqxtn": 1, "sqxtun": 2}
VEC_FP_PAIR_OP = {"faddp": 0, "fmaxp": 1, "fmaxnmp": 2, "fminp": 3, "fminnmp": 4}
VEC_FP_ACROSS_OP = {"fmaxv": 0, "fmaxnmv": 1, "fminv": 2, "fminnmv": 3}
VEC_HALVE_OP = {"shadd": 0, "uhadd": 1, "srhadd": 2, "urhadd": 3, "shsub": 4, "uhsub": 5}
VEC_NARROW_HIGH_OP = {"addhn": 0, "raddhn": 1, "subhn": 2, "rsubhn": 3}
VEC_PAIRLONG_OP = {"saddlp": 0, "uaddlp": 1, "sadalp": 2, "uadalp": 3}
VEC_IMM_OP = {"movi": 0, "mvni": 1, "orr_imm": 2, "bic_imm": 3}
VEC_FP_OP = {"fadd": 0, "fsub": 1, "fmul": 2, "fdiv": 3, "fmla": 4, "fmls": 5}
VEC_FP_CMP_OP = {"fcmeq": 0, "fcmge": 1, "fcmgt": 2}
VEC_FP_MISC_OP = {"fabs": 0, "fneg": 1, "fsqrt": 2, "fcvtzs": 3, "fcvtzu": 4}
VEC_FP_MINMAX_OP = {"fmax": 0, "fmaxnm": 1, "fmin": 2, "fminnm": 3}
VEC_FP_RINT_OP = {"frintn": 0, "frintp": 1, "frintm": 2, "frintz": 3, "frinta": 4,
                  "frintx": 5, "frinti": 6}
VEC_WIDEN_OP = {"saddl": 0, "uaddl": 0, "ssubl": 1, "usubl": 1, "saddw": 2, "uaddw": 2,
                "ssubw": 3, "usubw": 3, "smull": 4, "umull": 4, "sabdl": 5, "uabdl": 5,
                "sabal": 6, "uabal": 6, "smlal": 7, "umlal": 7, "smlsl": 8, "umlsl": 8}
VEC_ACROSS_OP = {"addv": 0, "smaxv": 1, "sminv": 2, "umaxv": 3, "uminv": 4,
                 "saddlv": 5, "uaddlv": 6}
VEC_PERM_OP = {"zip1": 0, "zip2": 1, "uzp1": 2, "uzp2": 3, "trn1": 4, "trn2": 5}
ATOMIC_RMW_OP = {"ldadd": 0, "ldclr": 1, "ldeor": 2, "ldset": 3, "ldsmax": 4,
                 "ldsmin": 5, "ldumax": 6, "ldumin": 7, "swp": 8}
SYSREG_READ = {0: "c->flags", 1: "c->fpcr", 2: "c->fpsr", 3: "c->tpidr", 4: "c->tpidrro",
               5: "1000000000ULL", 8: "0x84448004ULL", 9: "4ULL"}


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


def emit_insn(fn: Function, ins: Insn, next_pc: int, out: list[str],
              known_funcs: set[int] | None = None) -> None:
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

    def call_stmt(target: int) -> str:
        if known_funcs and target in known_funcs:
            return f"{fn_label(target)}(c, {hx(target)});"
        return f"call_function(c, {hx(target)});"

    if k == "b":
        if ins.target in fn.insns:
            out.append(f"goto {target_label(ins.target)};")
        else:
            out.append(call_stmt(ins.target))
            out.append("return;")
        return
    if k == "bl":
        out.append(rs(30, hx(next_pc)))
        out.append(call_stmt(ins.target))
        go(next_pc)
        return
    if k == "bcond":
        cond = ins.cond
        internal = ins.target in fn.insns
        taken = f"goto {target_label(ins.target)};" if internal else \
                f"{{ {call_stmt(ins.target)} return; }}"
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
                f"{{ {call_stmt(ins.target)} return; }}"
        out.append(f"if ({val} {cmp} 0) {taken}")
        go(next_pc)
        return
    if k in ("tbz", "tbnz"):
        val = f"(({rg(ins.rd)} >> {ins.imm}) & 1ULL)"
        cmp = "== 0" if k == "tbz" else "!= 0"
        taken = f"goto {target_label(ins.target)};" if ins.target in fn.insns else \
                f"{{ {call_stmt(ins.target)} return; }}"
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
                   f"{'true' if ins.name == 'ccmp' else 'false'}, "
                   f"{'true' if ins.option == 1 else 'false'});")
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

    if k == "crc32":
        castagnoli = "true" if ins.option else "false"
        out.append(f"uint64_t r = a64::crc32_op((uint32_t){rg(ins.rn)}, {rg(ins.rm)}, {ins.imm}, {castagnoli});")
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

    # ---- floating point ---------------------------------------------------
    if k == "fcsel":
        out.append(f"c->v[{ins.rd}] = a64::cond_ok(c->flags, {ins.cond}) ? c->v[{ins.rn}] : c->v[{ins.rm}];")
        go(next_pc)
        return
    if k == "fccmp":
        out.append(f"if (a64::cond_ok(c->flags, {ins.cond})) ")
        out.append(f"    c->flags = a64::fp_cmp_flags(c->v[{ins.rn}], c->v[{ins.rm}], {ins.ftype});")
        out.append("else")
        out.append(f"    c->flags = {hx(ins.imm << 28)};")
        go(next_pc)
        return
    if k == "fp2":
        out.append(f"c->v[{ins.rd}] = a64::fp2_op({FP2_OP[ins.name]}, c->v[{ins.rn}], "
                   f"c->v[{ins.rm}], {ins.ftype});")
        go(next_pc)
        return
    if k == "fp3":
        out.append(f"c->v[{ins.rd}] = a64::fp3_op({FP3_OP[ins.name]}, c->v[{ins.rn}], "
                   f"c->v[{ins.rm}], c->v[{ins.ra}], {ins.ftype});")
        go(next_pc)
        return
    if k == "fp1":
        out.append(f"c->v[{ins.rd}] = a64::fp1_op({FP1_OP[ins.name]}, c->v[{ins.rn}], {ins.ftype});")
        go(next_pc)
        return
    if k == "fp_mov_imm":
        out.append(f"c->v[{ins.rd}] = {hx(ins.imm)};")
        out.append(f"c->vhi[{ins.rd}] = 0ULL;")
        go(next_pc)
        return
    if k == "fcvt":
        if ins.option == 0:  # S -> D
            out.append(f"c->v[{ins.rd}] = a64::fp_f64b((double)a64::fp_f32(c->v[{ins.rn}]));")
        else:                # D -> S
            out.append(f"c->v[{ins.rd}] = a64::fp_f32b((float)a64::fp_f64(c->v[{ins.rn}]));")
        go(next_pc)
        return
    if k == "fcmp":
        rhs = "0ULL" if ins.option else f"c->v[{ins.rm}]"
        out.append(f"c->flags = a64::fp_cmp_flags(c->v[{ins.rn}], {rhs}, {ins.ftype});")
        go(next_pc)
        return
    if k == "fpcvt":
        if ins.option in (2, 3):  # int -> fp
            out.append(f"uint64_t a = a64::trunc_sf(a64::rget(c, {ins.rn}, false), {ins.sf});")
            out.append(f"c->v[{ins.rd}] = a64::fp_int_op({ins.option}, {ins.shift_type}, a, "
                       f"{ins.sf}, {ins.ftype});")
        elif ins.option == 7:  # fmov fp <- gpr
            out.append(f"c->v[{ins.rd}] = a64::trunc_sf(a64::rget(c, {ins.rn}, false), {ins.sf});")
        elif ins.option == 6:  # fmov gpr <- fp
            out.append(f"uint64_t r = a64::trunc_sf(c->v[{ins.rn}], {ins.sf});")
            out.append(rs(ins.rd, "r"))
        else:  # fp -> int
            out.append(f"uint64_t r = a64::fp_int_op({ins.option}, {ins.shift_type}, "
                       f"c->v[{ins.rn}], {ins.sf}, {ins.ftype});")
            out.append(rs(ins.rd, "r"))
        go(next_pc)
        return
    if k in ("fpld_reg", "fpst_reg"):
        out.append(f"uint64_t addr = a64::rget(c, {ins.rn}, true) + a64::extend_v64(a64::rget(c, {ins.rm}, false), {ins.option}, {ins.shift_amt});")
        if k == "fpst_reg":
            out.append(f"c->write(addr, c->v[{ins.rd}], {ins.size});")
        else:
            out.append(f"c->v[{ins.rd}] = c->read(addr, {ins.size});")
        go(next_pc)
        return
    if k in ("fpld", "fpst"):
        if ins.wback == 2:
            out.append(f"uint64_t addr = a64::rget(c, {ins.rn}, true);")
            out.append(f"uint64_t newbase = addr + (int64_t)({ins.imm});")
        elif ins.wback == 1:
            out.append(f"uint64_t newbase = a64::rget(c, {ins.rn}, true) + (int64_t)({ins.imm});")
            out.append("uint64_t addr = newbase;")
        else:
            out.append(f"uint64_t addr = a64::rget(c, {ins.rn}, true) + (int64_t)({ins.imm});")
        if k == "fpst":
            out.append(f"c->write(addr, c->v[{ins.rd}], {ins.size});")
        else:
            out.append(f"c->v[{ins.rd}] = c->read(addr, {ins.size});")
        if ins.wback:
            out.append(f"a64::rset(c, {ins.rn}, newbase, true);")
        go(next_pc)
        return

    # ---- SIMD vectors -----------------------------------------------------
    if k == "vec_ldst":
        if ins.wback == 2:
            out.append(f"uint64_t addr = a64::rget(c, {ins.rn}, true);")
            out.append(f"uint64_t newbase = addr + (int64_t)({ins.imm});")
        elif ins.wback == 1:
            out.append(f"uint64_t newbase = a64::rget(c, {ins.rn}, true) + (int64_t)({ins.imm});")
            out.append("uint64_t addr = newbase;")
        else:
            out.append(f"uint64_t addr = a64::rget(c, {ins.rn}, true) + (int64_t)({ins.imm});")
        if ins.name.startswith("st"):
            out.append(f"a64::store_vec(c, {ins.rd}, addr, 16);")
        else:
            out.append(f"a64::load_vec(c, {ins.rd}, addr, 16);")
        if ins.wback:
            out.append(rs(ins.rn, "newbase", True))
        go(next_pc)
        return
    if k == "vec_ldst_reg":
        out.append(f"uint64_t addr = a64::rget(c, {ins.rn}, true) + a64::extend_v64(a64::rget(c, {ins.rm}, false), {ins.option}, {ins.shift_amt});")
        if ins.name.startswith("st"):
            out.append(f"a64::store_vec(c, {ins.rd}, addr, 16);")
        else:
            out.append(f"a64::load_vec(c, {ins.rd}, addr, 16);")
        go(next_pc)
        return
    if k == "vec_perm":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_perm(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {q}, {VEC_PERM_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_addp":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_addp(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {q});")
        go(next_pc)
        return
    if k == "vec_ext":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_ext(c, {ins.rd}, {ins.rn}, {ins.rm}, {q}, {ins.imm});")
        go(next_pc)
        return
    if k == "vec_dot":
        q = "true" if ins.option else "false"
        signed = "true" if ins.name == "sdot" else "false"
        out.append(f"a64::vec_dot(c, {ins.rd}, {ins.rn}, {ins.rm}, {q}, {signed});")
        go(next_pc)
        return
    if k == "vec_dot_idx":
        q = "true" if ins.option else "false"
        signed = "true" if ins.name == "sdot" else "false"
        out.append(f"a64::vec_dot_idx(c, {ins.rd}, {ins.rn}, {ins.rm}, {q}, {signed}, {ins.imm});")
        go(next_pc)
        return
    if k == "vec_fcadd":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_fcadd(c, {ins.rd}, {ins.rn}, {ins.rm}, {q}, {ins.size}, {ins.imm});")
        go(next_pc)
        return
    if k == "vec_fcmla":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_fcmla(c, {ins.rd}, {ins.rn}, {ins.rm}, {q}, {ins.size}, {ins.imm});")
        go(next_pc)
        return
    if k == "vec_aes":
        out.append(f"a64::vec_aes(c, {ins.rd}, {ins.rn}, {ins.imm});")
        go(next_pc)
        return
    if k == "vec_sha":
        out.append(f"a64::vec_sha(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.imm});")
        go(next_pc)
        return
    if k == "vec_tbl":
        q = "true" if ins.option else "false"
        is_tbx = "true" if ins.name == "tbx" else "false"
        out.append(f"a64::vec_tbl(c, {ins.rd}, {ins.rn}, {ins.rm}, {q}, {ins.nregs}, {is_tbx});")
        go(next_pc)
        return
    if k == "vec_lane":
        q = "true" if ins.option else "false"
        is_load = "true" if ins.name == "ld1" else "false"
        out.append(f"uint64_t addr = a64::rget(c, {ins.rn}, true);")
        out.append(f"a64::vec_lane_ldst(c, {ins.rd}, addr, {ins.size}, {ins.ra}, {q}, {is_load});")
        if ins.wback == 2:
            out.append(f"a64::rset(c, {ins.rn}, addr + {ins.imm}, true);")
        elif ins.wback == 3:
            out.append(f"a64::rset(c, {ins.rn}, addr + a64::rget(c, {ins.rm}, false), true);")
        go(next_pc)
        return
    if k in ("vec_ldp", "vec_stp"):
        if ins.wback == 2:
            out.append(f"uint64_t addr = a64::rget(c, {ins.rn}, true);")
            out.append(f"uint64_t newbase = addr + (int64_t)({ins.imm});")
        elif ins.wback == 1:
            out.append(f"uint64_t newbase = a64::rget(c, {ins.rn}, true) + (int64_t)({ins.imm});")
            out.append("uint64_t addr = newbase;")
        else:
            out.append(f"uint64_t addr = a64::rget(c, {ins.rn}, true) + (int64_t)({ins.imm});")
        if ins.name == "stp":
            out.append(f"a64::store_vec(c, {ins.rd}, addr, {ins.size});")
            out.append(f"a64::store_vec(c, {ins.rt2}, addr + {ins.size}, {ins.size});")
        else:
            out.append(f"a64::load_vec(c, {ins.rd}, addr, {ins.size});")
            out.append(f"a64::load_vec(c, {ins.rt2}, addr + {ins.size}, {ins.size});")
        if ins.wback:
            out.append(rs(ins.rn, "newbase", True))
        go(next_pc)
        return
    if k == "vec_dup":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_dup(c, {ins.rd}, {rg(ins.rn)}, {ins.size}, {q});")
        go(next_pc)
        return
    if k == "vec_bin":
        q = "true" if ins.option else "false"
        sub = "true" if ins.name == "sub" else "false"
        out.append(f"a64::vec_binop(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {sub}, {q});")
        go(next_pc)
        return
    if k == "vec_logic":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_logic(c, {ins.rd}, {ins.rn}, {ins.rm}, {q}, {VEC_LOGIC_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_mul":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_mulop(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {q}, {VEC_MUL_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_cmp":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_cmp(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {q}, {VEC_CMP_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_minmax":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_minmax(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {q}, {VEC_MINMAX_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_misc":
        q = "true" if ins.option else "false"
        if ins.name in ("suqadd", "usqadd"):
            uns = "true" if ins.name == "usqadd" else "false"
            out.append(f"a64::vec_suqadd(c, {ins.rd}, {ins.rn}, {ins.size}, {q}, {uns});")
        else:
            out.append(f"a64::vec_misc(c, {ins.rd}, {ins.rn}, {ins.size}, {q}, {VEC_MISC_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_movi":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_movi(c, {ins.rd}, {hx(ins.imm)}, {ins.size}, {q}, {VEC_IMM_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_copy":
        q = "true" if ins.option else "false"
        if ins.name == "dup_elem":
            out.append(f"a64::vec_dup_lane(c, {ins.rd}, {ins.rn}, {ins.size}, {ins.imm}, {q});")
        elif ins.name == "ins":
            out.append(f"a64::vec_ins_gpr(c, {ins.rd}, {rg(ins.rn)}, {ins.size}, {ins.imm});")
        elif ins.name == "smov":
            out.append(f"uint64_t r = a64::vec_get_lane_signed(c, {ins.rn}, {ins.size}, {ins.imm});")
            out.append(rs(ins.rd, f"a64::trunc_sf(r, {ins.sf})"))
        else:
            out.append(f"uint64_t r = a64::vec_get_lane(c, {ins.rn}, {ins.size}, {ins.imm});")
            out.append(rs(ins.rd, f"a64::trunc_sf(r, {ins.sf})"))
        go(next_pc)
        return
    if k == "vec_shift_round":
        q = "true" if ins.option else "false"
        uns = "true" if ins.name == "urshr" else "false"
        out.append(f"a64::vec_shift_round(c, {ins.rd}, {ins.rn}, {ins.size}, {q}, {ins.imm}, {uns});")
        go(next_pc)
        return
    if k == "vec_shift_imm":
        q = "true" if ins.option else "false"
        left = "true" if ins.name == "shl" else "false"
        arith = "true" if ins.name == "sshr" else "false"
        out.append(f"a64::vec_shift_imm(c, {ins.rd}, {ins.rn}, {ins.size}, {q}, {left}, {arith}, {ins.imm});")
        go(next_pc)
        return

    if k == "vec_shift_reg":
        q = "true" if ins.option else "false"
        uns = "true" if ins.name == "ushl" else "false"
        out.append(f"a64::vec_shift_reg(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {q}, {uns});")
        go(next_pc)
        return
    if k == "vec_shift_long":
        q = "true" if ins.option else "false"
        uns = "true" if ins.name.startswith("ushll") else "false"
        out.append(f"a64::vec_shift_long(c, {ins.rd}, {ins.rn}, {ins.size}, {q}, {ins.imm}, {uns});")
        go(next_pc)
        return
    if k == "vec_across":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_across(c, {ins.rd}, {ins.rn}, {ins.size}, {q}, {VEC_ACROSS_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_fp_bin":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_fp_op(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {q}, {VEC_FP_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_fp_cmp":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_fp_cmp(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {q}, {VEC_FP_CMP_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_fp_misc":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_fp_misc(c, {ins.rd}, {ins.rn}, {ins.size}, {q}, {VEC_FP_MISC_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_fp_minmax":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_fp_minmax(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {q}, {VEC_FP_MINMAX_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_fp_cvt_int":
        q = "true" if ins.option else "false"
        uns = "true" if ins.name == "ucvtf" else "false"
        out.append(f"a64::vec_fp_cvt_int(c, {ins.rd}, {ins.rn}, {ins.size}, {q}, {uns});")
        go(next_pc)
        return
    if k == "vec_fp_rint":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_fp_rint(c, {ins.rd}, {ins.rn}, {ins.size}, {q}, {VEC_FP_RINT_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_xtn":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_xtn(c, {ins.rd}, {ins.rn}, {ins.size}, {q});")
        go(next_pc)
        return
    if k == "vec_shrn":
        q = "true" if ins.option else "false"
        rnd = "true" if ins.name == "rshrn" else "false"
        out.append(f"a64::vec_shrn(c, {ins.rd}, {ins.rn}, {ins.size}, {q}, {ins.imm}, {rnd});")
        go(next_pc)
        return
    if k == "vec_widen3":
        q = "true" if ins.option else "false"
        sgn = "true" if ins.name.startswith("s") else "false"
        out.append(f"a64::vec_widen3(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {q}, {sgn}, {VEC_WIDEN_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_sat_bin":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_sat_bin(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {q}, {VEC_SAT_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_abd":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_abd(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {q}, {VEC_ABD_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_satnarrow":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_satnarrow(c, {ins.rd}, {ins.rn}, {ins.size}, {q}, {VEC_SATNARROW_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_fp_pair":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_fp_pair(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {q}, {VEC_FP_PAIR_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_fp_across":
        out.append(f"a64::vec_fp_across(c, {ins.rd}, {ins.rn}, {VEC_FP_ACROSS_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_fcvtn":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_fcvtn(c, {ins.rd}, {ins.rn}, {q});")
        go(next_pc)
        return
    if k == "vec_fcvtl":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_fcvtl(c, {ins.rd}, {ins.rn}, {q});")
        go(next_pc)
        return
    if k == "vec_halve":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_halve(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {q}, {VEC_HALVE_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_pair_long":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_pair_long(c, {ins.rd}, {ins.rn}, {ins.size}, {q}, {VEC_PAIRLONG_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_narrow_high":
        q = "true" if ins.option else "false"
        out.append(f"a64::vec_narrow_high(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {q}, {VEC_NARROW_HIGH_OP[ins.name]});")
        go(next_pc)
        return
    if k == "vec_qdmulh":
        q = "true" if ins.option else "false"
        rnd = "true" if ins.name == "sqrdmulh" else "false"
        out.append(f"a64::vec_qdmulh(c, {ins.rd}, {ins.rn}, {ins.rm}, {ins.size}, {q}, {rnd});")
        go(next_pc)
        return
    if k == "vec_ldst_multi":
        q = "true" if ins.option else "false"
        is_load = "true" if ins.name.startswith("ld") else "false"
        out.append(f"uint64_t addr = a64::rget(c, {ins.rn}, true);")
        out.append(f"a64::vec_ldst_multi(c, {ins.rd}, addr, {ins.size}, {q}, {ins.nregs}, {is_load}, {ins.nstruct});")
        if ins.wback == 2:
            out.append(f"a64::rset(c, {ins.rn}, addr + {ins.imm}, true);")
        elif ins.wback == 3:
            out.append(f"a64::rset(c, {ins.rn}, addr + a64::rget(c, {ins.rm}, false), true);")
        go(next_pc)
        return
    if k == "vec_ldst_rep":
        q = "true" if ins.option else "false"
        out.append(f"uint64_t addr = a64::rget(c, {ins.rn}, true);")
        out.append(f"a64::vec_ldst_rep(c, {ins.rd}, addr, {ins.size}, {q}, {ins.nregs});")
        if ins.wback == 2:
            out.append(f"a64::rset(c, {ins.rn}, addr + {ins.imm}, true);")
        elif ins.wback == 3:
            out.append(f"a64::rset(c, {ins.rn}, addr + a64::rget(c, {ins.rm}, false), true);")
        go(next_pc)
        return

    # ---- LSE atomics and system registers ----------------------------------
    if k == "cas":
        out.append(f"uint64_t old = a64::atomic_cas(c, {rg(ins.rn, True)}, {rg(ins.rm)}, {rg(ins.rd)}, {ins.size});")
        out.append(rs(ins.rm, f"a64::trunc_sf(old, {ins.sf})"))
        go(next_pc)
        return
    if k == "atomic_rmw":
        if ins.name.endswith("al"):
            base = ins.name[:-2]
        elif ins.name[:-1] in ATOMIC_RMW_OP:
            base = ins.name[:-1]
        else:
            base = ins.name
        op = ATOMIC_RMW_OP[base]
        if ins.rd == 31:
            out.append(f"(void)a64::atomic_op(c, {rg(ins.rn, True)}, {rg(ins.rm)}, {ins.size}, {op});")
        else:
            out.append(f"uint64_t old = a64::atomic_op(c, {rg(ins.rn, True)}, {rg(ins.rm)}, {ins.size}, {op});")
            out.append(rs(ins.rd, f"a64::trunc_sf(old, {ins.sf})"))
        go(next_pc)
        return
    if k == "ldapr":
        out.append(f"uint64_t v = c->read({rg(ins.rn, True)}, {ins.size});")
        out.append(rs(ins.rd, f"a64::trunc_sf(v, {ins.sf})"))
        go(next_pc)
        return
    if k == "mrs_sys":
        code = ins.option
        if code in (6, 7):
            out.append("c->virtual_count += 1000;")
            out.append(rs(ins.rd, "c->virtual_count"))
        else:
            out.append(rs(ins.rd, SYSREG_READ.get(code, "0ULL")))
        go(next_pc)
        return
    if k == "msr_sys":
        code = ins.option
        if code == 0:
            out.append(f"c->flags = (uint32_t)({rg(ins.rd)} & 0xF0000000ULL);")
        elif code == 1:
            out.append(f"c->fpcr = {rg(ins.rd)};")
        elif code == 2:
            out.append(f"c->fpsr = {rg(ins.rd)};")
        elif code == 3:
            out.append(f"c->tpidr = {rg(ins.rd)};")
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


def emit_function(fn: Function, known_funcs: set[int] | None = None) -> str:
    """Emit one function as straight-line C++ with goto for internal branches."""
    lines: list[str] = []
    label = fn_label(fn.start)
    sym = f"  // symbol: {fn.name}" if fn.name else ""
    lines.append(f"// {label}{sym}")
    lines.append(f"A64_HOT static void {label}(a64::Context* c, uint64_t entry_pc) {{")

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
        emit_insn(fn, ins, addr + 4, body, known_funcs)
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

    known_funcs = set(analysis.functions)
    for fn in funcs:
        unsup = fn.unsupported()
        if unsup:
            names = sorted({i.name for i in unsup})
            warnings.append(f"{fn.name or hex(fn.start)}: {len(unsup)} unsupported instruction(s): "
                            + ", ".join(names[:8]))
        lines.append(emit_function(fn, known_funcs))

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
    # Resolve data relocations at build time: R_AARCH64_RELATIVE, ABS64,
    # GLOB_DAT and JUMP_SLOT (imports point at their PLT stub).
    plt_stub = {name: addr for addr, name in elf.plt_imports.items()}
    handled: list[tuple[int, int]] = []
    seen_offsets: set[int] = set()
    for off, rtype, sym_idx, addend in elf.relocs:
        if rtype == 1027:  # R_AARCH64_RELATIVE
            handled.append((off, addend & 0xFFFFFFFFFFFFFFFF))
            seen_offsets.add(off)
        elif rtype in (257, 1025, 1026):  # ABS64, GLOB_DAT, JUMP_SLOT
            sym = elf.dynsyms[sym_idx] if sym_idx < len(elf.dynsyms) else None
            name = sym.name if sym else ""
            if name and name in plt_stub:
                handled.append((off, plt_stub[name]))
                seen_offsets.add(off)
            elif sym is not None and sym.value:
                handled.append((off, (sym.value + addend) & 0xFFFFFFFFFFFFFFFF))
                seen_offsets.add(off)
    for got_addr, name in sorted(elf.got_imports.items()):
        if got_addr not in seen_offsets and name in plt_stub:
            handled.append((got_addr, plt_stub[name]))
            seen_offsets.add(got_addr)
    lines.append("struct RelocEntry { uint64_t addr; uint64_t value; };")
    lines.append("static const size_t kRelocCount = " + str(len(handled)) + ";")
    if handled:
        lines.append("static const RelocEntry kRelocs[] = {")
        for off, value in handled:
            lines.append(f"    {{ {hx(off)}, {hx(value)} }},")
        lines.append("};")
    else:
        lines.append("static const RelocEntry kRelocs[] = { { 0, 0 } };")
    lines.append("")
    lines.append("void load_image(a64::Context* c) {")
    lines.append("    for (const auto& seg : kImage) {")
    lines.append("        if (seg.data && seg.size) c->map_range(seg.addr, seg.data, seg.size);")
    lines.append("    }")
    lines.append("    for (size_t i = 0; i < kRelocCount; ++i) {")
    lines.append("        c->write(kRelocs[i].addr, kRelocs[i].value, 8);")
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
