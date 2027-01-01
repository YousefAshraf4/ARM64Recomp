"""AArch64 disassembly text for decoded Insn objects."""
from __future__ import annotations

from .arm64 import COND_NAMES, EXTEND_NAMES, SHIFT_NAMES, Insn, gpr


def _imm(v: int) -> str:
    return f"#0x{v:x}" if v >= 0 else f"#-0x{-v:x}"


def _mem_base(n: int) -> str:
    return "sp" if n == 31 else f"x{n}"


def _fpr(n: int, ftype: int) -> str:
    return f"{'d' if ftype else 's'}{n}"


def _vec_type(bits: int, q: int) -> str:
    letter = {8: "b", 16: "h", 32: "s", 64: "d"}[bits]
    return f"{(64 << q) // bits}{letter}"


def _lane_type(bits: int) -> str:
    return {8: "b", 16: "h", 32: "s", 64: "d"}[bits]


def disasm(ins: Insn) -> str:
    k = ins.kind
    if k == "unsupported" or k == "nop" and ins.name == "fence":
        if k == "unsupported":
            return f".inst 0x{ins.word:08x}"
        return "nop"
    if k == "nop":
        return ins.name if ins.name in ("prfm", "clrex") else "nop"
    rd = gpr(ins.rd, ins.sf, ins.sp_rd)
    rn = gpr(ins.rn, ins.sf, ins.sp_rn)
    rm = gpr(ins.rm, ins.sf)

    if k == "adr":
        return f"adr {gpr(ins.rd, 1)}, 0x{ins.target:08x}"
    if k == "adrp":
        return f"adrp {gpr(ins.rd, 1)}, 0x{ins.target:08x}"

    if k in ("add_imm", "adds_imm", "sub_imm", "subs_imm"):
        base = k.split("_")[0]
        return f"{base} {rd}, {rn}, {_imm(ins.imm)}"

    if k in ("and_imm", "orr_imm", "eor_imm", "ands_imm"):
        return f"{k[:-4]} {rd}, {rn}, {_imm(ins.imm)}"

    if k in ("movn", "movz", "movk"):
        s = f"{k} {rd}, #0x{ins.imm:x}"
        if ins.shift_amt:
            s += f", lsl #{ins.shift_amt}"
        return s

    if k in ("sbfm", "ubfm", "bfm"):
        return f"{k} {rd}, {rn}, #{ins.imm}, #{ins.size}"

    if k == "extr":
        return f"extr {gpr(ins.rd, ins.sf)}, {gpr(ins.rn, ins.sf)}, {gpr(ins.rm, ins.sf)}, #{ins.imm}"

    if k in ("b", "bl"):
        return f"{k} 0x{ins.target & 0xFFFFFFFFFFFFFFFF:x}"

    if k in ("cbz", "cbnz"):
        return f"{k} {gpr(ins.rd, ins.sf)}, 0x{ins.target:x}"

    if k in ("tbz", "tbnz"):
        return f"{k} {gpr(ins.rd, 1 if ins.imm >= 32 else 0)}, #{ins.imm}, 0x{ins.target:x}"

    if k == "bcond":
        return f"b.{COND_NAMES[ins.cond]} 0x{ins.target:x}"

    if k == "svc":
        return f"svc #0x{ins.imm:x}"

    if k == "crc32":
        rm_txt = f"x{ins.rm}" if ins.imm == 8 else f"w{ins.rm}"
        return f"{ins.name} w{ins.rd}, w{ins.rn}, {rm_txt}"

    if k in ("br", "blr"):
        return f"{k} {gpr(ins.rn, 1)}"
    if k == "ret":
        return "ret" if ins.rn == 30 else f"ret {gpr(ins.rn, 1)}"

    if k == "fcsel":
        return f"fcsel {_fpr(ins.rd, ins.ftype)}, {_fpr(ins.rn, ins.ftype)}, {_fpr(ins.rm, ins.ftype)}, {COND_NAMES[ins.cond]}"
    if k == "fccmp":
        return f"fccmp {_fpr(ins.rn, ins.ftype)}, {_fpr(ins.rm, ins.ftype)}, #0x{ins.imm:x}, {COND_NAMES[ins.cond]}"
    if k == "fp2":
        r = _fpr(ins.rd, ins.ftype)
        return f"{ins.name} {r}, {_fpr(ins.rn, ins.ftype)}, {_fpr(ins.rm, ins.ftype)}"

    if k == "fp3":
        return (f"{ins.name} {_fpr(ins.rd, ins.ftype)}, {_fpr(ins.rn, ins.ftype)}, "
                f"{_fpr(ins.rm, ins.ftype)}, {_fpr(ins.ra, ins.ftype)}")

    if k == "fp1":
        return f"{ins.name} {_fpr(ins.rd, ins.ftype)}, {_fpr(ins.rn, ins.ftype)}"

    if k == "fp_mov_imm":
        w = 16 if ins.ftype == 1 else 8
        return f"fmov {_fpr(ins.rd, ins.ftype)}, #0x{ins.imm:0{w}x}"

    if k == "fcvt":
        if ins.option == 0:
            return f"fcvt {_fpr(ins.rd, 1)}, {_fpr(ins.rn, 0)}"
        return f"fcvt {_fpr(ins.rd, 0)}, {_fpr(ins.rn, 1)}"

    if k == "fcmp":
        if ins.option:
            return f"{ins.name} {_fpr(ins.rn, ins.ftype)}, #0.0"
        return f"{ins.name} {_fpr(ins.rn, ins.ftype)}, {_fpr(ins.rm, ins.ftype)}"

    if k == "fpcvt":
        if ins.option in (2, 3):  # int -> fp
            return f"{ins.name} {_fpr(ins.rd, ins.ftype)}, {gpr(ins.rn, ins.sf)}"
        if ins.option == 7:  # fmov fp <- gpr
            return f"fmov {_fpr(ins.rd, ins.ftype)}, {gpr(ins.rn, ins.sf)}"
        return f"{ins.name} {gpr(ins.rd, ins.sf)}, {_fpr(ins.rn, ins.ftype)}"

    if k in ("fpld", "fpst", "fpld_reg", "fpst_reg"):
        return f"{ins.name} {_fpr(ins.rd, ins.ftype)}, {_addr(ins)}"

    if k in ("vec_ldst", "vec_ldst_reg"):
        return f"{ins.name} q{ins.rd}, {_addr(ins)}"

    if k in ("vec_ldp", "vec_stp"):
        rtxt = f"q{ins.rd}, q{ins.rt2}" if ins.size == 16 else _fpr(ins.rd, 1 if ins.size == 8 else 0) + ", " + _fpr(ins.rt2, 1 if ins.size == 8 else 0)
        return f"{ins.name} {rtxt}, {_addr(ins)}"

    if k == "vec_dup":
        lane = {8: "16b" if ins.option else "8b", 16: "8h" if ins.option else "4h",
                32: "4s" if ins.option else "2s", 64: "2d"}[ins.size]
        src = gpr(ins.rn, 1 if ins.size == 64 else 0)
        return f"dup v{ins.rd}.{lane}, {src}"

    if k == "vec_bin":
        pre = {8: "16b" if ins.option else "8b", 16: "8h" if ins.option else "4h",
               32: "4s" if ins.option else "2s", 64: "2d"}[ins.size]
        return f"{ins.name} v{ins.rd}.{pre}, v{ins.rn}.{pre}, v{ins.rm}.{pre}"

    if k == "vec_logic":
        t = "16b" if ins.option else "8b"
        return f"{ins.name} v{ins.rd}.{t}, v{ins.rn}.{t}, v{ins.rm}.{t}"
    if k in ("vec_mul", "vec_cmp", "vec_minmax"):
        t = _vec_type(ins.size, ins.option)
        return f"{ins.name} v{ins.rd}.{t}, v{ins.rn}.{t}, v{ins.rm}.{t}"
    if k == "vec_misc":
        t = _vec_type(ins.size, ins.option)
        if ins.name.endswith("_zero"):
            return f"{ins.name[:-5]} v{ins.rd}.{t}, v{ins.rn}.{t}, #0"
        return f"{ins.name} v{ins.rd}.{t}, v{ins.rn}.{t}"
    if k == "vec_movi":
        t = _vec_type(ins.size, ins.option)
        nm = {"orr_imm": "orr", "bic_imm": "bic"}.get(ins.name, ins.name)
        return f"{nm} v{ins.rd}.{t}, #0x{ins.imm:x}"
    if k == "vec_copy":
        lt = _lane_type(ins.size)
        if ins.name == "dup_elem":
            return f"dup v{ins.rd}.{_vec_type(ins.size, ins.option)}, v{ins.rn}.{lt}[{ins.imm}]"
        if ins.name == "ins":
            return f"ins v{ins.rd}.{lt}[{ins.imm}], {gpr(ins.rn, 1 if ins.size == 64 else 0)}"
        if ins.name == "smov":
            return f"smov {gpr(ins.rd, ins.sf)}, v{ins.rn}.{lt}[{ins.imm}]"
        return f"umov {gpr(ins.rd, ins.sf)}, v{ins.rn}.{lt}[{ins.imm}]"
    if k in ("vec_shift_imm", "vec_shift_round"):
        t = _vec_type(ins.size, ins.option)
        return f"{ins.name} v{ins.rd}.{t}, v{ins.rn}.{t}, #{ins.imm}"
    if k == "vec_shift_reg":
        t = _vec_type(ins.size, ins.option)
        return f"{ins.name} v{ins.rd}.{t}, v{ins.rn}.{t}, v{ins.rm}.{t}"
    if k == "vec_shift_long":
        tb = _vec_type(ins.size, ins.option)
        td = _vec_type(ins.size * 2, 1)
        return f"{ins.name} v{ins.rd}.{td}, v{ins.rn}.{tb}, #{ins.imm}"
    if k in ("vec_perm", "vec_addp"):
        t = _vec_type(ins.size, ins.option)
        return f"{ins.name} v{ins.rd}.{t}, v{ins.rn}.{t}, v{ins.rm}.{t}"
    if k == "vec_ext":
        t = "16b" if ins.option else "8b"
        return f"ext v{ins.rd}.{t}, v{ins.rn}.{t}, v{ins.rm}.{t}, #{ins.imm}"
    if k == "vec_dot":
        vt = "4s" if ins.option else "2s"
        bt = "16b" if ins.option else "8b"
        return f"{ins.name} v{ins.rd}.{vt}, v{ins.rn}.{bt}, v{ins.rm}.{bt}"
    if k == "vec_dot_idx":
        vt = "4s" if ins.option else "2s"
        bt = "16b" if ins.option else "8b"
        return f"{ins.name} v{ins.rd}.{vt}, v{ins.rn}.{bt}, v{ins.rm}.4b[{ins.imm}]"
    if k == "vec_fcadd":
        t = "4s" if (ins.size == 32) else "2d"
        if not ins.option:
            t = "2s" if (ins.size == 32) else "1d"
        rot = 90 if ins.imm == 0 else 270
        return f"fcadd v{ins.rd}.{t}, v{ins.rn}.{t}, v{ins.rm}.{t}, #{rot}"
    if k == "vec_fcmla":
        t = "4s" if (ins.size == 32) else "2d"
        if not ins.option:
            t = "2s" if (ins.size == 32) else "1d"
        rot = ins.imm * 90
        return f"fcmla v{ins.rd}.{t}, v{ins.rn}.{t}, v{ins.rm}.{t}, #{rot}"
    if k == "vec_aes":
        names = ["aese", "aesd", "aesmc", "aesimc"]
        return f"{names[ins.imm]} v{ins.rd}.16b, v{ins.rn}.16b"
    if k == "vec_sha":
        names = ["sha1c", "sha1p", "sha1m", "sha1su0", "sha256h", "sha256h2", "sha256su1", "sha1h", "sha1su1", "sha256su0"]
        if ins.imm == 7:
            return f"{names[ins.imm]} s{ins.rd}, s{ins.rn}"
        if ins.imm in (8, 9):
            return f"{names[ins.imm]} v{ins.rd}.4s, v{ins.rn}.4s"
        return f"{names[ins.imm]} q{ins.rd}, s{ins.rn}, v{ins.rm}.4s" if ins.imm < 4 else f"{names[ins.imm]} q{ins.rd}, q{ins.rn}, v{ins.rm}.4s"
    if k == "vec_tbl":
        t = "16b" if ins.option else "8b"
        regs = ", ".join(f"v{(ins.rn + i) & 31}.16b" for i in range(ins.nregs))
        return f"{ins.name} v{ins.rd}.{t}, {{ {regs} }}, v{ins.rm}.{t}"
    if k == "vec_lane":
        lt = _lane_type(ins.size)
        base = _mem_base(ins.rn)
        if ins.wback == 2:
            dst = f"[{base}], {_imm(ins.imm)}"
        elif ins.wback == 3:
            dst = f"[{base}], {gpr(ins.rm, 1)}"
        else:
            dst = f"[{base}]"
        return f"{ins.name} {{v{ins.rd}.{lt}}}[{ins.ra}], {dst}"
    if k == "vec_across":
        src = _vec_type(ins.size, ins.option)
        db = ins.size * 2 if ins.name.endswith("lv") else ins.size
        dl = {8: "b", 16: "h", 32: "s", 64: "d"}[db]
        return f"{ins.name} {dl}{ins.rd}, v{ins.rn}.{src}"
    if k == "vec_fp_bin":
        t = _vec_type(ins.size, ins.option)
        return f"{ins.name} v{ins.rd}.{t}, v{ins.rn}.{t}, v{ins.rm}.{t}"
    if k == "vec_fp_cmp":
        t = _vec_type(ins.size, ins.option)
        return f"{ins.name} v{ins.rd}.{t}, v{ins.rn}.{t}, v{ins.rm}.{t}"
    if k == "vec_fp_misc":
        t = _vec_type(ins.size, ins.option)
        return f"{ins.name} v{ins.rd}.{t}, v{ins.rn}.{t}"
    if k in ("vec_fp_minmax", "vec_fp_cvt_int", "vec_fp_rint"):
        t = _vec_type(ins.size, ins.option)
        if k == "vec_fp_minmax":
            return f"{ins.name} v{ins.rd}.{t}, v{ins.rn}.{t}, v{ins.rm}.{t}"
        return f"{ins.name} v{ins.rd}.{t}, v{ins.rn}.{t}"
    if k in ("vec_xtn", "vec_shrn", "vec_satnarrow"):
        nl = _lane_type(ins.size)
        wl = _lane_type(ins.size * 2)
        dc = (64 << (1 if ins.option else 0)) // ins.size
        sc = 64 // ins.size
        nm = ins.name + ("2" if ins.option else "")
        tail = f", #{ins.imm}" if k == "vec_shrn" else ""
        return f"{nm} v{ins.rd}.{dc}{nl}, v{ins.rn}.{sc}{wl}{tail}"
    if k == "vec_widen3":
        nl = _lane_type(ins.size)
        wl = _lane_type(ins.size * 2)
        dc = 64 // ins.size
        nc = (64 << (1 if ins.option else 0)) // ins.size
        nm = ins.name + ("2" if ins.option else "")
        if ins.name in ("saddw", "uaddw", "ssubw", "usubw"):
            return f"{nm} v{ins.rd}.{dc}{wl}, v{ins.rn}.{dc}{wl}, v{ins.rm}.{nc}{nl}"
        return f"{nm} v{ins.rd}.{dc}{wl}, v{ins.rn}.{nc}{nl}, v{ins.rm}.{nc}{nl}"
    if k == "vec_narrow_high":
        dt = _vec_type(ins.size, ins.option)
        wl = _lane_type(ins.size * 2)
        sc = 64 // ins.size
        nm = ins.name + ("2" if ins.option else "")
        return f"{nm} v{ins.rd}.{dt}, v{ins.rn}.{sc}{wl}, v{ins.rm}.{sc}{wl}"
    if k in ("vec_sat_bin", "vec_abd", "vec_fp_pair", "vec_halve", "vec_qdmulh"):
        t = _vec_type(ins.size, ins.option)
        return f"{ins.name} v{ins.rd}.{t}, v{ins.rn}.{t}, v{ins.rm}.{t}"
    if k == "vec_pair_long":
        dl = _lane_type(ins.size * 2)
        dc = (64 << (1 if ins.option else 0)) // (ins.size * 2)
        st = _vec_type(ins.size, ins.option)
        return f"{ins.name} v{ins.rd}.{dc}{dl}, v{ins.rn}.{st}"
    if k == "vec_fp_across":
        return f"{ins.name} s{ins.rd}, v{ins.rn}.4s"
    if k == "vec_fcvtn":
        if ins.option:
            return f"fcvtn2 v{ins.rd}.4s, v{ins.rn}.2d"
        return f"fcvtn v{ins.rd}.2s, v{ins.rn}.2d"
    if k == "vec_fcvtl":
        if ins.option:
            return f"fcvtl2 v{ins.rd}.2d, v{ins.rn}.4s"
        return f"fcvtl v{ins.rd}.2d, v{ins.rn}.2s"
    if k in ("vec_ldst_multi", "vec_ldst_rep"):
        t = _vec_type(ins.size, ins.option)
        regs = ", ".join(f"v{(ins.rd + i) % 32}.{t}" for i in range(ins.nregs))
        base = _mem_base(ins.rn)
        nm = ins.name.split("_")[0]
        if ins.wback == 2:
            return f"{nm} {{{regs}}}, [{base}], {_imm(ins.imm)}"
        if ins.wback == 3:
            return f"{nm} {{{regs}}}, [{base}], {gpr(ins.rm, 1)}"
        return f"{nm} {{{regs}}}, [{base}]"
    if k == "cas":
        return f"{ins.name} {gpr(ins.rm, ins.sf)}, {gpr(ins.rd, ins.sf)}, [{_mem_base(ins.rn)}]"
    if k == "atomic_rmw":
        return f"{ins.name} {gpr(ins.rm, ins.sf)}, {gpr(ins.rd, ins.sf)}, [{_mem_base(ins.rn)}]"
    if k == "ldapr":
        return f"{ins.name} {gpr(ins.rd, ins.sf)}, [{_mem_base(ins.rn)}]"
    if k == "mrs_sys":
        return f"mrs {gpr(ins.rd, 1)}, {ins.name}"
    if k == "msr_sys":
        return f"msr {ins.name}, {gpr(ins.rd, 1)}"
    if k in ("ldxr", "ldaxr", "ldar"):
        return f"{k} {gpr(ins.rd, ins.sf)}, [{_mem_base(ins.rn)}]"
    if k in ("stxr", "stlxr"):
        return f"{k} w{ins.rm}, {gpr(ins.rd, ins.sf)}, [{_mem_base(ins.rn)}]"
    if k == "stlr":
        return f"stlr {gpr(ins.rd, ins.sf)}, [{_mem_base(ins.rn)}]"

    if k in ("ldp", "stp", "ldpsw"):
        name = ins.name
        pair = f"{gpr(ins.rd, ins.sf if name != 'ldpsw' else 1)}, {gpr(ins.rt2, ins.sf if name != 'ldpsw' else 1)}"
        return f"{name} {pair}, {_addr(ins)}"

    if k == "ldr_lit":
        nm = "ldrsw" if ins.signed and ins.size == 4 else "ldr"
        return f"{nm} {gpr(ins.rd, ins.sf)}, 0x{ins.target:x}"

    if k in ("ldst_u", "ldur", "ldst_pre", "ldst_post", "ldst_reg"):
        name = ins.name
        is_store = name in ("str", "stur", "strb", "sturh", "sturb", "sturh", "strh")
        # Determine destination/source register width from the mnemonic and size.
        if name.startswith("ldr"):
            rtxt = gpr(ins.rd, ins.sf)
        else:
            rtxt = gpr(ins.rd, 1 if ins.size == 8 else 0)
        return f"{name} {rtxt}, {_addr(ins)}"

    if k in ("add_reg", "adds_reg", "sub_reg", "subs_reg"):
        base = k[:-4]
        tail = ""
        if ins.shift_amt:
            tail = f", {SHIFT_NAMES[ins.shift_type]} #{ins.shift_amt}"
        return f"{base} {rd}, {rn}, {rm}{tail}"

    if k in ("add_ext", "adds_ext", "sub_ext", "subs_ext"):
        base = k[:-4]
        tail = f", {EXTEND_NAMES[ins.option]}"
        if ins.shift_amt:
            tail += f" #{ins.shift_amt}"
        return f"{base} {rd}, {rn}, {gpr(ins.rm, 1 if ins.option in (3, 7) else 0)}{tail}"

    if k in ("and_reg", "bic_reg", "orr_reg", "orn_reg", "eor_reg", "eon_reg", "ands_reg", "bics_reg"):
        base = k[:-4]
        tail = ""
        if ins.shift_amt:
            tail = f", {SHIFT_NAMES[ins.shift_type]} #{ins.shift_amt}"
        return f"{base} {rd}, {rn}, {rm}{tail}"

    if k in ("adc", "adcs", "sbc", "sbcs"):
        return f"{k} {rd}, {rn}, {rm}"

    if k == "ccmp":
        if ins.option == 1:
            return f"ccmp {gpr(ins.rn, ins.sf)}, #0x{ins.rm:x}, #0x{ins.imm:x}, {COND_NAMES[ins.cond]}"
        return f"ccmp {gpr(ins.rn, ins.sf)}, {gpr(ins.rm, ins.sf)}, #0x{ins.imm:x}, {COND_NAMES[ins.cond]}"

    if k in ("csel", "csinc", "csinv", "csneg"):
        return f"{k} {rd}, {gpr(ins.rn, ins.sf)}, {rm}, {COND_NAMES[ins.cond]}"

    if k in ("udiv", "sdiv", "lslv", "lsrv", "asrv", "rorv"):
        return f"{k} {gpr(ins.rd, ins.sf)}, {gpr(ins.rn, ins.sf)}, {gpr(ins.rm, ins.sf)}"

    if k in ("rbit", "rev16", "rev32", "rev", "clz", "cls"):
        return f"{k} {gpr(ins.rd, ins.sf)}, {gpr(ins.rn, ins.sf)}"

    if k in ("madd", "msub", "smaddl", "smsubl", "umaddl", "umsubl"):
        return f"{k} {gpr(ins.rd, ins.sf)}, {gpr(ins.rn, 0)}, {gpr(ins.rm, 0)}, {gpr(ins.ra, 1)}"

    if k in ("smulh", "umulh"):
        return f"{k} {gpr(ins.rd, 1)}, {gpr(ins.rn, 1)}, {gpr(ins.rm, 1)}"

    return f"{ins.name} 0x{ins.word:08x}"


def _addr(ins: Insn) -> str:
    base = _mem_base(ins.rn)
    if ins.kind in ("ldst_reg", "fpld_reg", "fpst_reg", "vec_ldst_reg"):
        idx = gpr(ins.rm, 1 if ins.option in (3, 7) else 0)
        s = f"[{base}, {idx}"
        if ins.option == 3:
            if ins.shift_amt:
                s += f", lsl #{ins.shift_amt}"
        else:
            s += f", {EXTEND_NAMES[ins.option]}"
            if ins.shift_amt:
                s += f" #{ins.shift_amt}"
        return s + "]"
    if ins.kind in ("ldst_post", "ldp", "stp", "fpld", "fpst", "vec_ldp", "vec_stp", "vec_ldst") and ins.wback == 2:
        return f"[{base}], {_imm(ins.imm)}"
    if ins.kind in ("ldst_pre", "ldp", "stp", "fpld", "fpst", "vec_ldp", "vec_stp", "vec_ldst") and ins.wback == 1:
        return f"[{base}, {_imm(ins.imm)}]!"
    if ins.imm == 0:
        return f"[{base}]"
    return f"[{base}, {_imm(ins.imm)}]"
