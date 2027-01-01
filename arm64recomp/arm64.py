"""AArch64 (ARM64) instruction decoder and disassembler (core integer subset)."""
from __future__ import annotations

from dataclasses import dataclass

COND_NAMES = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt",
              "gt", "le", "al", "nv"]
SHIFT_NAMES = ["lsl", "lsr", "asr", "ror"]
EXTEND_NAMES = ["uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"]


@dataclass
class Insn:
    addr: int
    word: int
    kind: str = "unsupported"
    name: str = ".inst"
    rd: int = 31
    rn: int = 31
    rm: int = 31
    ra: int = 31
    rt2: int = 31
    cond: int = 14
    sf: int = 0            # 0 = 32-bit, 1 = 64-bit
    size: int = 0          # memory access size in bytes
    signed: bool = False
    imm: int = 0
    shift_type: int = 0
    shift_amt: int = 0
    option: int = 0
    setflags: bool = False
    sp_rd: bool = False    # register 31 in the rd field means SP
    sp_rn: bool = False    # register 31 in the rn field means SP
    wback: int = 0         # 0 none, 1 pre-index, 2 post-index
    target: int = -1       # absolute branch target
    ram: int = 0           # bits [4:0] for W register result (32-bit)
    ftype: int = 0         # 0 = single (S), 1 = double (D)
    supported: bool = True
    text: str = ""

    @property
    def is_branch(self) -> bool:
        return self.kind in ("b", "bl", "bcond", "cbz", "cbnz", "tbz", "tbnz", "br", "blr", "ret")

    @property
    def is_direct_branch(self) -> bool:
        return self.kind in ("b", "bl", "bcond", "cbz", "cbnz", "tbz", "tbnz")


def sext(v: int, bits: int) -> int:
    m = 1 << (bits - 1)
    v &= (1 << bits) - 1
    return (v ^ m) - m


def _ror(v: int, r: int, width: int) -> int:
    r %= width
    m = (1 << width) - 1
    v &= m
    if r == 0:
        return v
    return ((v >> r) | (v << (width - r))) & m


def decode_bit_masks(n: int, imms: int, immr: int, immediate: bool, datasize: int):
    """ARM 'DecodeBitMasks'. Returns (wmask, tmask) or None when invalid."""
    upper = (n << 6) | ((~imms) & 0x3F)
    if upper == 0:
        return None
    length = upper.bit_length() - 1
    if length < 1:
        return None
    levels = (1 << length) - 1
    if immediate and (imms & levels) == levels:
        return None
    S = imms & levels
    R = immr & levels
    diff = (S - R) & levels
    esize = 1 << length
    if esize > datasize:
        return None
    welem = (1 << (S + 1)) - 1
    telem = (1 << (diff + 1)) - 1
    wrot = _ror(welem, R, esize)
    wmask = 0
    tmask = 0
    for i in range(datasize // esize):
        wmask |= wrot << (i * esize)
        tmask |= telem << (i * esize)
    m = (1 << datasize) - 1
    return wmask & m, tmask & m


def gpr(n: int, sf: int, sp: bool = False) -> str:
    if n == 31:
        if sp:
            return "sp"
        return "xzr" if sf else "wzr"
    return f"{'x' if sf else 'w'}{n}"


def parse_insn(word: int, addr: int) -> Insn:
    i = Insn(addr=addr, word=word)
    sf = (word >> 31) & 1
    i.sf = sf
    i.rd = word & 31
    i.rn = (word >> 5) & 31
    i.rm = (word >> 16) & 31
    i.cond = word & 15

    def done(kind: str, name: str, sup: bool = True) -> Insn:
        i.kind = kind
        i.name = name
        i.supported = sup
        return i

    # ---- PC-relative addressing -------------------------------------------
    if (word & 0x1F000000) == 0x10000000:
        op = (word >> 31) & 1
        immlo = (word >> 29) & 3
        immhi = (word >> 5) & 0x7FFFF
        imm = sext((immhi << 2) | immlo, 21)
        i.rd = word & 31
        i.setflags = False
        i.sp_rd = False
        if op == 0:
            i.imm = imm
            i.target = addr + imm
        else:
            i.imm = imm << 12
            i.target = (addr & ~0xFFF) + i.imm
        return done("adr" if op == 0 else "adrp", "adr" if op == 0 else "adrp")

    # ---- Add/sub (immediate) ---------------------------------------------
    if (word & 0x1F000000) == 0x11000000:
        sub = (word >> 30) & 1
        S = (word >> 29) & 1
        sh = (word >> 22) & 1
        imm12 = (word >> 10) & 0xFFF
        i.setflags = bool(S)
        i.imm = imm12 << (12 if sh else 0)
        i.sp_rd = (not S) and i.rd == 31
        i.sp_rn = True
        kind = ("sub" if sub else "add") + ("s" if S else "") + "_imm"
        nm = ("subs" if sub else "adds") if S else ("sub" if sub else "add")
        i.rm = 31
        return done(kind, nm)

    # ---- Logical (immediate) ---------------------------------------------
    if (word & 0x1F800000) == 0x12000000:
        opc = (word >> 29) & 3
        n = (word >> 22) & 1
        immr = (word >> 16) & 0x3F
        imms = (word >> 10) & 0x3F
        datasize = 64 if sf else 32
        if sf == 0 and n != 0:
            return done("unsupported", ".inst", False)
        masks = decode_bit_masks(n, imms, immr, True, datasize)
        if masks is None:
            return done("unsupported", ".inst", False)
        i.imm = masks[0]
        names = ["and", "orr", "eor", "ands"]
        i.setflags = opc == 3
        i.sp_rd = opc != 3 and i.rd == 31
        i.sp_rn = True
        return done(names[opc] + "_imm", names[opc])

    # ---- Move wide (immediate) -------------------------------------------
    if (word & 0x1F800000) == 0x12800000:
        opc = (word >> 29) & 3
        hw = (word >> 21) & 3
        imm16 = (word >> 5) & 0xFFFF
        if opc == 0:
            kind, nm = "movn", "movn"
        elif opc == 2:
            kind, nm = "movz", "movz"
        elif opc == 3:
            kind, nm = "movk", "movk"
        else:
            return done("unsupported", ".inst", False)
        if sf == 0:
            if hw >= 2:
                return done("unsupported", ".inst", False)
        i.imm = imm16
        i.shift_amt = hw * 16
        i.shift_type = 0
        return done(kind, nm)

    # ---- Bitfield ---------------------------------------------------------
    if (word & 0x1F800000) == 0x13000000:
        opc = (word >> 29) & 3
        n = (word >> 22) & 1
        immr = (word >> 16) & 0x3F
        imms = (word >> 10) & 0x3F
        datasize = 64 if sf else 32
        if n != sf or opc == 3:
            return done("unsupported", ".inst", False)
        masks = decode_bit_masks(n, imms, immr, False, datasize)
        if masks is None:
            return done("unsupported", ".inst", False)
        i.ram = (immr << 6) | imms   # packed bitfield parameters
        i.imm = immr
        i.size = imms
        return done(["sbfm", "bfm", "ubfm"][opc], ["sbfm", "bfm", "ubfm"][opc])

    # ---- Extract ----------------------------------------------------------
    if (word & 0x1F800000) == 0x13800000:
        n = (word >> 22) & 1
        o0 = (word >> 21) & 1
        if n != sf or o0 != 0:
            return done("unsupported", ".inst", False)
        i.imm = (word >> 10) & 0x3F
        i.rm = (word >> 16) & 31
        i.rn = (word >> 5) & 31
        return done("extr", "extr")

    # ---- Branches (immediate) --------------------------------------------
    if (word & 0x7C000000) == 0x14000000:
        imm26 = sext(word & 0x03FFFFFF, 26)
        i.target = addr + imm26 * 4
        bl = (word >> 31) & 1
        return done("bl" if bl else "b", "bl" if bl else "b")

    if (word & 0x7E000000) == 0x34000000:  # CBZ / CBNZ
        sf = (word >> 31) & 1
        i.sf = sf
        op = (word >> 24) & 1
        imm19 = sext((word >> 5) & 0x7FFFF, 19)
        i.rd = word & 31
        i.target = addr + imm19 * 4
        return done("cbnz" if op else "cbz", "cbnz" if op else "cbz")

    if (word & 0x7E000000) == 0x36000000:  # TBZ / TBNZ
        b5 = (word >> 31) & 1
        op = (word >> 24) & 1
        b40 = (word >> 19) & 31
        imm14 = sext((word >> 5) & 0x3FFF, 14)
        i.rd = word & 31
        i.imm = (b5 << 5) | b40
        i.target = addr + imm14 * 4
        return done("tbnz" if op else "tbz", "tbnz" if op else "tbz")

    if (word & 0xFF000010) == 0x54000000:  # B.cond
        if (word >> 4) & 1:
            return done("unsupported", ".inst", False)
        imm19 = sext((word >> 5) & 0x7FFFF, 19)
        i.target = addr + imm19 * 4
        return done("bcond", "b." + COND_NAMES[(word >> 0) & 15])

    # ---- Exception generation / system -----------------------------------
    if (word & 0xFF000000) == 0xD4000000:
        opc = (word >> 21) & 7
        imm16 = (word >> 5) & 0xFFFF
        if opc == 0 and (word & 0x1F) == 1:
            i.imm = imm16
            return done("svc", "svc")
        return done("unsupported", "brk/system", False)

    # ---- Thread pointer (TPIDR_EL0) ---------------------------------------
    if (word & 0xFFFFFFE0) == 0xD53BD040:
        return done("mrs_tpidr", "mrs")
    if (word & 0xFFFFFFE0) == 0xD51BD040:
        return done("msr_tpidr", "msr")

    if (word & 0xFFC00000) == 0xD5000000:
        if word == 0xD503201F or (word & 0xFFFFF01F) == 0xD503201F:
            return done("nop", "nop")
        if (word & 0xFFFFF000) == 0xD5033000 or (word & 0xFFFFF09F) == 0xD503309F:
            return done("nop", "fence")  # DMB/DSB/ISB: no-op on PC
        return done("unsupported", "system", False)

    # ---- Unconditional branch (register) ---------------------------------
    if (word & 0xFE000000) == 0xD6000000:
        opc = (word >> 21) & 15
        rn = (word >> 5) & 31
        i.rn = rn
        if opc == 0:
            return done("br", "br")
        if opc == 1:
            return done("blr", "blr")
        if opc == 2:
            return done("ret", "ret")
        return done("unsupported", "branch_reg", False)

    # ---- Load/store pair (integer or SIMD&FP) -----------------------------
    if ((word >> 27) & 7) == 5 and ((word >> 25) & 1) == 0:
        opc = (word >> 30) & 3
        op2 = (word >> 23) & 3
        L = (word >> 22) & 1
        V = (word >> 26) & 1
        imm7 = sext((word >> 15) & 0x7F, 7)
        i.rt2 = (word >> 10) & 31
        if V:
            if opc == 3:
                return done("unsupported", ".inst", False)
            i.rd = word & 31
            i.rn = (word >> 5) & 31
            i.size = (4, 8, 16)[opc]
            i.imm = imm7 * i.size
            if op2 == 1:
                i.wback = 2
            elif op2 == 3:
                i.wback = 1
            elif op2 == 2:
                i.wback = 0
            else:
                return done("unsupported", ".inst", False)
            i.sp_rn = True
            return done("vec_ldp" if L else "vec_stp", "ldp" if L else "stp")
        if opc == 3:
            return done("unsupported", ".inst", False)
        if opc == 0:
            i.sf = 0; i.size = 4
        elif opc == 1:
            i.sf = 1; i.size = 4; i.signed = True  # LDPSW
        else:
            i.sf = 1; i.size = 8
        if opc == 1 and L == 0:
            return done("unsupported", ".inst", False)
        i.imm = imm7 * i.size
        if op2 == 1:
            i.wback = 2
        elif op2 == 3:
            i.wback = 1
        elif op2 == 2:
            i.wback = 0
        else:
            return done("unsupported", ".inst", False)
        i.sp_rn = True
        base = "ldp" if L else "stp"
        if opc == 1:
            base = "ldpsw"
        nm = base
        if op2 == 0:
            nm = "ldnp" if L else "stnp"
        return done(("ldp" if L else "stp") if npn(op2) else ("ldnp" if L else "stnp"), nm)

    # ---- Load/store register (literal) -----------------------------------
    if (word & 0x3B000000) == 0x18000000:
        opc = (word >> 30) & 3
        imm19 = sext((word >> 5) & 0x7FFFF, 19)
        i.imm = imm19 * 4
        i.target = addr + i.imm
        i.rd = word & 31
        if opc == 0:
            i.sf = 0; i.size = 4; return done("ldr_lit", "ldr")
        if opc == 1:
            i.sf = 1; i.size = 8; return done("ldr_lit", "ldr")
        if opc == 2:
            i.sf = 1; i.size = 4; i.signed = True; return done("ldr_lit", "ldrsw")
        return done("nop", "prfm")  # PRFM literal: no-op on PC

    # ---- Prefetch hints (no-ops on PC) ------------------------------------
    if (word & 0xFFC00000) in (0xF9800000, 0xF8800000):
        return done("nop", "prfm")

    # ---- SIMD 128-bit loads and stores (LDR/STR Q, unsigned offset) ------
    if (word & 0xFF800000) in (0x3D800000, 0x3DC00000):
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.imm = ((word >> 10) & 0xFFF) * 16
        i.size = 16
        i.sp_rn = True
        return done("vec_ldst", "ldr" if (word & 0x00400000) else "str")

    # ---- NEON: vector add/sub (64-bit and 128-bit) -----------------------
    if (word & 0x3F20FC00) == 0x0E208400 or (word & 0x3F20FC00) == 0x2E208400:
        size = (word >> 22) & 3
        q = (word >> 30) & 1
        if size == 3:
            if not q:
                return done("unsupported", ".inst", False)
            elem = 64
        else:
            elem = 8 << size
        i.size = elem
        i.option = q
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        is_sub = bool(word & 0x20000000)
        return done("vec_bin", "sub" if is_sub else "add")

    # ---- NEON: DUP (general) ---------------------------------------------
    if (word & 0xAEE0FC00) == 0x0E000C00:
        imm5 = (word >> 16) & 31
        bits = {1: 8, 2: 16, 4: 32, 8: 64}.get(imm5)
        if bits is None:
            return done("unsupported", ".inst", False)
        i.size = bits
        i.option = (word >> 30) & 1
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        return done("vec_dup", "dup")

    # ---- Floating point: fused multiply-add (3 source) --------------------
    if (word & 0xFF000000) == 0x1F000000:
        ftype = (word >> 22) & 3
        if ftype > 1:
            return done("unsupported", ".inst", False)
        o1 = (word >> 21) & 1
        o0 = (word >> 15) & 1
        fp3_names = ["fmadd", "fmsub", "fnmadd", "fnmsub"]
        i.ftype = ftype
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.ra = (word >> 10) & 31
        i.rm = (word >> 16) & 31
        return done("fp3", fp3_names[(o1 << 1) | o0])

    # ---- Floating point: scalar data processing (2 source) ---------------
    if (word & 0xFF200C00) == 0x1E200800:
        ftype = (word >> 22) & 3
        opcode = (word >> 12) & 0xF
        fp_names = {0: "fmul", 1: "fdiv", 2: "fadd", 3: "fsub", 4: "fmax",
                    5: "fmin", 6: "fmaxnm", 7: "fminnm", 8: "fnmul"}
        if ftype > 1 or opcode not in fp_names:
            return done("unsupported", ".inst", False)
        i.ftype = ftype
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("fp2", fp_names[opcode])

    # ---- Floating point: compare ------------------------------------------
    if (word & 0xFF20FC00) == 0x1E202000:
        ftype = (word >> 22) & 3
        low = word & 0x1F
        zero = bool(low & 0x8)
        if ftype > 1 or (low & 0x7) != 0 or low not in (0x00, 0x08, 0x10, 0x18):
            return done("unsupported", ".inst", False)
        i.ftype = ftype
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        i.option = 1 if zero else 0
        if zero and i.rm != 0:
            return done("unsupported", ".inst", False)
        return done("fcmp", "fcmpe" if (low & 0x10) else "fcmp")

    # ---- Floating point: 1 source and precision conversion ----------------
    if (word & 0xFF207C00) == 0x1E204000:
        ftype = (word >> 22) & 3
        opcode = (word >> 15) & 0x3F
        if ftype > 1:
            return done("unsupported", ".inst", False)
        i.ftype = ftype
        i.rn = (word >> 5) & 31
        i.rd = word & 31
        if opcode in (0, 1, 2, 3):
            return done("fp1", ["fmov", "fabs", "fneg", "fsqrt"][opcode])
        frint = {8: "frintn", 9: "frintp", 10: "frintm", 11: "frintz", 12: "frinta"}
        if opcode in frint:
            return done("fp1", frint[opcode])
        if opcode == 4 and ftype == 1:
            i.option = 1  # D -> S
            return done("fcvt", "fcvt")
        if opcode == 5 and ftype == 0:
            i.option = 0  # S -> D
            return done("fcvt", "fcvt")
        return done("unsupported", ".inst", False)

    # ---- Floating point <-> integer conversion and FMOV -------------------
    if (word & 0x7F20FC00) == 0x1E200000:
        ftype = (word >> 22) & 3
        opcode = (word >> 16) & 7
        rmode = (word >> 19) & 3
        if ftype > 1:
            return done("unsupported", ".inst", False)
        if opcode in (0, 1):
            signed = opcode == 0
            if rmode == 0:
                nm = "fcvtns" if signed else "fcvtnu"
            elif rmode == 1:
                nm = "fcvtps" if signed else "fcvtpu"
            elif rmode == 2:
                nm = "fcvtms" if signed else "fcvtmu"
            else:
                nm = "fcvtzs" if signed else "fcvtzu"
        else:
            nm = {2: "scvtf", 3: "ucvtf", 4: "fcvtas", 5: "fcvtau",
                  6: "fmov", 7: "fmov"}[opcode]
        i.ftype = ftype
        i.option = opcode
        i.shift_type = rmode
        i.rn = (word >> 5) & 31
        i.rd = word & 31
        return done("fpcvt", nm)

    # ---- Floating point scalar loads and stores ---------------------------
    if (word & 0xFF000000) in (0xBD000000, 0xFD000000):
        is_double = (word >> 30) & 1
        opc = (word >> 22) & 3
        if opc > 1:
            return done("unsupported", ".inst", False)
        i.size = 8 if is_double else 4
        i.ftype = 1 if is_double else 0
        i.imm = ((word >> 10) & 0xFFF) * i.size
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.sp_rn = True
        if opc == 0:
            return done("fpst", "str")
        return done("fpld", "ldr")

    if (word & 0xFF000000) in (0xBC000000, 0xFC000000):
        is_double = (word >> 30) & 1
        opc = (word >> 22) & 3
        sub = (word >> 10) & 3
        if opc > 1 or sub == 2:
            return done("unsupported", ".inst", False)
        i.size = 8 if is_double else 4
        i.ftype = 1 if is_double else 0
        i.imm = sext((word >> 12) & 0x1FF, 9)
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.sp_rn = True
        if sub == 1:
            i.wback = 2
        elif sub == 3:
            i.wback = 1
        nm = "ldur" if (sub == 0 and opc) else ("stur" if sub == 0 else ("ldr" if opc else "str"))
        return done("fpld" if opc else "fpst", nm)

    # ---- Load/store exclusive and acquire/release -------------------------
    if (word & 0x3F000000) == 0x08000000:
        sz = (word >> 30) & 3
        o2 = (word >> 23) & 1
        L = (word >> 22) & 1
        o1 = (word >> 21) & 1
        rs = (word >> 16) & 31
        o0 = (word >> 15) & 1
        rt2 = (word >> 10) & 31
        if o1 != 0:
            return done("unsupported", ".inst", False)  # CAS/CASP and others
        if o2 == 0:
            if rt2 != 31:
                return done("unsupported", ".inst", False)
            if L == 0 and o0 == 0:
                kind = nm = "stxr"
            elif L == 0 and o0 == 1:
                kind = nm = "stlxr"
            elif L == 1 and o0 == 0 and rs == 31:
                kind = nm = "ldxr"
            elif L == 1 and o0 == 1 and rs == 31:
                kind = nm = "ldaxr"
            else:
                return done("unsupported", ".inst", False)
        elif o2 == 1 and o0 == 1 and rs == 31 and rt2 == 31:
            kind = nm = "ldar" if L else "stlr"
        else:
            return done("unsupported", ".inst", False)
        i.size = 1 << sz
        i.sf = 1 if sz == 3 else 0
        i.rm = rs  # status register for stxr/stlxr
        return done(kind, nm)

    # ---- Loads and stores -------------------------------------------------
    if ((word >> 27) & 7) == 7 and ((word >> 26) & 1) == 0:
        size = (word >> 30) & 3
        opc = (word >> 22) & 3
        if ((word >> 24) & 3) == 1 and not (size == 3 and opc == 2):
            return decode_ldst(i, word, size, opc, "unsigned", 12, done)
        if ((word >> 24) & 3) == 0:
            sub = (word >> 10) & 3
            if sub == 0:
                return decode_ldst(i, word, size, opc, "unscaled", 9, done)
            if sub == 1:
                i.wback = 2
                return decode_ldst(i, word, size, opc, "post", 9, done)
            if sub == 3:
                i.wback = 1
                return decode_ldst(i, word, size, opc, "pre", 9, done)
            if sub == 2:
                return decode_ldst_reg(i, word, size, opc, done)
        return done("unsupported", ".inst", False)

    # ---- Data processing (register) --------------------------------------
    if (word & 0x1F000000) == 0x0A000000:  # logical shifted register
        opc = (word >> 29) & 3
        shift = (word >> 22) & 3
        N = (word >> 21) & 1
        imm6 = (word >> 10) & 0x3F
        if sf == 0 and imm6 >= 32:
            return done("unsupported", ".inst", False)
        names = [["and", "bic"], ["orr", "orn"], ["eor", "eon"], ["ands", "bics"]]
        i.shift_type = shift
        i.shift_amt = imm6
        i.setflags = opc == 3
        return done(names[opc][N] + "_reg", names[opc][N])

    if (word & 0x1F200000) == 0x0B000000:  # add/sub (shifted register)
        op = (word >> 30) & 1
        S = (word >> 29) & 1
        shift = (word >> 22) & 3
        imm6 = (word >> 10) & 0x3F
        if shift == 3 or (sf == 0 and imm6 >= 32):
            return done("unsupported", ".inst", False)
        i.shift_type = shift
        i.shift_amt = imm6
        i.setflags = bool(S)
        kind = ("sub" if op else "add") + ("s" if S else "") + "_reg"
        nm = ("subs" if op else "adds") if S else ("sub" if op else "add")
        return done(kind, nm)

    if (word & 0x1F200000) == 0x0B200000:  # add/sub (extended register)
        op = (word >> 30) & 1
        S = (word >> 29) & 1
        option = (word >> 13) & 7
        imm3 = (word >> 10) & 7
        i.option = option
        i.shift_amt = imm3
        i.setflags = bool(S)
        i.sp_rd = (not S) and i.rd == 31
        i.sp_rn = True
        kind = ("sub" if op else "add") + ("s" if S else "") + "_ext"
        nm = ("subs" if op else "adds") if S else ("sub" if op else "add")
        return done(kind, nm)

    # Add/sub with carry (ADC/ADCS/SBC/SBCS): bits 28..21 = 11010000
    if (word & 0x1FE00000) == 0x1A000000:
        op = (word >> 30) & 1
        S = (word >> 29) & 1
        i.setflags = bool(S)
        kind = ("sbc" if op else "adc") + ("s" if S else "")
        return done(kind, ("sbcs" if S else "sbc") if op else ("adcs" if S else "adc"))

    # Conditional compare (CCMP/CCMN): bits 28..21 = 11010010, bit11 = 0
    if (word & 0x1FE00800) == 0x1A400000:
        op = (word >> 30) & 1
        i.cond = (word >> 12) & 15
        i.rm = (word >> 16) & 31
        i.rn = (word >> 5) & 31
        i.imm = word & 15
        i.option = (word >> 10) & 1  # 1 = immediate (use nzcv)
        return done("ccmp", "ccmn" if op else "ccmp")

    # Conditional select: bits 28..21 = 11010100
    if (word & 0x1FE00000) == 0x1A800000:
        op2 = (word >> 10) & 3
        i.cond = (word >> 12) & 15
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        kinds = ["csel", "csinc", "csinv", "csneg"]
        return done(kinds[op2], kinds[op2])

    # Data-processing (2 source): bits 28..21 = 11010110, bit30 = 0
    if (word & 0x7FE00000) == 0x1AC00000:
        opcode = (word >> 10) & 0x3F
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        table = {2: "udiv", 3: "sdiv", 8: "lslv", 9: "lsrv", 10: "asrv", 11: "rorv"}
        if opcode in table:
            return done(table[opcode], table[opcode])
        return done("unsupported", ".inst", False)

    # Data-processing (1 source): bits 28..21 = 11010110, bit30 = 1
    if (word & 0x5FE00000) == 0x5AC00000:
        opcode = (word >> 10) & 0x3F
        table = {0: "rbit", 1: "rev16", 2: "rev32", 3: "rev", 4: "clz", 5: "cls"}
        if opcode in table:
            return done(table[opcode], table[opcode])
        return done("unsupported", ".inst", False)

    # Data-processing (3 source): bits 28..24 = 11011
    if (word & 0x1F000000) == 0x1B000000:
        op31 = (word >> 21) & 7
        o0 = (word >> 15) & 1
        i.ra = (word >> 10) & 31
        if op31 == 0 and sf == 0:
            return done("msub" if o0 else "madd", "msub" if o0 else "madd")
        if op31 == 0:
            return done("msub" if o0 else "madd", "msub" if o0 else "madd")
        if op31 == 1 and sf == 1:
            return done("smsubl" if o0 else "smaddl", "smsubl" if o0 else "smaddl")
        if op31 == 5 and sf == 1:
            return done("umsubl" if o0 else "umaddl", "umsubl" if o0 else "umaddl")
        if op31 == 2 and sf == 1:
            return done("smulh", "smulh")
        if op31 == 6 and sf == 1:
            return done("umulh", "umulh")
        return done("unsupported", ".inst", False)

    return done("unsupported", ".inst", False)


def npn(op2: int) -> bool:
    return op2 != 0


def decode_ldst(i: Insn, word: int, size: int, opc: int, mode: str, immbits: int, done) -> Insn:
    imm = sext((word >> 10) & ((1 << immbits) - 1), immbits)
    i.size = 1 << size
    i.sf = 1 if size == 3 else 0
    i.sp_rn = True
    if opc == 1:
        i.signed = False
    elif opc == 0:
        pass
    elif opc == 2:
        i.signed = True
        i.sf = 1 if size in (0, 1, 2) else 0
        if size == 2:
            i.sf = 1  # LDRSW
        elif size == 3:
            return done("unsupported", ".inst", False)  # PRFM
    elif opc == 3:
        if size == 0:
            i.signed = True; i.sf = 1  # LDRSB Xt
        elif size == 1:
            i.signed = True; i.sf = 1  # LDRSH Xt
        elif size == 2:
            return done("unsupported", ".inst", False)  # PRFM
        else:
            return done("unsupported", ".inst", False)
    if opc == 1 and size in (0, 1, 2):
        i.sf = 0  # LDRB/LDRH/LDR Wt zero-extends
    if mode == "unsigned":
        i.imm = imm * i.size
        i.kind = "ldst_u"
        kind_main = "ldr" if opc != 0 else "str"
    else:
        i.imm = imm
        i.kind = "ldur" if mode == "unscaled" else ("ldst_pre" if mode == "pre" else "ldst_post")
        kind_main = ("ldur" if opc == 0 else "ldur")
    if opc == 0:
        i.name = "stur" if mode == "unscaled" else "str"
    elif i.signed:
        i.name = {1: "ldrsb", 2: "ldrsh", 4: "ldrsw"}.get(i.size, "ldr")
        if i.size == 4 and i.sf == 1 and opc == 2:
            i.name = "ldrsw"
    else:
        i.name = "ldur" if mode == "unscaled" else "ldr"
    return done(i.kind, i.name)


def decode_ldst_reg(i: Insn, word: int, size: int, opc: int, done) -> Insn:
    rm = (word >> 16) & 31
    option = (word >> 13) & 7
    S = (word >> 12) & 1
    i.rm = rm
    i.option = option
    i.shift_amt = (1 << size) if S else 0
    i.size = 1 << size
    i.sf = 1 if size == 3 else 0
    i.signed = opc >= 2
    i.sp_rn = True
    if opc == 0:
        nm = "str"
    elif opc == 1:
        nm = "ldr"
        if size < 3:
            i.sf = 0
    elif opc == 2:
        nm = {0: "ldrsb", 1: "ldrsh", 2: "ldrsw"}.get(size, "ldr")
        if size == 2:
            i.sf = 1
    else:
        if size == 3:
            return done("unsupported", ".inst", False)
        nm = {0: "ldrsb", 1: "ldrsh"}.get(size, "ldr")
    return done("ldst_reg", nm)
