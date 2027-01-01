"""AArch64 (ARM64) instruction decoder and disassembler (core integer subset)."""
from __future__ import annotations

from dataclasses import dataclass

COND_NAMES = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt",
              "gt", "le", "al", "nv"]
SHIFT_NAMES = ["lsl", "lsr", "asr", "ror"]
EXTEND_NAMES = ["uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"]

# Supported system registers: (op0, op1, CRn, CRm, op2) -> (name, code)
SYSREG_DECODE = {
    (3, 3, 4, 2, 0): ("nzcv", 0),
    (3, 3, 4, 4, 0): ("fpcr", 1),
    (3, 3, 4, 4, 1): ("fpsr", 2),
    (3, 3, 13, 0, 2): ("tpidr_el0", 3),
    (3, 3, 13, 0, 3): ("tpidrro_el0", 4),
    (3, 3, 14, 0, 0): ("cntfrq_el0", 5),
    (3, 3, 14, 0, 1): ("cntpct_el0", 6),
    (3, 3, 14, 0, 2): ("cntvct_el0", 7),
    (3, 3, 0, 0, 1): ("ctr_el0", 8),
    (3, 3, 0, 0, 7): ("dczid_el0", 9),
}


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
    nregs: int = 1         # register count for LD1/ST1 multiple structures
    nstruct: int = 1       # structure count for interleaved LD2/LD3/LD4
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


def expand_fp_imm(imm8: int, bits: int) -> int:
    """Expand an 8-bit AArch64 floating-point immediate to 32 or 64 bits."""
    a = (imm8 >> 7) & 1
    b = (imm8 >> 6) & 1
    c = (imm8 >> 5) & 1
    d = (imm8 >> 4) & 1
    e = (imm8 >> 3) & 1
    f = (imm8 >> 2) & 1
    g = (imm8 >> 1) & 1
    h = imm8 & 1
    nb = 1 - b
    if bits == 32:
        exp = (nb << 7) | (b << 6) | (b << 5) | (b << 4) | (b << 3) | (b << 2) | (c << 1) | d
        frac = (e << 22) | (f << 21) | (g << 20) | (h << 19)
        return (a << 31) | (exp << 23) | frac
    exp = nb << 10
    for k in range(2, 10):
        exp |= b << k
    exp |= (c << 1) | d
    frac = (e << 51) | (f << 50) | (g << 49) | (h << 48)
    return (a << 63) | (exp << 52) | frac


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

    # ---- System register MRS/MSR ------------------------------------------
    if (word & 0xFFD00000) == 0xD5100000:
        is_read = bool(word & 0x00200000)
        op0 = 2 + ((word >> 19) & 1)
        op1 = (word >> 16) & 7
        crn = (word >> 12) & 15
        crm = (word >> 8) & 15
        op2 = (word >> 5) & 7
        rt = word & 31
        entry = SYSREG_DECODE.get((op0, op1, crn, crm, op2))
        if entry is None:
            return done("unsupported", ".inst", False)
        i.rd = rt
        i.option = entry[1]
        return done("mrs_sys" if is_read else "msr_sys", entry[0])

    if (word & 0xFFC00000) == 0xD5000000:
        if word == 0xD503201F or (word & 0xFFFFF01F) == 0xD503201F:
            return done("nop", "nop")
        if (word & 0xFFFFF0FF) == 0xD503305F:
            return done("nop", "clrex")  # no-op on PC
        if (word & 0xFFFFF000) == 0xD5033000 or (word & 0xFFFFF09F) == 0xD503309F:
            return done("nop", "fence")  # DMB/DSB/ISB: no-op on PC
        return done("unsupported", "system", False)

    # ---- Unconditional branch (register) ---------------------------------
    if (word & 0xFE000000) == 0xD6000000:
        opc = (word >> 21) & 15
        rn = (word >> 5) & 31
        # Pointer authentication branches (treated as plain branches).
        if (word & 0xFFFFF81F) == 0xD61F081F or (word & 0xFFFFF800) == 0xD71F0800:
            i.rn = rn
            return done("br", "br")
        if (word & 0xFFFFF81F) == 0xD63F081F or (word & 0xFFFFF800) == 0xD73F0800:
            i.rn = rn
            return done("blr", "blr")
        i.rn = rn
        if opc == 0:
            return done("br", "br")
        if opc == 1:
            return done("blr", "blr")
        if opc == 2:
            if rn == 31:
                i.rn = 30  # RETAA/RETAB authenticate LR then return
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
    if (word & 0xFFC00000) == 0xF9800000:  # PRFM (unsigned offset)
        return done("nop", "prfm")
    if (word & 0xFFE00C00) == 0xF8800000:  # PRFUM (unscaled)
        return done("nop", "prfm")

    # ---- SIMD 128-bit loads and stores (LDR/STR Q, unsigned offset) ------
    if (word & 0xFF800000) in (0x3D800000, 0x3DC00000):
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.imm = ((word >> 10) & 0xFFF) * 16
        i.size = 16
        i.sp_rn = True
        return done("vec_ldst", "ldr" if (word & 0x00400000) else "str")

    # ---- NEON: LD1/ST1 single structure (lane load/store) ----------------
    if (word & 0xBF000000) == 0x0D000000:
        rbit = (word >> 21) & 1
        op3 = (word >> 13) & 7
        if rbit == 0 and op3 in (0, 2, 4):
            post = (word >> 23) & 1
            L = (word >> 22) & 1
            sbit = (word >> 12) & 1
            szf = (word >> 10) & 3
            q = (word >> 30) & 1
            esize = 0
            index = 0
            if op3 == 0:
                esize = 8
                index = (q << 3) | (sbit << 2) | szf
            elif op3 == 2:
                if szf & 1:
                    return done("unsupported", ".inst", False)
                esize = 16
                index = (q << 2) | (sbit << 1) | ((szf >> 1) & 1)
            else:
                if szf & 2:
                    return done("unsupported", ".inst", False)
                if szf & 1:
                    if sbit:
                        return done("unsupported", ".inst", False)
                    esize = 64
                    index = q
                else:
                    esize = 32
                    index = (q << 1) | sbit
            m = (word >> 16) & 31
            if not post and m != 0:
                return done("unsupported", ".inst", False)
            i.size = esize
            i.option = q
            i.ra = index
            i.rd = word & 31
            i.rn = (word >> 5) & 31
            if post:
                if m == 31:
                    i.imm = esize // 8
                    i.wback = 2
                else:
                    i.rm = m
                    i.wback = 3
            return done("vec_lane", "ld1" if L else "st1")
        if op3 in (6, 7) and ((word >> 12) & 1) == 0:
            L = (word >> 22) & 1
            if L == 0:
                return done("unsupported", ".inst", False)
            post = (word >> 23) & 1
            q = (word >> 30) & 1
            szf = (word >> 10) & 3
            nstruct = (((op3 & 1) << 1) | rbit) + 1
            m = (word >> 16) & 31
            if not post and m != 0:
                return done("unsupported", ".inst", False)
            i.size = 8 << szf
            i.option = q
            i.nregs = nstruct
            i.nstruct = nstruct
            i.rd = word & 31
            i.rn = (word >> 5) & 31
            if post:
                if m == 31:
                    i.imm = nstruct * (1 << szf)
                    i.wback = 2
                else:
                    i.rm = m
                    i.wback = 3
            return done("vec_ldst_rep", f"ld{nstruct}r")
        return done("unsupported", ".inst", False)

    # ---- NEON: LD1/ST1 multiple structures (no offset / post-index) ------
    if (word & 0xBF200000) == 0x0C000000:
        opc4 = (word >> 12) & 0xF
        multi = {0x2: ("ld1", 4, 1), 0x6: ("ld1", 3, 1),
                 0xA: ("ld1", 2, 1), 0x7: ("ld1", 1, 1),
                 0x8: ("ld2", 2, 2), 0x4: ("ld3", 3, 3),
                 0x0: ("ld4", 4, 4)}.get(opc4)
        if multi is None:
            return done("unsupported", ".inst", False)
        base, rpt, nstruct = multi
        L = (word >> 22) & 1
        q = (word >> 30) & 1
        size = (word >> 10) & 3
        post = (word >> 23) & 1
        m = (word >> 16) & 31
        if not post and m != 0:
            return done("unsupported", ".inst", False)
        if post:
            if m == 31:
                i.imm = rpt * (8 << q)
                i.wback = 2
            else:
                i.rm = m
                i.wback = 3
        i.size = 8 << size
        i.option = q
        i.nregs = rpt
        i.nstruct = nstruct
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        return done("vec_ldst_multi", ("ld" if L else "st") + base[2:] + f"_{rpt}")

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

    # ---- NEON: three-same multiply / multiply-accumulate ----------------
    if (word & 0x3F20FC00) in (0x0E209C00, 0x0E209400, 0x2E209400):
        size = (word >> 22) & 3
        if size == 3:
            return done("unsupported", ".inst", False)
        kind_name = {0x0E209C00: "mul", 0x0E209400: "mla", 0x2E209400: "mls"}[(word & 0x3F20FC00)]
        i.size = 8 << size
        i.option = (word >> 30) & 1
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_mul", kind_name)

    # ---- NEON: logical (AND/BIC/ORR/ORN/EOR/BSL/BIT/BIF) ------------------
    if (word & 0x9F20FC00) == 0x0E201C00:
        u = (word >> 29) & 1
        sz = (word >> 22) & 3
        names = [["and", "bic", "orr", "orn"], ["eor", "bsl", "bit", "bif"]][u][sz]
        i.option = (word >> 30) & 1
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        i.size = 8
        return done("vec_logic", names)

    # ---- NEON: compares (three-same) --------------------------------------
    if (word & 0x3F20FC00) in (0x0E208C00, 0x2E208C00, 0x0E203400, 0x2E203400,
                                0x0E203C00, 0x2E203C00):
        size = (word >> 22) & 3
        if size == 3 and not ((word >> 30) & 1):
            return done("unsupported", ".inst", False)
        names = {0x0E208C00: "cmtst", 0x2E208C00: "cmeq", 0x0E203400: "cmgt",
                 0x2E203400: "cmhi", 0x0E203C00: "cmge", 0x2E203C00: "cmhs"}[(word & 0x3F20FC00)]
        i.size = 8 << size
        i.option = (word >> 30) & 1
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_cmp", names)

    # ---- NEON: min/max (three-same) ---------------------------------------
    if (word & 0x3F20FC00) in (0x0E206400, 0x2E206400, 0x0E206C00, 0x2E206C00):
        size = (word >> 22) & 3
        if size == 3:
            return done("unsupported", ".inst", False)
        names = {0x0E206400: "smax", 0x2E206400: "umax", 0x0E206C00: "smin", 0x2E206C00: "umin"}[(word & 0x3F20FC00)]
        i.size = 8 << size
        i.option = (word >> 30) & 1
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_minmax", names)

    # ---- FP: vector three-same (FADD/FSUB/FMUL/FDIV/FMLA/FMLS/FCM*) ------
    fp3_names = {
        0x0E20D400: "fadd", 0x0EA0D400: "fsub", 0x2E20DC00: "fmul",
        0x2E20FC00: "fdiv", 0x0E20CC00: "fmla", 0x0EA0CC00: "fmls",
        0x0E20E400: "fcmeq", 0x2E20E400: "fcmge", 0x2EA0E400: "fcmgt",
        0x0E20F400: "fmax", 0x0EA0F400: "fmin",
        0x0E20C400: "fmaxnm", 0x0EA0C400: "fminnm",
        0x2E20D400: "faddp", 0x2E20F400: "fmaxp", 0x2EA0F400: "fminp",
        0x2E20C400: "fmaxnmp", 0x2EA0C400: "fminnmp",
    }.get(word & 0xBFA0FC00)
    if fp3_names:
        sz = (word >> 22) & 1
        q = (word >> 30) & 1
        if sz == 1 and not q:
            return done("unsupported", ".inst", False)
        i.size = 32 << sz
        i.option = q
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        if fp3_names.startswith("fc"):
            kname = "vec_fp_cmp"
        elif fp3_names in ("fmax", "fmin", "fmaxnm", "fminnm"):
            kname = "vec_fp_minmax"
        elif fp3_names in ("faddp", "fmaxp", "fminp", "fmaxnmp", "fminnmp"):
            kname = "vec_fp_pair"
        else:
            kname = "vec_fp_bin"
        return done(kname, fp3_names)

    # ---- FP: vector two-register miscellaneous (FABS/FNEG/FSQRT/FCVTZ) ---
    if (word & 0x9FBE0C00) == 0x0EA00800:
        u = (word >> 29) & 1
        sz2 = (word >> 22) & 1
        if True:
            opcode = (word >> 12) & 0x1F
            fp_names = {(0, 15): "fabs", (1, 15): "fneg", (1, 31): "fsqrt",
                        (0, 27): "fcvtzs", (1, 27): "fcvtzu"}.get((u, opcode))
            if fp_names:
                q = (word >> 30) & 1
                if sz2 == 1 and not q:
                    return done("unsupported", ".inst", False)
                i.size = 32 << sz2
                i.option = q
                i.rd = word & 31
                i.rn = (word >> 5) & 31
                return done("vec_fp_misc", fp_names)

    # ---- FP: vector int/float conversion and rounding ---------------------
    fp_rk = {
        0x0E21D800: "scvtf", 0x2E21D800: "ucvtf",
        0x0E218800: "frintn", 0x0EA18800: "frintp", 0x0E219800: "frintm",
        0x0EA19800: "frintz", 0x2E218800: "frinta", 0x2E219800: "frintx",
        0x2EA19800: "frinti",
    }.get(word & 0xBFBFFC00)
    if fp_rk:
        sz = (word >> 22) & 1
        q = (word >> 30) & 1
        if sz == 1 and not q:
            return done("unsupported", ".inst", False)
        i.size = 32 << sz
        i.option = q
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        return done("vec_fp_cvt_int" if fp_rk in ("scvtf", "ucvtf") else "vec_fp_rint", fp_rk)

    # ---- FP: vector across reductions (FMAXV/FMINV/FMAXNMV/FMINNMV) ------
    if (word & 0xFFFFFC00) in (0x6E30C800, 0x6EB0C800, 0x6E30F800, 0x6EB0F800):
        ac_names = {0x6E30C800: "fmaxnmv", 0x6EB0C800: "fminnmv",
                    0x6E30F800: "fmaxv", 0x6EB0F800: "fminv"}[word & 0xFFFFFC00]
        i.size = 32
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        return done("vec_fp_across", ac_names)

    # ---- FP: vector FCVTN/FCVTL (single <-> double) ----------------------
    if (word & 0xBFBFFC00) in (0x0E216800, 0x0E217800):
        if ((word >> 22) & 1) == 0:
            return done("unsupported", ".inst", False)
        q = (word >> 30) & 1
        i.size = 32
        i.option = q
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        is_l = (word & 0xBFBFFC00) == 0x0E217800
        return done("vec_fcvtl" if is_l else "vec_fcvtn", "fcvtl" if is_l else "fcvtn")

    # ---- NEON: saturating add/sub (three-same) ---------------------------
    sat3 = {0x0E200C00: "sqadd", 0x2E200C00: "uqadd",
            0x0E202C00: "sqsub", 0x2E202C00: "uqsub"}.get(word & 0xBF20FC00)
    if sat3:
        size = (word >> 22) & 3
        q = (word >> 30) & 1
        if size == 3 and not q:
            return done("unsupported", ".inst", False)
        i.size = 8 << size
        i.option = q
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_sat_bin", sat3)

    # ---- NEON: absolute difference and accumulate (three-same) -----------
    abd = {0x0E207400: "sabd", 0x2E207400: "uabd",
           0x0E207C00: "saba", 0x2E207C00: "uaba"}.get(word & 0xBF20FC00)
    if abd:
        size = (word >> 22) & 3
        q = (word >> 30) & 1
        if size == 3 and not q:
            return done("unsupported", ".inst", False)
        i.size = 8 << size
        i.option = q
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_abd", abd)

    # ---- NEON: halving add/subtract (three-same) --------------------------
    halve = {0x0E200400: "shadd", 0x2E200400: "uhadd",
             0x0E201400: "srhadd", 0x2E201400: "urhadd",
             0x0E202400: "shsub", 0x2E202400: "uhsub"}.get(word & 0xBF20FC00)
    if halve:
        size = (word >> 22) & 3
        q = (word >> 30) & 1
        if size == 3 and not q:
            return done("unsupported", ".inst", False)
        i.size = 8 << size
        i.option = q
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_halve", halve)

    # ---- NEON: add/subtract returning high narrow (three-different) --------
    narrow_high = {0x0E204000: "addhn", 0x2E204000: "raddhn",
                   0x0E206000: "subhn", 0x2E206000: "rsubhn"}.get(word & 0xBF20FC00)
    if narrow_high:
        size = (word >> 22) & 3
        if size == 3:
            return done("unsupported", ".inst", False)
        q = (word >> 30) & 1
        i.size = 8 << size
        i.option = q
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_narrow_high", narrow_high)

    # ---- NEON: saturating doubling multiply high (three-same) -------------
    qdmul = {0x0E20B400: "sqdmulh", 0x2E20B400: "sqrdmulh"}.get(word & 0xBF20FC00)
    if qdmul:
        size = (word >> 22) & 3
        if size not in (1, 2):
            return done("unsupported", ".inst", False)
        q = (word >> 30) & 1
        i.size = 8 << size
        i.option = q
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_qdmulh", qdmul)

    # ---- NEON: widening three-different arithmetic -------------------------
    widen = {
        0x0E200000: "saddl", 0x2E200000: "uaddl",
        0x0E201000: "saddw", 0x2E201000: "uaddw",
        0x0E202000: "ssubl", 0x2E202000: "usubl",
        0x0E203000: "ssubw", 0x2E203000: "usubw",
        0x0E205000: "sabal", 0x2E205000: "uabal",
        0x0E207000: "sabdl", 0x2E207000: "uabdl",
        0x0E208000: "smlal", 0x2E208000: "umlal",
        0x0E20A000: "smlsl", 0x2E20A000: "umlsl",
        0x0E20C000: "smull", 0x2E20C000: "umull",
    }.get(word & 0xBF20FC00)
    if widen:
        size = (word >> 22) & 3
        if size == 3:
            return done("unsupported", ".inst", False)
        i.size = 8 << size
        i.option = (word >> 30) & 1
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_widen3", widen)

    # ---- NEON: permutes (ZIP/UZP/TRN) and pairwise ADDP -------------------
    perm = {0x0E003800: "zip1", 0x0E007800: "zip2", 0x0E001800: "uzp1",
            0x0E005800: "uzp2", 0x0E002800: "trn1", 0x0E006800: "trn2",
            0x0E20BC00: "addp"}.get(word & 0xBF20FC00)
    if perm:
        size = (word >> 22) & 3
        q = (word >> 30) & 1
        if size == 3 and not q:
            return done("unsupported", ".inst", False)
        i.size = 8 << size
        i.option = q
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_addp" if perm == "addp" else "vec_perm", perm)

    # ---- NEON: dot product (SDOT/UDOT) -----------------------------------
    if (word & 0xBF20FC00) in (0x0E009400, 0x2E009400):
        q = (word >> 30) & 1
        i.option = q
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_dot", "udot" if (word & 0x20000000) else "sdot")

    # ---- NEON: dot product by element (SDOT/UDOT indexed) -----------------
    if (word & 0x9FC0F700) == 0x0F80E000:
        q = (word >> 30) & 1
        index = ((word >> 21) & 1) | (((word >> 11) & 1) << 1)
        i.option = q
        i.imm = index
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_dot_idx", "udot" if (word & 0x20000000) else "sdot")

    # ---- NEON: complex add (FCADD) ---------------------------------------
    if (word & 0xBF20EC00) == 0x2E00E400:
        q = (word >> 30) & 1
        size = (word >> 22) & 3
        if size not in (2, 3) or (size == 3 and not q):
            return done("unsupported", ".inst", False)
        i.option = q
        i.size = 32 if size == 2 else 64
        i.imm = (word >> 12) & 1   # 0 = 90, 1 = 270
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_fcadd", "fcadd")

    # ---- NEON: complex multiply-accumulate (FCMLA) ------------------------
    if (word & 0xBF20E400) == 0x2E00C400:
        q = (word >> 30) & 1
        size = (word >> 22) & 3
        if size not in (2, 3) or (size == 3 and not q):
            return done("unsupported", ".inst", False)
        i.option = q
        i.size = 32 if size == 2 else 64
        i.imm = (word >> 11) & 3
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_fcmla", "fcmla")

    # ---- NEON: AES crypto (AESE/AESD/AESMC/AESIMC) -----------------------
    _aes_base = word & 0xFFFFFC00
    if _aes_base in (0x4E284800, 0x4E285800, 0x4E286800, 0x4E287800):
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.imm = {0x4E284800: 0, 0x4E285800: 1, 0x4E286800: 2, 0x4E287800: 3}[_aes_base]
        return done("vec_aes", ("aese", "aesd", "aesmc", "aesimc")[i.imm])

    # ---- NEON: SHA crypto -------------------------------------------------
    if (word & 0xFFE0FC00) == 0x5E000000:
        op = (word >> 12) & 7
        names = ["sha1c", "sha1p", "sha1m", "sha1su0", "sha256h", "sha256h2", "sha256su1"]
        if op < len(names):
            i.rd = word & 31
            i.rn = (word >> 5) & 31
            i.rm = (word >> 16) & 31
            i.imm = op
            return done("vec_sha", names[op])
    if (word & 0xFFFFFC00) in (0x5E280800, 0x5E281800, 0x5E282800):
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = 0
        i.imm = {0x5E280800: 7, 0x5E281800: 8, 0x5E282800: 9}[(word & 0xFFFFFC00)]
        return done("vec_sha", ("sha1h", "sha1su1", "sha256su0")[i.imm - 7])

    # ---- NEON: EXT (extract vector from pair) -----------------------------
    if (word & 0xBFE08400) == 0x2E000000:
        q = (word >> 30) & 1
        imm4 = (word >> 11) & 0xF
        if not q and (imm4 & 8):
            return done("unsupported", ".inst", False)
        i.option = q
        i.imm = imm4
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_ext", "ext")

    # ---- NEON: table lookup (TBL/TBX) ------------------------------------
    if (word & 0xBFE08C00) in (0x0E000000, 0x0E001000):
        q = (word >> 30) & 1
        i.option = q
        i.nregs = ((word >> 13) & 3) + 1
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_tbl", "tbx" if (word & 0x1000) else "tbl")

    # ---- NEON: across-vector reductions (ADDV/SMAXV/UMINV/SADDLV...) -----
    if (word & 0x9F3E0C00) == 0x0E300800:
        u = (word >> 29) & 1
        sz = (word >> 22) & 3
        q = (word >> 30) & 1
        opc = (word >> 12) & 0x1F
        nm = {
            (0, 27): "addv", (0, 10): "smaxv", (0, 26): "sminv",
            (1, 10): "umaxv", (1, 26): "uminv",
            (0, 3): "saddlv", (1, 3): "uaddlv",
        }.get((u, opc))
        if nm:
            if sz == 3 or (sz == 2 and not q):
                return done("unsupported", ".inst", False)
            i.size = 8 << sz
            i.option = q
            i.rd = word & 31
            i.rn = (word >> 5) & 31
            return done("vec_across", nm)

    # ---- NEON: two-register miscellaneous --------------------------------
    if (word & 0x9F3E0C00) == 0x0E200800:
        u = (word >> 29) & 1
        sz = (word >> 22) & 3
        q = (word >> 30) & 1
        op = (word >> 12) & 0x1F
        names = {
            (0, 0): "rev64", (1, 0): "rev32", (0, 1): "rev16",
            (0, 4): "cls", (1, 4): "clz", (0, 5): "cnt", (1, 5): "not",
            (0, 8): "cmgt_zero", (1, 8): "cmge_zero", (0, 9): "cmeq_zero",
            (1, 9): "cmle_zero", (0, 10): "cmlt_zero",
            (0, 11): "abs", (1, 11): "neg", (0, 18): "xtn",
            (0, 7): "sqabs", (1, 7): "sqneg",
            (0, 3): "suqadd", (1, 3): "usqadd",
            (0, 20): "sqxtn", (1, 20): "uqxtn", (1, 18): "sqxtun",
            (0, 2): "saddlp", (1, 2): "uaddlp",
            (0, 6): "sadalp", (1, 6): "uadalp",
        }.get((u, op))
        if names is None:
            return done("unsupported", ".inst", False)
        if names in ("saddlp", "uaddlp", "sadalp", "uadalp"):
            if sz == 3:
                return done("unsupported", ".inst", False)
            i.size = 8 << sz
            i.option = q
            i.rd = word & 31
            i.rn = (word >> 5) & 31
            return done("vec_pair_long", names)
        if names == "xtn":
            if sz == 3:
                return done("unsupported", ".inst", False)
            i.size = 8 << sz
            i.option = q
            i.rd = word & 31
            i.rn = (word >> 5) & 31
            return done("vec_xtn", "xtn")
        if names in ("sqxtn", "uqxtn", "sqxtun"):
            if sz == 3:
                return done("unsupported", ".inst", False)
            i.size = 8 << sz
            i.option = q
            i.rd = word & 31
            i.rn = (word >> 5) & 31
            return done("vec_satnarrow", names)
        if names == "rev64" and sz == 3:
            return done("unsupported", ".inst", False)
        if names == "rev32" and sz >= 2:
            return done("unsupported", ".inst", False)
        if names in ("rev16", "cnt", "not") and sz != 0:
            return done("unsupported", ".inst", False)
        if sz == 3 and not q:
            return done("unsupported", ".inst", False)
        i.size = 8 << sz
        i.option = q
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        return done("vec_misc", names)

    # ---- NEON: modified immediate (MOVI/MVNI/ORR/BIC) --------------------
    if (word & 0x9FF80C00) == 0x0F000400:
        q = (word >> 30) & 1
        op = (word >> 29) & 1
        imm8 = (((word >> 16) & 7) << 5) | ((word >> 5) & 31)
        cmode = (word >> 12) & 15
        bits = 0
        elem = 0
        kind_name = None
        if (cmode & 0xC) == 0x0:
            bits = 32
            elem = (imm8 << (8 * ((cmode >> 1) & 3))) & 0xFFFFFFFF
            kind_name = ("orr_imm" if op else "movi") if not (cmode & 1) else ("bic_imm" if op else "mvni")
        elif (cmode & 0xD) == 0x8:
            bits = 16
            elem = (imm8 << (8 * (cmode & 1))) & 0xFFFF
            kind_name = ("orr_imm" if op else "movi") if not (cmode & 1) else ("bic_imm" if op else "mvni")
        elif cmode == 12 or cmode == 13:
            bits = 32
            sh = 16 if (cmode & 1) else 8
            elem = (((imm8 << sh) | ((1 << sh) - 1)) & 0xFFFFFFFF)
            kind_name = "mvni" if op else "movi"
        elif cmode == 14:
            bits = 8
            elem = imm8
            kind_name = "movi"
        elif cmode == 15 and op == 0:
            bits = 64
            elem = imm8
            kind_name = "movi"
        if kind_name is None:
            return done("unsupported", ".inst", False)
        if bits == 64 and not q:
            # MOVI Dd, #imm is a 64-bit scalar move: same byte pattern.
            pass
        i.size = bits
        i.imm = elem
        i.option = q
        i.rd = word & 31
        return done("vec_movi", kind_name)

    # ---- NEON: Advanced SIMD copy (DUP element, INS, UMOV) ---------------
    if (word & 0xFFE0FC00) == 0x4E001C00:  # INS (general)
        imm5 = (word >> 16) & 31
        if (imm5 & 15) == 0:
            return done("unsupported", ".inst", False)
        size = (imm5 & -imm5).bit_length() - 1
        i.size = 8 << size
        i.imm = imm5 >> (size + 1)
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        return done("vec_copy", "ins")
    if (word & 0xBFE0FC00) == 0x0E000400:  # DUP (element)
        imm5 = (word >> 16) & 31
        if (imm5 & 15) == 0:
            return done("unsupported", ".inst", False)
        size = (imm5 & -imm5).bit_length() - 1
        q = (word >> 30) & 1
        if size == 3 and not q:
            return done("unsupported", ".inst", False)
        i.size = 8 << size
        i.imm = imm5 >> (size + 1)
        i.option = q
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        return done("vec_copy", "dup_elem")
    if (word & 0xBFE0FC00) == 0x0E003C00:  # UMOV
        imm5 = (word >> 16) & 31
        if (imm5 & 15) == 0:
            return done("unsupported", ".inst", False)
        size = (imm5 & -imm5).bit_length() - 1
        q = (word >> 30) & 1
        if (q == 1) != (size == 3):
            return done("unsupported", ".inst", False)
        i.size = 8 << size
        i.imm = imm5 >> (size + 1)
        i.sf = q
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        return done("vec_copy", "umov")
    if (word & 0xBFE0FC00) == 0x0E002C00:  # SMOV
        imm5 = (word >> 16) & 31
        if (imm5 & 15) == 0:
            return done("unsupported", ".inst", False)
        size = (imm5 & -imm5).bit_length() - 1
        q = (word >> 30) & 1
        if size == 3 or (q == 0 and size > 1):
            return done("unsupported", ".inst", False)
        i.size = 8 << size
        i.imm = imm5 >> (size + 1)
        i.sf = q
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        return done("vec_copy", "smov")

    # ---- NEON: shift right narrow (SHRN/RSHRN, immediate) -----------------
    if (word & 0xBF80FC00) in (0x0F008400, 0x0F008C00):
        immh = (word >> 19) & 0xF
        immb = (word >> 16) & 7
        if immh == 0 or (immh & 8):
            return done("unsupported", ".inst", False)
        esize = 8 << (immh.bit_length() - 1)
        imm7 = (immh << 3) | immb
        shift = 2 * esize - imm7
        if shift < 1 or shift > esize:
            return done("unsupported", ".inst", False)
        i.size = esize
        i.option = (word >> 30) & 1
        i.imm = shift
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        return done("vec_shrn", "rshrn" if (word & 0x800) else "shrn")

    # ---- NEON: shift by immediate (SHL/SSHR/USHR) ------------------------
    if (word & 0xBF80FC00) == 0x0F005400 or (word & 0x9F80FC00) == 0x0F000400:
        immh = (word >> 19) & 0xF
        immb = (word >> 16) & 7
        if immh == 0:
            return done("unsupported", ".inst", False)
        esize = 8 << (immh.bit_length() - 1)
        q = (word >> 30) & 1
        if esize == 64 and not q:
            return done("unsupported", ".inst", False)
        imm7 = (immh << 3) | immb
        if (word & 0xBF80FC00) == 0x0F005400:
            kind_name = "shl"
            shift = imm7 - esize
            if shift < 0 or shift >= esize:
                return done("unsupported", ".inst", False)
        else:
            kind_name = "ushr" if ((word >> 29) & 1) else "sshr"
            shift = 2 * esize - imm7
            if shift < 1 or shift > esize:
                return done("unsupported", ".inst", False)
        i.size = esize
        i.option = q
        i.imm = shift
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        return done("vec_shift_imm", kind_name)

    # ---- NEON: rounding shift right by immediate (SRSHR/URSHR) -----------
    if (word & 0x9F80FC00) == 0x0F002400:
        immh = (word >> 19) & 0xF
        immb = (word >> 16) & 7
        if immh == 0:
            return done("unsupported", ".inst", False)
        esize = 8 << (immh.bit_length() - 1)
        q = (word >> 30) & 1
        if esize == 64 and not q:
            return done("unsupported", ".inst", False)
        shift = 2 * esize - ((immh << 3) | immb)
        if shift < 1 or shift > esize:
            return done("unsupported", ".inst", False)
        i.size = esize
        i.option = q
        i.imm = shift
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        return done("vec_shift_round", "urshr" if ((word >> 29) & 1) else "srshr")

    # ---- NEON: variable shift (SSHL/USHL, vector) -------------------------
    if (word & 0xBF20FC00) in (0x0E204400, 0x2E204400):
        size = (word >> 22) & 3
        q = (word >> 30) & 1
        if size == 3 and not q:
            return done("unsupported", ".inst", False)
        i.size = 8 << size
        i.option = q
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        return done("vec_shift_reg", "ushl" if (word & 0x20000000) else "sshl")

    # ---- NEON: shift left long (SSHLL/USHLL, immediate) -------------------
    if (word & 0xBF80FC00) in (0x0F00A400, 0x2F00A400):
        immh = (word >> 19) & 0xF
        immb = (word >> 16) & 7
        if immh == 0 or (immh & 8):
            return done("unsupported", ".inst", False)
        esize = 8 << (immh.bit_length() - 1)
        shift = ((immh << 3) | immb) - esize
        if shift < 0 or shift >= esize:
            return done("unsupported", ".inst", False)
        part = (word >> 30) & 1
        i.size = esize
        i.option = part
        i.imm = shift
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        base = "ushll" if (word & 0x20000000) else "sshll"
        return done("vec_shift_long", base + ("2" if part else ""))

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

    # ---- Floating point: FCSEL and FCCMP ----------------------------------
    if (word & 0xFF200C00) == 0x1E200C00:
        ftype = (word >> 22) & 3
        if ftype > 1:
            return done("unsupported", ".inst", False)
        i.ftype = ftype
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        i.cond = (word >> 12) & 0xF
        return done("fcsel", "fcsel")
    if (word & 0xFF200C10) == 0x1E200400:
        ftype = (word >> 22) & 3
        if ftype > 1:
            return done("unsupported", ".inst", False)
        i.ftype = ftype
        i.rn = (word >> 5) & 31
        i.rm = (word >> 16) & 31
        i.cond = (word >> 12) & 0xF
        i.imm = word & 0xF
        return done("fccmp", "fccmp")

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

    # ---- Floating point: scalar immediate move (FMOV Sd/Dd, #imm) --------
    if (word & 0xFF201FE0) == 0x1E201000:
        ftype = (word >> 22) & 3
        if ftype not in (0, 1):
            return done("unsupported", ".inst", False)
        imm8 = (word >> 13) & 0xFF
        i.ftype = ftype
        i.rd = word & 31
        i.imm = expand_fp_imm(imm8, 32 << ftype)
        return done("fp_mov_imm", "fmov")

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
        frint = {8: "frintn", 9: "frintp", 10: "frintm", 11: "frintz", 12: "frinta",
                 13: "frintx", 14: "frinti"}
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

    if (word & 0xFF000000) in (0x3C000000, 0x7C000000, 0xBC000000, 0xFC000000):
        szf = (word >> 30) & 3
        opc = (word >> 22) & 3
        sub = (word >> 10) & 3
        is_vec = (szf == 0 and opc in (2, 3))
        is_scalar = (szf in (2, 3) and opc in (0, 1))
        if is_vec or is_scalar:
            if is_vec:
                i.size = 16
                is_load = opc == 3
            else:
                i.size = 4 if szf == 2 else 8
                i.ftype = szf - 2
                is_load = opc == 1
            i.rd = word & 31
            i.rn = (word >> 5) & 31
            i.sp_rn = True
            nm_base = "ldr" if is_load else "str"
            if sub == 2:
                if ((word >> 21) & 1) != 1:
                    return done("unsupported", ".inst", False)
                i.rm = (word >> 16) & 31
                i.option = (word >> 13) & 7
                sbit = (word >> 12) & 1
                i.shift_amt = (i.size.bit_length() - 1) if sbit else 0
                if is_vec:
                    return done("vec_ldst_reg", nm_base)
                return done("fpld_reg" if is_load else "fpst_reg", nm_base)
            i.imm = sext((word >> 12) & 0x1FF, 9)
            if sub == 0:
                nm_base = "ldur" if is_load else "stur"
            elif sub == 1:
                i.wback = 2
            elif sub == 3:
                i.wback = 1
            else:
                return done("unsupported", ".inst", False)
            if is_vec:
                return done("vec_ldst", nm_base)
            return done("fpld" if is_load else "fpst", nm_base)
        return done("unsupported", ".inst", False)

    # ---- LSE atomics: CAS family ------------------------------------------
    if (word & 0xBFA07C00) == 0x88A07C00:
        size = (word >> 30) & 3
        if size not in (2, 3):
            return done("unsupported", ".inst", False)
        l = (word >> 22) & 1
        o0 = (word >> 15) & 1
        nm = "cas" + ("a" if l else "") + ("l" if o0 else "")
        i.size = 4 << (size - 2)
        i.sf = 1 if size == 3 else 0
        i.rm = (word >> 16) & 31   # Rs: compare and loaded value
        i.rd = word & 31           # Rt: new value
        i.rn = (word >> 5) & 31
        return done("cas", nm)

    # ---- LSE atomics: LDADD/SWP/LDAPR -------------------------------------
    if (word & 0xBF200C00) == 0xB8200000:
        size = (word >> 30) & 3
        a = (word >> 23) & 1
        r = (word >> 22) & 1
        rs = (word >> 16) & 31
        o3 = (word >> 15) & 1
        opc = (word >> 12) & 7
        i.size = 1 << size
        i.sf = 1 if size == 3 else 0
        i.rm = rs
        i.rd = word & 31
        i.rn = (word >> 5) & 31
        ar = ("a" if a else "") + ("l" if r else "")
        if o3 == 0:
            base = ["add", "clr", "eor", "set", "smax", "smin", "umax", "umin"][opc]
            return done("atomic_rmw", "ld" + base + ar)
        if opc == 0:
            return done("atomic_rmw", "swp" + ar)
        if opc == 4 and a == 1 and r == 0 and rs == 31:
            return done("ldapr", "ldapr" + {0: "b", 1: "h", 2: "", 3: ""}[size])
        return done("unsupported", ".inst", False)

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
    if ((word >> 27) & 7) == 7 and ((word >> 26) & 1) == 0 and ((word >> 25) & 1) == 0:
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

    # Conditional compare (CCMP/CCMN): bits 29..21 = 1 11010010, bit10 = 0
    # bit30 op: 1 = CCMP, 0 = CCMN. bit11: 1 = immediate, 0 = register.
    if (word & 0x3FE00400) == 0x3A400000:
        op = (word >> 30) & 1
        i.cond = (word >> 12) & 15
        i.rm = (word >> 16) & 31
        i.rn = (word >> 5) & 31
        i.imm = word & 15
        i.option = (word >> 11) & 1  # 1 = immediate (rm field is imm5)
        return done("ccmp", "ccmp" if op else "ccmn")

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
        crc = {
            0x1AC04000: ("crc32b", 1, 0), 0x1AC04400: ("crc32h", 2, 0),
            0x1AC04800: ("crc32w", 4, 0), 0x9AC04C00: ("crc32x", 8, 0),
            0x1AC05000: ("crc32cb", 1, 1), 0x1AC05400: ("crc32ch", 2, 1),
            0x1AC05800: ("crc32cw", 4, 1), 0x9AC05C00: ("crc32cx", 8, 1),
        }.get(word & 0xFFE0FC00)
        if crc:
            crc_name, nbytes, castagnoli = crc
            i.rd = word & 31
            i.imm = nbytes
            i.option = castagnoli
            return done("crc32", crc_name)
        table = {2: "udiv", 3: "sdiv", 8: "lslv", 9: "lsrv", 10: "asrv", 11: "rorv"}
        if opcode in table:
            return done(table[opcode], table[opcode])
        return done("unsupported", ".inst", False)

    # Pointer authentication (PAC/AUT/XPAC) on a register: treat as no-op.
    if (word & 0xFFFFFC00) == 0xDAC10000:
        i.rd = word & 31
        return done("nop", "pac")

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
