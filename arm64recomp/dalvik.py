"""Dalvik (DEX) bytecode disassembler for the common instruction formats."""
from __future__ import annotations

from .dex import DexFile, DexMethod


def _s4(v: int) -> int:
    return v - 16 if v & 8 else v


def _s8(v: int) -> int:
    return v - 256 if v & 0x80 else v


def _s16(v: int) -> int:
    return v - 0x10000 if v & 0x8000 else v


def _s32(v: int) -> int:
    return v - 0x100000000 if v & 0x80000000 else v


def _s64(v: int) -> int:
    return v - (1 << 64) if v & (1 << 63) else v


def _build_table() -> dict[int, tuple[str, str, int]]:
    t: dict[int, tuple[str, str, int]] = {}

    def add(op: int, name: str, fmt: str, width: int = 1) -> None:
        t[op] = (name, fmt, width)

    add(0x00, "nop", "10x")
    add(0x01, "move", "12x")
    add(0x02, "move/from16", "22x", 2)
    add(0x03, "move/16", "32x", 3)
    add(0x04, "move-wide", "12x")
    add(0x05, "move-wide/from16", "22x", 2)
    add(0x06, "move-wide/16", "32x", 3)
    add(0x07, "move-object", "12x")
    add(0x08, "move-object/from16", "22x", 2)
    add(0x09, "move-object/16", "32x", 3)
    add(0x0a, "move-result", "11x")
    add(0x0b, "move-result-wide", "11x")
    add(0x0c, "move-result-object", "11x")
    add(0x0d, "move-exception", "11x")
    add(0x0e, "return-void", "10x")
    add(0x0f, "return", "11x")
    add(0x10, "return-wide", "11x")
    add(0x11, "return-object", "11x")
    add(0x12, "const/4", "11n")
    add(0x13, "const/16", "21s", 2)
    add(0x14, "const", "31i", 3)
    add(0x15, "const/high16", "21h", 2)
    add(0x16, "const-wide/16", "21s", 2)
    add(0x17, "const-wide/32", "31i", 3)
    add(0x18, "const-wide", "51l", 5)
    add(0x19, "const-wide/high16", "21h", 2)
    add(0x1a, "const-string", "21c", 2)
    add(0x1b, "const-string/jumbo", "31c", 3)
    add(0x1c, "const-class", "21c", 2)
    add(0x1d, "monitor-enter", "11x")
    add(0x1e, "monitor-exit", "11x")
    add(0x1f, "check-cast", "21c", 2)
    add(0x20, "instance-of", "22c", 2)
    add(0x21, "array-length", "12x")
    add(0x22, "new-instance", "21c", 2)
    add(0x23, "new-array", "22c", 2)
    add(0x24, "filled-new-array", "35c", 3)
    add(0x25, "filled-new-array/range", "3rc", 3)
    add(0x26, "fill-array-data", "31t", 3)
    add(0x27, "throw", "11x")
    add(0x28, "goto", "10t")
    add(0x29, "goto/16", "20t", 2)
    add(0x2a, "goto/32", "30t", 3)
    add(0x2b, "packed-switch", "31t", 3)
    add(0x2c, "sparse-switch", "31t", 3)
    for i, name in enumerate(["cmpl-float", "cmpg-float", "cmpl-double", "cmpg-double", "cmp-long"]):
        add(0x2d + i, name, "23x", 2)
    for i, name in enumerate(["if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le"]):
        add(0x32 + i, name, "22t", 2)
    for i, name in enumerate(["if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez"]):
        add(0x38 + i, name, "21t", 2)
    arrays = ["aget", "aget-wide", "aget-object", "aget-boolean", "aget-byte", "aget-char",
              "aget-short", "aput", "aput-wide", "aput-object", "aput-boolean", "aput-byte",
              "aput-char", "aput-short"]
    for i, name in enumerate(arrays):
        add(0x44 + i, name, "23x", 2)
    igets = ["iget", "iget-wide", "iget-object", "iget-boolean", "iget-byte", "iget-char",
             "iget-short", "iput", "iput-wide", "iput-object", "iput-boolean", "iput-byte",
             "iput-char", "iput-short"]
    for i, name in enumerate(igets):
        add(0x52 + i, name, "22c", 2)
    sgets = ["sget", "sget-wide", "sget-object", "sget-boolean", "sget-byte", "sget-char",
             "sget-short", "sput", "sput-wide", "sput-object", "sput-boolean", "sput-byte",
             "sput-char", "sput-short"]
    for i, name in enumerate(sgets):
        add(0x60 + i, name, "21c", 2)
    invokes = {0x6e: "invoke-virtual", 0x6f: "invoke-super", 0x70: "invoke-direct",
               0x71: "invoke-static", 0x72: "invoke-interface"}
    for op, name in invokes.items():
        add(op, name, "35c", 3)
    rinvokes = {0x74: "invoke-virtual/range", 0x75: "invoke-super/range",
                0x76: "invoke-direct/range", 0x77: "invoke-static/range",
                0x78: "invoke-interface/range"}
    for op, name in rinvokes.items():
        add(op, name, "3rc", 3)
    add(0xfa, "invoke-polymorphic", "45cc", 4)
    add(0xfb, "invoke-polymorphic/range", "4rcc", 4)
    add(0xfc, "invoke-custom", "35c", 3)
    add(0xfd, "invoke-custom/range", "3rc", 3)
    add(0xfe, "const-method-handle", "21c", 2)
    add(0xff, "const-method-type", "21c", 2)
    binops = ["add-int", "sub-int", "mul-int", "div-int", "rem-int", "and-int", "or-int",
              "xor-int", "shl-int", "shr-int", "ushr-int",
              "add-long", "sub-long", "mul-long", "div-long", "rem-long", "and-long",
              "or-long", "xor-long", "shl-long", "shr-long", "ushr-long",
              "add-float", "sub-float", "mul-float", "div-float", "rem-float",
              "add-double", "sub-double", "mul-double", "div-double", "rem-double"]
    for i, name in enumerate(binops):
        add(0x90 + i, name, "23x", 2)
        add(0xb0 + i, name + "/2addr", "12x")
    lit16 = ["add-int/lit16", "rsub-int", "mul-int/lit16", "div-int/lit16", "rem-int/lit16",
             "and-int/lit16", "or-int/lit16", "xor-int/lit16"]
    for i, name in enumerate(lit16):
        add(0xd0 + i, name, "22s", 2)
    lit8 = ["add-int/lit8", "rsub-int/lit8", "mul-int/lit8", "div-int/lit8", "rem-int/lit8",
            "and-int/lit8", "or-int/lit8", "xor-int/lit8", "shl-int/lit8", "shr-int/lit8",
            "ushr-int/lit8"]
    for i, name in enumerate(lit8):
        add(0xd8 + i, name, "22b", 2)
    return t


TABLE = _build_table()


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")


def describe_index(dex: DexFile, op: int, idx: int) -> str:
    """Turn an index operand into a readable name when possible."""
    try:
        if op in (0x1a, 0x1b):
            return '"' + _escape(dex.strings[idx]) + '"'
        if op in (0x24, 0x25, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78,
                  0xfa, 0xfb):
            class_idx, proto_idx, name = dex.method_ids[idx]
            cls = dex.types[class_idx] if class_idx < len(dex.types) else "?"
            proto = dex.protos[proto_idx] if proto_idx < len(dex.protos) else "()V"
            return f"{cls}->{name}{proto}"
        if 0x52 <= op <= 0x6d:
            class_idx, type_idx, name = dex.field_ids[idx]
            cls = dex.types[class_idx] if class_idx < len(dex.types) else "?"
            typ = dex.types[type_idx] if type_idx < len(dex.types) else "?"
            return f"{cls}->{name}:{typ}"
        if 0x1c <= op <= 0x23 or op in (0xfe, 0xff):
            return dex.types[idx] if idx < len(dex.types) else f"type@{idx}"
    except (IndexError, KeyError, TypeError):
        pass
    return f"@{idx}"


def disassemble(dex: DexFile, method: DexMethod) -> list[str]:
    """Return Dalvik disassembly lines for one method."""
    units = dex.code_units(method)
    out: list[str] = []
    pc = 0
    n = len(units)
    while pc < n:
        u = units[pc]
        op = u & 0xFF
        high = (u >> 8) & 0xFF
        if u in (0x0100, 0x0200, 0x0300):
            out.append(f"{pc:04x}: .payload")
            break
        entry = TABLE.get(op)
        if entry is None:
            out.append(f"{pc:04x}: .word 0x{u:04x}  # unknown opcode 0x{op:02x}")
            pc += 1
            continue
        name, fmt, width = entry
        if pc + width > n:
            out.append(f"{pc:04x}: .word 0x{u:04x}  # truncated")
            break
        u1 = units[pc + 1] if width > 1 else 0
        u2 = units[pc + 2] if width > 2 else 0
        a4 = (u >> 8) & 0xF
        b4 = (u >> 12) & 0xF
        aa = (u >> 8) & 0xFF
        args = ""
        if fmt == "10x":
            args = ""
        elif fmt == "12x":
            args = f"v{a4}, v{b4}"
        elif fmt == "11x":
            args = f"v{aa}"
        elif fmt == "11n":
            args = f"v{a4}, #{_s4(b4)}"
        elif fmt == "10t":
            args = f"{pc + _s8(high):04x}"
        elif fmt == "20t":
            args = f"{pc + _s16(u1):04x}"
        elif fmt == "30t":
            off = _s32(u1 | (u2 << 16))
            args = f"{pc + off:08x}"
        elif fmt == "22x":
            args = f"v{aa}, v{u1}"
        elif fmt == "32x":
            args = f"v{u1}, v{u2}"
        elif fmt == "21t":
            args = f"v{aa}, {pc + _s16(u1):04x}"
        elif fmt == "21s":
            args = f"v{aa}, #{_s16(u1)}"
        elif fmt == "21h":
            val = _s16(u1)
            if name.startswith("const-wide"):
                args = f"v{aa}, #{val << 48}"
            else:
                args = f"v{aa}, #{val << 16}"
        elif fmt == "31i":
            val = _s32(u1 | (u2 << 16))
            args = f"v{aa}, #{val}"
        elif fmt == "51l":
            raw = u1 | (u2 << 16) | (units[pc + 3] << 32) | (units[pc + 4] << 48)
            args = f"v{aa}, #{_s64(raw)}"
        elif fmt == "21c":
            args = f"v{aa}, {describe_index(dex, op, u1)}"
        elif fmt == "31c":
            idx = u1 | (u2 << 16)
            args = f"v{aa}, {describe_index(dex, op, idx)}"
        elif fmt == "22c":
            args = f"v{a4}, v{b4}, {describe_index(dex, op, u1)}"
        elif fmt == "23x":
            b = u1 & 0xFF
            c = (u1 >> 8) & 0xFF
            args = f"v{aa}, v{b}, v{c}"
        elif fmt == "22t":
            args = f"v{a4}, v{b4}, {pc + _s16(u1):04x}"
        elif fmt == "22s":
            args = f"v{a4}, v{b4}, #{_s16(u1)}"
        elif fmt == "22b":
            b = u1 & 0xFF
            c = _s8((u1 >> 8) & 0xFF)
            args = f"v{aa}, v{b}, #{c}"
        elif fmt == "31t":
            args = f"v{aa}, {pc + _s32(u1 | (u2 << 16)):08x}"
        elif fmt == "35c":
            count = a4
            g = b4
            c = u2 & 0xF
            d = (u2 >> 4) & 0xF
            e = (u2 >> 8) & 0xF
            f = (u2 >> 12) & 0xF
            regs = [c, d, e, f, g][:count]
            reg_txt = ", ".join(f"v{r}" for r in regs)
            args = f"{{{reg_txt}}}, {describe_index(dex, op, u1)}"
        elif fmt == "3rc":
            count = aa
            first = u2
            regs = ", ".join(f"v{first + i}" for i in range(count))
            args = f"{{{regs}}}, {describe_index(dex, op, u1)}"
        elif fmt == "45cc":
            count = a4
            idx = u1
            proto = u2
            args = f"v{a4}, {describe_index(dex, op, idx)}, proto@{proto}"
        elif fmt == "4rcc":
            count = aa
            idx = u1
            proto = u2
            args = f"{{{count} regs from v{u2}}}, {describe_index(dex, op, idx)}"
        out.append(f"{pc:04x}: {name}" + (f" {args}" if args else ""))
        pc += width
    return out
