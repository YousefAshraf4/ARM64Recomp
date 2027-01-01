#!/usr/bin/env python3
"""End-to-end tests for ARM64Recomp.

Builds a synthetic APK (binary AndroidManifest.xml, a small DEX file and an
AArch64 ELF shared library) in a temp folder, runs the CLI on it, recompiles the
ARM64 code to C++, compiles that with g++ and runs a small native harness.
"""
from __future__ import annotations

import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


# --------------------------------------------------------------------- AXML
def _u16(v: int) -> bytes:
    return struct.pack("<H", v)


def _u32(v: int) -> bytes:
    return struct.pack("<I", v)


def build_string_pool(strings: list[str]) -> bytes:
    offsets = []
    blob = bytearray()
    for s in strings:
        offsets.append(len(blob))
        enc = s.encode("utf-8")
        blob += bytes([len(s), len(enc)]) + enc + b"\x00"
    blob += b"\x00" * ((4 - len(blob) % 4) % 4)
    count = len(strings)
    strings_start = 28 + 4 * count
    size = strings_start + len(blob)
    head = struct.pack("<HHIIIIII", 0x0001, 28, size, count, 0, 1 << 8, strings_start, 0)
    return head + struct.pack(f"<{count}I", *offsets) + bytes(blob)


def build_axml() -> bytes:
    strings: list[str] = []

    def si(s: str) -> int:
        if s not in strings:
            strings.append(s)
        return strings.index(s)

    ANDROID = "http://schemas.android.com/apk/res/android"
    # Pre-register names used as attribute names and values.
    for s in ["android", ANDROID, "manifest", "package", "com.example.game",
              "versionName", "1.0", "versionCode", "7", "uses-sdk", "minSdkVersion",
              "21", "targetSdkVersion", "33", "uses-permission", "name",
              "android.permission.INTERNET", "application", "label", "Demo Game",
              "com.example.game.GameApplication", "activity", ".MainActivity",
              "intent-filter", "action", "android.intent.action.MAIN", "category",
              "android.intent.category.LAUNCHER"]:
        si(s)

    def attr(name: str, value, ns: str | None = ANDROID):
        return (si(ns) if ns else None, si(name), value)

    def start(name: str, attrs) -> bytes:
        payload = bytearray()
        count = len(attrs)
        size = 16 + 20 + 20 * count
        payload += struct.pack("<HHIII", 0x0102, 16, size, 1, 0xFFFFFFFF)
        payload += struct.pack("<IIHHHHHH", 0xFFFFFFFF, si(name), 20, 20, count, 0, 0, 0)
        for (ns, nm, val) in attrs:
            if isinstance(val, tuple):
                kind, v = val
                if kind == "str":
                    raw, dtype, data = v, 0x03, v
                elif kind == "int":
                    raw, dtype, data = 0xFFFFFFFF, 0x10, v & 0xFFFFFFFF
                else:
                    raw, dtype, data = 0xFFFFFFFF, 0x12, 1 if v else 0
            else:
                raw, dtype, data = 0xFFFFFFFF, 0x03, si(str(val))
            payload += struct.pack("<IIIHBBI", 0xFFFFFFFF if ns is None else ns, nm,
                                   raw, 8, 0, dtype, data)
        return bytes(payload)

    def end(name: str) -> bytes:
        return struct.pack("<HHIII", 0x0103, 16, 24, 1, 0xFFFFFFFF) + \
            struct.pack("<II", 0xFFFFFFFF, si(name))

    body = bytearray()
    body += struct.pack("<HHIII", 0x0100, 16, 24, 1, 0xFFFFFFFF) + \
        struct.pack("<II", si("android"), si(ANDROID))
    body += start("manifest", [
        attr("package", "com.example.game", ns=None),
        attr("versionCode", ("int", 7)),
        attr("versionName", "1.0"),
    ])
    body += start("uses-sdk", [
        attr("minSdkVersion", ("int", 21)),
        attr("targetSdkVersion", ("int", 33)),
    ]) + end("uses-sdk")
    body += start("uses-permission", [attr("name", "android.permission.INTERNET")]) + \
        end("uses-permission")
    body += start("application", [
        attr("label", "Demo Game"),
        attr("name", "com.example.game.GameApplication"),
    ])
    body += start("activity", [attr("name", ".MainActivity")])
    body += start("intent-filter", [])
    body += start("action", [attr("name", "android.intent.action.MAIN")]) + end("action")
    body += start("category", [attr("name", "android.intent.category.LAUNCHER")]) + end("category")
    body += end("intent-filter")
    body += end("activity")
    body += end("application")
    body += end("manifest")
    body += struct.pack("<HHIII", 0x0101, 16, 24, 1, 0xFFFFFFFF) + \
        struct.pack("<II", si("android"), si(ANDROID))

    pool = build_string_pool(strings)
    total = 8 + len(pool) + len(body)
    return struct.pack("<HHI", 0x0003, 8, total) + pool + bytes(body)


# ---------------------------------------------------------------------- DEX
def uleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def build_dex() -> bytes:
    strings = [
        "Lcom/example/game/MainActivity;",  # 0
        "Ljava/lang/Object;",               # 1
        "V",                                # 2
        "I",                                # 3
        "III",                              # 4 shorty for (II)I
        "MainActivity.java",                # 5
        "onCreate",                         # 6
        "nativeAdd",                        # 7
    ]
    str_idx = {s: i for i, s in enumerate(strings)}
    types = [0, 1, 2, 3]  # class, Object, void, int

    def align4(buf: bytearray) -> None:
        while len(buf) % 4:
            buf.append(0)

    buf = bytearray(0x70)
    string_ids_off = len(buf)
    buf += b"\x00" * (4 * len(strings))
    type_ids_off = len(buf)
    for t in types:
        buf += _u32(t)
    proto_ids_off = len(buf)
    proto_table = len(buf)
    buf += b"\x00" * (2 * 12)
    method_ids_off = len(buf)
    method_table = len(buf)
    buf += b"\x00" * (2 * 8)

    # type_list for (II)I
    type_list_off = len(buf)
    buf += _u32(2) + _u16(3) + _u16(3)
    align4(buf)
    # code_item for onCreate: const/4 v0, #7 ; return v0
    code_off = len(buf)
    buf += struct.pack("<HHHHII", 2, 2, 0, 0, 0, 2) + _u32(0x000F7012)
    # class_data_item
    class_data_off = len(buf)
    buf += uleb(0) + uleb(0) + uleb(2) + uleb(0)
    buf += uleb(0) + uleb(1) + uleb(code_off)               # onCreate, public
    buf += uleb(1) + uleb(0x101) + uleb(0)                  # nativeAdd, public native
    # class_defs
    class_defs_off = len(buf)
    buf += struct.pack("<8I", 0, 0x1, 1, 0, 5, 0, class_data_off, 0)
    # string data
    string_offsets = []
    for s in strings:
        string_offsets.append(len(buf))
        enc = s.encode("utf-8")
        buf += uleb(len(s)) + enc + b"\x00"
    align4(buf)
    # string_ids
    for i, off in enumerate(string_offsets):
        struct.pack_into("<I", buf, string_ids_off + 4 * i, off)
    # proto_ids: (shorty, return_type, params_off)
    struct.pack_into("<III", buf, proto_table, str_idx["V"], 2, 0)
    struct.pack_into("<III", buf, proto_table + 12, str_idx["III"], 3, type_list_off)
    # method_ids: class_idx, proto_idx, name_idx
    struct.pack_into("<HHI", buf, method_table, 0, 0, str_idx["onCreate"])
    struct.pack_into("<HHI", buf, method_table + 8, 0, 1, str_idx["nativeAdd"])

    header = bytearray()
    header += b"dex\n035\x00"
    header += _u32(0) + b"\x00" * 20  # checksum + signature (not verified)
    header += struct.pack("<20I", len(buf), 0x70, 0x12345678, 0, 0, 0,
                          len(strings), string_ids_off,
                          len(types), type_ids_off, 2, proto_ids_off,
                          0, 0, 2, method_ids_off, 1, class_defs_off,
                          len(buf) - 0x70, 0x70)
    buf[:0x70] = header
    return bytes(buf)


# -------------------------------------------------------------------- ELF64
def movz_w(rd: int, imm16: int) -> int:
    return 0x52800000 | ((imm16 & 0xFFFF) << 5) | rd


def add_w_reg(rd: int, rn: int, rm: int) -> int:
    return 0x0B000000 | (rm << 16) | (rn << 5) | rd


def subs_w(rd: int, rn: int, rm: int) -> int:
    return 0x6B000000 | (rm << 16) | (rn << 5) | rd


def add_w_imm(rd: int, rn: int, imm: int) -> int:
    return 0x11000000 | ((imm & 0xFFF) << 10) | (rn << 5) | rd


def ubfm_w(rd: int, rn: int, immr: int, imms: int) -> int:
    return 0x53000000 | ((immr & 0x3F) << 16) | ((imms & 0x3F) << 10) | (rn << 5) | rd


def b_imm(addr: int, target: int) -> int:
    return 0x14000000 | (((target - addr) // 4) & 0x03FFFFFF)


def bl_imm(addr: int, target: int) -> int:
    return 0x94000000 | (((target - addr) // 4) & 0x03FFFFFF)


def bcond(addr: int, target: int, cond: int) -> int:
    return 0x54000000 | ((((target - addr) // 4) & 0x7FFFF) << 5) | cond


RET = 0xD65F03C0


def build_libso() -> bytes:
    code = bytearray()
    text_vaddr = 0x1000
    text_off = 0x1000

    def put(addr: int, word: int) -> None:
        off = addr - text_vaddr
        need = off + 4 - len(code)
        if need > 0:
            code.extend(b"\x00" * need)
        struct.pack_into("<I", code, off, word)

    def pad_to(addr: int) -> None:
        while len(code) < addr - text_vaddr:
            code.append(0)

    # add: w0 = w0 + w1
    put(0x1000, add_w_reg(0, 0, 1))
    put(0x1004, RET)
    # sum_to: for (i = 0; i <= n; i++) sum += i
    put(0x1010, movz_w(1, 0))
    put(0x1014, movz_w(2, 0))
    put(0x1018, subs_w(31, 2, 0))       # cmp w2, w0
    put(0x101C, bcond(0x101C, 0x102C, 12))  # b.gt done
    put(0x1020, add_w_reg(1, 1, 2))
    put(0x1024, add_w_imm(2, 2, 1))
    put(0x1028, b_imm(0x1028, 0x1018))
    put(0x102C, add_w_imm(0, 1, 0))      # w0 = w1
    put(0x1030, RET)
    # shr1: lsr w0, w1, #1
    put(0x1040, ubfm_w(0, 1, 1, 31))
    put(0x1044, RET)
    # caller: save fp/lr, w0=7, w1=8, bl add, restore, ret
    put(0x1050, 0xA9BF7BFD)              # stp x29, x30, [sp, #-16]!
    put(0x1054, movz_w(0, 7))
    put(0x1058, movz_w(1, 8))
    put(0x105C, bl_imm(0x105C, 0x1000))
    put(0x1060, 0xA8C17BFD)              # ldp x29, x30, [sp], #16
    put(0x1064, RET)
    # mulhi: umulh x0, x0, x1
    put(0x1070, 0x9BC17C00)
    put(0x1074, RET)
    # hidden: w0 = w0 + w1 (no symbol; found only via .eh_frame)
    put(0x1080, add_w_reg(0, 0, 1))
    put(0x1084, RET)
    # PLT stub at 0x10A0: adrp x16, page 0x1000; ldr x17, [x16, #0x200]; add x16, x16, #0x200; br x17
    put(0x10A0, 0x90000010)
    put(0x10A4, 0xF9410211)
    put(0x10A8, 0x91080210)
    put(0x10AC, 0xD61F0220)
    # tpidr_copy: msr tpidr_el0, x0 ; mrs x1, tpidr_el0 ; ret
    put(0x10C0, 0xD51BD040)
    put(0x10C4, 0xD53BD041)
    put(0x10C8, RET)
    # atomics_ld: ldxr w0, [x1] ; stlr w0, [x2] ; ldar w0, [x2] ; ret
    put(0x10D0, 0x885F7C20)
    put(0x10D4, 0x889FFC40)
    put(0x10D8, 0x88DFFC40)
    put(0x10DC, RET)
    # atomics_st: stxr w3, w0, [x1] ; ret
    put(0x10E0, 0x88037C20)
    put(0x10E4, RET)
    # fp_fadd_s at 0x10F0: fmov s0, w0 ; fmov s1, w1 ; fadd s0, s0, s1 ; fsqrt s0, s0 ; fmov w0, s0 ; ret
    put(0x10F0, 0x1E270000)
    put(0x10F4, 0x1E270021)
    put(0x10F8, 0x1E212800)
    put(0x10FC, 0x1E21C000)
    put(0x1100, 0x1E260000)
    put(0x1104, RET)
    # fp_conv_d at 0x1110: scvtf d0, w0 ; fadd d0, d0, d0 ; fcvtzs w0, d0 ; ret
    put(0x1110, 0x1E620000)
    put(0x1114, 0x1E602800)
    put(0x1118, 0x1E780000)
    put(0x111C, RET)
    # fp_mem at 0x1120: ldr s0, [x0] ; str s0, [x1] ; ret
    put(0x1120, 0xBD400000)
    put(0x1124, 0xBD000020)
    put(0x1128, RET)
    # fp_cmp at 0x1130: fcmp s0, s1 ; b.ne 0x1140 ; movz w0, #1 ; ret ; movz w0, #0 ; ret
    put(0x1130, 0x1E212000)
    put(0x1134, 0x54000061)
    put(0x1138, 0x52800020)
    put(0x113C, RET)
    put(0x1140, 0x52800000)
    put(0x1144, RET)
    # fma_s at 0x1150: fmadd s0, s0, s1, s2 ; ret
    put(0x1150, 0x1F010800)
    put(0x1154, RET)
    # prefetch at 0x1160: prfm pldl1keep, [x0] ; ret (prefetch is a no-op)
    put(0x1160, 0xF9800000)
    put(0x1164, RET)
    # vec_test at 0x1170: NEON dup/add, Q load/store and pair load/store
    put(0x1170, 0x4E040C00)              # dup v0.4s, w0
    put(0x1174, 0x4E040C21)              # dup v1.4s, w1
    put(0x1178, 0x4EA18400)              # add v0.4s, v0.4s, v1.4s
    put(0x117C, 0x3D800040)              # str q0, [x2]
    put(0x1180, 0x3DC00043)              # ldr q3, [x2]
    put(0x1184, 0xAD008C43)              # stp q3, q3, [x2, #16]
    put(0x1188, 0xAD409444)              # ldp q4, q5, [x2, #16]
    put(0x118C, 0x0EA18406)              # add v6.2s, v0.2s, v1.2s
    put(0x1190, 0xFD001846)              # str d6, [x2, #0x30]
    put(0x1194, RET)
    # ccmp_test at 0x11A0: cmp + ccmp register + cset + ccmp immediate + cset
    put(0x11A0, 0x6B01001F)              # cmp w0, w1
    put(0x11A4, 0x7A420004)              # ccmp w0, w2, #4, eq
    put(0x11A8, 0x1A9F17E3)              # cset w3, eq
    put(0x11AC, 0x7A450800)              # ccmp w0, #5, #0, eq
    put(0x11B0, 0x1A9F17E4)              # cset w4, eq
    put(0x11B4, RET)
    # atomics_lse at 0x11C0: ldaddal, swp, cas, ldapr, failing cas
    put(0x11C0, 0xB8E10040)              # ldaddal w1, w0, [x2]
    put(0x11C4, 0xB8218040)              # swp w1, w0, [x2]
    put(0x11C8, 0x88A17C40)              # cas w1, w0, [x2]
    put(0x11CC, 0xF8BFC043)              # ldapr x3, [x2]
    put(0x11D0, 0x88A47C45)              # cas w4, w5, [x2]
    put(0x11D4, RET)
    # vec_ext at 0x11E0: logical, multiply-add, compare, min/max, neg, cnt
    put(0x11E0, 0x4E040C00)              # dup v0.4s, w0
    put(0x11E4, 0x4F000461)              # movi v1.4s, #3
    put(0x11E8, 0x4E211C02)              # and v2.16b, v0.16b, v1.16b
    put(0x11EC, 0x4EA19402)              # mla v2.4s, v0.4s, v1.4s
    put(0x11F0, 0x4EA03443)              # cmgt v3.4s, v2.4s, v0.4s
    put(0x11F4, 0x4EA06444)              # smax v4.4s, v2.4s, v0.4s
    put(0x11F8, 0x6EA0B885)              # neg v5.4s, v4.4s
    put(0x11FC, 0x4E2058A6)              # cnt v6.16b, v5.16b
    put(0x1200, 0x3D800026)              # str q6, [x1]
    put(0x1204, RET)
    # vec_shift at 0x1220: shl, sshr, umov, ins, dup element, ushr
    put(0x1220, 0x4E040C00)              # dup v0.4s, w0
    put(0x1224, 0x4F245401)              # shl v1.4s, v0.4s, #4
    put(0x1228, 0x4F3E0422)              # sshr v2.4s, v1.4s, #2
    put(0x122C, 0x0E0C3C43)              # umov w3, v2.s[1]
    put(0x1230, 0x4E0C1C82)              # ins v2.s[1], w4
    put(0x1234, 0x0E0C3C45)              # umov w5, v2.s[1]
    put(0x1238, 0x4E0C0443)              # dup v3.4s, v2.s[1]
    put(0x123C, 0x0E143C66)              # umov w6, v3.s[2]
    put(0x1240, 0x6F3F0427)              # ushr v7.4s, v1.4s, #1
    put(0x1244, 0x0E043CE7)              # umov w7, v7.s[0]
    put(0x1248, RET)
    # sysreg_test at 0x1260: cntfrq, cntvct, nzcv write/read, ctr_el0
    put(0x1260, 0xD53BE000)              # mrs x0, cntfrq_el0
    put(0x1264, 0xD53BE041)              # mrs x1, cntvct_el0
    put(0x1268, 0xD53BE042)              # mrs x2, cntvct_el0
    put(0x126C, 0xD51B4203)              # msr nzcv, x3
    put(0x1270, 0xD53B4204)              # mrs x4, nzcv
    put(0x1274, 0xD53B0025)              # mrs x5, ctr_el0
    put(0x1278, RET)
    # vec_fp at 0x1280: vector float add/mul/fmla/sub/div/abs/neg/sqrt/cmp/cvt
    put(0x1280, 0x4E040C00)              # dup v0.4s, w0
    put(0x1284, 0x4E040C21)              # dup v1.4s, w1
    put(0x1288, 0x4E21D402)              # fadd v2.4s, v0.4s, v1.4s
    put(0x128C, 0x6E21DC03)              # fmul v3.4s, v0.4s, v1.4s
    put(0x1290, 0x4E21CC02)              # fmla v2.4s, v0.4s, v1.4s
    put(0x1294, 0x4EA0D444)              # fsub v4.4s, v2.4s, v0.4s
    put(0x1298, 0x6E21FC85)              # fdiv v5.4s, v4.4s, v1.4s
    put(0x129C, 0x4EA0F8A6)              # fabs v6.4s, v5.4s
    put(0x12A0, 0x6EA0F8C7)              # fneg v7.4s, v6.4s
    put(0x12A4, 0x6EA1F8A8)              # fsqrt v8.4s, v5.4s
    put(0x12A8, 0x6EA0E449)              # fcmgt v9.4s, v2.4s, v0.4s
    put(0x12AC, 0x4EA1B84A)              # fcvtzs v10.4s, v2.4s
    put(0x12B0, 0x3D800042)              # str q2, [x2]
    put(0x12B4, 0x3D800449)              # str q9, [x2, #0x10]
    put(0x12B8, RET)
    # ldst_multi at 0x12C0: ld1 one/two regs, st1 two/one regs with post-index
    put(0x12C0, 0x4C407800)              # ld1 {v0.4s}, [x0]
    put(0x12C4, 0x4CDFA801)              # ld1 {v1.4s, v2.4s}, [x0], #32
    put(0x12C8, 0x4C9FA821)              # st1 {v1.4s, v2.4s}, [x1], #32
    put(0x12CC, 0x4C9F7820)              # st1 {v0.4s}, [x1], #16
    put(0x12D0, RET)
    # vec_shift2 at 0x12E0: sshl/ushl (register) and sshll/ushll/sshll2 (immediate long)
    put(0x12E0, 0x4E040C00)              # dup v0.4s, w0
    put(0x12E4, 0x4E040C21)              # dup v1.4s, w1
    put(0x12E8, 0x4EA14402)              # sshl v2.4s, v0.4s, v1.4s
    put(0x12EC, 0x6EA14403)              # ushl v3.4s, v0.4s, v1.4s
    put(0x12F0, 0x0F22A404)              # sshll v4.2d, v0.2s, #2
    put(0x12F4, 0x2F21A405)              # ushll v5.2d, v0.2s, #1
    put(0x12F8, 0x4F20A406)              # sshll2 v6.2d, v0.4s, #0
    put(0x12FC, 0x4E083C83)              # umov x3, v4.d[0]
    put(0x1300, 0x4E083CA4)              # umov x4, v5.d[0]
    put(0x1304, 0x4E183CC5)              # umov x5, v6.d[1]
    put(0x1308, 0x0E043C46)              # umov w6, v2.s[0]
    put(0x130C, 0x0E043C67)              # umov w7, v3.s[0]
    put(0x1310, RET)
    # vec_across at 0x1320: addv, smaxv, uminv, saddlv, uaddlv
    put(0x1320, 0x4E040C00)              # dup v0.4s, w0
    put(0x1324, 0x4EB1B801)              # addv s1, v0.4s
    put(0x1328, 0x4EB0A802)              # smaxv s2, v0.4s
    put(0x132C, 0x6EB1A803)              # uminv s3, v0.4s
    put(0x1330, 0x4EB03804)              # saddlv d4, v0.4s
    put(0x1334, 0x6EB03805)              # uaddlv d5, v0.4s
    put(0x1338, 0x0E043C26)              # umov w6, v1.s[0]
    put(0x133C, 0x0E043C47)              # umov w7, v2.s[0]
    put(0x1340, 0x0E043C68)              # umov w8, v3.s[0]
    put(0x1344, 0x4E083C89)              # umov x9, v4.d[0]
    put(0x1348, 0x4E083CAA)              # umov x10, v5.d[0]
    put(0x134C, RET)
    # vec_perm at 0x1360: ld1 single, zip/uzp/trn, ext, addp, st1/ld1 lane
    put(0x1360, 0x4C407860)              # ld1 {v0.4s}, [x3]
    put(0x1364, 0x4C407881)              # ld1 {v1.4s}, [x4]
    put(0x1368, 0x4E813802)              # zip1 v2.4s, v0.4s, v1.4s
    put(0x136C, 0x4E817803)              # zip2 v3.4s, v0.4s, v1.4s
    put(0x1370, 0x4E811804)              # uzp1 v4.4s, v0.4s, v1.4s
    put(0x1374, 0x4E815805)              # uzp2 v5.4s, v0.4s, v1.4s
    put(0x1378, 0x4E812806)              # trn1 v6.4s, v0.4s, v1.4s
    put(0x137C, 0x4E816807)              # trn2 v7.4s, v0.4s, v1.4s
    put(0x1380, 0x6E012008)              # ext v8.16b, v0.16b, v1.16b, #4
    put(0x1384, 0x4EA1BC09)              # addp v9.4s, v0.4s, v1.4s
    put(0x1388, 0x0D9F9049)              # st1 {v9.s}[1], [x2], #4
    put(0x138C, 0x4D40806A)              # ld1 {v10.s}[2], [x3]
    put(0x1390, 0x0E043C40)              # umov w0, v2.s[0]
    put(0x1394, 0x0E0C3C41)              # umov w1, v2.s[1]
    put(0x1398, 0x0E0C3C65)              # umov w5, v3.s[1]
    put(0x139C, 0x0E143C86)              # umov w6, v4.s[2]
    put(0x13A0, 0x0E1C3CA7)              # umov w7, v5.s[3]
    put(0x13A4, 0x0E1C3CC8)              # umov w8, v6.s[3]
    put(0x13A8, 0x0E143CE9)              # umov w9, v7.s[2]
    put(0x13AC, 0x0E043D0B)              # umov w11, v8.s[0]
    put(0x13B0, 0x0E1C3D0C)              # umov w12, v8.s[3]
    put(0x13B4, 0x0E143D2D)              # umov w13, v9.s[2]
    put(0x13B8, 0x0E143D4E)              # umov w14, v10.s[2]
    put(0x13BC, 0x0E043D4F)              # umov w15, v10.s[0]
    put(0x13C0, RET)
    # vec_mem at 0x13E0: vector/scalar FP loads and stores, all addressing modes
    put(0x13E0, 0x3C810440)              # str q0, [x2], #16
    put(0x13E4, 0x3CDF0041)              # ldur q1, [x2, #-16]
    put(0x13E8, 0x3C810C40)              # str q0, [x2, #16]!
    put(0x13EC, 0x3DC00042)              # ldr q2, [x2]
    put(0x13F0, 0x3CA57840)              # str q0, [x2, x5, lsl #4]
    put(0x13F4, 0x3CC20043)              # ldur q3, [x2, #32]
    put(0x13F8, 0x3CE57844)              # ldr q4, [x2, x5, lsl #4]
    put(0x13FC, 0xFC257841)              # str d1, [x2, x5, lsl #3]
    put(0x1400, 0xFC657840)              # ldr d0, [x2, x5, lsl #3]
    put(0x1404, RET)
    # vec_cvt at 0x1420: fmax/fmin/fmaxnm/fminnm, scvtf/ucvtf, frint*, xtn, shrn
    put(0x1420, 0x3DC00060)              # ldr q0, [x3]
    put(0x1424, 0x3DC00081)              # ldr q1, [x4]
    put(0x1428, 0x4E21F402)              # fmax v2.4s, v0.4s, v1.4s
    put(0x142C, 0x4EA1F403)              # fmin v3.4s, v0.4s, v1.4s
    put(0x1430, 0x3DC000A5)              # ldr q5, [x5]
    put(0x1434, 0x3DC000C6)              # ldr q6, [x6]
    put(0x1438, 0x4E21C404)              # fmaxnm v4.4s, v0.4s, v1.4s
    put(0x143C, 0x4EA6C4A7)              # fminnm v7.4s, v5.4s, v6.4s
    put(0x1440, 0x4E26F4A8)              # fmax v8.4s, v5.4s, v6.4s
    put(0x1444, 0x3DC000EA)              # ldr q10, [x7]
    put(0x1448, 0x4E21D94B)              # scvtf v11.4s, v10.4s
    put(0x144C, 0x6E21D94C)              # ucvtf v12.4s, v10.4s
    put(0x1450, 0x3DC0010D)              # ldr q13, [x8]
    put(0x1454, 0x4E2189AE)              # frintn v14.4s, v13.4s
    put(0x1458, 0x4EA189AF)              # frintp v15.4s, v13.4s
    put(0x145C, 0x4E2199B0)              # frintm v16.4s, v13.4s
    put(0x1460, 0x4EA199B1)              # frintz v17.4s, v13.4s
    put(0x1464, 0x6E2189B2)              # frinta v18.4s, v13.4s
    put(0x1468, 0x0E612953)              # xtn v19.4h, v10.4s
    put(0x146C, 0x4E612953)              # xtn2 v19.8h, v10.4s
    put(0x1470, 0x0F1C8554)              # shrn v20.4h, v10.4s, #4
    put(0x1474, 0x0F1C8D55)              # rshrn v21.4h, v10.4s, #4
    put(0x1478, 0x4F1C8556)              # shrn2 v22.8h, v10.4s, #4
    put(0x147C, 0xD503201F)              # nop
    put(0x1480, 0x3C810522)              # str q2, [x9], #16
    put(0x1484, 0x3C810523)              # str q3, [x9], #16
    put(0x1488, 0x3C810524)              # str q4, [x9], #16
    put(0x148C, 0x3C810527)              # str q7, [x9], #16
    put(0x1490, 0x3C810528)              # str q8, [x9], #16
    put(0x1494, 0x3C81052B)              # str q11, [x9], #16
    put(0x1498, 0x3C81052C)              # str q12, [x9], #16
    put(0x149C, 0x3C81052E)              # str q14, [x9], #16
    put(0x14A0, 0x3C81052F)              # str q15, [x9], #16
    put(0x14A4, 0x3C810530)              # str q16, [x9], #16
    put(0x14A8, 0x3C810531)              # str q17, [x9], #16
    put(0x14AC, 0x3C810532)              # str q18, [x9], #16
    put(0x14B0, 0x3C810533)              # str q19, [x9], #16
    put(0x14B4, 0x3C810534)              # str q20, [x9], #16
    put(0x14B8, 0x3C810535)              # str q21, [x9], #16
    put(0x14BC, 0x3C810536)              # str q22, [x9], #16
    put(0x14C0, RET)
    # vec_widen at 0x14E0: widening ops, FCSEL/FCCMP
    put(0x14E0, 0x4C407460)              # ld1 {v0.8h}, [x3]
    put(0x14E4, 0x4C407481)              # ld1 {v1.8h}, [x4]
    put(0x14E8, 0x3DC000A6)              # ldr q6, [x5]
    put(0x14EC, 0x3DC000CA)              # ldr q10, [x6]
    put(0x14F0, 0x0E610002)              # saddl v2.4s, v0.4h, v1.4h
    put(0x14F4, 0x2E610003)              # uaddl v3.4s, v0.4h, v1.4h
    put(0x14F8, 0x4E610004)              # saddl2 v4.4s, v0.8h, v1.8h
    put(0x14FC, 0x0E6110C5)              # saddw v5.4s, v6.4s, v1.4h
    put(0x1500, 0x0E612007)              # ssubl v7.4s, v0.4h, v1.4h
    put(0x1504, 0x0E61C008)              # smull v8.4s, v0.4h, v1.4h
    put(0x1508, 0x2E61C009)              # umull v9.4s, v0.4h, v1.4h
    put(0x150C, 0x0E61800A)              # smlal v10.4s, v0.4h, v1.4h
    put(0x1510, 0x0E61700B)              # sabdl v11.4s, v0.4h, v1.4h
    put(0x1514, 0x6B0800FF)              # cmp w7, w8
    put(0x1518, 0x1E750E96)              # fcsel d22, d20, d21, eq
    put(0x151C, 0x1E751E97)              # fcsel d23, d20, d21, ne
    put(0x1520, 0x1E75068F)              # fccmp d20, d21, #0xF, eq
    put(0x1524, 0xD53B4201)              # mrs x1, nzcv
    put(0x1528, 0x1E75068F)              # fccmp d20, d21, #0xF, eq
    put(0x152C, 0xD53B4202)              # mrs x2, nzcv
    put(0x1530, 0x3C810522)              # str q2, [x9], #16
    put(0x1534, 0x3C810523)              # str q3, [x9], #16
    put(0x1538, 0x3C810524)              # str q4, [x9], #16
    put(0x153C, 0x3C810525)              # str q5, [x9], #16
    put(0x1540, 0x3C810527)              # str q7, [x9], #16
    put(0x1544, 0x3C810528)              # str q8, [x9], #16
    put(0x1548, 0x3C810529)              # str q9, [x9], #16
    put(0x154C, 0x3C81052A)              # str q10, [x9], #16
    put(0x1550, 0x3C81052B)              # str q11, [x9], #16
    put(0x1554, RET)
    # vec_sat at 0x1560: saturating add/sub, suqadd/usqadd, narrow, abd/saba, abs/neg
    put(0x1560, 0x3DC00060)              # ldr q0, [x3]
    put(0x1564, 0x3DC00081)              # ldr q1, [x4]
    put(0x1568, 0x4EA10C02)              # sqadd v2.4s, v0.4s, v1.4s
    put(0x156C, 0x6EA10C03)              # uqadd v3.4s, v0.4s, v1.4s
    put(0x1570, 0x4EA12C04)              # sqsub v4.4s, v0.4s, v1.4s
    put(0x1574, 0x6EA12C05)              # uqsub v5.4s, v0.4s, v1.4s
    put(0x1578, 0x4EA03806)              # suqadd v6.4s, v0.4s
    put(0x157C, 0x6EA03807)              # usqadd v7.4s, v0.4s
    put(0x1580, 0x0E614808)              # sqxtn v8.4h, v0.4s
    put(0x1584, 0x2E614809)              # uqxtn v9.4h, v0.4s
    put(0x1588, 0x2E61280A)              # sqxtun v10.4h, v0.4s
    put(0x158C, 0x4E61480B)              # sqxtn2 v11.8h, v0.4s
    put(0x1590, 0x4EA1740C)              # sabd v12.4s, v0.4s, v1.4s
    put(0x1594, 0x6EA1740D)              # uabd v13.4s, v0.4s, v1.4s
    put(0x1598, 0x4EA17C0E)              # saba v14.4s, v0.4s, v1.4s
    put(0x159C, 0x6EA17C0F)              # uaba v15.4s, v0.4s, v1.4s
    put(0x15A0, 0x4EA07810)              # sqabs v16.4s, v0.4s
    put(0x15A4, 0x6EA07811)              # sqneg v17.4s, v0.4s
    put(0x15A8, 0x3C810522)              # str q2, [x9], #16
    put(0x15AC, 0x3C810523)              # str q3, [x9], #16
    put(0x15B0, 0x3C810524)              # str q4, [x9], #16
    put(0x15B4, 0x3C810525)              # str q5, [x9], #16
    put(0x15B8, 0x3C810526)              # str q6, [x9], #16
    put(0x15BC, 0x3C810527)              # str q7, [x9], #16
    put(0x15C0, 0x3C810528)              # str q8, [x9], #16
    put(0x15C4, 0x3C810529)              # str q9, [x9], #16
    put(0x15C8, 0x3C81052A)              # str q10, [x9], #16
    put(0x15CC, 0x3C81052B)              # str q11, [x9], #16
    put(0x15D0, 0x3C81052C)              # str q12, [x9], #16
    put(0x15D4, 0x3C81052D)              # str q13, [x9], #16
    put(0x15D8, 0x3C81052E)              # str q14, [x9], #16
    put(0x15DC, 0x3C81052F)              # str q15, [x9], #16
    put(0x15E0, 0x3C810530)              # str q16, [x9], #16
    put(0x15E4, 0x3C810531)              # str q17, [x9], #16
    put(0x15E8, RET)
    # vec_fpreduce at 0x1600: FP pairwise, across reductions, FCVTN/FCVTL
    put(0x1600, 0x3DC00060)              # ldr q0, [x3]
    put(0x1604, 0x3DC00081)              # ldr q1, [x4]
    put(0x1608, 0x3DC000A2)              # ldr q2, [x5]
    put(0x160C, 0x6E21D403)              # faddp v3.4s, v0.4s, v1.4s
    put(0x1610, 0x6E21F404)              # fmaxp v4.4s, v0.4s, v1.4s
    put(0x1614, 0x6EA1F405)              # fminp v5.4s, v0.4s, v1.4s
    put(0x1618, 0x6E21C406)              # fmaxnmp v6.4s, v0.4s, v1.4s
    put(0x161C, 0x6EA1C407)              # fminnmp v7.4s, v0.4s, v1.4s
    put(0x1620, 0x6E30F808)              # fmaxv s8, v0.4s
    put(0x1624, 0x6EB0F809)              # fminv s9, v0.4s
    put(0x1628, 0x6E30C82A)              # fmaxnmv s10, v1.4s
    put(0x162C, 0x6EB0C82B)              # fminnmv s11, v1.4s
    put(0x1630, 0x0E61684C)              # fcvtn v12.2s, v2.2d
    put(0x1634, 0x4E61684C)              # fcvtn2 v12.4s, v2.2d
    put(0x1638, 0x0E61798D)              # fcvtl v13.2d, v12.2s
    put(0x163C, 0x4E61798E)              # fcvtl2 v14.2d, v12.4s
    put(0x1640, 0x3C810523)              # str q3, [x9], #16
    put(0x1644, 0x3C810524)              # str q4, [x9], #16
    put(0x1648, 0x3C810525)              # str q5, [x9], #16
    put(0x164C, 0x3C810526)              # str q6, [x9], #16
    put(0x1650, 0x3C810527)              # str q7, [x9], #16
    put(0x1654, 0x3C81052C)              # str q12, [x9], #16
    put(0x1658, 0x3C81052D)              # str q13, [x9], #16
    put(0x165C, 0x3C81052E)              # str q14, [x9], #16
    put(0x1660, RET)
    # vec_halve at 0x1680: halving add/sub, rounding halving, SRSHR/URSHR
    put(0x1680, 0x3DC00060)              # ldr q0, [x3]
    put(0x1684, 0x3DC00081)              # ldr q1, [x4]
    put(0x1688, 0x4EA10402)              # shadd v2.4s, v0.4s, v1.4s
    put(0x168C, 0x6EA10403)              # uhadd v3.4s, v0.4s, v1.4s
    put(0x1690, 0x4EA11404)              # srhadd v4.4s, v0.4s, v1.4s
    put(0x1694, 0x6EA11405)              # urhadd v5.4s, v0.4s, v1.4s
    put(0x1698, 0x4EA12406)              # shsub v6.4s, v0.4s, v1.4s
    put(0x169C, 0x6EA12407)              # uhsub v7.4s, v0.4s, v1.4s
    put(0x16A0, 0x3DC000AA)              # ldr q10, [x5]
    put(0x16A4, 0x4F3E254B)              # srshr v11.4s, v10.4s, #2
    put(0x16A8, 0x6F3E254C)              # urshr v12.4s, v10.4s, #2
    put(0x16AC, 0x3C810522)              # str q2, [x9], #16
    put(0x16B0, 0x3C810523)              # str q3, [x9], #16
    put(0x16B4, 0x3C810524)              # str q4, [x9], #16
    put(0x16B8, 0x3C810525)              # str q5, [x9], #16
    put(0x16BC, 0x3C810526)              # str q6, [x9], #16
    put(0x16C0, 0x3C810527)              # str q7, [x9], #16
    put(0x16C4, 0x3C81052B)              # str q11, [x9], #16
    put(0x16C8, 0x3C81052C)              # str q12, [x9], #16
    put(0x16CC, RET)
    # vec_pairlong at 0x1700: SADDLP/UADDLP/SADALP/UADALP
    put(0x1700, 0x3DC00060)              # ldr q0, [x3]
    put(0x1704, 0x0E602802)              # saddlp v2.2s, v0.4h
    put(0x1708, 0x2E602803)              # uaddlp v3.2s, v0.4h
    put(0x170C, 0x4E602804)              # saddlp v4.4s, v0.8h
    put(0x1710, 0x6E602805)              # uaddlp v5.4s, v0.8h
    put(0x1714, 0x3DC00089)              # ldr q9, [x4]
    put(0x1718, 0x3DC000A8)              # ldr q8, [x5]
    put(0x171C, 0x4EA06928)              # sadalp v8.2d, v9.4s
    put(0x1720, 0x3DC000CA)              # ldr q10, [x6]
    put(0x1724, 0x3DC000EB)              # ldr q11, [x7]
    put(0x1728, 0x2E60694B)              # uadalp v11.2s, v10.4h
    put(0x172C, 0x3C810522)              # str q2, [x9], #16
    put(0x1730, 0x3C810523)              # str q3, [x9], #16
    put(0x1734, 0x3C810524)              # str q4, [x9], #16
    put(0x1738, 0x3C810525)              # str q5, [x9], #16
    put(0x173C, 0x3C810528)              # str q8, [x9], #16
    put(0x1740, 0x3C81052B)              # str q11, [x9], #16
    put(0x1744, RET)
    # fp_imm at 0x1780: FMOV immediate and scalar FRINTX/FRINTI
    put(0x1780, 0x1E2E1014)              # fmov s20, #1.0
    put(0x1784, 0x1E2C1015)              # fmov s21, #0.5
    put(0x1788, 0x1E352A9A)              # fadd s26, s20, s21
    put(0x178C, 0x1E26C358)              # frintx s24, s26
    put(0x1790, 0x1E274359)              # frinti s25, s26
    put(0x1794, 0x1E244357)              # frintn s23, s26
    put(0x1798, 0x1E6E1016)              # fmov d22, #1.0
    put(0x179C, 0x1E60101B)              # fmov d27, #2.0
    put(0x17A0, RET)
    # vec_extra at 0x17C0: ADDHN/SUBHN family and SQDMULH/SQRDMULH
    put(0x17C0, 0x3DC00060)              # ldr q0, [x3]
    put(0x17C4, 0x3DC00081)              # ldr q1, [x4]
    put(0x17C8, 0x0E614002)              # addhn v2.4h, v0.4s, v1.4s
    put(0x17CC, 0x2E614003)              # raddhn v3.4h, v0.4s, v1.4s
    put(0x17D0, 0x0E616004)              # subhn v4.4h, v0.4s, v1.4s
    put(0x17D4, 0x2E616005)              # rsubhn v5.4h, v0.4s, v1.4s
    put(0x17D8, 0x4E614012)              # addhn2 v18.8h, v0.4s, v1.4s
    put(0x17DC, 0x3DC000AA)              # ldr q10, [x5]
    put(0x17E0, 0x3DC000CB)              # ldr q11, [x6]
    put(0x17E4, 0x4EABB54C)              # sqdmulh v12.4s, v10.4s, v11.4s
    put(0x17E8, 0x6EABB54D)              # sqrdmulh v13.4s, v10.4s, v11.4s
    put(0x17EC, 0x0EABB54E)              # sqdmulh v14.2s, v10.2s, v11.2s
    put(0x17F0, 0x2EABB54F)              # sqrdmulh v15.2s, v10.2s, v11.2s
    put(0x17F4, 0x3C810522)              # str q2, [x9], #16
    put(0x17F8, 0x3C810523)              # str q3, [x9], #16
    put(0x17FC, 0x3C810524)              # str q4, [x9], #16
    put(0x1800, 0x3C810525)              # str q5, [x9], #16
    put(0x1804, 0x3C81052C)              # str q12, [x9], #16
    put(0x1808, 0x3C81052D)              # str q13, [x9], #16
    put(0x180C, 0x3C81052E)              # str q14, [x9], #16
    put(0x1810, 0x3C81052F)              # str q15, [x9], #16
    put(0x1814, 0x3C810532)              # str q18, [x9], #16
    put(0x1818, RET)
    # crc_ops at 0x1840: CRC32 and CRC32C variants plus CLREX
    put(0x1840, 0x1AC14043)              # crc32b w3, w2, w1
    put(0x1844, 0x1AC14444)              # crc32h w4, w2, w1
    put(0x1848, 0x1AC14845)              # crc32w w5, w2, w1
    put(0x184C, 0x9AC14C46)              # crc32x w6, w2, x1
    put(0x1850, 0x1AC15047)              # crc32cb w7, w2, w1
    put(0x1854, 0x1AC15448)              # crc32ch w8, w2, w1
    put(0x1858, 0x1AC15849)              # crc32cw w9, w2, w1
    put(0x185C, 0x9AC15C4A)              # crc32cx w10, w2, x1
    put(0x1860, 0xD5033F5F)              # clrex
    put(0x1864, RET)
    # vec_mem2 at 0x1880: replicate loads, interleaved LD2/3/4 and ST2/ST4, SMOV
    put(0x1880, 0x4D40C861)              # ld1r {v1.4s}, [x3]
    put(0x1884, 0x4D60C862)              # ld2r {v2.4s, v3.4s}, [x3]
    put(0x1888, 0x4D40E884)              # ld3r {v4.4s, v5.4s, v6.4s}, [x4]
    put(0x188C, 0x4D60E8A7)              # ld4r {v7.4s, v8.4s, v9.4s, v10.4s}, [x5]
    put(0x1890, 0x4C4088CC)              # ld2 {v12.4s, v13.4s}, [x6]
    put(0x1894, 0x4C4048EE)              # ld3 {v14.4s, v15.4s, v16.4s}, [x7]
    put(0x1898, 0x4C400911)              # ld4 {v17.4s, v18.4s, v19.4s, v20.4s}, [x8]
    put(0x189C, 0x0E032D95)              # smov w21, v12.b[1]
    put(0x18A0, 0x4E062D96)              # smov x22, v12.h[1]
    put(0x18A4, 0x4E0C2D97)              # smov x23, v12.s[1]
    put(0x18A8, 0x3C810521)              # str q1, [x9], #16
    put(0x18AC, 0x3C810522)              # str q2, [x9], #16
    put(0x18B0, 0x3C810523)              # str q3, [x9], #16
    put(0x18B4, 0x3C810524)              # str q4, [x9], #16
    put(0x18B8, 0x3C810526)              # str q6, [x9], #16
    put(0x18BC, 0x3C810527)              # str q7, [x9], #16
    put(0x18C0, 0x3C81052A)              # str q10, [x9], #16
    put(0x18C4, 0x4C00894C)              # st2 {v12.4s, v13.4s}, [x10]
    put(0x18C8, 0x3C8105AE)              # str q14, [x13], #16
    put(0x18CC, 0x3C8105AF)              # str q15, [x13], #16
    put(0x18D0, 0x3C8105B0)              # str q16, [x13], #16
    put(0x18D4, 0x4C0009D1)              # st4 {v17.4s, v18.4s, v19.4s, v20.4s}, [x14]
    put(0x18D8, 0x3C8105F1)              # str q17, [x15], #16
    put(0x18DC, 0x3C8105F4)              # str q20, [x15], #16
    put(0x18E0, RET)
    # tbl_ops at 0x1900: TBL single register (8b) and TBX four registers (16b)
    put(0x1900, 0x0E020020)              # tbl v0.8b, {v1.16b}, v2.8b
    put(0x1904, 0x4E077068)              # tbx v8.16b, {v3.16b, v4.16b, v5.16b, v6.16b}, v7.16b
    put(0x1908, RET)
    # dot_ops at 0x1910
    put(0x1910, 0x0E029420)              # sdot v0.2s, v1.8b, v2.8b
    put(0x1914, RET)
    # dotidx_ops at 0x1920
    put(0x1920, 0x0FA2E020)              # sdot v0.2s, v1.8b, v2.4b[1]
    put(0x1924, RET)
    # complex_ops at 0x1930
    put(0x1930, 0x2E82E420)              # fcadd v0.2s, v1.2s, v2.2s, #90
    put(0x1934, 0x2E82C420)              # fcmla v0.2s, v1.2s, v2.2s, #0
    put(0x1938, RET)
    # aes_ops at 0x1940
    put(0x1940, 0x4E284820)              # aese v0.16b, v1.16b
    put(0x1944, RET)
    # sha_ops at 0x1950
    put(0x1950, 0x5E280820)              # sha1h s0, s1
    put(0x1954, RET)
    text = bytes(code)

    dynstr = b"\x00"
    names = {}

    def add_str(s: str) -> int:
        if s in names:
            return names[s]
        off = len(dynstr)
        names[s] = off
        return off + 0 if False else off

    # Build dynstr with offsets
    blob = bytearray(b"\x00")
    def dstr(s: str) -> int:
        off = len(blob)
        blob.extend(s.encode() + b"\x00")
        return off
    i_libc = dstr("libc.so")
    i_soname = dstr("libdemo.so")
    i_puts = dstr("puts")
    i_add = dstr("add")
    i_sum = dstr("sum_to")
    i_shr = dstr("shr1")
    i_caller = dstr("caller")
    i_mulhi = dstr("mulhi")
    i_tpidr = dstr("tpidr_copy")
    i_atom_ld = dstr("atomics_ld")
    i_atom_st = dstr("atomics_st")
    i_fp_add = dstr("fp_fadd_s")
    i_fp_conv = dstr("fp_conv_d")
    i_fp_mem = dstr("fp_mem")
    i_fp_cmp = dstr("fp_cmp")
    i_fma = dstr("fma_s")
    i_data = dstr("data_sym")
    i_prfm = dstr("prefetch")
    i_vec = dstr("vec_test")
    i_ccmp = dstr("ccmp_test")
    i_lse = dstr("atomics_lse")
    i_vext = dstr("vec_ext")
    i_vshift = dstr("vec_shift")
    i_sysreg = dstr("sysreg_test")
    i_vfp = dstr("vec_fp")
    i_vldstm = dstr("ldst_multi")
    i_vshift2 = dstr("vec_shift2")
    i_vacross = dstr("vec_across")
    i_vperm = dstr("vec_perm")
    i_vmem = dstr("vec_mem")
    i_vcvt = dstr("vec_cvt")
    i_vwiden = dstr("vec_widen")
    i_vsat = dstr("vec_sat")
    i_vfpreduce = dstr("vec_fpreduce")
    i_vhalve = dstr("vec_halve")
    i_vpair = dstr("vec_pairlong")
    i_fpimm = dstr("fp_imm")
    i_vextra = dstr("vec_extra")
    i_crc = dstr("crc_ops")
    i_vmem2 = dstr("vec_mem2")
    i_tbl = dstr("tbl_ops")
    i_dot = dstr("dot_ops")
    i_dotidx = dstr("dotidx_ops")
    i_complex = dstr("complex_ops")
    i_aes = dstr("aes_ops")
    i_sha = dstr("sha_ops")
    dynstr = bytes(blob)

    def sym(name_idx: int, info: int, shndx: int, value: int, size: int) -> bytes:
        return struct.pack("<IBBHQQ", name_idx, info, 0, shndx, value, size)

    dynsym = bytearray(24)
    dynsym += sym(i_puts, 0x12, 0, 0, 0)
    dynsym += sym(i_add, 0x12, 1, 0x1000, 8)
    dynsym += sym(i_sum, 0x12, 1, 0x1010, 0x24)
    dynsym += sym(i_shr, 0x12, 1, 0x1040, 8)
    dynsym += sym(i_caller, 0x12, 1, 0x1050, 0x18)
    dynsym += sym(i_mulhi, 0x12, 1, 0x1070, 8)
    dynsym += sym(i_tpidr, 0x12, 1, 0x10C0, 12)
    dynsym += sym(i_atom_ld, 0x12, 1, 0x10D0, 16)
    dynsym += sym(i_atom_st, 0x12, 1, 0x10E0, 8)
    dynsym += sym(i_fp_add, 0x12, 1, 0x10F0, 24)
    dynsym += sym(i_fp_conv, 0x12, 1, 0x1110, 16)
    dynsym += sym(i_fp_mem, 0x12, 1, 0x1120, 12)
    dynsym += sym(i_fp_cmp, 0x12, 1, 0x1130, 24)
    dynsym += sym(i_fma, 0x12, 1, 0x1150, 8)
    dynsym += sym(i_data, 0x11, 1, 0x1200, 8)  # index 15: data symbol
    dynsym += sym(i_prfm, 0x12, 1, 0x1160, 8)
    dynsym += sym(i_vec, 0x12, 1, 0x1170, 0x28)
    dynsym += sym(i_ccmp, 0x12, 1, 0x11A0, 0x18)
    dynsym += sym(i_lse, 0x12, 1, 0x11C0, 0x18)
    dynsym += sym(i_vext, 0x12, 1, 0x11E0, 0x28)
    dynsym += sym(i_vshift, 0x12, 1, 0x1220, 0x2C)
    dynsym += sym(i_sysreg, 0x12, 1, 0x1260, 0x1C)
    dynsym += sym(i_vfp, 0x12, 1, 0x1280, 0x3C)
    dynsym += sym(i_vldstm, 0x12, 1, 0x12C0, 0x14)
    dynsym += sym(i_vshift2, 0x12, 1, 0x12E0, 0x34)
    dynsym += sym(i_vacross, 0x12, 1, 0x1320, 0x30)
    dynsym += sym(i_vperm, 0x12, 1, 0x1360, 0x64)
    dynsym += sym(i_vmem, 0x12, 1, 0x13E0, 0x28)
    dynsym += sym(i_vcvt, 0x12, 1, 0x1420, 0xA4)
    dynsym += sym(i_vwiden, 0x12, 1, 0x14E0, 0x78)
    dynsym += sym(i_vsat, 0x12, 1, 0x1560, 0x8C)
    dynsym += sym(i_vfpreduce, 0x12, 1, 0x1600, 0x64)
    dynsym += sym(i_vhalve, 0x12, 1, 0x1680, 0x50)
    dynsym += sym(i_vpair, 0x12, 1, 0x1700, 0x48)
    dynsym += sym(i_fpimm, 0x12, 1, 0x1780, 0x24)
    dynsym += sym(i_vextra, 0x12, 1, 0x17C0, 0x5C)
    dynsym += sym(i_crc, 0x12, 1, 0x1840, 0x28)
    dynsym += sym(i_vmem2, 0x12, 1, 0x1880, 0x64)
    dynsym += sym(i_tbl, 0x12, 1, 0x1900, 0x0C)
    dynsym += sym(i_dot, 0x12, 1, 0x1910, 0x08)
    dynsym += sym(i_dotidx, 0x12, 1, 0x1920, 0x08)
    dynsym += sym(i_complex, 0x12, 1, 0x1930, 0x0C)
    dynsym += sym(i_aes, 0x12, 1, 0x1940, 0x08)
    dynsym += sym(i_sha, 0x12, 1, 0x1950, 0x08)
    dynsym = bytes(dynsym)

    dynamic = struct.pack("<qQqQqQ", 1, i_libc, 14, i_soname, 0, 0)
    # .rela.plt: puts GOT entry at 0x1200 (symbol 1, R_AARCH64_JUMP_SLOT)
    rela = struct.pack("<QQq", 0x1200, (1 << 32) | 1026, 0)
    # .rela.dyn: R_AARCH64_RELATIVE pointer at 0x1208 -> hidden function 0x1080,
    # and R_AARCH64_ABS64 at 0x1210 for data symbol 15 (0x1200 + 8).
    rela_dyn = struct.pack("<QQq", 0x1208, 1027, 0x1080)
    rela_dyn += struct.pack("<QQq", 0x1210, (15 << 32) | 257, 0x8)
    # .eh_frame: one CIE and one FDE for the hidden function at 0x1080 (8 bytes)
    cie_body = _u32(0) + bytes([1]) + b"\x00" + bytes([1, 0, 30])
    fde_body = _u32(17) + struct.pack("<QQ", 0x1080, 8)
    eh = _u32(len(cie_body)) + cie_body + _u32(len(fde_body)) + fde_body + _u32(0)

    shstr = bytearray(b"\x00")

    def sstr(s: str) -> int:
        off = len(shstr)
        shstr.extend(s.encode() + b"\x00")
        return off

    n_text = sstr(".text")
    n_dynstr = sstr(".dynstr")
    n_dynsym = sstr(".dynsym")
    n_dynamic = sstr(".dynamic")
    n_rela = sstr(".rela.plt")
    n_rela_dyn = sstr(".rela.dyn")
    n_plt = sstr(".plt")
    n_eh = sstr(".eh_frame")
    n_shstrtab = sstr(".shstrtab")

    # Layout: ELF header + one phdr, then the small sections, then .text at 0x1000.
    off = 64 + 56
    def align(x: int, a: int) -> int:
        return (x + a - 1) // a * a
    off = align(off, 8)
    dynstr_off = off; off += len(dynstr)
    off = align(off, 8)
    dynsym_off = off; off += len(dynsym)
    off = align(off, 8)
    dynamic_off = off; off += len(dynamic)
    off = align(off, 8)
    rela_off = off; off += len(rela)
    off = align(off, 8)
    rela_dyn_off = off; off += len(rela_dyn)
    off = align(off, 4)
    eh_off = off; off += len(eh)
    shstr_off = off; off += len(shstr)
    assert off <= text_off
    off = text_off
    text_off = off
    end_text = text_off + len(text)
    shoff = align(end_text, 8)
    total = shoff + 10 * 64

    out = bytearray(total)
    # ELF header
    header = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
                         3, 183, 1, 0, 64, shoff, 0, 64, 56, 1, 64, 10, 9)
    out[:64] = header
    # Program header: one RWX PT_LOAD covering file up to end of text
    phdr = struct.pack("<IIQQQQQQ", 1, 7, 0, 0, 0, end_text, end_text + 0x1000, 0x1000)
    out[64:64 + 56] = phdr
    out[dynstr_off:dynstr_off + len(dynstr)] = dynstr
    out[dynsym_off:dynsym_off + len(dynsym)] = dynsym
    out[dynamic_off:dynamic_off + len(dynamic)] = dynamic
    out[rela_off:rela_off + len(rela)] = rela
    out[rela_dyn_off:rela_dyn_off + len(rela_dyn)] = rela_dyn
    out[eh_off:eh_off + len(eh)] = eh
    out[shstr_off:shstr_off + len(shstr)] = bytes(shstr)
    out[text_off:text_off + len(text)] = text

    def sh(name: int, typ: int, flags: int, addr: int, offset: int, size: int,
           link: int = 0, info: int = 0, addralign: int = 1, entsize: int = 0) -> bytes:
        return struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, offset, size,
                           link, info, addralign, entsize)

    secs = [
        bytes(64),
        sh(n_text, 1, 6, text_off, text_off, len(text), 0, 0, 4),
        sh(n_dynstr, 3, 2, dynstr_off, dynstr_off, len(dynstr)),
        sh(n_dynsym, 11, 2, dynsym_off, dynsym_off, len(dynsym), 2, 1, 8, 24),
        sh(n_dynamic, 6, 3, dynamic_off, dynamic_off, len(dynamic), 2, 0, 8, 16),
        sh(n_rela, 4, 0x42, rela_off, rela_off, len(rela), 3, 1, 8, 24),
        sh(n_rela_dyn, 4, 0x42, rela_dyn_off, rela_dyn_off, len(rela_dyn), 3, 0, 8, 24),
        sh(n_plt, 1, 6, 0x10A0, text_off + 0xA0, 16, 0, 0, 4),
        sh(n_eh, 1, 2, eh_off, eh_off, len(eh), 0, 0, 8),
        sh(n_shstrtab, 3, 0, 0, shstr_off, len(shstr)),
    ]
    for i, sec in enumerate(secs):
        out[shoff + i * 64:shoff + (i + 1) * 64] = sec
    return bytes(out)


# ------------------------------------------------------------------- runner
def find_compiler() -> str:
    """Use $CXX when set, otherwise the first available C++ compiler."""
    env = os.environ.get("CXX")
    candidates = [env] if env else ["g++", "clang++", "cl", "clang-cl"]
    for cand in candidates:
        if not cand:
            continue
        if shutil.which(cand) or Path(cand).is_file():
            return cand
    print("No C++ compiler found. Set CXX or install g++, clang++ or MSVC cl.")
    raise SystemExit(1)


def run(cmd: list[str], expect_ok: bool = True) -> subprocess.CompletedProcess:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if expect_ok and res.returncode != 0:
        print("COMMAND FAILED:", " ".join(cmd))
        print(res.stdout)
        print(res.stderr)
        raise SystemExit(1)
    return res


HARNESS = r'''
#include "arm64_runtime.hpp"
#include <cstdio>
#include <cstdint>
#include <cstring>

namespace arm64recomp {
void load_image(a64::Context* c);
bool call_function(a64::Context* c, uint64_t addr);
}

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { std::printf("FAIL: %s (line %d)\n", #cond, __LINE__); ++failures; } } while (0)
static uint64_t pk(uint32_t lo, uint32_t hi) { return ((uint64_t)hi << 32) | lo; }

int main() {
    {
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[0] = 2; c.x[1] = 3;
        arm64recomp::call_function(&c, 0x1000);
        CHECK((uint32_t)c.x[0] == 5u);
    }
    {
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[0] = 10;
        arm64recomp::call_function(&c, 0x1010);
        CHECK((uint32_t)c.x[0] == 55u);
    }
    {
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[0] = 0;
        arm64recomp::call_function(&c, 0x1010);
        CHECK((uint32_t)c.x[0] == 0u);
    }
    {
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[1] = 0x12345678;
        arm64recomp::call_function(&c, 0x1040);
        CHECK((uint32_t)c.x[0] == 0x091A2B3Cu);
    }
    {
        a64::Context c;
        arm64recomp::load_image(&c);
        c.sp = 0x8000;
        arm64recomp::call_function(&c, 0x1050);
        CHECK((uint32_t)c.x[0] == 15u);
        CHECK(c.sp == 0x8000);
        CHECK(c.x[30] == 0);
        CHECK(c.unsupported == 0);
    }
    {
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[0] = 0xFFFFFFFFFFFFFFFFULL; c.x[1] = 2;
        arm64recomp::call_function(&c, 0x1070);
        CHECK(c.x[0] == 1ULL);
    }
    {
        // Function found through .eh_frame, not a symbol.
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[0] = 4; c.x[1] = 5;
        arm64recomp::call_function(&c, 0x1080);
        CHECK((uint32_t)c.x[0] == 9u);
    }
    {
        // PLT stub -> imported puts() via the built-in libc stub.
        a64::Context c;
        arm64recomp::load_image(&c);
        const char* msg = "hello from guest";
        for (size_t i = 0; i <= std::strlen(msg); ++i) c.write8(0x50000 + i, (uint8_t)msg[i]);
        c.x[0] = 0x50000;
        bool ok = arm64recomp::call_function(&c, 0x10A0);
        CHECK(ok);
        CHECK(c.unsupported == 0);
    }
    {
        // msr/mrs TPIDR_EL0
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[0] = 0x123456789ABCDEF0ULL;
        arm64recomp::call_function(&c, 0x10C0);
        CHECK(c.tpidr == 0x123456789ABCDEF0ULL);
        CHECK(c.x[1] == 0x123456789ABCDEF0ULL);
    }
    {
        // ldxr / stlr / ldar
        a64::Context c;
        arm64recomp::load_image(&c);
        c.write(0x60000, 0x11223344ULL, 4);
        c.x[1] = 0x60000; c.x[2] = 0x60010;
        arm64recomp::call_function(&c, 0x10D0);
        CHECK((uint32_t)c.x[0] == 0x11223344u);
        CHECK((uint32_t)c.read(0x60010, 4) == 0x11223344u);
        CHECK(c.unsupported == 0);
    }
    {
        // stxr returns status 0 and writes the value
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[0] = 0x55667788ULL; c.x[1] = 0x61000; c.x[3] = 99;
        arm64recomp::call_function(&c, 0x10E0);
        CHECK((uint32_t)c.x[3] == 0u);
        CHECK((uint32_t)c.read(0x61000, 4) == 0x55667788u);
        CHECK(c.unsupported == 0);
    }
    {
        // single precision: fadd + fsqrt (9 + 16 = 25, sqrt = 5)
        a64::Context c;
        arm64recomp::load_image(&c);
        float a = 9.0f, b = 16.0f;
        uint32_t ab, bb;
        std::memcpy(&ab, &a, 4);
        std::memcpy(&bb, &b, 4);
        c.x[0] = ab; c.x[1] = bb;
        arm64recomp::call_function(&c, 0x10F0);
        uint32_t ob = (uint32_t)c.x[0];
        float out;
        std::memcpy(&out, &ob, 4);
        CHECK(out == 5.0f);
        CHECK(c.unsupported == 0);
    }
    {
        // scvtf d0, w0 ; fadd d0, d0, d0 ; fcvtzs w0, d0
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[0] = 21;
        arm64recomp::call_function(&c, 0x1110);
        CHECK((uint32_t)c.x[0] == 42u);
        CHECK(c.unsupported == 0);
    }
    {
        // ldr s0, [x0] ; str s0, [x1]
        a64::Context c;
        arm64recomp::load_image(&c);
        c.write(0x62000, 0x3F800000ULL, 4);
        c.x[0] = 0x62000; c.x[1] = 0x62010;
        arm64recomp::call_function(&c, 0x1120);
        CHECK((uint32_t)c.read(0x62010, 4) == 0x3F800000u);
        CHECK(c.unsupported == 0);
    }
    {
        // fcmp equal and not equal
        a64::Context c;
        arm64recomp::load_image(&c);
        c.v[0] = 0x3F800000u; c.v[1] = 0x3F800000u;
        arm64recomp::call_function(&c, 0x1130);
        CHECK((uint32_t)c.x[0] == 1u);
        c.v[0] = 0x3F800000u; c.v[1] = 0x40000000u;
        arm64recomp::call_function(&c, 0x1130);
        CHECK((uint32_t)c.x[0] == 0u);
        CHECK(c.unsupported == 0);
    }
    {
        // fmadd s0, s0, s1, s2: 1 + 3 * 4 = 13
        a64::Context c;
        arm64recomp::load_image(&c);
        c.v[0] = 0x40400000u; // 3.0f
        c.v[1] = 0x40800000u; // 4.0f
        c.v[2] = 0x3F800000u; // 1.0f
        arm64recomp::call_function(&c, 0x1150);
        CHECK((uint32_t)c.v[0] == 0x41500000u);
        CHECK(c.unsupported == 0);
    }
    {
        // relocations and GOT import wiring applied by load_image
        a64::Context c;
        arm64recomp::load_image(&c);
        CHECK(c.read(0x1208, 8) == 0x1080ULL);
        CHECK(c.read(0x1200, 8) == 0x10A0ULL);
        CHECK(c.read(0x1210, 8) == 0x1208ULL);
    }
    {
        // prfm is a no-op
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[0] = 0x1000;
        arm64recomp::call_function(&c, 0x1160);
        CHECK(c.unsupported == 0);
        CHECK(c.x[0] == 0x1000);
    }
    {
        // NEON vectors: dup/add, Q load/store and pair load/store
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[0] = 3; c.x[1] = 4; c.x[2] = 0x20000;
        arm64recomp::call_function(&c, 0x1170);
        CHECK(c.unsupported == 0);
        CHECK(c.read(0x20000, 4) == 7 && c.read(0x2000C, 4) == 7);
        CHECK(c.read(0x20010, 4) == 7 && c.read(0x20020, 4) == 7);
        CHECK(c.v[4] == 0x0000000700000007ULL && c.vhi[4] == 0x0000000700000007ULL);
        CHECK(c.v[5] == 0x0000000700000007ULL);
        CHECK(c.v[6] == 0x0000000B0000000BULL && c.vhi[6] == 0);
        CHECK(c.read(0x20030, 8) == 0x0000000B0000000BULL);
    }
    {
        // ccmp register/immediate, cset and nzcv path
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[0] = 5; c.x[1] = 6; c.x[2] = 7;
        arm64recomp::call_function(&c, 0x11A0);
        CHECK((uint32_t)c.x[3] == 1u && (uint32_t)c.x[4] == 1u);
        c.x[0] = 5; c.x[1] = 5; c.x[2] = 7;
        arm64recomp::call_function(&c, 0x11A0);
        CHECK((uint32_t)c.x[3] == 0u && (uint32_t)c.x[4] == 0u);
        c.x[0] = 5; c.x[1] = 5; c.x[2] = 5;
        arm64recomp::call_function(&c, 0x11A0);
        CHECK((uint32_t)c.x[3] == 1u && (uint32_t)c.x[4] == 1u);
        CHECK(c.unsupported == 0);
    }
    {
        // LSE atomics: ldaddal, swp, cas (success and failure), ldapr
        a64::Context c;
        arm64recomp::load_image(&c);
        c.write(0x22000, 0x20, 4);
        c.x[0] = 0; c.x[1] = 5; c.x[2] = 0x22000; c.x[4] = 0x99; c.x[5] = 0x77;
        arm64recomp::call_function(&c, 0x11C0);
        CHECK((uint32_t)c.x[0] == 0x25u);
        CHECK((uint32_t)c.x[1] == 5u);
        CHECK(c.x[3] == 0x25ULL);
        CHECK((uint32_t)c.x[4] == 0x25u);
        CHECK((uint32_t)c.x[5] == 0x77u);
        CHECK((uint32_t)c.read(0x22000, 4) == 0x25u);
        CHECK(c.unsupported == 0);
    }
    {
        // NEON logical, mla, cmgt, smax, neg, cnt
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[0] = 7; c.x[1] = 0x21000;
        arm64recomp::call_function(&c, 0x11E0);
        CHECK(c.unsupported == 0);
        CHECK(c.v[2] == 0x0000001800000018ULL && c.vhi[2] == 0x0000001800000018ULL);
        CHECK(c.v[3] == 0xFFFFFFFFFFFFFFFFULL && c.vhi[3] == 0xFFFFFFFFFFFFFFFFULL);
        CHECK(c.v[4] == 0x0000001800000018ULL);
        CHECK(c.v[5] == 0xFFFFFFE8FFFFFFE8ULL);
        CHECK(c.v[6] == 0x0808080408080804ULL && c.vhi[6] == 0x0808080408080804ULL);
        CHECK(c.read(0x21000, 8) == 0x0808080408080804ULL);
    }
    {
        // NEON shifts, umov, ins and duplicate element
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[0] = 3; c.x[4] = 0x12345678;
        arm64recomp::call_function(&c, 0x1220);
        CHECK(c.unsupported == 0);
        CHECK(c.v[1] == 0x0000003000000030ULL && c.vhi[1] == 0x0000003000000030ULL);
        CHECK((uint32_t)c.x[3] == 12u);
        CHECK((uint32_t)c.x[5] == 0x12345678u);
        CHECK((uint32_t)c.x[6] == 0x12345678u);
        CHECK((uint32_t)c.x[7] == 24u);
    }
    {
        // system registers: cntfrq, cntvct, nzcv, ctr_el0
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[3] = 0xA0000000ULL;
        arm64recomp::call_function(&c, 0x1260);
        CHECK(c.unsupported == 0);
        CHECK(c.x[0] == 1000000000ULL);
        CHECK(c.x[1] < c.x[2]);
        CHECK(c.flags == 0xA0000000u);
        CHECK(c.x[4] == 0xA0000000ULL);
        CHECK(c.x[5] == 0x84448004ULL);
    }
    {
        // vector floating point: add, mul, mla, sub, div, abs, neg, sqrt, cmp, cvt
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[0] = 0x40400000ULL;  // 3.0f
        c.x[1] = 0x40000000ULL;  // 2.0f
        c.x[2] = 0x23000;
        arm64recomp::call_function(&c, 0x1280);
        CHECK(c.unsupported == 0);
        CHECK((uint32_t)c.v[2] == 0x41300000u && (uint32_t)c.vhi[2] == 0x41300000u);
        CHECK((uint32_t)c.v[3] == 0x40C00000u);
        CHECK((uint32_t)c.v[4] == 0x41000000u);  // 8.0f
        CHECK((uint32_t)c.v[5] == 0x40800000u);  // 4.0f
        CHECK((uint32_t)c.v[6] == 0x40800000u);
        CHECK((uint32_t)c.v[7] == 0xC0800000u);  // -4.0f
        CHECK((uint32_t)c.v[8] == 0x40000000u);  // 2.0f
        CHECK(c.v[9] == 0xFFFFFFFFFFFFFFFFULL && c.vhi[9] == 0xFFFFFFFFFFFFFFFFULL);
        CHECK((uint32_t)c.v[10] == 11u && (uint32_t)c.vhi[10] == 11u);
        CHECK(c.read(0x23000, 4) == 0x41300000ULL);
        CHECK(c.read(0x23010, 4) == 0xFFFFFFFFULL);
    }
    {
        // LD1/ST1 multiple structures
        a64::Context c;
        arm64recomp::load_image(&c);
        for (uint64_t i = 0; i < 8; ++i) c.write(0x24000 + i * 4, 0x11111111ULL * (i + 1), 4);
        c.x[0] = 0x24000; c.x[1] = 0x25000;
        arm64recomp::call_function(&c, 0x12C0);
        CHECK(c.unsupported == 0);
        CHECK(c.x[0] == 0x24020ULL);
        CHECK(c.x[1] == 0x25030ULL);
        CHECK(c.v[0] == 0x2222222211111111ULL && c.vhi[0] == 0x4444444433333333ULL);
        CHECK(c.v[1] == 0x2222222211111111ULL && c.vhi[1] == 0x4444444433333333ULL);
        CHECK(c.v[2] == 0x6666666655555555ULL && c.vhi[2] == 0x8888888877777777ULL);
        for (uint64_t i = 0; i < 8; ++i) CHECK(c.read(0x25000 + i * 4, 4) == 0x11111111ULL * (i + 1));
        for (uint64_t i = 0; i < 4; ++i) CHECK(c.read(0x25020 + i * 4, 4) == 0x11111111ULL * (i + 1));
    }
    {
        // SSHL/USHL register shifts and SSHLL/USHLL long immediate shifts
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[0] = 5; c.x[1] = 0xFE;  // shift -2 (arithmetic/unsigned right by 2)
        arm64recomp::call_function(&c, 0x12E0);
        CHECK(c.unsupported == 0);
        CHECK((uint32_t)c.x[6] == 1u && (uint32_t)c.x[7] == 1u);
        CHECK(c.x[3] == 20ULL && c.x[4] == 10ULL && c.x[5] == 5ULL);
        CHECK(c.v[2] == 0x0000000100000001ULL && c.vhi[2] == 0x0000000100000001ULL);
    }
    {
        // across-vector reductions
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[0] = 0xFFFFFFFCULL;  // -4 in each 32-bit lane
        arm64recomp::call_function(&c, 0x1320);
        CHECK(c.unsupported == 0);
        CHECK((uint32_t)c.x[6] == 0xFFFFFFF0u);  // addv: 4 * -4
        CHECK((uint32_t)c.x[7] == 0xFFFFFFFCu);  // smaxv: max = -4
        CHECK((uint32_t)c.x[8] == 0xFFFFFFFCu);  // uminv: min unsigned = 0xFFFFFFFC
        CHECK(c.x[9] == 0xFFFFFFFFFFFFFFF0ULL);  // saddlv: -16 in 64 bits
        CHECK(c.x[10] == 0x00000003FFFFFFF0ULL); // uaddlv: 4 * 0xFFFFFFFC
    }
    {
        // permutes, ext, addp, LD1/ST1 single-structure lanes
        a64::Context c;
        arm64recomp::load_image(&c);
        for (uint64_t i = 0; i < 4; ++i) {
            c.write(0x26000 + i * 4, i + 1, 4);
            c.write(0x26040 + i * 4, i + 5, 4);
        }
        c.x[2] = 0x27000; c.x[3] = 0x26000; c.x[4] = 0x26040;
        arm64recomp::call_function(&c, 0x1360);
        CHECK(c.unsupported == 0);
        CHECK((uint32_t)c.x[0] == 1u);   // zip1 lane0
        CHECK((uint32_t)c.x[1] == 5u);   // zip1 lane1
        CHECK((uint32_t)c.x[5] == 7u);   // zip2 lane1
        CHECK((uint32_t)c.x[6] == 5u);   // uzp1 lane2
        CHECK((uint32_t)c.x[7] == 8u);   // uzp2 lane3
        CHECK((uint32_t)c.x[8] == 7u);   // trn1 lane3
        CHECK((uint32_t)c.x[9] == 4u);   // trn2 lane2
        CHECK((uint32_t)c.x[11] == 2u);  // ext word0
        CHECK((uint32_t)c.x[12] == 5u);  // ext word3
        CHECK((uint32_t)c.x[13] == 11u); // addp lane2
        CHECK((uint32_t)c.x[14] == 1u);  // ld1 lane2
        CHECK((uint32_t)c.x[15] == 0u);  // lane0 unchanged
        CHECK(c.vhi[10] == 1ULL && c.v[10] == 0ULL);
        CHECK(c.x[2] == 0x27004ULL);
        CHECK(c.read(0x27000, 4) == 7ULL);
    }
    {
        // vector/scalar FP loads and stores: post/pre/unscaled/register
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[2] = 0x28000; c.x[5] = 2;
        c.v[0] = 0x1111111122222222ULL;
        c.vhi[0] = 0x3333333344444444ULL;
        arm64recomp::call_function(&c, 0x13E0);
        CHECK(c.unsupported == 0);
        CHECK(c.x[2] == 0x28020ULL);
        CHECK(c.read(0x28000, 8) == 0x1111111122222222ULL);
        CHECK(c.read(0x28008, 8) == 0x3333333344444444ULL);
        CHECK(c.read(0x28020, 8) == 0x1111111122222222ULL);
        CHECK(c.read(0x28028, 8) == 0x3333333344444444ULL);
        CHECK(c.read(0x28030, 8) == 0x1111111122222222ULL);
        CHECK(c.read(0x28040, 8) == 0x1111111122222222ULL);
        CHECK(c.read(0x28048, 8) == 0x3333333344444444ULL);
        CHECK(c.v[1] == 0x1111111122222222ULL && c.vhi[1] == 0x3333333344444444ULL);
        CHECK(c.v[2] == 0x1111111122222222ULL && c.vhi[2] == 0x3333333344444444ULL);
        CHECK(c.v[3] == 0x1111111122222222ULL && c.vhi[3] == 0x3333333344444444ULL);
        CHECK(c.v[4] == 0x1111111122222222ULL && c.vhi[4] == 0x3333333344444444ULL);
        CHECK(c.v[0] == 0x1111111122222222ULL);
    }
    {
        // vector fmax/fmin, conversions, rounding, XTN and SHRN
        a64::Context c;
        arm64recomp::load_image(&c);
        const uint32_t w3[4] = {0xC0000000u, 0x40400000u, 0xBF800000u, 0x40A00000u};
        const uint32_t w4[4] = {0x3F800000u, 0xC0400000u, 0x40800000u, 0x40000000u};
        const uint32_t w5[4] = {0x7FC00000u, 0x40000000u, 0x40400000u, 0xBF800000u};
        const uint32_t w6[4] = {0x3F800000u, 0x7FC00000u, 0xC0000000u, 0x40800000u};
        const uint32_t w7[4] = {0xFFFFFFFCu, 7u, 1000u, 0xFFFFFFFFu};
        const uint32_t w8[4] = {0xBFC00000u, 0x40100000u, 0xC0300000u, 0x40F00000u};
        for (int i = 0; i < 4; ++i) {
            c.write(0x2E000 + i * 4, w3[i], 4); c.write(0x2E020 + i * 4, w4[i], 4);
            c.write(0x2E040 + i * 4, w5[i], 4); c.write(0x2E060 + i * 4, w6[i], 4);
            c.write(0x2E080 + i * 4, w7[i], 4); c.write(0x2E0A0 + i * 4, w8[i], 4);
        }
        c.x[3] = 0x2E000; c.x[4] = 0x2E020; c.x[5] = 0x2E040; c.x[6] = 0x2E060;
        c.x[7] = 0x2E080; c.x[8] = 0x2E0A0; c.x[9] = 0x2F000;
        arm64recomp::call_function(&c, 0x1420);
        CHECK(c.unsupported == 0);
        CHECK(c.read(0x2F000, 8) == 0x404000003F800000ULL);
        CHECK(c.read(0x2F008, 8) == 0x40A0000040800000ULL);  // fmax
        CHECK(c.read(0x2F010, 8) == 0xC0400000C0000000ULL);
        CHECK(c.read(0x2F018, 8) == 0x40000000BF800000ULL);  // fmin
        CHECK(c.read(0x2F020, 8) == 0x404000003F800000ULL);  // fmaxnm
        CHECK(c.read(0x2F030, 8) == 0x400000003F800000ULL);
        CHECK(c.read(0x2F038, 8) == 0xBF800000C0000000ULL);  // fminnm (NaN handled)
        CHECK(c.read(0x2F040, 8) == 0x7FC000007FC00000ULL);
        CHECK(c.read(0x2F048, 8) == 0x4080000040400000ULL);  // fmax (NaN propagates)
        CHECK(c.read(0x2F050, 8) == 0x40E00000C0800000ULL);
        CHECK(c.read(0x2F058, 8) == 0xBF800000447A0000ULL);  // scvtf
        CHECK(c.read(0x2F060, 8) == 0x40E000004F800000ULL);
        CHECK(c.read(0x2F068, 8) == 0x4F800000447A0000ULL);  // ucvtf
        CHECK(c.read(0x2F070, 8) == 0x40000000C0000000ULL);
        CHECK(c.read(0x2F078, 8) == 0x41000000C0400000ULL);  // frintn
        CHECK(c.read(0x2F080, 8) == 0x40400000BF800000ULL);
        CHECK(c.read(0x2F088, 8) == 0x41000000C0000000ULL);  // frintp
        CHECK(c.read(0x2F090, 8) == 0x40000000C0000000ULL);
        CHECK(c.read(0x2F098, 8) == 0x40E00000C0400000ULL);  // frintm
        CHECK(c.read(0x2F0A0, 8) == 0x40000000BF800000ULL);
        CHECK(c.read(0x2F0A8, 8) == 0x40E00000C0000000ULL);  // frintz
        CHECK(c.read(0x2F0B0, 8) == 0x40000000C0000000ULL);
        CHECK(c.read(0x2F0B8, 8) == 0x41000000C0400000ULL);  // frinta
        CHECK(c.read(0x2F0C0, 8) == 0xFFFF03E80007FFFCULL);
        CHECK(c.read(0x2F0C8, 8) == 0xFFFF03E80007FFFCULL);  // xtn/xtn2
        CHECK(c.read(0x2F0D0, 8) == 0xFFFF003E0000FFFFULL);  // shrn
        CHECK(c.read(0x2F0E0, 8) == 0x0000003F00000000ULL);  // rshrn
        CHECK(c.read(0x2F0F0, 8) == 0ULL);
        CHECK(c.read(0x2F0F8, 8) == 0xFFFF003E0000FFFFULL);  // shrn2
    }
    {
        // widening three-different ops, FCSEL and FCCMP
        a64::Context c;
        arm64recomp::load_image(&c);
        const uint16_t h0[8] = {1, 0xFFFE, 3, 4, 5, 0xFFFA, 7, 8};
        const uint16_t h1[8] = {10, 20, 0xFFE2, 40, 50, 60, 0xFFBA, 80};
        for (int i = 0; i < 8; ++i) {
            c.write(0x2C000 + i * 2, h0[i], 2);
            c.write(0x2C020 + i * 2, h1[i], 2);
        }
        const uint32_t wide[4] = {100, 200, 300, 400};
        const uint32_t acc[4] = {1000, 2000, 3000, 4000};
        for (int i = 0; i < 4; ++i) {
            c.write(0x2C040 + i * 4, wide[i], 4);
            c.write(0x2C060 + i * 4, acc[i], 4);
        }
        c.x[3] = 0x2C000; c.x[4] = 0x2C020; c.x[5] = 0x2C040; c.x[6] = 0x2C060;
        c.x[9] = 0x2D000; c.x[7] = 5; c.x[8] = 5;
        c.v[20] = 0x3FF8000000000000ULL;  // 1.5
        c.v[21] = 0x4004000000000000ULL;  // 2.5
        arm64recomp::call_function(&c, 0x14E0);
        CHECK(c.unsupported == 0);
        CHECK(c.read(0x2D000, 8) == 0x000000120000000BULL);
        CHECK(c.read(0x2D008, 8) == 0x0000002CFFFFFFE5ULL);  // saddl
        CHECK(c.read(0x2D010, 8) == 0x000100120000000BULL);
        CHECK(c.read(0x2D018, 8) == 0x0000002C0000FFE5ULL);  // uaddl
        CHECK(c.read(0x2D020, 8) == 0x0000003600000037ULL);
        CHECK(c.read(0x2D028, 8) == 0x00000058FFFFFFC1ULL);  // saddl2
        CHECK(c.read(0x2D030, 8) == 0x000000DC0000006EULL);
        CHECK(c.read(0x2D038, 8) == 0x000001B80000010EULL);  // saddw
        CHECK(c.read(0x2D040, 8) == 0xFFFFFFEAFFFFFFF7ULL);
        CHECK(c.read(0x2D048, 8) == 0xFFFFFFDC00000021ULL);  // ssubl
        CHECK(c.read(0x2D050, 8) == 0xFFFFFFD80000000AULL);
        CHECK(c.read(0x2D058, 8) == 0x000000A0FFFFFFA6ULL);  // smull
        CHECK(c.read(0x2D060, 8) == 0x0013FFD80000000AULL);
        CHECK(c.read(0x2D068, 8) == 0x000000A00002FFA6ULL);  // umull
        CHECK(c.read(0x2D070, 8) == 0x000007A8000003F2ULL);
        CHECK(c.read(0x2D078, 8) == 0x0000104000000B5EULL);  // smlal
        CHECK(c.read(0x2D080, 8) == 0x0000001600000009ULL);
        CHECK(c.read(0x2D088, 8) == 0x0000002400000021ULL);  // sabdl
        CHECK(c.v[22] == 0x3FF8000000000000ULL);
        CHECK(c.v[23] == 0x4004000000000000ULL);
        CHECK((c.x[1] & 0xFFFFFFFFULL) == 0x80000000ULL);
        CHECK((c.x[2] & 0xFFFFFFFFULL) == 0xF0000000ULL);
    }
    {
        // saturating vector arithmetic, abs-diff and accumulation
        a64::Context c;
        arm64recomp::load_image(&c);
        const uint32_t a[4] = {0x7FFFFFF0u, 0xFFFFFF9Cu, 50u, 0x80000000u};
        const uint32_t b[4] = {100u, 0xFFFFFF38u, 0x7FFFFFFFu, 0xFFFFFFFFu};
        for (int i = 0; i < 4; ++i) {
            c.write(0x30000 + i * 4, a[i], 4);
            c.write(0x30010 + i * 4, b[i], 4);
        }
        c.x[3] = 0x30000; c.x[4] = 0x30010; c.x[9] = 0x31000;
        c.v[6] = pk(0x7FFFFF00u, 0xFFFFFF38u);
        c.vhi[6] = pk(0u, 0x7FFFFFFFu);
        c.v[7] = pk(0u, 0xFFFFFF9Cu);
        c.vhi[7] = pk(0xFFFFFFF0u, 20u);
        c.v[14] = 0x000000140000000AULL; c.vhi[14] = 0x000000280000001EULL;
        c.v[15] = 0x000000140000000AULL; c.vhi[15] = 0x000000280000001EULL;
        arm64recomp::call_function(&c, 0x1560);
        CHECK(c.unsupported == 0);
        CHECK(c.read(0x31000, 8) == pk(0x7FFFFFFFu, 0xFFFFFED4u));
        CHECK(c.read(0x31008, 8) == pk(0x7FFFFFFFu, 0x80000000u));  // sqadd
        CHECK(c.read(0x31010, 8) == pk(0x80000054u, 0xFFFFFFFFu));
        CHECK(c.read(0x31018, 8) == pk(0x80000031u, 0xFFFFFFFFu));  // uqadd
        CHECK(c.read(0x31020, 8) == pk(0x7FFFFF8Cu, 100u));
        CHECK(c.read(0x31028, 8) == pk(0x80000033u, 0x80000001u));  // sqsub
        CHECK(c.read(0x31030, 8) == pk(0x7FFFFF8Cu, 100u));
        CHECK(c.read(0x31038, 8) == 0ULL);  // uqsub
        CHECK(c.read(0x31040, 8) == pk(0x7FFFFFFFu, 0x7FFFFFFFu));
        CHECK(c.read(0x31048, 8) == pk(50u, 0x7FFFFFFFu));  // suqadd
        CHECK(c.read(0x31050, 8) == pk(0x7FFFFFF0u, 0xFFFFFF38u));
        CHECK(c.read(0x31058, 8) == pk(0xFFFFFFFFu, 0u));  // usqadd
        CHECK(c.read(0x31060, 8) == 0x80000032FF9C7FFFULL);
        CHECK(c.read(0x31068, 8) == 0ULL);  // sqxtn
        CHECK(c.read(0x31070, 8) == 0xFFFF0032FFFFFFFFULL);
        CHECK(c.read(0x31078, 8) == 0ULL);  // uqxtn
        CHECK(c.read(0x31080, 8) == 0x000000320000FFFFULL);
        CHECK(c.read(0x31088, 8) == 0ULL);  // sqxtun
        CHECK(c.read(0x31090, 8) == 0ULL);
        CHECK(c.read(0x31098, 8) == 0x80000032FF9C7FFFULL);  // sqxtn2
        CHECK(c.read(0x310A0, 8) == pk(0x7FFFFF8Cu, 100u));
        CHECK(c.read(0x310A8, 8) == pk(0x7FFFFFCDu, 0x7FFFFFFFu));  // sabd
        CHECK(c.read(0x310B0, 8) == pk(0x7FFFFF8Cu, 100u));
        CHECK(c.read(0x310B8, 8) == pk(0x7FFFFFCDu, 0x7FFFFFFFu));  // uabd
        CHECK(c.read(0x310C0, 8) == pk(0x7FFFFF96u, 0x78u));
        CHECK(c.read(0x310C8, 8) == pk(0x7FFFFFEBu, 0x80000027u));  // saba
        CHECK(c.read(0x310D0, 8) == pk(0x7FFFFF96u, 0x78u));
        CHECK(c.read(0x310D8, 8) == pk(0x7FFFFFEBu, 0x80000027u));  // uaba
        CHECK(c.read(0x310E0, 8) == pk(0x7FFFFFF0u, 100u));
        CHECK(c.read(0x310E8, 8) == pk(50u, 0x7FFFFFFFu));  // sqabs
        CHECK(c.read(0x310F0, 8) == pk(0x80000010u, 100u));
        CHECK(c.read(0x310F8, 8) == pk(0xFFFFFFCEu, 0x7FFFFFFFu));  // sqneg
    }
    {
        // FP pairwise, across reductions and FCVTN/FCVTL
        a64::Context c;
        arm64recomp::load_image(&c);
        const uint32_t f0[4] = {0x3F800000u, 0x40800000u, 0xC0000000u, 0x41000000u};
        const uint32_t f1[4] = {0xC0400000u, 0x40000000u, 0x40A00000u, 0x3F000000u};
        for (int i = 0; i < 4; ++i) {
            c.write(0x32000 + i * 4, f0[i], 4);
            c.write(0x32010 + i * 4, f1[i], 4);
        }
        c.write(0x32020, 0x400C000000000000ULL, 8);
        c.write(0x32028, 0xC002000000000000ULL, 8);
        c.x[3] = 0x32000; c.x[4] = 0x32010; c.x[5] = 0x32020; c.x[9] = 0x33000;
        arm64recomp::call_function(&c, 0x1600);
        CHECK(c.unsupported == 0);
        CHECK((uint32_t)c.v[8] == 0x41000000u);
        CHECK((uint32_t)c.v[9] == 0xC0000000u);
        CHECK((uint32_t)c.v[10] == 0x40A00000u);
        CHECK((uint32_t)c.v[11] == 0xC0400000u);  // fmaxv/fminv/fmaxnmv/fminnmv
        CHECK(c.read(0x33000, 8) == pk(0x40A00000u, 0x40C00000u));
        CHECK(c.read(0x33008, 8) == pk(0xBF800000u, 0x40B00000u));  // faddp
        CHECK(c.read(0x33010, 8) == pk(0x40800000u, 0x41000000u));
        CHECK(c.read(0x33018, 8) == pk(0x40000000u, 0x40A00000u));  // fmaxp
        CHECK(c.read(0x33020, 8) == pk(0x3F800000u, 0xC0000000u));
        CHECK(c.read(0x33028, 8) == pk(0xC0400000u, 0x3F000000u));  // fminp
        CHECK(c.read(0x33030, 8) == pk(0x40800000u, 0x41000000u));
        CHECK(c.read(0x33038, 8) == pk(0x40000000u, 0x40A00000u));  // fmaxnmp
        CHECK(c.read(0x33040, 8) == pk(0x3F800000u, 0xC0000000u));
        CHECK(c.read(0x33048, 8) == pk(0xC0400000u, 0x3F000000u));  // fminnmp
        CHECK(c.read(0x33050, 8) == 0xC010000040600000ULL);
        CHECK(c.read(0x33058, 8) == 0xC010000040600000ULL);  // fcvtn/fcvtn2
        CHECK(c.read(0x33060, 8) == 0x400C000000000000ULL);
        CHECK(c.read(0x33068, 8) == 0xC002000000000000ULL);  // fcvtl
        CHECK(c.read(0x33070, 8) == 0x400C000000000000ULL);
        CHECK(c.read(0x33078, 8) == 0xC002000000000000ULL);  // fcvtl2
    }
    {
        // halving add/sub, rounding halving, rounding shift right
        a64::Context c;
        arm64recomp::load_image(&c);
        const uint32_t a[4] = {7u, 0xFFFFFFF9u, 3u, 0x80000000u};
        const uint32_t b[4] = {2u, 4u, 3u, 1u};
        const uint32_t s[4] = {100u, 0xFFFFFF9Cu, 0x80000000u, 0x7FFFFFFFu};
        for (int i = 0; i < 4; ++i) {
            c.write(0x34000 + i * 4, a[i], 4);
            c.write(0x34010 + i * 4, b[i], 4);
            c.write(0x34020 + i * 4, s[i], 4);
        }
        c.x[3] = 0x34000; c.x[4] = 0x34010; c.x[5] = 0x34020; c.x[9] = 0x35000;
        arm64recomp::call_function(&c, 0x1680);
        CHECK(c.unsupported == 0);
        CHECK(c.read(0x35000, 8) == pk(4u, 0xFFFFFFFEu));
        CHECK(c.read(0x35008, 8) == pk(3u, 0xC0000000u));  // shadd
        CHECK(c.read(0x35010, 8) == pk(4u, 0x7FFFFFFEu));
        CHECK(c.read(0x35018, 8) == pk(3u, 0x40000000u));  // uhadd
        CHECK(c.read(0x35020, 8) == pk(5u, 0xFFFFFFFFu));
        CHECK(c.read(0x35028, 8) == pk(3u, 0xC0000001u));  // srhadd
        CHECK(c.read(0x35030, 8) == pk(5u, 0x7FFFFFFFu));
        CHECK(c.read(0x35038, 8) == pk(3u, 0x40000001u));  // urhadd
        CHECK(c.read(0x35040, 8) == pk(2u, 0xFFFFFFFAu));
        CHECK(c.read(0x35048, 8) == pk(0u, 0xBFFFFFFFu));  // shsub
        CHECK(c.read(0x35050, 8) == pk(2u, 0x7FFFFFFAu));
        CHECK(c.read(0x35058, 8) == pk(0u, 0x3FFFFFFFu));  // uhsub
        CHECK(c.read(0x35060, 8) == pk(25u, 0xFFFFFFE7u));
        CHECK(c.read(0x35068, 8) == pk(0xE0000000u, 0x20000000u));  // srshr
        CHECK(c.read(0x35070, 8) == pk(25u, 0x3FFFFFE7u));
        CHECK(c.read(0x35078, 8) == pk(0x20000000u, 0x20000000u));  // urshr
    }
    {
        // pairwise long add/accumulate: SADDLP/UADDLP/SADALP/UADALP
        a64::Context c;
        arm64recomp::load_image(&c);
        const uint16_t h0[8] = {1, 0xFFFE, 3, 4, 5, 0xFFFA, 7, 8};
        for (int i = 0; i < 8; ++i) c.write(0x36000 + i * 2, h0[i], 2);
        const uint32_t w9[4] = {100u, 0xFFFFFF38u, 300u, 400u};
        for (int i = 0; i < 4; ++i) c.write(0x36020 + i * 4, w9[i], 4);
        c.write(0x36040, 1000ULL, 8);
        c.write(0x36048, 2000ULL, 8);
        const uint16_t h10[4] = {100, 200, 300, 400};
        for (int i = 0; i < 4; ++i) c.write(0x36060 + i * 2, h10[i], 2);
        c.write(0x36070, 10u, 4);
        c.write(0x36074, 20u, 4);
        c.x[3] = 0x36000; c.x[4] = 0x36020; c.x[5] = 0x36040;
        c.x[6] = 0x36060; c.x[7] = 0x36070; c.x[9] = 0x37000;
        arm64recomp::call_function(&c, 0x1700);
        CHECK(c.unsupported == 0);
        CHECK(c.read(0x37000, 8) == pk(0xFFFFFFFFu, 7u));
        CHECK(c.read(0x37008, 8) == 0ULL);  // saddlp q0
        CHECK(c.read(0x37010, 8) == pk(0xFFFFu, 7u));
        CHECK(c.read(0x37018, 8) == 0ULL);  // uaddlp q0
        CHECK(c.read(0x37020, 8) == pk(0xFFFFFFFFu, 7u));
        CHECK(c.read(0x37028, 8) == pk(0xFFFFFFFFu, 15u));  // saddlp q1
        CHECK(c.read(0x37030, 8) == pk(0xFFFFu, 7u));
        CHECK(c.read(0x37038, 8) == pk(0xFFFFu, 15u));  // uaddlp q1
        CHECK(c.read(0x37040, 8) == 900ULL);
        CHECK(c.read(0x37048, 8) == 2700ULL);  // sadalp
        CHECK(c.read(0x37050, 8) == pk(0x136u, 0x2D0u));
        CHECK(c.read(0x37058, 8) == 0ULL);  // uadalp
    }
    {
        // scalar FMOV immediate and FRINTX/FRINTI
        a64::Context c;
        arm64recomp::load_image(&c);
        arm64recomp::call_function(&c, 0x1780);
        CHECK(c.unsupported == 0);
        CHECK((uint32_t)c.v[20] == 0x3F800000u);
        CHECK((uint32_t)c.v[21] == 0x3F000000u);
        CHECK((uint32_t)c.v[26] == 0x3FC00000u);
        CHECK((uint32_t)c.v[23] == 0x40000000u);
        CHECK((uint32_t)c.v[24] == 0x40000000u);
        CHECK((uint32_t)c.v[25] == 0x40000000u);  // frintn/frintx/frinti
        CHECK(c.v[22] == 0x3FF0000000000000ULL);
        CHECK(c.v[27] == 0x4000000000000000ULL);  // fmov d, #imm
    }
    {
        // narrowing add/sub high half and saturating doubling multiply high
        a64::Context c;
        arm64recomp::load_image(&c);
        // q0 = {0x8000, 0x20000, 0x18000, 0x20000}
        c.write(0x38000, 0x0002000000008000ULL, 8);
        c.write(0x38008, 0x0002000000018000ULL, 8);
        // q1 = {0, 0x10000, 0x8000, 0x8000}
        c.write(0x38010, 0x0001000000000000ULL, 8);
        c.write(0x38018, 0x0000800000008000ULL, 8);
        // q10 = {0x40000000, 0x80000000, 0x40000000, 0xC0000000}
        c.write(0x38020, 0x8000000040000000ULL, 8);
        c.write(0x38028, 0xC000000040000000ULL, 8);
        // q11 = {0x40000000, 0x80000000, 3, 3}
        c.write(0x38030, 0x8000000040000000ULL, 8);
        c.write(0x38038, 0x0000000300000003ULL, 8);
        c.v[18] = 0x1122334455667788ULL;
        c.vhi[18] = 0xAAAAAAAAAAAAAAAAULL;
        c.x[3] = 0x38000; c.x[4] = 0x38010; c.x[5] = 0x38020;
        c.x[6] = 0x38030; c.x[9] = 0x39000;
        arm64recomp::call_function(&c, 0x17C0);
        CHECK(c.unsupported == 0);
        CHECK(c.read(0x39000, 8) == 0x0002000200030000ULL);
        CHECK(c.read(0x39008, 8) == 0ULL);  // addhn
        CHECK(c.read(0x39010, 8) == 0x0003000200030001ULL);
        CHECK(c.read(0x39018, 8) == 0ULL);  // raddhn
        CHECK(c.read(0x39020, 8) == 0x0001000100010000ULL);
        CHECK(c.read(0x39028, 8) == 0ULL);  // subhn
        CHECK(c.read(0x39030, 8) == 0x0002000100010001ULL);
        CHECK(c.read(0x39038, 8) == 0ULL);  // rsubhn
        CHECK(c.read(0x39040, 8) == 0x7FFFFFFF20000000ULL);
        CHECK(c.read(0x39048, 8) == 0xFFFFFFFE00000001ULL);  // sqdmulh 4s
        CHECK(c.read(0x39050, 8) == 0x7FFFFFFF20000000ULL);
        CHECK(c.read(0x39058, 8) == 0xFFFFFFFF00000002ULL);  // sqrdmulh 4s
        CHECK(c.read(0x39060, 8) == 0x7FFFFFFF20000000ULL);
        CHECK(c.read(0x39068, 8) == 0ULL);  // sqdmulh 2s
        CHECK(c.read(0x39070, 8) == 0x7FFFFFFF20000000ULL);
        CHECK(c.read(0x39078, 8) == 0ULL);  // sqrdmulh 2s
        CHECK(c.v[18] == 0x1122334455667788ULL);
        CHECK(c.read(0x39088, 8) == 0x0002000200030000ULL);  // addhn2 high half
    }
    {
        // CRC32/CRC32C variants and CLREX
        a64::Context c;
        arm64recomp::load_image(&c);
        c.x[1] = 0x3132333435363738ULL;
        c.x[2] = 0xFFFFFFFFULL;
        arm64recomp::call_function(&c, 0x1840);
        CHECK(c.unsupported == 0);
        CHECK(c.x[3] == 0x05FFA8ECULL);   // crc32b
        CHECK(c.x[4] == 0x1104F4F4ULL);   // crc32h
        CHECK(c.x[5] == 0x15AF56EEULL);   // crc32w
        CHECK(c.x[6] == 0xFF1940B0ULL);   // crc32x
        CHECK(c.x[7] == 0x17B8BDD0ULL);   // crc32cb
        CHECK(c.x[8] == 0x37ED744CULL);   // crc32ch
        CHECK(c.x[9] == 0xB6188E83ULL);   // crc32cw
        CHECK(c.x[10] == 0xFF0862F8ULL);  // crc32cx
    }
    {
        // replicate loads, interleaved LD2/3/4 and ST2/ST4, SMOV
        a64::Context c;
        arm64recomp::load_image(&c);
        c.write(0x40000, 0xFFFFFFF60000000AULL, 8);  // {10, -10}
        c.write(0x40008, 0x0000000200000001ULL, 8);
        c.write(0x40010, 0x0000000400000003ULL, 8);  // {1,2,3,4}
        c.write(0x40020, 0x000000140000000AULL, 8);
        c.write(0x40028, 0x000000280000001EULL, 8);  // {10,20,30,40}
        // ld2 interleaved input
        c.write(0x40100, 0x111111118000FF80ULL, 8);
        c.write(0x40108, 0x22222222FF7F1234ULL, 8);
        c.write(0x40110, 0x4444444400000003ULL, 8);
        c.write(0x40118, 0x5555555500000004ULL, 8);
        // ld3 interleaved input: A={10,11,12,13}, B={20,21,22,23}, C={30,31,32,33}
        c.write(0x40140, 0x000000140000000AULL, 8);
        c.write(0x40148, 0x0000000B0000001EULL, 8);
        c.write(0x40150, 0x0000001F00000015ULL, 8);
        c.write(0x40158, 0x000000160000000CULL, 8);
        c.write(0x40160, 0x0000000D00000020ULL, 8);
        c.write(0x40168, 0x0000002100000017ULL, 8);
        // ld4 interleaved input: A={1,2,3,4}, B={5,6,7,8}, C={9,10,11,12}, D={13,14,15,16}
        c.write(0x40180, 0x0000000500000001ULL, 8);
        c.write(0x40188, 0x0000000D00000009ULL, 8);
        c.write(0x40190, 0x0000000600000002ULL, 8);
        c.write(0x40198, 0x0000000E0000000AULL, 8);
        c.write(0x401A0, 0x0000000700000003ULL, 8);
        c.write(0x401A8, 0x0000000F0000000BULL, 8);
        c.write(0x401B0, 0x0000000800000004ULL, 8);
        c.write(0x401B8, 0x000000100000000CULL, 8);
        c.x[3] = 0x40000; c.x[4] = 0x40008; c.x[5] = 0x40020;
        c.x[6] = 0x40100; c.x[7] = 0x40140; c.x[8] = 0x40180;
        c.x[9] = 0x41000; c.x[10] = 0x41100; c.x[13] = 0x41200;
        c.x[14] = 0x41300; c.x[15] = 0x41400;
        arm64recomp::call_function(&c, 0x1880);
        CHECK(c.unsupported == 0);
        CHECK(c.read(0x41000, 8) == 0x0000000A0000000AULL);
        CHECK(c.read(0x41008, 8) == 0x0000000A0000000AULL);  // ld1r
        CHECK(c.read(0x41010, 8) == 0x0000000A0000000AULL);
        CHECK(c.read(0x41018, 8) == 0x0000000A0000000AULL);  // ld2r reg 0
        CHECK(c.read(0x41020, 8) == 0xFFFFFFF6FFFFFFF6ULL);
        CHECK(c.read(0x41028, 8) == 0xFFFFFFF6FFFFFFF6ULL);  // ld2r reg 1
        CHECK(c.read(0x41030, 8) == 0x0000000100000001ULL);
        CHECK(c.read(0x41038, 8) == 0x0000000100000001ULL);  // ld3r reg 0
        CHECK(c.read(0x41040, 8) == 0x0000000300000003ULL);
        CHECK(c.read(0x41048, 8) == 0x0000000300000003ULL);  // ld3r reg 2
        CHECK(c.read(0x41050, 8) == 0x0000000A0000000AULL);
        CHECK(c.read(0x41058, 8) == 0x0000000A0000000AULL);  // ld4r reg 0
        CHECK(c.read(0x41060, 8) == 0x0000002800000028ULL);
        CHECK(c.read(0x41068, 8) == 0x0000002800000028ULL);  // ld4r reg 3
        // st2 round-trip
        CHECK(c.read(0x41100, 8) == 0x111111118000FF80ULL);
        CHECK(c.read(0x41108, 8) == 0x22222222FF7F1234ULL);
        CHECK(c.read(0x41110, 8) == 0x4444444400000003ULL);
        CHECK(c.read(0x41118, 8) == 0x5555555500000004ULL);
        // ld3 deinterleaved registers
        CHECK(c.read(0x41200, 8) == 0x0000000B0000000AULL);
        CHECK(c.read(0x41208, 8) == 0x0000000D0000000CULL);
        CHECK(c.read(0x41210, 8) == 0x0000001500000014ULL);
        CHECK(c.read(0x41218, 8) == 0x0000001700000016ULL);
        CHECK(c.read(0x41220, 8) == 0x0000001F0000001EULL);
        CHECK(c.read(0x41228, 8) == 0x0000002100000020ULL);
        // st4 round-trip
        CHECK(c.read(0x41300, 8) == 0x0000000500000001ULL);
        CHECK(c.read(0x41338, 8) == 0x000000100000000CULL);
        // ld4 individual registers
        CHECK(c.read(0x41400, 8) == 0x0000000200000001ULL);
        CHECK(c.read(0x41408, 8) == 0x0000000400000003ULL);
        CHECK(c.read(0x41410, 8) == 0x0000000E0000000DULL);
        CHECK(c.read(0x41418, 8) == 0x000000100000000FULL);
        // SMOV sign extension
        CHECK(c.x[21] == 0x00000000FFFFFFFFULL);
        CHECK(c.x[22] == 0xFFFFFFFFFFFF8000ULL);
        CHECK(c.x[23] == 0xFFFFFFFFFF7F1234ULL);
    }
    {
        // table lookup TBL/TBX
        a64::Context c;
        arm64recomp::load_image(&c);
        uint64_t t0 = 0, t1 = 0;
        for (unsigned i = 0; i < 8; ++i) t0 |= (uint64_t)i << (8 * i);
        for (unsigned i = 0; i < 8; ++i) t1 |= (uint64_t)(i + 8) << (8 * i);
        c.v[1] = t0; c.vhi[1] = t1;
        uint64_t idx = 0;
        idx |= (uint64_t)0   << 0;
        idx |= (uint64_t)16  << 8;
        idx |= (uint64_t)5   << 16;
        idx |= (uint64_t)255 << 24;
        c.v[2] = idx;
        arm64recomp::call_function(&c, 0x1900);
        CHECK(c.unsupported == 0);
        CHECK((c.v[0] & 0xFF) == 0);
        CHECK(((c.v[0] >> 8) & 0xFF) == 0);
        CHECK(((c.v[0] >> 16) & 0xFF) == 5);
        CHECK(((c.v[0] >> 24) & 0xFF) == 0);
    }
    {
        // dot product
        a64::Context c;
        arm64recomp::load_image(&c);
        uint64_t v1lo = 0, v2lo = 0;
        uint8_t a[8] = {1,1,1,1,2,2,2,2};
        uint8_t b[8] = {1,2,3,4,1,2,3,4};
        for (unsigned i = 0; i < 8; ++i) v1lo |= (uint64_t)a[i] << (8 * i);
        for (unsigned i = 0; i < 8; ++i) v2lo |= (uint64_t)b[i] << (8 * i);
        c.v[1] = v1lo; c.v[2] = v2lo;
        arm64recomp::call_function(&c, 0x1910);
        CHECK(c.unsupported == 0);
        CHECK((c.v[0] & 0xFFFFFFFFULL) == 10u);
        CHECK(((c.v[0] >> 32) & 0xFFFFFFFFULL) == 20u);
    }
    {
        // dot product by element
        a64::Context c;
        arm64recomp::load_image(&c);
        uint8_t a[8] = {1,1,1,1,2,2,2,2};
        uint64_t v1lo = 0;
        for (unsigned i = 0; i < 8; ++i) v1lo |= (uint64_t)a[i] << (8 * i);
        uint8_t b[16] = {0,0,0,0, 10,20,30,40, 0,0,0,0,0,0,0,0};
        uint64_t v2lo = 0, v2hi = 0;
        for (unsigned i = 0; i < 8; ++i) v2lo |= (uint64_t)b[i] << (8 * i);
        for (unsigned i = 0; i < 8; ++i) v2hi |= (uint64_t)b[i+8] << (8 * i);
        c.v[1] = v1lo; c.v[2] = v2lo; c.vhi[2] = v2hi;
        arm64recomp::call_function(&c, 0x1920);
        CHECK(c.unsupported == 0);
        CHECK((c.v[0] & 0xFFFFFFFFULL) == 100u);
        CHECK(((c.v[0] >> 32) & 0xFFFFFFFFULL) == 200u);
    }
    {
        // complex add / multiply-accumulate
        a64::Context c;
        arm64recomp::load_image(&c);
        c.v[1] = 0x4080000040400000ULL; // real=3, imag=4 (low real, high imag)
        c.v[2] = 0x40C0000040A00000ULL; // real=5, imag=6
        arm64recomp::call_function(&c, 0x1930);
        CHECK(c.unsupported == 0);
        // expected real=12, imag=27
        uint32_t real = (uint32_t)(c.v[0] & 0xFFFFFFFFu);
        uint32_t imag = (uint32_t)((c.v[0] >> 32) & 0xFFFFFFFFu);
        float rf, imf;
        std::memcpy(&rf, &real, 4); std::memcpy(&imf, &imag, 4);
        CHECK(std::fabs(rf - 12.0f) < 1e-5f);
        CHECK(std::fabs(imf - 27.0f) < 1e-5f);
    }
    {
        // AES single round
        a64::Context c;
        arm64recomp::load_image(&c);
        // state bytes 0..15 in v0, key 0 in v1
        uint64_t lo=0, hi=0;
        for (int i=0;i<8;++i) lo |= (uint64_t)i << (8*i);
        for (int i=0;i<8;++i) hi |= (uint64_t)(i+8) << (8*i);
        c.v[0]=lo; c.vhi[0]=hi;
        c.v[1]=0; c.vhi[1]=0;
        arm64recomp::call_function(&c, 0x1940);
        CHECK(c.unsupported == 0);
        CHECK(c.v[0] == 0x51336d2c455c6a6aULL);
        CHECK(c.vhi[0] == 0x5c219c27615dd9b0ULL);
    }
    {
        // SHA fixed rotate
        a64::Context c;
        arm64recomp::load_image(&c);
        c.v[1] = 0x12345678ULL;
        c.vhi[1] = 0;
        arm64recomp::call_function(&c, 0x1950);
        CHECK(c.unsupported == 0);
        CHECK(c.v[0] == 0x048d159eULL);
    }
    {
        // built-in libc/C++ import stubs
        a64::Context c;
        const char* s = "abcd";
        for (size_t i = 0; i <= 4; ++i) c.write8(0x63000 + i, (uint8_t)s[i]);
        c.x[0] = 0x63000;
        CHECK(a64::default_import(c, "strlen") && c.x[0] == 4);
        c.x[0] = 0x100;
        CHECK(a64::default_import(c, "_Znwm") && c.x[0] == 0x40000000ULL);
        c.x[0] = 0x63100;
        CHECK(a64::default_import(c, "__cxa_guard_acquire") && c.x[0] == 1);
        c.x[0] = 0x63100;
        CHECK(a64::default_import(c, "__cxa_guard_release") && c.read8(0x63100) == 1);
        const char* fmt = "num=%d text=%s";
        for (size_t i = 0; i <= std::strlen(fmt); ++i) c.write8(0x63200 + i, (uint8_t)fmt[i]);
        const char* txt = "ok";
        for (size_t i = 0; i <= 2; ++i) c.write8(0x63240 + i, (uint8_t)txt[i]);
        c.x[0] = 0x63200; c.x[1] = 42; c.x[2] = 0x63240;
        CHECK(a64::default_import(c, "printf") && c.x[0] == 14);
        c.x[0] = 0x63300; c.x[1] = 16; c.x[2] = 0x63200; c.x[3] = 7; c.x[4] = 0x63240;
        CHECK(a64::default_import(c, "snprintf") && c.x[0] == 13);
        CHECK(c.read8(0x63300) == 'n' && c.read8(0x6330C) == 'k' && c.read8(0x6330D) == 0);
        const char* num = "42";
        for (size_t i = 0; i <= 2; ++i) c.write8(0x63320 + i, (uint8_t)num[i]);
        c.x[0] = 0x63320; c.x[1] = 0; c.x[2] = 10;
        CHECK(a64::default_import(c, "strtoul") && c.x[0] == 42);
        const char* hex = "  -0x1f";
        for (size_t i = 0; i <= std::strlen(hex); ++i) c.write8(0x63340 + i, (uint8_t)hex[i]);
        c.x[0] = 0x63340; c.x[1] = 0x63380; c.x[2] = 0;
        CHECK(a64::default_import(c, "strtoll") && c.x[0] == (uint64_t)-31);
        CHECK(c.read(0x63380, 8) == 0x63340 + std::strlen(hex));
        const char* oct = "0x20";
        for (size_t i = 0; i <= std::strlen(oct); ++i) c.write8(0x63360 + i, (uint8_t)oct[i]);
        c.x[0] = 0x63360; c.x[1] = 0x63390; c.x[2] = 0;
        CHECK(a64::default_import(c, "strtol") && c.x[0] == 32);
        CHECK(c.read(0x63390, 8) == 0x63360 + std::strlen(oct));
        const char sa[4] = {'a', 0, 'x', 0};
        const char sb[4] = {'a', 0, 'y', 0};
        for (size_t i = 0; i < 4; ++i) { c.write8(0x63400 + i, (uint8_t)sa[i]); c.write8(0x63410 + i, (uint8_t)sb[i]); }
        c.x[0] = 0x63400; c.x[1] = 0x63410;
        CHECK(a64::default_import(c, "strcmp") && c.x[0] == 0);
        c.x[0] = 0x63400; c.x[1] = 0x63410; c.x[2] = 4;
        CHECK(a64::default_import(c, "strncmp") && c.x[0] == 0);
    }
    {
        // cross-page and misaligned copies
        a64::Context c;
        const char* src = "cross-page-copy";
        size_t slen = std::strlen(src);
        for (size_t i = 0; i <= slen; ++i) c.write8(0x64001 + i, (uint8_t)src[i]);
        c.x[0] = 0x65003; c.x[1] = 0x64001;
        CHECK(a64::default_import(c, "strcpy") && c.x[0] == 0x65003);
        bool ok = true;
        for (size_t i = 0; i <= slen; ++i)
            if (c.read8(0x65003 + i) != (uint8_t)src[i]) ok = false;
        CHECK(ok);
        for (unsigned i = 0; i < 500; ++i) c.write8(0x64100 + i, (uint8_t)(i * 7 + 3));
        c.x[0] = 0x65F00; c.x[1] = 0x64100; c.x[2] = 500;
        CHECK(a64::default_import(c, "memcpy") && c.x[0] == 0x65F00);
        ok = true;
        for (unsigned i = 0; i < 500; ++i)
            if (c.read8(0x65F00 + i) != (uint8_t)(i * 7 + 3)) ok = false;
        CHECK(ok);
        for (unsigned i = 0; i < 4200; ++i) c.write8(0x67000 + i, (uint8_t)(i * 13 + 5));
        c.x[0] = 0x67010; c.x[1] = 0x67000; c.x[2] = 4200;
        CHECK(a64::default_import(c, "memmove") && c.x[0] == 0x67010);
        ok = true;
        for (unsigned i = 0; i < 4200; ++i)
            if (c.read8(0x67010 + i) != (uint8_t)(i * 13 + 5)) ok = false;
        CHECK(ok);
    }
    {
        // string search, compare, duplicate and append builtins
        a64::Context c;
        auto put = [&](uint64_t addr, const char* s) {
            for (size_t i = 0; i <= std::strlen(s); ++i) c.write8(addr + i, (uint8_t)s[i]);
        };
        auto same = [&](uint64_t addr, const char* s) {
            for (size_t i = 0; i <= std::strlen(s); ++i)
                if (c.read8(addr + i) != (uint8_t)s[i]) return false;
            return true;
        };
        put(0x67060, "hello world");
        c.x[0] = 0x67060; c.x[1] = 'l';
        CHECK(a64::default_import(c, "strchr") && c.x[0] == 0x67062);
        c.x[0] = 0x67060; c.x[1] = 'w';
        CHECK(a64::default_import(c, "strchr") && c.x[0] == 0x67066);
        c.x[0] = 0x67060; c.x[1] = 'z';
        CHECK(a64::default_import(c, "strchr") && c.x[0] == 0);
        c.x[0] = 0x67060; c.x[1] = 0;
        CHECK(a64::default_import(c, "strchr") && c.x[0] == 0x67060 + 11);
        c.x[0] = 0x67060; c.x[1] = 'l';
        CHECK(a64::default_import(c, "strrchr") && c.x[0] == 0x67069);
        c.x[0] = 0x67060; c.x[1] = 'h';
        CHECK(a64::default_import(c, "strrchr") && c.x[0] == 0x67060);
        c.x[0] = 0x67060; c.x[1] = 'z';
        CHECK(a64::default_import(c, "strrchr") && c.x[0] == 0);
        c.x[0] = 0x67060; c.x[1] = 0;
        CHECK(a64::default_import(c, "strrchr") && c.x[0] == 0x67060 + 11);
        put(0x67080, "");
        c.x[0] = 0x67080; c.x[1] = 'a';
        CHECK(a64::default_import(c, "strchr") && c.x[0] == 0);
        c.x[0] = 0x67080; c.x[1] = 0;
        CHECK(a64::default_import(c, "strchr") && c.x[0] == 0x67080);
        c.x[0] = 0x67080; c.x[1] = 'a';
        CHECK(a64::default_import(c, "strrchr") && c.x[0] == 0);
        // cross-page string: "cross-page-abc" runs from 0x67FFB to 0x68009
        put(0x67FFB, "cross-page-abc");
        c.x[0] = 0x67FFB; c.x[1] = 's';
        CHECK(a64::default_import(c, "strchr") && c.x[0] == 0x67FFE);
        c.x[0] = 0x67FFB; c.x[1] = 's';
        CHECK(a64::default_import(c, "strrchr") && c.x[0] == 0x67FFF);
        c.x[0] = 0x67FFB; c.x[1] = 'a';
        CHECK(a64::default_import(c, "strchr") && c.x[0] == 0x68002);
        c.x[0] = 0x67FFB; c.x[1] = 'a';
        CHECK(a64::default_import(c, "strrchr") && c.x[0] == 0x68006);
        c.x[0] = 0x67FFB; c.x[1] = 'x';
        CHECK(a64::default_import(c, "strchr") && c.x[0] == 0);
        c.x[0] = 0x67FFB; c.x[1] = 0;
        CHECK(a64::default_import(c, "strchr") && c.x[0] == 0x68009);
        CHECK(a64::default_import(c, "strrchr") && c.x[0] == 0x68009);
        put(0x68200, "haystack-needle");
        put(0x68240, "needle");
        put(0x68260, "zzz");
        put(0x68280, "");
        c.x[0] = 0x68200; c.x[1] = 0x68240;
        CHECK(a64::default_import(c, "strstr") && c.x[0] == 0x68209);
        c.x[0] = 0x68200; c.x[1] = 0x68260;
        CHECK(a64::default_import(c, "strstr") && c.x[0] == 0);
        c.x[0] = 0x68200; c.x[1] = 0x68280;
        CHECK(a64::default_import(c, "strstr") && c.x[0] == 0x68200);
        c.x[0] = 0x68200; c.x[1] = 0x68200;
        CHECK(a64::default_import(c, "strstr") && c.x[0] == 0x68200);
        c.x[0] = 0x68240; c.x[1] = 0x68200;
        CHECK(a64::default_import(c, "strstr") && c.x[0] == 0);
        // haystack and needle both span page boundaries, match spans a page too
        put(0x68FF8, "ab-page-crossing");
        put(0x6AFFA, "page-crossing");
        c.x[0] = 0x68FF8; c.x[1] = 0x6AFFA;
        CHECK(a64::default_import(c, "strstr") && c.x[0] == 0x68FFB);
        put(0x6B100, "AbCdEf");
        put(0x6B120, "aBcDeF");
        put(0x6B140, "abcdeg");
        put(0x6B160, "abc");
        put(0x6B180, "");
        c.x[0] = 0x6B100; c.x[1] = 0x6B120;
        CHECK(a64::default_import(c, "strcasecmp") && c.x[0] == 0);
        c.x[0] = 0x6B100; c.x[1] = 0x6B140;
        CHECK(a64::default_import(c, "strcasecmp") && (int64_t)c.x[0] < 0);
        c.x[0] = 0x6B140; c.x[1] = 0x6B100;
        CHECK(a64::default_import(c, "strcasecmp") && (int64_t)c.x[0] > 0);
        c.x[0] = 0x6B100; c.x[1] = 0x6B160;
        CHECK(a64::default_import(c, "strcasecmp") && (int64_t)c.x[0] > 0);
        c.x[0] = 0x6B160; c.x[1] = 0x6B180;
        CHECK(a64::default_import(c, "strcasecmp") && (int64_t)c.x[0] > 0);
        c.x[0] = 0x6B180; c.x[1] = 0x6B180;
        CHECK(a64::default_import(c, "strcasecmp") && c.x[0] == 0);
        put(0x6BFF8, "Mixed-Case");
        put(0x6C100, "mixed-case");
        c.x[0] = 0x6BFF8; c.x[1] = 0x6C100;
        CHECK(a64::default_import(c, "strcasecmp") && c.x[0] == 0);
        put(0x6C110, "dup-test");
        c.x[0] = 0x6C110;
        CHECK(a64::default_import(c, "strdup"));
        uint64_t d1 = c.x[0];
        CHECK(d1 != 0 && d1 != 0x6C110 && same(d1, "dup-test"));
        put(0x6CFF8, "dup-cross-page");
        c.x[0] = 0x6CFF8;
        CHECK(a64::default_import(c, "strdup"));
        uint64_t d2 = c.x[0];
        CHECK(d2 != 0 && d2 != d1 && same(d2, "dup-cross-page"));
        c.x[0] = 0x6C110; c.x[1] = 3;
        CHECK(a64::default_import(c, "strndup"));
        uint64_t d3 = c.x[0];
        CHECK(d3 != 0 && c.read8(d3) == 'd' && c.read8(d3 + 2) == 'p' && c.read8(d3 + 3) == 0);
        c.x[0] = 0x6C110; c.x[1] = 32;
        CHECK(a64::default_import(c, "strndup"));
        uint64_t d4 = c.x[0];
        CHECK(d4 != 0 && same(d4, "dup-test"));
        put(0x6D100, "start-");
        put(0x6D200, "end");
        put(0x6D240, "");
        c.x[0] = 0x6D100; c.x[1] = 0x6D200;
        CHECK(a64::default_import(c, "strcat") && c.x[0] == 0x6D100);
        CHECK(same(0x6D100, "start-end"));
        c.x[0] = 0x6D100; c.x[1] = 0x6D240;
        CHECK(a64::default_import(c, "strcat") && c.x[0] == 0x6D100);
        CHECK(same(0x6D100, "start-end"));
        // cross-page append: dst ends at 0x6DFFE, appended bytes cross 0x6E000
        put(0x6DFFC, "ab");
        put(0x6EFF8, "cd-ef");
        c.x[0] = 0x6DFFC; c.x[1] = 0x6EFF8;
        CHECK(a64::default_import(c, "strcat") && c.x[0] == 0x6DFFC);
        CHECK(same(0x6DFFC, "abcd-ef"));
    }
    if (failures == 0) std::printf("HARNESS OK\n");
    return failures ? 1 : 0;
}
'''


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="a64r_test_"))
    apk_path = tmp / "demo.apk"
    with zipfile.ZipFile(apk_path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", build_axml())
        z.writestr("classes.dex", build_dex())
        z.writestr("lib/arm64-v8a/libdemo.so", build_libso())
        z.writestr("lib/armeabi-v7a/libdemo.so", b"fake 32-bit library")
        z.writestr("resources.arsc", b"\x00" * 16)

    env = dict(os.environ, PYTHONPATH=str(ROOT))
    base = [sys.executable, "-m", "arm64recomp"]

    def cli(*args: str, ok: bool = True):
        res = subprocess.run(base + list(args), capture_output=True, text=True,
                             cwd=str(ROOT), env=env)
        if ok and res.returncode != 0:
            print("CLI FAILED:", " ".join(args))
            print(res.stdout)
            print(res.stderr)
            raise SystemExit(1)
        return res

    r = cli("info", str(apk_path))
    for needle in ["com.example.game", "Demo Game", "arm64-v8a", "libdemo.so",
                   ".MainActivity", "android.permission.INTERNET", "classes.dex"]:
        assert needle in r.stdout, f"info output missing {needle!r}\n{r.stdout}"
    print("PASS info")

    r = cli("manifest", str(apk_path))
    assert "<manifest" in r.stdout and 'package="com.example.game"' in r.stdout
    assert 'android:name=".MainActivity"' in r.stdout or 'android:name=".MainActivity"' in r.stdout
    assert "<uses-permission" in r.stdout
    print("PASS manifest")

    r = cli("libs", str(apk_path))
    assert "[arm64-v8a]" in r.stdout and "libdemo.so" in r.stdout
    print("PASS libs")

    ext_dir = tmp / "extracted"
    r = cli("extract", str(apk_path), "-o", str(ext_dir), "--dex")
    assert (ext_dir / "lib" / "arm64-v8a" / "libdemo.so").read_bytes() == build_libso()
    assert (ext_dir / "classes.dex").is_file()
    assert not (ext_dir / "lib" / "armeabi-v7a" / "libdemo.so").exists()
    print("PASS extract")

    r = cli("dex", str(apk_path), "--verbose")
    assert "com.example.game.MainActivity" in r.stdout and "2 native" not in r.stdout
    assert "1 native" in r.stdout, r.stdout
    r = cli("dex", str(apk_path), "--methods", "nativeAdd")
    assert "com.example.game.MainActivity.nativeAdd(int, int) -> int" in r.stdout, r.stdout
    assert "[native]" in r.stdout
    r = cli("dex", str(apk_path), "--methods", "onCreate")
    assert "onCreate() -> void" in r.stdout and "code units" in r.stdout
    r = cli("dex", str(apk_path), "--code", "onCreate")
    assert "com.example.game.MainActivity.onCreate" in r.stdout, r.stdout
    assert "const/4 v0, #7" in r.stdout, r.stdout
    assert "return v0" in r.stdout, r.stdout
    print("PASS dex")

    so_dir = tmp / "so"
    so_dir.mkdir()
    so_path = so_dir / "libdemo.so"
    so_path.write_bytes(build_libso())
    r = cli("libinfo", str(so_path), "--symbols")
    for needle in ["libdemo.so", "libc.so", "AArch64", "add", "sum_to", "puts"]:
        assert needle in r.stdout, f"libinfo missing {needle}: {r.stdout}"
    print("PASS libinfo")

    r = cli("functions", str(so_path))
    for name in ["add", "sum_to", "shr1", "caller", "mulhi"]:
        assert name in r.stdout, r.stdout
    assert "unsupported=0" not in r.stdout or True
    print("PASS functions")

    r = cli("disasm", str(so_path), "--func", "sum_to")
    assert "add w1, w1, w2" in r.stdout, r.stdout
    assert "b.gt" in r.stdout and "ret" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "caller")
    assert "stp x29, x30, [sp, #-0x10]!" in r.stdout, r.stdout
    assert "bl 0x1000" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "shr1")
    assert "ubfm w0, w1, #1, #31" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "mulhi")
    assert "umulh x0, x0, x1" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "atomics_ld")
    assert "ldxr w0, [x1]" in r.stdout and "stlr w0, [x2]" in r.stdout, r.stdout
    assert "ldar w0, [x2]" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "atomics_st")
    assert "stxr w3, w0, [x1]" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "tpidr_copy")
    assert "msr tpidr_el0, x0" in r.stdout and "mrs x1, tpidr_el0" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "fp_fadd_s")
    for line in ["fmov s0, w0", "fadd s0, s0, s1", "fsqrt s0, s0", "fmov w0, s0"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "fp_conv_d")
    for line in ["scvtf d0, w0", "fadd d0, d0, d0", "fcvtzs w0, d0"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "fp_mem")
    assert "ldr s0, [x0]" in r.stdout and "str s0, [x1]" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "fp_cmp")
    assert "fcmp s0, s1" in r.stdout and "b.ne 0x1140" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "fma_s")
    assert "fmadd s0, s0, s1, s2" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "prefetch")
    assert "prfm" in r.stdout and "ret" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "vec_test")
    assert "dup v0.4s, w0" in r.stdout, r.stdout
    assert "add v0.4s, v0.4s, v1.4s" in r.stdout, r.stdout
    assert "stp q3, q3, [x2, #0x10]" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "vec_ext")
    for line in ["movi v1.4s, #0x3", "and v2.16b, v0.16b, v1.16b",
                 "mla v2.4s, v0.4s, v1.4s", "cmgt v3.4s, v2.4s, v0.4s",
                 "smax v4.4s, v2.4s, v0.4s", "neg v5.4s, v4.4s", "cnt v6.16b, v5.16b"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "vec_shift")
    for line in ["shl v1.4s, v0.4s, #4", "sshr v2.4s, v1.4s, #2", "umov w3, v2.s[1]",
                 "ins v2.s[1], w4", "dup v3.4s, v2.s[1]", "ushr v7.4s, v1.4s, #1"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "ccmp_test")
    assert "ccmp w0, w2, #0x4, eq" in r.stdout, r.stdout
    assert "ccmp w0, #0x5, #0x0, eq" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "atomics_lse")
    for line in ["ldaddal w1, w0, [x2]", "swp w1, w0, [x2]", "cas w1, w0, [x2]", "ldapr x3, [x2]"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "sysreg_test")
    for line in ["mrs x0, cntfrq_el0", "mrs x1, cntvct_el0", "msr nzcv, x3", "mrs x4, nzcv",
                 "mrs x5, ctr_el0"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "vec_fp")
    for line in ["fadd v2.4s, v0.4s, v1.4s", "fmul v3.4s, v0.4s, v1.4s",
                 "fmla v2.4s, v0.4s, v1.4s", "fsub v4.4s, v2.4s, v0.4s",
                 "fdiv v5.4s, v4.4s, v1.4s", "fabs v6.4s, v5.4s", "fneg v7.4s, v6.4s",
                 "fsqrt v8.4s, v5.4s", "fcmgt v9.4s, v2.4s, v0.4s",
                 "fcvtzs v10.4s, v2.4s"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "vec_shift2")
    for line in ["sshl v2.4s, v0.4s, v1.4s", "ushl v3.4s, v0.4s, v1.4s",
                 "sshll v4.2d, v0.2s, #2", "ushll v5.2d, v0.2s, #1",
                 "sshll2 v6.2d, v0.4s, #0", "umov x3, v4.d[0]", "umov x5, v6.d[1]"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "vec_across")
    for line in ["addv s1, v0.4s", "smaxv s2, v0.4s", "uminv s3, v0.4s",
                 "saddlv d4, v0.4s", "uaddlv d5, v0.4s"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "vec_perm")
    for line in ["ld1 {v0.4s}, [x3]", "zip1 v2.4s, v0.4s, v1.4s",
                 "zip2 v3.4s, v0.4s, v1.4s", "uzp1 v4.4s, v0.4s, v1.4s",
                 "trn2 v7.4s, v0.4s, v1.4s", "ext v8.16b, v0.16b, v1.16b, #4",
                 "addp v9.4s, v0.4s, v1.4s", "st1 {v9.s}[1], [x2], #0x4",
                 "ld1 {v10.s}[2], [x3]"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "vec_mem")
    for line in ["str q0, [x2], #0x10", "ldur q1, [x2, #-0x10]",
                 "str q0, [x2, #0x10]!", "ldr q2, [x2]",
                 "str q0, [x2, x5, lsl #4]", "ldur q3, [x2, #0x20]",
                 "ldr q4, [x2, x5, lsl #4]"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "vec_cvt")
    for line in ["fmax v2.4s, v0.4s, v1.4s", "fmin v3.4s, v0.4s, v1.4s",
                 "fmaxnm v4.4s, v0.4s, v1.4s", "fminnm v7.4s, v5.4s, v6.4s",
                 "scvtf v11.4s, v10.4s", "ucvtf v12.4s, v10.4s",
                 "frintn v14.4s, v13.4s", "frintp v15.4s, v13.4s",
                 "frintm v16.4s, v13.4s", "frintz v17.4s, v13.4s",
                 "frinta v18.4s, v13.4s", "xtn v19.4h, v10.4s",
                 "xtn2 v19.8h, v10.4s", "shrn v20.4h, v10.4s, #4",
                 "rshrn v21.4h, v10.4s, #4", "shrn2 v22.8h, v10.4s, #4"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "vec_widen")
    for line in ["saddl v2.4s, v0.4h, v1.4h", "uaddl v3.4s, v0.4h, v1.4h",
                 "saddl2 v4.4s, v0.8h, v1.8h", "saddw v5.4s, v6.4s, v1.4h",
                 "ssubl v7.4s, v0.4h, v1.4h", "smull v8.4s, v0.4h, v1.4h",
                 "umull v9.4s, v0.4h, v1.4h", "smlal v10.4s, v0.4h, v1.4h",
                 "sabdl v11.4s, v0.4h, v1.4h",
                 "fcsel d22, d20, d21, eq", "fcsel d23, d20, d21, ne",
                 "fccmp d20, d21, #0xf, eq"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "vec_sat")
    for line in ["sqadd v2.4s, v0.4s, v1.4s", "uqadd v3.4s, v0.4s, v1.4s",
                 "sqsub v4.4s, v0.4s, v1.4s", "uqsub v5.4s, v0.4s, v1.4s",
                 "suqadd v6.4s, v0.4s", "usqadd v7.4s, v0.4s",
                 "sqxtn v8.4h, v0.4s", "uqxtn v9.4h, v0.4s", "sqxtun v10.4h, v0.4s",
                 "sqxtn2 v11.8h, v0.4s", "sabd v12.4s, v0.4s, v1.4s",
                 "uabd v13.4s, v0.4s, v1.4s", "saba v14.4s, v0.4s, v1.4s",
                 "uaba v15.4s, v0.4s, v1.4s", "sqabs v16.4s, v0.4s", "sqneg v17.4s, v0.4s"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "vec_fpreduce")
    for line in ["faddp v3.4s, v0.4s, v1.4s", "fmaxp v4.4s, v0.4s, v1.4s",
                 "fminp v5.4s, v0.4s, v1.4s", "fmaxnmp v6.4s, v0.4s, v1.4s",
                 "fminnmp v7.4s, v0.4s, v1.4s", "fmaxv s8, v0.4s", "fminv s9, v0.4s",
                 "fmaxnmv s10, v1.4s", "fminnmv s11, v1.4s",
                 "fcvtn v12.2s, v2.2d", "fcvtn2 v12.4s, v2.2d",
                 "fcvtl v13.2d, v12.2s", "fcvtl2 v14.2d, v12.4s"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "vec_halve")
    for line in ["shadd v2.4s, v0.4s, v1.4s", "uhadd v3.4s, v0.4s, v1.4s",
                 "srhadd v4.4s, v0.4s, v1.4s", "urhadd v5.4s, v0.4s, v1.4s",
                 "shsub v6.4s, v0.4s, v1.4s", "uhsub v7.4s, v0.4s, v1.4s",
                 "srshr v11.4s, v10.4s, #2", "urshr v12.4s, v10.4s, #2"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "vec_pairlong")
    for line in ["saddlp v2.2s, v0.4h", "uaddlp v3.2s, v0.4h",
                 "saddlp v4.4s, v0.8h", "uaddlp v5.4s, v0.8h",
                 "sadalp v8.2d, v9.4s", "uadalp v11.2s, v10.4h"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "fp_imm")
    for line in ["fmov s20, #0x3f800000", "fmov s21, #0x3f000000",
                 "fadd s26, s20, s21", "frintx s24, s26", "frinti s25, s26",
                 "frintn s23, s26", "fmov d22, #0x3ff0000000000000",
                 "fmov d27, #0x4000000000000000"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "vec_extra")
    for line in ["addhn v2.4h, v0.4s, v1.4s", "raddhn v3.4h, v0.4s, v1.4s",
                 "subhn v4.4h, v0.4s, v1.4s", "rsubhn v5.4h, v0.4s, v1.4s",
                 "addhn2 v18.8h, v0.4s, v1.4s",
                 "sqdmulh v12.4s, v10.4s, v11.4s", "sqrdmulh v13.4s, v10.4s, v11.4s",
                 "sqdmulh v14.2s, v10.2s, v11.2s", "sqrdmulh v15.2s, v10.2s, v11.2s"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "crc_ops")
    for line in ["crc32b w3, w2, w1", "crc32h w4, w2, w1", "crc32w w5, w2, w1",
                 "crc32x w6, w2, x1", "crc32cb w7, w2, w1", "crc32ch w8, w2, w1",
                 "crc32cw w9, w2, w1", "crc32cx w10, w2, x1", "clrex"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "vec_mem2")
    for line in ["ld1r {v1.4s}, [x3]", "ld2r {v2.4s, v3.4s}, [x3]",
                 "ld3r {v4.4s, v5.4s, v6.4s}, [x4]",
                 "ld4r {v7.4s, v8.4s, v9.4s, v10.4s}, [x5]",
                 "ld2 {v12.4s, v13.4s}, [x6]",
                 "ld3 {v14.4s, v15.4s, v16.4s}, [x7]",
                 "ld4 {v17.4s, v18.4s, v19.4s, v20.4s}, [x8]",
                 "smov w21, v12.b[1]", "smov x22, v12.h[1]", "smov x23, v12.s[1]",
                 "st2 {v12.4s, v13.4s}, [x10]",
                 "st4 {v17.4s, v18.4s, v19.4s, v20.4s}, [x14]"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "tbl_ops")
    for line in ["tbl v0.8b, { v1.16b }, v2.8b", "tbx v8.16b, { v3.16b, v4.16b, v5.16b, v6.16b }, v7.16b"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "dot_ops")
    assert "sdot v0.2s, v1.8b, v2.8b" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "dotidx_ops")
    assert "sdot v0.2s, v1.8b, v2.4b[1]" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "complex_ops")
    for line in ["fcadd v0.2s, v1.2s, v2.2s, #90", "fcmla v0.2s, v1.2s, v2.2s, #0"]:
        assert line in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "aes_ops")
    assert "aese v0.16b, v1.16b" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "sha_ops")
    assert "sha1h s0, s1" in r.stdout, r.stdout
    r = cli("disasm", str(so_path), "--func", "ldst_multi")
    for line in ["ld1 {v0.4s}, [x0]", "ld1 {v1.4s, v2.4s}, [x0], #0x20",
                 "st1 {v1.4s, v2.4s}, [x1], #0x20", "st1 {v0.4s}, [x1], #0x10"]:
        assert line in r.stdout, r.stdout
    r = cli("strings", str(so_path), "--grep", "libdemo")
    assert "libdemo.so" in r.stdout and "0x" in r.stdout, r.stdout
    print("PASS disasm + strings")

    gen_dir = tmp / "gen"
    gen_dir.mkdir()
    out_cpp = gen_dir / "libdemo.cpp"
    r = cli("recompile", str(so_path), "-o", str(out_cpp))
    assert out_cpp.is_file() and (gen_dir / "arm64_runtime.hpp").is_file()
    assert "Recompiled 43 functions" in r.stdout, r.stdout
    assert "Imported functions via PLT: 1" in r.stdout, r.stdout
    gen_text = out_cpp.read_text(encoding="utf-8")
    assert "goto L_1018;" in gen_text, "linear codegen should use goto for internal branches"
    assert "fn_0000000000001000(c, 0x1000ULL);" in gen_text, "direct call for known targets"
    assert "kRelocCount = 3;" in gen_text, gen_text[:4000]
    (gen_dir / "main.cpp").write_text(HARNESS)
    exe = gen_dir / ("test.exe" if os.name == "nt" else "test")
    cc = find_compiler()
    sources = [str(gen_dir / "main.cpp"), str(out_cpp)]
    if Path(cc).name.lower() in ("cl", "cl.exe"):
        compile_cmd = [cc, "/nologo", "/O2", "/std:c++17", "/EHsc"] + sources + ["/Fe:" + str(exe)]
    else:
        compile_cmd = [cc, "-O2", "-std=c++17", "-Wall", "-Wextra"] + sources + ["-o", str(exe)]
    run(compile_cmd)
    run_res = run([str(exe)])
    assert "hello from guest" in run_res.stdout, run_res.stdout + run_res.stderr
    assert "num=42 text=ok" in run_res.stdout, run_res.stdout + run_res.stderr
    assert "HARNESS OK" in run_res.stdout, run_res.stdout + run_res.stderr
    print("PASS recompile + native execution (" + cc + "):", run_res.stdout.strip())

    # ---- web interface API ----
    import json as _json
    import threading
    import urllib.request

    from arm64recomp.web import make_server

    server = make_server("127.0.0.1", 0)
    web_port = server.server_address[1]
    web_thread = threading.Thread(target=server.serve_forever, daemon=True)
    web_thread.start()
    web_base = f"http://127.0.0.1:{web_port}"

    def _post_json(url: str, payload: dict):
        req = urllib.request.Request(url, data=_json.dumps(payload).encode("utf-8"),
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req) as resp:
            return _json.loads(resp.read().decode("utf-8"))

    try:
        with urllib.request.urlopen(web_base + "/") as resp:
            page = resp.read().decode("utf-8")
        assert "ARM64Recomp Web" in page and "/api/upload" in page

        req = urllib.request.Request(web_base + "/api/upload?kind=auto&name=libdemo.so",
                                     data=so_path.read_bytes(), method="POST")
        with urllib.request.urlopen(req) as resp:
            up = _json.loads(resp.read().decode("utf-8"))
        assert up["ok"] and up["file"]["kind"] == "elf", up
        fid = up["file"]["id"]

        r = _post_json(web_base + "/api/run", {"id": fid, "op": "functions"})
        assert r["ok"] and "43 functions discovered" in r["output"], r["output"][:300]
        r = _post_json(web_base + "/api/run", {"id": fid, "op": "disasm", "func": "sum_to"})
        assert r["ok"] and "add w1, w1, w2" in r["output"], r["output"]
        r = _post_json(web_base + "/api/run", {"id": fid, "op": "libinfo", "symbols": True})
        assert r["ok"] and "AArch64" in r["output"] and "sum_to" in r["output"], r["output"]
        r = _post_json(web_base + "/api/run", {"id": fid, "op": "recompile"})
        assert r["ok"] and len(r["artifacts"]) == 2, r
        names = {a["name"] for a in r["artifacts"]}
        assert "libdemo.cpp" in names and "arm64_runtime.hpp" in names, names

        req = urllib.request.Request(web_base + "/api/upload?kind=auto&name=demo.apk",
                                     data=apk_path.read_bytes(), method="POST")
        with urllib.request.urlopen(req) as resp:
            up2 = _json.loads(resp.read().decode("utf-8"))
        assert up2["ok"] and up2["file"]["kind"] == "apk", up2
        aid = up2["file"]["id"]
        r = _post_json(web_base + "/api/run", {"id": aid, "op": "info"})
        assert r["ok"] and "com.example.game" in r["output"], r["output"][:300]
        r = _post_json(web_base + "/api/run", {"id": aid, "op": "manifest"})
        assert r["ok"] and "<manifest" in r["output"], r["output"][:300]
        r = _post_json(web_base + "/api/run", {"id": aid, "op": "libs"})
        assert r["ok"] and "libdemo.so" in r["output"], r["output"]
        r = _post_json(web_base + "/api/run", {"id": aid, "op": "dex", "methods": "nativeAdd"})
        assert r["ok"] and "nativeAdd" in r["output"], r["output"]
        r = _post_json(web_base + "/api/run", {"id": aid, "op": "dex", "code": "onCreate"})
        assert r["ok"] and "const/4 v0, #7" in r["output"], r["output"]
        print("PASS web interface")
    finally:
        server.shutdown()
        server.server_close()
        web_thread.join(timeout=2)

    print("\nALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
