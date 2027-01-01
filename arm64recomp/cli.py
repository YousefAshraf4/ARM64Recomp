"""Command line interface for ARM64Recomp."""
from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path

from . import __version__
from .analysis import analyze
from .apk import Apk, ApkError
from .arm64 import parse_insn
from .codegen import generate
from .dex import DexError, DexFile, java_method, java_type
from .disasm import disasm
from .elf import Elf64, ElfError


def _print_kv(key: str, value) -> None:
    if value not in (None, "", []):
        print(f"{key:<18} {value}")


def cmd_info(args) -> int:
    apk = Apk(args.apk)
    s = apk.summary()
    _print_kv("Package:", s.get("package"))
    _print_kv("Version:", f"{s.get('version_name', '?')} ({s.get('version_code', '?')})")
    _print_kv("SDK:", f"min {s.get('min_sdk', '?')} / target {s.get('target_sdk', '?')}")
    _print_kv("App label:", s.get("app_label"))
    _print_kv("App class:", s.get("app_class"))
    _print_kv("Debuggable:", s.get("debuggable"))
    _print_kv("DEX files:", ", ".join(s.get("dex_files") or []) or "none")
    print(f"{'Entry count:':<18} {s.get('entry_count')}")
    print("\nNative libraries:")
    libs = apk.native_libs()
    if not libs:
        print("  none")
    for abi, items in libs.items():
        print(f"  {abi}:")
        for name, size in items:
            print(f"    {name:<36} {size / 1024:.1f} KiB")
    print("\nActivities:")
    acts = s.get("activities") or []
    if not acts:
        print("  none")
    for act in acts:
        actions = ", ".join(a for a in act["actions"] if a)
        print(f"  {act['name']}" + (f"  [{actions}]" if actions else ""))
    if s.get("services"):
        print("\nServices:")
        for svc in s["services"]:
            print(f"  {svc}")
    if s.get("permissions"):
        print("\nPermissions:")
        for p in s["permissions"]:
            print(f"  {p}")
    return 0


def cmd_manifest(args) -> int:
    apk = Apk(args.apk)
    text = apk.manifest_xml()
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"Wrote {args.out} ({len(text)} characters)")
    else:
        print(text)
    return 0


def cmd_libs(args) -> int:
    apk = Apk(args.apk)
    libs = apk.native_libs()
    if not libs:
        print("This APK has no native libraries.")
        return 0
    for abi, items in libs.items():
        print(f"[{abi}]")
        for name, size in items:
            print(f"  {name:<40} {size:>10} bytes")
    return 0


def cmd_dex(args) -> int:
    apk = Apk(args.apk)
    names = apk.dex_names()
    if not names:
        print("This APK has no DEX files.")
        return 0
    total_classes = total_methods = total_native = 0
    for name in names:
        dex = DexFile(apk.read(name), name)
        if args.code is not None:
            from .dalvik import disassemble
            low = args.code.lower()
            for cls in dex.classes:
                for m in cls.methods:
                    if not m.has_code:
                        continue
                    if low and low not in cls.descriptor.lower() and low not in m.name.lower():
                        continue
                    params, ret = java_method(m.descriptor)
                    print(f"; {cls.java_name}.{m.name}({params}) -> {ret}")
                    for line in disassemble(dex, m):
                        print("  " + line)
                    total_methods += 1
            continue
        if args.methods:
            low = args.methods.lower()
            for cls in dex.classes:
                for m in cls.methods:
                    if low in cls.descriptor.lower() or low in m.name.lower():
                        params, ret = java_method(m.descriptor)
                        flags = []
                        if m.access & 0x100:
                            flags.append("native")
                        if m.has_code:
                            flags.append(f"{m.code_units} code units")
                        suffix = f"  [{', '.join(flags)}]" if flags else ""
                        print(f"{cls.java_name}.{m.name}({params}) -> {ret}{suffix}")
                        total_methods += 1
        else:
            print(f"# {name}: {len(dex.classes)} classes, {dex.method_ids.__len__()} method ids")
            for cls in dex.classes:
                total_classes += 1
                native = sum(1 for m in cls.methods if m.is_native)
                total_native += native
                total_methods += len(cls.methods)
                extra = f", {native} native" if native else ""
                if args.verbose:
                    print(f"  {cls.java_name}  ({len(cls.methods)} methods{extra})")
                elif args.classes and args.classes.lower() in cls.descriptor.lower():
                    print(f"  {cls.java_name}  ({len(cls.methods)} methods{extra})")
    if args.code is not None:
        if not total_methods:
            print("No matching methods with bytecode.")
        else:
            print(f"\nTotal: {total_methods} methods")
    elif not args.methods:
        print(f"\nTotal: {total_classes} classes, {total_methods} methods, {total_native} native")
    return 0


def cmd_libinfo(args) -> int:
    elf = Elf64.from_file(args.so)
    print(f"File:      {args.so}")
    print(f"Type:      {'shared library' if elf.is_dll else 'executable'} (ELF64, AArch64)")
    _print_kv("SONAME:", elf.soname)
    _print_kv("Entry:", hex(elf.e_entry) if elf.e_entry else "")
    _print_kv("Needed:", ", ".join(elf.needed))
    exports = [s for s in elf.func_symbols() if s.name]
    print(f"Functions: {len(exports)} named symbols")
    print(f"Imports:   {len(elf.imports())}")
    print(f"PLT stubs: {len(elf.plt_imports)}")
    print(f"Relocs:    {len(elf.relocs)}")
    print("Segments:")
    for seg in elf.segments:
        kind = "R-X" if seg.executable else "RW-"
        print(f"  vaddr 0x{seg.vaddr:08X}  filesz {seg.filesz:>8}  memsz {seg.memsz:>8}  {kind}")
    if elf.needed:
        print("Imported libraries:")
        for n in elf.needed:
            print(f"  {n}")
    if args.symbols:
        print("Exported functions:")
        for s in exports:
            print(f"  0x{s.value:08X}  {s.size:>6}  {s.name}")
        print("Imported functions:")
        for n in elf.imports():
            print(f"  {n}")
    return 0


def cmd_disasm(args) -> int:
    elf = Elf64.from_file(args.so)
    if args.func:
        an = analyze(elf)
        fn = an.find_function(args.func)
        if fn is None:
            print(f"Function '{args.func}' not found. Try: arm64recomp functions {args.so}",
                  file=sys.stderr)
            return 1
        print(f"; {fn.name or '_'} @ 0x{fn.start:X} ({len(fn.insns)} instructions)")
        for addr in sorted(fn.insns):
            ins = fn.insns[addr]
            print(f"  {addr:08X}:  {ins.word:08X}  {disasm(ins)}")
        return 0
    if args.start is not None:
        start = int(args.start, 0)
        count = args.count if args.count else 32
        for n in range(count):
            addr = start + n * 4
            word = elf.read32(addr)
            if word is None:
                break
            print(f"  {addr:08X}:  {word:08X}  {disasm(parse_insn(word, addr))}")
        return 0
    print("Give --func <name|address> or --start <address> [--count N].", file=sys.stderr)
    return 1


def cmd_extract(args) -> int:
    apk = Apk(args.apk)
    out_dir = Path(args.out or "extracted")
    out_dir.mkdir(parents=True, exist_ok=True)
    libs = apk.native_libs()
    if args.abis:
        chosen = [a for a in args.abis if a in libs]
        for abi in args.abis:
            if abi not in libs:
                print(f"warning: no native libraries for ABI '{abi}'", file=sys.stderr)
    elif "arm64-v8a" in libs:
        chosen = ["arm64-v8a"]
    else:
        chosen = sorted(libs)
    count = 0
    for abi in chosen:
        for name, _size in libs[abi]:
            member = f"lib/{abi}/{name}"
            target = out_dir / "lib" / abi / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(apk.read(member))
            print(f"{member} -> {target}")
            count += 1
    if args.dex:
        for name in apk.dex_names():
            target = out_dir / name
            target.write_bytes(apk.read(name))
            print(f"{name} -> {target}")
            count += 1
    if args.manifest and apk.has("AndroidManifest.xml"):
        target = out_dir / "AndroidManifest.xml"
        target.write_bytes(apk.manifest_bytes())
        print(f"AndroidManifest.xml -> {target} (binary AXML)")
        count += 1
    print(f"Extracted {count} file(s) to {out_dir}")
    return 0


def cmd_strings(args) -> int:
    data = Path(args.file).read_bytes()
    segs: list[tuple[int, int, int]] = []
    try:
        elf = Elf64.from_bytes(data, args.file)
        segs = [(s.offset, s.offset + s.filesz, s.vaddr) for s in elf.segments if s.filesz]
    except ElfError:
        pass

    def addr_of(off: int) -> int:
        for lo, hi, va in segs:
            if lo <= off < hi:
                return va + (off - lo)
        return off

    minlen = max(1, args.min)
    grep = args.grep.lower() if args.grep else None
    count = 0
    i = 0
    n = len(data)
    while i < n:
        start = i
        while i < n and 0x20 <= data[i] <= 0x7E:
            i += 1
        if i - start >= minlen:
            text = data[start:i].decode("ascii")
            if grep is None or grep in text.lower():
                print(f"0x{addr_of(start):08X}  {text}")
                count += 1
                if args.limit and count >= args.limit:
                    break
        i += 1
    return 0


def cmd_functions(args) -> int:
    elf = Elf64.from_file(args.so)
    an = analyze(elf)
    print(f"{len(an.functions)} functions discovered")
    for fn in an.sorted_functions():
        unsup = len(fn.unsupported())
        extra = f"  unsupported={unsup}" if unsup else ""
        print(f"  0x{fn.start:08X}  {len(fn.insns):>5} insns  {fn.name or '_'}{extra}")
    return 0


def _runtime_dir(explicit: str | None) -> Path | None:
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    candidates.append(Path(__file__).resolve().parent.parent / "runtime")
    candidates.append(Path.cwd() / "runtime")
    for c in candidates:
        if (c / "arm64_runtime.hpp").is_file():
            return c
    return None


def cmd_recompile(args) -> int:
    elf = Elf64.from_file(args.so)
    an = analyze(elf)
    if not an.functions:
        print("No functions found in this ELF.", file=sys.stderr)
        return 1
    code, warnings = generate(an, embed_image=not args.no_image)
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(code, encoding="utf-8")
    total_insns = sum(len(f.insns) for f in an.functions.values())
    unsup = sum(len(f.unsupported()) for f in an.functions.values())
    print(f"Recompiled {len(an.functions)} functions ({total_insns} instructions) -> {out_path}")
    if elf.plt_imports:
        print(f"Imported functions via PLT: {len(elf.plt_imports)}")
    if unsup:
        print(f"Unsupported instructions: {unsup} (they log and continue at runtime)")
    for w in warnings:
        print(f"  warning: {w}")
    rdir = _runtime_dir(args.runtime_dir)
    if rdir is not None:
        dst = out_path.parent / "arm64_runtime.hpp"
        if not dst.exists() or dst.resolve() != (rdir / "arm64_runtime.hpp").resolve():
            shutil.copyfile(rdir / "arm64_runtime.hpp", dst)
            print(f"Copied runtime header -> {dst}")
    else:
        print("Runtime header runtime/arm64_runtime.hpp not found; copy it next to the output file.")
    print("Build with a C++17 compiler, for example:")
    print("  Linux/MinGW: g++ -O2 -std=c++17 main.cpp " + out_path.name + " -o game")
    print("  Windows MSVC: cl /nologo /O2 /std:c++17 /EHsc main.cpp " + out_path.name)
    return 0


def cmd_web(args) -> int:
    from .web import serve
    if not args.no_open:
        import threading
        import webbrowser

        def _open() -> None:
            try:
                webbrowser.open(f"http://{args.host}:{args.port}")
            except Exception:
                pass

        threading.Timer(0.4, _open).start()
    return serve(args.host, args.port)


def cmd_doctor(args) -> int:
    import shutil
    import subprocess
    import sys

    print(f"Python: {sys.version.split()[0]}")
    for tool in ("g++", "clang++", "cl"):
        path = shutil.which(tool)
        if path:
            try:
                result = subprocess.run([tool, "--version"], capture_output=True, text=True, timeout=5)
                first = (result.stdout or result.stderr).splitlines()[0] if (result.stdout or result.stderr) else ""
                print(f"{tool}: {path} {first}")
            except Exception as e:
                print(f"{tool}: {path} ({e})")
        else:
            print(f"{tool}: not found")
    return 0


def cmd_quickstart(args) -> int:
    path = args.file
    if path.lower().endswith(".apk"):
        print("APK workflow:")
        print(f"  arm64recomp info {path}")
        print(f"  arm64recomp libs {path}")
        print(f"  arm64recomp extract {path} -o extracted")
        print("  arm64recomp web")
    else:
        print("Native library workflow:")
        print(f"  arm64recomp libinfo {path} --symbols")
        print(f"  arm64recomp functions {path}")
        print(f"  arm64recomp disasm {path} --func <name or address>")
        print(f"  arm64recomp recompile {path} -o port/output.cpp")
        print("  arm64recomp doctor")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="arm64recomp",
                                description="Reverse engineering and native recompilation for Android APKs (ARM64).")
    p.add_argument("--version", action="version", version=f"ARM64Recomp {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("info", help="show an APK summary")
    sp.add_argument("apk")
    sp.set_defaults(handler=cmd_info)

    sp = sub.add_parser("manifest", help="decode binary AndroidManifest.xml to XML text")
    sp.add_argument("apk")
    sp.add_argument("-o", "--out", help="write XML to this file instead of stdout")
    sp.set_defaults(handler=cmd_manifest)

    sp = sub.add_parser("libs", help="list native libraries in an APK by ABI")
    sp.add_argument("apk")
    sp.set_defaults(handler=cmd_libs)

    sp = sub.add_parser("dex", help="list DEX classes and methods")
    sp.add_argument("apk")
    sp.add_argument("--methods", metavar="TEXT", help="list methods whose class or name contains TEXT")
    sp.add_argument("--classes", metavar="TEXT", help="show only classes that contain TEXT")
    sp.add_argument("--code", metavar="TEXT", nargs="?", const="", default=None,
                    help="disassemble Dalvik bytecode of methods that match TEXT (all when empty)")
    sp.add_argument("-v", "--verbose", action="store_true", help="show every class")
    sp.set_defaults(handler=cmd_dex)

    sp = sub.add_parser("extract", help="extract native libraries from an APK")
    sp.add_argument("apk")
    sp.add_argument("-o", "--out", default="extracted", help="output folder (default: extracted)")
    sp.add_argument("--abi", dest="abis", action="append", metavar="ABI",
                    help="ABI to extract (repeatable; default arm64-v8a when present)")
    sp.add_argument("--dex", action="store_true", help="also extract classes*.dex files")
    sp.add_argument("--manifest", action="store_true", help="also extract AndroidManifest.xml (binary AXML)")
    sp.set_defaults(handler=cmd_extract)

    sp = sub.add_parser("strings", help="extract printable strings from a library or other file")
    sp.add_argument("file")
    sp.add_argument("-n", "--min", type=int, default=4, help="minimum string length (default 4)")
    sp.add_argument("--grep", help="show only strings that contain TEXT (case-insensitive)")
    sp.add_argument("--limit", type=int, default=0, help="stop after N strings (0 = all)")
    sp.set_defaults(handler=cmd_strings)

    sp = sub.add_parser("libinfo", help="show ELF info for a native library")
    sp.add_argument("so")
    sp.add_argument("--symbols", action="store_true", help="list exported and imported symbols")
    sp.set_defaults(handler=cmd_libinfo)

    sp = sub.add_parser("functions", help="discover functions in a native library")
    sp.add_argument("so")
    sp.set_defaults(handler=cmd_functions)

    sp = sub.add_parser("disasm", help="disassemble a native library")
    sp.add_argument("so")
    sp.add_argument("--func", help="function name or address")
    sp.add_argument("--start", help="start address (hex)")
    sp.add_argument("--count", type=int, default=32, help="instruction count with --start")
    sp.set_defaults(handler=cmd_disasm)

    sp = sub.add_parser("recompile", help="recompile an AArch64 library to C++")
    sp.add_argument("so")
    sp.add_argument("-o", "--output", required=True, help="output .cpp file")
    sp.add_argument("--no-image", action="store_true", help="do not embed ELF data segments")
    sp.add_argument("--runtime-dir", help="folder that contains arm64_runtime.hpp")
    sp.set_defaults(handler=cmd_recompile)

    sp = sub.add_parser("web", help="start the local browser interface")
    sp.add_argument("--host", default="127.0.0.1", help="address to listen on (default 127.0.0.1)")
    sp.add_argument("--port", type=int, default=8080, help="port to listen on (default 8080)")
    sp.add_argument("--no-open", action="store_true", help="do not open a browser window")
    sp.set_defaults(handler=cmd_web)

    sp = sub.add_parser("doctor", help="check Python and C++ compiler setup")
    sp.set_defaults(handler=cmd_doctor)

    sp = sub.add_parser("quickstart", help="print a short workflow for an APK or library")
    sp.add_argument("file")
    sp.set_defaults(handler=cmd_quickstart)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (ApkError, ElfError, DexError, OSError, UnicodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
