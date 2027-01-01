# ARM64Recomp

A reverse engineering and native recompilation toolkit for Android APK games.

ARM64Recomp opens an APK, decodes its binary manifest, DEX files and native ARM64
libraries, and statically recompiles AArch64 functions from `lib/arm64-v8a/*.so`
into C++ that can be compiled for a native PC port.

> Status: v0.1 foundation. The APK/manifest/DEX/ELF tools work and the ARM64
> recompiler turns a core subset of AArch64 into C++ that compiles and runs.
> See [Scope and roadmap](#scope-and-roadmap) for what is not done yet.

## Features

- **APK overview (`info`)**: package, version, SDK levels, activities, services,
  permissions, DEX files and native libraries by ABI.
- **Binary manifest decoder (`manifest`)**: converts `AndroidManifest.xml`
  (AXML) into readable XML text.
- **DEX browser (`dex`)**: parses `classes*.dex` and lists classes, methods,
  fields, native methods and methods with Dalvik code.
- **Native library inspection (`libinfo`, `libs`)**: ELF64 AArch64 parser with
  segments, SONAME, `DT_NEEDED`, exported and imported symbols and `init_array`.
- **DEX bytecode disassembler (`dex --code`)**: decodes Dalvik instructions
  (moves, constants, fields, arrays, invokes, branches, arithmetic) and resolves
  string, type, method and field references.
- **Function discovery (`functions`)**: recursive traversal from symbols,
  `init_array`, `fini_array`, `.eh_frame` unwind entries and call targets to
  recover functions without a symbol table.
- **AArch64 disassembler (`disasm`)**: decodes the supported ARM64 integer and
  scalar floating-point instructions (moves, arithmetic, logical, bitfield,
  branches, calls, loads/stores, conditionals, division, multiply/add, FP).
- **Extraction (`extract`)**: extracts native libraries (default `arm64-v8a`,
  or `--abi ABI` multiple times) from an APK. Also extracts DEX files with
  `--dex` and the manifest with `--manifest`.
- **String extraction (`strings`)**: lists printable ASCII strings with virtual
  addresses and supports `--grep`, `--min` and `--limit` filters.
- **Static recompiler (`recompile`)**: emits C++ for discovered functions and
  the runtime header (`runtime/arm64_runtime.hpp`) that implements the AArch64
  register file, flags, memory model, helpers and a dispatch table. Generated
  code is portable C++17 (GCC/Clang, x86-64 or ARM64).
- **PLT import stubs and relocations**: `recompile` maps PLT stubs to
  imported functions. Calls go to `Context::call_import`, which has many
  built-in stubs: memory and string functions (`malloc`, `calloc`, `realloc`,
  `free`, `memcpy`, `memmove`, `memset`, `memcmp`, `memchr`, `strlen`,
  `strnlen`, `strcmp`, `strncmp`, `strcasecmp`, `strcpy`, `strncpy`, `strcat`,
  `strchr`, `strrchr`, `strstr`, `strdup`, `atoi`, `atol`, `atoll`, `strtol`,
  `strtoll`, `strtoul`), `puts`, `putchar`, `printf`, `snprintf`, `sprintf`
  (integer, string and character formats), `exit`, `abort`,
  Android logging, C++ runtime helpers (`__cxa_guard_*`, `__cxa_atexit`,
  `operator new`/`delete` mangled names), no-op `pthread` and time functions,
  `rand`/`srand`, ctype functions, `dlopen`/`dlsym` returning null, and
  `import_hook` for your own code. `load_image` applies `R_AARCH64_RELATIVE`,
  `R_AARCH64_ABS64`, `GLOB_DAT` and `JUMP_SLOT` relocations (imports point to
  their PLT stubs). `libinfo` reports PLT stub and relocation counts.
- **Honest reporting**: unsupported instructions are reported as warnings and
  log once at runtime instead of failing silently.

See [GUIDE.md](GUIDE.md) for a step-by-step guide with Windows and Linux examples.

## Requirements

- Python 3.10 or newer (standard library only, no packages to install).
- A C++17 compiler to build generated output: GCC 11+, Clang 14+ or MSVC
  (Visual Studio 2019/2022). The generated C++ is standard C++17 and does not
  depend on Linux or POSIX headers.
- Network access is not needed.

The tool runs on Windows, Linux and macOS. It was tested on Windows 11 with
Python 3.14 and MinGW g++ 14.2, and on Linux with Python 3 and GCC.

## Getting started

Run directly from the repository.

On Windows (Command Prompt or PowerShell):

```bat
.\arm64recomp.cmd info game.apk
.\arm64recomp.cmd manifest game.apk -o manifest.xml
.\arm64recomp.cmd libs game.apk
.\arm64recomp.cmd dex game.apk --verbose
.\arm64recomp.cmd dex game.apk --methods native
.\arm64recomp.cmd dex game.apk --code onCreate
```

`arm64recomp.cmd` finds Python and runs the tool. You can also use
`py -m arm64recomp ...` or `python -m arm64recomp ...` from the repository root.

On Linux and macOS:

```bash
python3 -m arm64recomp info game.apk
python3 -m arm64recomp manifest game.apk -o manifest.xml
python3 -m arm64recomp libs game.apk
python3 -m arm64recomp dex game.apk --verbose
python3 -m arm64recomp dex game.apk --methods native
python3 -m arm64recomp dex game.apk --code onCreate
```

Native library workflow (use `arm64recomp.cmd` or `py -m arm64recomp` on Windows):

```bash
# Unzip the APK (or extract one library) first
python -m arm64recomp libinfo lib/arm64-v8a/libil2cpp.so --symbols
python -m arm64recomp functions lib/arm64-v8a/libil2cpp.so
python -m arm64recomp disasm lib/arm64-v8a/libil2cpp.so --func 0x123456
python -m arm64recomp strings lib/arm64-v8a/libil2cpp.so --grep http
python -m arm64recomp recompile lib/arm64-v8a/libil2cpp.so -o port/libil2cpp.cpp
```

`recompile` also copies `arm64_runtime.hpp` next to the generated file. Build it
with a small harness:

```cpp
#include "arm64_runtime.hpp"
namespace arm64recomp {
void load_image(a64::Context* c);
bool call_function(a64::Context* c, uint64_t addr);
}

int main() {
    a64::Context ctx;
    arm64recomp::load_image(&ctx);     // loads embedded ELF data segments
    ctx.x[0] = 2;
    ctx.x[1] = 3;
    arm64recomp::call_function(&ctx, 0x1000); // address of the recompiled function
    return (uint32_t)ctx.x[0];          // return value in x0
}
```

On Linux, macOS or Windows with MinGW/Clang:

```bash
g++ -O2 -std=c++17 main.cpp libil2cpp.cpp -o port
```

On Windows with MSVC (run from an "x64 Native Tools Command Prompt"):

```bat
cl /nologo /O2 /std:c++17 /EHsc main.cpp libil2cpp.cpp
```

## Project site

A simple project site is available at:

https://yousefashraf4.github.io/ARM64Recomp/

It is built from the `docs/` folder and deployed with GitHub Pages.

## Browser interface

ARM64Recomp also has a local web UI. It uses only the Python standard library.

```bash
python -m arm64recomp web
python -m arm64recomp doctor
```

Open `http://127.0.0.1:8080` in your browser (the command opens it for you).
Upload an APK or an ARM64 `.so` file and use these tools from the page:

- APK: app info, manifest XML, native library list, DEX classes/methods/bytecode.
- ELF: library info and symbols, function list, disassembly, C++17 recompile.
- Recompile results: download the generated `.cpp` and `arm64_runtime.hpp`.

Options: `--host` (default `127.0.0.1`), `--port` (default `8080`), `--no-open`.
Uploaded files go to a temporary folder and are deleted when the server stops.
By default the server accepts connections from the local computer only.

You can also install the `arm64recomp` command with `pip install .`.

## Options worth knowing

- `recompile --no-image`: do not embed the ELF data segments (useful for very
  large libraries; load the library image yourself at runtime).
- `recompile --runtime-dir <dir>`: where to find `arm64_runtime.hpp`.
- `libinfo --symbols`, `dex --verbose`, `dex --classes TEXT`, `dex --methods TEXT`,
  `dex --code [TEXT]` (Dalvik bytecode disassembly; all methods when TEXT is empty).
- `strings FILE [-n MIN] [--grep TEXT] [--limit N]`: extract printable strings.
- `disasm --start 0xADDR --count N` disassembles a raw address range.

## Supported AArch64 instructions (v0.1)

Moves and constants: `MOVZ`, `MOVN`, `MOVK`, `ADR`, `ADRP`.
Arithmetic: `ADD`/`ADDS`/`SUB`/`SUBS` (immediate, shifted register, extended
register, with carry), `ADC(S)`, `SBC(S)`, `CMP`/`CMN` aliases, `NEG` aliases.
Logical: `AND`/`ORR`/`EOR`/`AND(S)`/`BIC`/`ORN`/`EON` (immediate and shifted
register), `TST`.
Bitfield: `SBFM`, `BFM`, `UBFM`, `EXTR` (covers `LSL`/`LSR`/`ASR`/`UXT*`/`SXT*`/
bitfield extract and insert aliases).
Multiply and divide: `MADD`, `MSUB`, `MUL`, `SMADDL`, `SMSUBL`, `UMADDL`,
`UMSUBL`, `SMULH`, `UMULH`, `UDIV`, `SDIV`, `LSLV`, `LSRV`, `ASRV`, `RORV`.
Bit manipulation: `RBIT`, `REV`, `REV16`, `REV32`, `CLZ`, `CLS`.
Conditionals: `CSEL`, `CSINC`, `CSINV`, `CSNEG` (covers `CSET`, `CINC`, ...),
`CCMP`, `CCMN`.
Branches: `B`, `BL`, `B.cond`, `CBZ`, `CBNZ`, `TBZ`, `TBNZ`, `BR`, `BLR`, `RET`.
Memory: `LDR`/`STR` (byte, halfword, word, doubleword, signed loads, unsigned
offset, unscaled, pre/post-indexed, register offset), `LDR` literal, `LDP`/`STP`
(offset, pre/post-indexed), `LDPSW`.
Floating point (single `S` and double `D`): `FMOV` (register, GPR and FP),
`FADD`, `FSUB`, `FMUL`, `FDIV`, `FMAX`, `FMIN`, `FMAXNM`, `FMINNM`, `FNMUL`,
`FMADD`, `FMSUB`, `FNMADD`, `FNMSUB`, `FABS`, `FNEG`, `FSQRT`, `FRINTN`,
`FRINTP`, `FRINTM`, `FRINTZ`, `FRINTA`, `FRINTX`, `FRINTI`, `FMOV` immediate,
`FCMP`, `FCMPE`, `FCVT` (S<->D),
`SCVTF`, `UCVTF`, `FCVTNS`/`NU`, `FCVTPS`/`PU`, `FCVTMS`/`MU`,
`FCVTZS`/`ZU`, `FCVTAS`/`AU`, `FCSEL`, `FCCMP`, and scalar `LDR`/`STR` of
`S`/`D` registers (unsigned offset, unscaled, pre-index, post-index and
register offset).
NEON/SIMD vectors (64-bit D and 128-bit Q forms, lanes in `Context::v` and
`Context::vhi`): 128-bit `LDR`/`STR Q` and `LDP`/`STP` (Q, D and S registers
with offset, pre-index, post-index, unscaled and register-offset modes);
`LD1`/`ST1` multiple structures for one to four registers with no offset or
post-index (immediate or register, with writeback); `LD1`/`ST1` single
structure (lane load/store) with no offset or post-index; `DUP` (general and
element), `INS` (general), `UMOV`;
table lookup `TBL`/`TBX` (one to four registers); dot products `SDOT`/`UDOT`
(vector and by element); complex arithmetic `FCADD`/`FCMLA`; AES crypto
`AESE`/`AESD`/`AESMC`/`AESIMC`; SHA crypto `SHA1*`/`SHA256*`;
`MOVI`/`MVNI`/`ORR`/`BIC` modified immediate; vector `ADD`/`SUB`, `MUL`/`MLA`/
`MLS`, `SMAX`/`SMIN`/`UMAX`/`UMIN`, compares (`CMEQ`/`CMGT`/`CMGE`/`CMHI`/
`CMHS`/`CMTST`), logical (`AND`/`BIC`/`ORR`/`ORN`/`EOR`/`BSL`/`BIT`/`BIF`),
two-register misc (`NOT`/`CNT`/`REV64`/`REV32`/`REV16`/`CLS`/`CLZ`/`ABS`/
`NEG`/`SQABS`/`SQNEG`/`SUQADD`/`USQADD`, pairwise long `SADDLP`/`UADDLP`/
`SADALP`/`UADALP`, and compares with zero), halving add/subtract (`SHADD`/
`UHADD`/`SRHADD`/`URHADD`/`SHSUB`/`UHSUB`), shifts by
immediate (`SHL`/`SSHR`/`USHR`/`SRSHR`/`URSHR`),
variable shifts (`SSHL`/`USHL`), long shifts (`SSHLL`/`USHLL`/`SSHLL2`/
`USHLL2`, covers `SXTL`/`UXTL`), narrowing (`XTN`/`XTN2`, `SHRN`/`SHRN2`/
`RSHRN`/`RSHRN2`, saturating `SQXTN`/`UQXTN`/`SQXTUN` with `2` variants),
saturating add/subtract (`SQADD`/`UQADD`/`SQSUB`/`UQSUB`), absolute difference
and accumulate (`SABD`/`UABD`/`SABA`/`UABA`), widening three-different arithmetic (`SADDL`/`UADDL`/
`SSUBL`/`USUBL`/`SADDW`/`UADDW`/`SSUBW`/`USUBW`/`SMULL`/`UMULL`/`SMLAL`/
`UMLAL`/`SMLSL`/`UMLSL`/`SABDL`/`UABDL`/`SABAL`/`UABAL` with `2` variants),
across-vector reductions (`ADDV`/`SMAXV`/
`SMINV`/`UMAXV`/`UMINV`/`SADDLV`/`UADDLV`), permutes (`ZIP1`/`ZIP2`/`UZP1`/
`UZP2`/`TRN1`/`TRN2`/`EXT`), pairwise `ADDP`, vector floating point (`FADD`/`FSUB`/`FMUL`/
`FDIV`/`FMLA`/`FMLS`, `FMAX`/`FMIN`/`FMAXNM`/`FMINNM`, `FCMEQ`/`FCMGE`/`FCMGT`,
`FABS`/`FNEG`/`FSQRT`/`FCVTZS`/`FCVTZU`, `SCVTF`/`UCVTF`, `FRINTN`/`FRINTP`/
`FRINTM`/`FRINTZ`/`FRINTA`/`FRINTX`/`FRINTI`, pairwise `FADDP`/`FMAXP`/`FMINP`/
`FMAXNMP`/`FMINNMP`, across-vector `FMAXV`/`FMINV`/`FMAXNMV`/`FMINNMV`,
`FCVTN`/`FCVTN2`/`FCVTL`/`FCVTL2` for single/double conversion).

System: `NOP`, `PRFM` prefetch hints, hints and memory barriers (as no-ops),
`SVC` (logged), `MRS`/`MSR` for `NZCV`, `FPCR`, `FPSR`, `TPIDR_EL0`,
`TPIDRRO_EL0`, `CNTFRQ_EL0`, `CNTPCT_EL0`, `CNTVCT_EL0`, `CTR_EL0`,
`DCZID_EL0`.
Atomics: `LDXR`, `LDAXR`, `STXR`, `STLXR`, `LDAR`, `STLR` (single-threaded
emulation; `STXR` always reports success), and LSE atomics `CAS`/`CASA`/
`CASL`/`CASAL`, `LDADD`/`LDCLR`/`LDEOR`/`LDSET`/`LDSMAX`/`LDSMIN`/`LDUMAX`/
`LDUMIN` (with `A`/`L`/`AL` suffixes), `SWP` and `LDAPR`.

Generated code is emitted as straight-line C++ with `goto` for internal
branches. Direct calls to known functions call them without the dispatch
search. `call_function` uses binary search over sorted tables.

Not supported yet: several NEON/SIMD instructions (half-precision 16-bit
floating point), and some system instructions. Pointer authentication
instructions are accepted as no-ops/pass-through branches.
AES and SHA-1/SHA-256 crypto instructions are supported.
They are decoded as unsupported, reported on stderr and skipped at runtime.

## Scope and roadmap

v0.1 delivers the analysis toolkit and the recompiler core. A complete PC port
of a commercial Android game also needs:

1. **More of the ISA**: the remaining NEON/SIMD instructions, pointer
   authentication and PAC-aware prologues.
2. **Linkage and relocations**: PLT stubs and `R_AARCH64_RELATIVE` work. Still
   needed: more relocation types, more `libc`/`liblog`, `libOpenSLES`, JNI and
   Android framework functions (audio, input, files, EGL/Vulkan).
3. **Android/JNI runtime layer**: provide `JNIEnv`, `JavaVM`, `ANativeActivity`
   and common `libc`/`pthread`/`dlopen` functions, plus an ELF loader for the
   remaining libraries of the APK.
4. **DEX decompilation**: v0.1 parses DEX metadata and disassembles Dalvik
   bytecode. A Java/C++ decompiler and il2cpp metadata
   (`global-metadata.dat`) support are the next big steps.
5. **Better recovery**: switch jump table resolution, indirect call
   classification, and function-level optimisation (register caching, direct
   calls instead of dispatch).
6. **Rendering and platform layer**: map Unity/Unreal/native renderer entry
   points to a PC window, audio and input backend.

## Project layout

```
arm64recomp/
  cli.py         command line interface
  apk.py         APK (ZIP) access, AXML manifest parser, summary
  dex.py         DEX parser (strings, types, protos, classes, methods, fields)
  elf.py         ELF64 loader (segments, sections, symbols, dynamic)
  arm64.py       AArch64 decoder
  disasm.py      AArch64 disassembly text
  analysis.py    function discovery
  codegen.py     C++ code generator
runtime/
  arm64_runtime.hpp   runtime used by generated C++ ports
tests/
  run_tests.py   builds a synthetic APK/ARM64 library and checks everything
GUIDE.md         step-by-step user guide for Windows, Linux and macOS
arm64recomp.cmd  Windows launcher script
```

## Tests

```bash
python tests/run_tests.py
```

On Windows use `py tests/run_tests.py` or `python tests/run_tests.py`.

The test builds a synthetic APK (binary manifest, DEX and an ARM64 ELF shared
library) in a temporary folder, runs all CLI commands, recompiles the library,
compiles the generated C++ (it uses `$CXX` if set, otherwise `g++`, `clang++`
or MSVC `cl`) and runs it to check computed results.

## Similar projects

These tools use the same static recompilation idea for other systems:

- Multi-system: RetroRecomp
- Nintendo: N64Recomp / N64: Recompiled, gba-recomp, DolRecomp, switch2-recomp
- PlayStation: PSXRecomp, RecompOne, PS2Recomp, ps2-native-recomp, ps3recomp,
  psprecomp, Yakumo
- Xbox: XboxXBERecomp, XenonRecomp, ReXGlue

ARM64Recomp applies the same approach to Android APKs and their ARM64 native
libraries.

## License

MIT. See the [LICENSE](LICENSE) file.
