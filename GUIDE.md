# ARM64Recomp user guide

This guide shows how to use ARM64Recomp on Windows, Linux and macOS.

You do not need to install anything to start. ARM64Recomp is a Python program
with no extra packages. To build the generated C++ port, you need a C++17
compiler.

## 0. Use the browser interface (optional)

You can use ARM64Recomp from a browser window.

```bash
python -m arm64recomp web
```

Open `http://127.0.0.1:8080` if the browser does not open by itself.
Choose an APK or an ARM64 `.so` file and click **Upload**.
The page then shows the tools for that file type.

- For an APK: **Info**, **Manifest XML**, **Native libraries**, and **DEX tools**.
- For a library: **Library info**, **Functions**, **Disassemble**, and **Recompile to C++17**.
- After recompile, click the download buttons for the `.cpp` file and `arm64_runtime.hpp`.

Use `--port 9000` to change the port, or `--host 0.0.0.0` to let other
computers on your network connect (only do this on a trusted network).
Uploaded files are kept in a temporary folder and removed when the server stops.

## 1. Run ARM64Recomp

### Windows

Open Command Prompt or PowerShell in the project folder.

Using the launcher:

```bat
.\arm64recomp.cmd --version
```

Using Python directly:

```bat
py -m arm64recomp --version
```

### Linux and macOS

```bash
python3 -m arm64recomp --version
```

### Install the command (optional)

```bash
pip install .
arm64recomp --version
```

Every command below works the same on all systems. On Windows, replace
`python -m arm64recomp` with `.\arm64recomp.cmd` if you like.

## 2. Try it with a demo APK

The test suite contains a tiny test APK builder. You can use it to try the tool
without a real game:

```python
import zipfile
from tests.run_tests import build_axml, build_dex, build_libso

with zipfile.ZipFile("demo.apk", "w") as z:
    z.writestr("AndroidManifest.xml", build_axml())
    z.writestr("classes.dex", build_dex())
    z.writestr("lib/arm64-v8a/libdemo.so", build_libso())
```

Run it from the project folder, then continue with the steps below.

## 3. Look at an APK

```bash
python -m arm64recomp info demo.apk
```

This shows:

- package name, version and SDK levels
- activities and services
- permissions
- DEX files
- native libraries for each CPU type (ABI)

### Decode the manifest

Android stores the manifest in a binary format. Use `manifest` to read it:

```bash
python -m arm64recomp manifest demo.apk
```

Save it to a file:

```bash
python -m arm64recomp manifest demo.apk -o manifest.xml
```

### List native libraries

```bash
python -m arm64recomp libs demo.apk
```

Native ARM64 code is in `lib/arm64-v8a/`. ARMv7 (32-bit) libraries are not
handled by the recompiler yet.

### Browse DEX classes and methods

Show all classes:

```bash
python -m arm64recomp dex demo.apk --verbose
```

Find classes that contain a word:

```bash
python -m arm64recomp dex demo.apk --classes Player
```

Find methods:

```bash
python -m arm64recomp dex demo.apk --methods native
```

Method output shows the Java-style signature. `[native]` marks a method that
calls into a native library. `[N code units]` shows that the method has Dalvik
bytecode.

Disassemble Dalvik bytecode:

```bash
python -m arm64recomp dex demo.apk --code onCreate
```

Give a class or method name after `--code` to filter. Give nothing to
disassemble every method that has bytecode. Index operands are shown as names
when the DEX file has them.

## 4. Extract the native library

Recompilation works on a `.so` file. Extract `lib/arm64-v8a/*.so` from the APK
first.

On Windows PowerShell:

```powershell
Expand-Archive -Path demo.apk -DestinationPath demo_apk
```

On Linux or macOS:

```bash
unzip demo.apk -d demo_apk
```

Now you have `demo_apk/lib/arm64-v8a/libdemo.so`.

You can also let the tool extract the library for you:

```bash
python -m arm64recomp extract demo.apk -o demo_files
```

This writes `demo_files/lib/arm64-v8a/libdemo.so` and other `arm64-v8a`
libraries. Add `--abi armeabi-v7a` to select another ABI, `--dex` to also
extract DEX files, or `--manifest` to extract the binary manifest.

## 5. Inspect the native library

```bash
python -m arm64recomp libinfo demo_apk/lib/arm64-v8a/libdemo.so
```

Add `--symbols` to list exported and imported functions:

```bash
python -m arm64recomp libinfo demo_apk/lib/arm64-v8a/libdemo.so --symbols
```

Show the functions that were found:

```bash
python -m arm64recomp functions demo_apk/lib/arm64-v8a/libdemo.so
```

Disassemble one function by name or address:

```bash
python -m arm64recomp disasm demo_apk/lib/arm64-v8a/libdemo.so --func add
python -m arm64recomp disasm demo_apk/lib/arm64-v8a/libdemo.so --func 0x1000
```

Disassemble raw memory:

```bash
python -m arm64recomp disasm demo_apk/lib/arm64-v8a/libdemo.so --start 0x1000 --count 8
```

Example output:

```
  00001000:  0B010000  add w0, w0, w1
  00001004:  D65F03C0  ret
```

Find text strings in the library (for example URLs, log tags or file names):

```bash
python -m arm64recomp strings demo_apk/lib/arm64-v8a/libdemo.so --grep demo
```

`strings` shows the virtual address of each string when the file is an ELF
library. Use `-n 6` to show only longer strings and `--limit 20` to stop early.

## 6. Recompile to C++

```bash
python -m arm64recomp recompile demo_apk/lib/arm64-v8a/libdemo.so -o port/libdemo.cpp
```

This creates:

- `port/libdemo.cpp`: the recompiled C++ code
- `port/arm64_runtime.hpp`: the runtime that the C++ code needs

The command prints a summary. Look at the warnings. They list instructions that
are not supported yet. At runtime those instructions print a message and are
skipped.

The generated C++ uses straight-line code per function. A branch inside the
function becomes a `goto` label, not a dispatch loop. Branches to other
functions go through `call_function`, which uses binary search in the sorted
function table.

Options:

- `--no-image`: do not embed the ELF data segments in the C++ file. Use this for
  very large libraries and load the data yourself.
- `--runtime-dir <folder>`: where to find `arm64_runtime.hpp`.

## 7. Build and run the port

Write a small `main.cpp` next to the generated files:

```cpp
#include "arm64_runtime.hpp"
#include <cstdio>

namespace arm64recomp {
void load_image(a64::Context* c);
bool call_function(a64::Context* c, uint64_t addr);
}

int main() {
    a64::Context ctx;
    arm64recomp::load_image(&ctx);           // load data segments
    ctx.x[0] = 2;                            // first argument (w0)
    ctx.x[1] = 3;                            // second argument (w1)
    arm64recomp::call_function(&ctx, 0x1000); // address of the function
    std::printf("result = %d\n", (int)(uint32_t)ctx.x[0]);
    return 0;
}
```

`x0` to `x30`, `sp`, `flags` and the memory pages are in `a64::Context`.
Arguments go in `x0`, `x1`, and so on. The return value is in `x0`.
Set `ctx.sp` to a stack address before you call a function that uses the stack.

`load_image` also applies `R_AARCH64_RELATIVE` data relocations and fills GOT
slots for imported functions with their PLT stub addresses.

Calls through PLT stubs go to `ctx.call_import`. The runtime has small stubs
for common `libc` functions (`strlen`, `memcpy`, `memset`, `puts`, `malloc`,
`free` and others). To add your own, set `ctx.import_hook`:

```cpp
ctx.import_hook = [](a64::Context& c, const char* name) -> bool {
    if (std::strcmp(name, "my_engine_log") == 0) {
        // Read the guest string at c.x[0] with c.read8(c.x[0] + i).
        return true;
    }
    return false; // false: try the built-in stubs, then log the missing import
};
```

### Windows with MSVC

Open an "x64 Native Tools Command Prompt for VS":

```bat
cd port
cl /nologo /O2 /std:c++17 /EHsc main.cpp libdemo.cpp
```

This creates `main.exe`.

### Windows with MinGW g++

```bat
cd port
g++ -O2 -std=c++17 main.cpp libdemo.cpp -o demo.exe
```

### Linux and macOS

```bash
cd port
g++ -O2 -std=c++17 main.cpp libdemo.cpp -o demo
```

Run the program:

```bash
./demo
```

You should see `result = 5`.

## 8. Work on a real game

A real APK is much larger than the demo. A common start is:

1. `info game.apk` to see the package, activities and native libraries.
2. `dex game.apk --verbose` to see which classes are Java/Kotlin code and which
   methods are `native`.
3. `libinfo` and `functions` on the main `.so` (for Unity games this is often
   `libil2cpp.so`, for many other games it is the game library named after the
   package).
4. `disasm` on one small function to check the output.
5. `recompile` the library and read the warnings. Unsupported instructions
   show the next parts that need work.
6. Build one function with a `main.cpp` harness and check its result.

Useful things to remember:

- The recompiler starts from ELF symbols, `init_array`, `fini_array`,
  `.eh_frame` unwind entries and function call targets. Stripped libraries
  give fewer functions.
- Calls through PLT stubs reach built-in `libc` stubs or your `import_hook`.
  Other unknown imports (for example `liblog` functions) are logged and do not
  run. They need host stubs.
- Indirect branches that use switch tables are not resolved yet.
- Scalar and vector floating point (single and double) are supported. Common
  NEON vector instructions work: loads and stores, `LD1`/`ST1` (multiple and
  single structure), `DUP`, `INS`, `UMOV`, `MOVI`, arithmetic, compares,
  `SMAX`/`SMIN`, logical, shifts, reductions, permutes (`ZIP`/`UZP`/`TRN`/
  `EXT`), pairwise `ADDP`, narrowing and widening (`XTN`, `SHRN`, `SADDL`,
  `SMULL`, ...), saturating arithmetic (`SQADD`/`UQADD`/`SQSUB`/`UQSUB`,
  `SQABS`/`SQNEG`/`SUQADD`/`USQADD`, `SQXTN`/`UQXTN`/`SQXTUN`, `SABD`/`UABD`/
  `SABA`/`UABA`), halving and rounding halving arithmetic (`SHADD`/`UHADD`/
  `SRHADD`/`URHADD`/`SHSUB`/`UHSUB`, `SRSHR`/`URSHR`), pairwise long sums
  (`SADDLP`/`UADDLP`/`SADALP`/`UADALP`), and `FADD`/`FMUL`/`FMLA`/`FMAX`/`FMIN`/`SCVTF`/`FRINT*`,
  pairwise `FADDP`/`FMAXP`/`FMINP`/`FMAXNMP`/`FMINNMP`, across reductions
  `FMAXV`/`FMINV`/`FMAXNMV`/`FMINNMV`, and `FCVTN`/`FCVTL` for single/double.
  Some vector instructions are still missing (half precision); cryptography
  (`AESE`/`AESD`/`AESMC`/`AESIMC`, `SHA1*`/`SHA256*`) is supported. Table
  lookup (`TBL`/`TBX`), dot products (`SDOT`/`UDOT`, including by element),
  and complex arithmetic (`FCADD`/`FCMLA`) are supported.
- Atomics (`LDXR`/`STXR`/`LDAR`/`STLR` and LSE `CAS`/`LDADD`/`SWP`) run as
  plain loads and stores. `STXR` always reports success. This is enough for
  single-threaded game code, not for real threads.

## 9. Run the tests

```bash
python tests/run_tests.py
```

The tests build a demo APK in a temporary folder, run every command,
recompile the test library, compile the C++ and check the results.
Set the `CXX` environment variable to choose a compiler:

```bash
set CXX=cl
python tests/run_tests.py
```

## 10. Troubleshooting

**"No C++ compiler found"** during tests: install MinGW g++, LLVM/Clang or
Visual Studio C++ tools, or set `CXX` to the compiler path.

**The program stops at an unsupported instruction**: the message shows the
address and instruction. Check the decoded name with `disasm --func` and add
support in `arm64recomp/arm64.py`, `arm64recomp/codegen.py` and
`runtime/arm64_runtime.hpp`.

**A function is missing from `functions`**: give its address directly with
`disasm --start`, or find the function symbol with `libinfo --symbols`.
