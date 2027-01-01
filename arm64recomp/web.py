"""Local web interface for ARM64Recomp (standard library only).

Start with::

    python -m arm64recomp web --port 8080

Then open http://127.0.0.1:8080 in a browser. Files are uploaded to a temporary
folder for the life of the server and removed when the server stops.
"""
from __future__ import annotations

import json
import shutil
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .analysis import analyze
from .apk import Apk
from .arm64 import parse_insn
from .codegen import generate
from .dalvik import disassemble
from .dex import DexFile, java_method
from .disasm import disasm
from .elf import Elf64

MAX_UPLOAD = 512 * 1024 * 1024  # 512 MiB


# --------------------------------------------------------------------- text ops
_apk_cache: dict[str, tuple[float, Apk]] = {}
_apk_cache_lock = threading.Lock()


def _apk_cached(path: Path) -> Apk:
    key = str(path.resolve())
    try:
        mtime = path.stat().st_mtime
    except OSError:
        mtime = 0.0
    with _apk_cache_lock:
        cached = _apk_cache.get(key)
        if cached is not None and cached[0] == mtime:
            return cached[1]
    apk = Apk(str(path))
    with _apk_cache_lock:
        _apk_cache[key] = (mtime, apk)
    return apk


def _apk_info(path: Path) -> str:
    apk = _apk_cached(path)
    s = apk.summary()
    out: list[str] = []

    def kv(key: str, value) -> None:
        if value not in (None, "", []):
            out.append(f"{key:<18} {value}")

    kv("Package:", s.get("package"))
    kv("Version:", f"{s.get('version_name', '?')} ({s.get('version_code', '?')})")
    kv("SDK:", f"min {s.get('min_sdk', '?')} / target {s.get('target_sdk', '?')}")
    kv("App label:", s.get("app_label"))
    kv("App class:", s.get("app_class"))
    kv("Debuggable:", s.get("debuggable"))
    kv("DEX files:", ", ".join(s.get("dex_files") or []) or "none")
    out.append(f"{'Entry count:':<18} {s.get('entry_count')}")
    out.append("\nNative libraries:")
    libs = apk.native_libs()
    if not libs:
        out.append("  none")
    for abi, items in libs.items():
        out.append(f"  {abi}:")
        for name, size in items:
            out.append(f"    {name:<36} {size / 1024:.1f} KiB")
    out.append("\nActivities:")
    acts = s.get("activities") or []
    if not acts:
        out.append("  none")
    for act in acts:
        actions = ", ".join(a for a in act["actions"] if a)
        out.append(f"  {act['name']}" + (f"  [{actions}]" if actions else ""))
    if s.get("services"):
        out.append("\nServices:")
        for svc in s["services"]:
            out.append(f"  {svc}")
    if s.get("permissions"):
        out.append("\nPermissions:")
        for p in s["permissions"]:
            out.append(f"  {p}")
    return "\n".join(out)


def _apk_manifest(path: Path) -> str:
    return _apk_cached(path).manifest_xml()


def _apk_libs(path: Path) -> str:
    apk = _apk_cached(path)
    libs = apk.native_libs()
    if not libs:
        return "This APK has no native libraries."
    out: list[str] = []
    for abi, items in libs.items():
        out.append(f"[{abi}]")
        for name, size in items:
            out.append(f"  {name:<40} {size:>10} bytes")
    return "\n".join(out)


def _apk_dex(path: Path, opts: dict) -> str:
    apk = _apk_cached(path)
    names = apk.dex_names()
    if not names:
        return "This APK has no DEX files."
    verbose = bool(opts.get("verbose"))
    methods = opts.get("methods") or None
    classes = opts.get("classes") or None
    code = opts.get("code") if "code" in opts else None
    out: list[str] = []
    total_classes = total_methods = total_native = 0
    dex_cache = getattr(apk, "_web_dex_cache", None)
    if dex_cache is None:
        dex_cache = {}
        apk._web_dex_cache = dex_cache
    for name in names:
        dex = dex_cache.get(name)
        if dex is None:
            dex = DexFile(apk.read(name), name)
            dex_cache[name] = dex
        if code is not None:
            low = str(code).lower()
            for cls in dex.classes:
                for m in cls.methods:
                    if not m.has_code:
                        continue
                    if low and low not in cls.descriptor.lower() and low not in m.name.lower():
                        continue
                    params, ret = java_method(m.descriptor)
                    out.append(f"; {cls.java_name}.{m.name}({params}) -> {ret}")
                    for line in disassemble(dex, m):
                        out.append("  " + line)
                    total_methods += 1
            continue
        if methods:
            low = str(methods).lower()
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
                        out.append(f"{cls.java_name}.{m.name}({params}) -> {ret}{suffix}")
                        total_methods += 1
        else:
            out.append(f"# {name}: {len(dex.classes)} classes, {dex.method_ids.__len__()} method ids")
            for cls in dex.classes:
                total_classes += 1
                native = sum(1 for m in cls.methods if m.is_native)
                total_native += native
                total_methods += len(cls.methods)
                extra = f", {native} native" if native else ""
                if verbose:
                    out.append(f"  {cls.java_name}  ({len(cls.methods)} methods{extra})")
                elif classes and str(classes).lower() in cls.descriptor.lower():
                    out.append(f"  {cls.java_name}  ({len(cls.methods)} methods{extra})")
    if code is not None:
        if not total_methods:
            out.append("No matching methods with bytecode.")
        else:
            out.append(f"\nTotal: {total_methods} methods")
    elif not methods:
        out.append(f"\nTotal: {total_classes} classes, {total_methods} methods, {total_native} native")
    return "\n".join(out)


def _elf_libinfo(path: Path, opts: dict) -> str:
    elf = _elf_cached(path)
    out: list[str] = []
    out.append(f"File:      {path.name}")
    out.append(f"Type:      {'shared library' if elf.is_dll else 'executable'} (ELF64, AArch64)")
    if elf.soname:
        out.append(f"SONAME:    {elf.soname}")
    if elf.e_entry:
        out.append(f"Entry:     {hex(elf.e_entry)}")
    if elf.needed:
        out.append(f"Needed:    {', '.join(elf.needed)}")
    exports = [s for s in elf.func_symbols() if s.name]
    out.append(f"Functions: {len(exports)} named symbols")
    out.append(f"Imports:   {len(elf.imports())}")
    out.append(f"PLT stubs: {len(elf.plt_imports)}")
    out.append(f"Relocs:    {len(elf.relocs)}")
    out.append("Segments:")
    for seg in elf.segments:
        kind = "R-X" if seg.executable else "RW-"
        out.append(f"  vaddr 0x{seg.vaddr:08X}  filesz {seg.filesz:>8}  memsz {seg.memsz:>8}  {kind}")
    if elf.needed:
        out.append("Imported libraries:")
        for n in elf.needed:
            out.append(f"  {n}")
    if opts.get("symbols"):
        out.append("Exported functions:")
        for s in exports:
            out.append(f"  0x{s.value:08X}  {s.size:>6}  {s.name}")
        out.append("Imported functions:")
        for n in elf.imports():
            out.append(f"  {n}")
    return "\n".join(out)


_elf_cache: dict[str, tuple[float, Elf64]] = {}
_elf_analysis_cache: dict[str, tuple[float, object]] = {}
_elf_cache_lock = threading.Lock()


def _elf_cached(path: Path) -> Elf64:
    key = str(path.resolve())
    try:
        mtime = path.stat().st_mtime
    except OSError:
        mtime = 0.0
    with _elf_cache_lock:
        cached = _elf_cache.get(key)
        if cached is not None and cached[0] == mtime:
            return cached[1]
    elf = Elf64.from_file(str(path))
    with _elf_cache_lock:
        _elf_cache[key] = (mtime, elf)
    return elf


def _elf_analyze(path: Path):
    key = str(path.resolve())
    try:
        mtime = path.stat().st_mtime
    except OSError:
        mtime = 0.0
    with _elf_cache_lock:
        cached = _elf_analysis_cache.get(key)
        if cached is not None and cached[0] == mtime:
            return cached[1]
    an = analyze(_elf_cached(path))
    with _elf_cache_lock:
        _elf_analysis_cache[key] = (mtime, an)
    return an

def _elf_functions(path: Path) -> str:
    an = _elf_analyze(path)
    out = [f"{len(an.functions)} functions discovered"]
    for fn in an.sorted_functions():
        unsup = len(fn.unsupported())
        extra = f"  unsupported={unsup}" if unsup else ""
        out.append(f"  0x{fn.start:08X}  {len(fn.insns):>5} insns  {fn.name or '_'}{extra}")
    return "\n".join(out)


def _elf_disasm(path: Path, opts: dict) -> str:
    out: list[str] = []
    func = opts.get("func")
    start = opts.get("start")
    count = opts.get("count")
    if func:
        an = _elf_analyze(path)
        fn = an.find_function(str(func))
        if fn is None:
            raise ValueError(f"Function '{func}' not found. Try the Functions action first.")
        out.append(f"; {fn.name or '_'} @ 0x{fn.start:X} ({len(fn.insns)} instructions)")
        for addr in sorted(fn.insns):
            ins = fn.insns[addr]
            out.append(f"  {addr:08X}:  {ins.word:08X}  {disasm(ins)}")
        return "\n".join(out)
    if start not in (None, ""):
        start_addr = int(str(start), 0)
        n = int(count) if count not in (None, "") else 32
        elf = _elf_cached(path)
        for k in range(n):
            addr = start_addr + k * 4
            word = elf.read32(addr)
            if word is None:
                break
            out.append(f"  {addr:08X}:  {word:08X}  {disasm(parse_insn(word, addr))}")
        return "\n".join(out)
    raise ValueError("Give a function name/address or a start address.")


def _elf_recompile(path: Path, opts: dict, source_name: str | None = None) -> tuple[str, list[dict]]:
    stem = Path(source_name or path.name).stem or "recompiled"
    an = _elf_analyze(path)
    elf = an.elf
    if not an.functions:
        raise ValueError("No functions found in this ELF.")
    no_image = bool(opts.get("no_image"))
    code, warnings = generate(an, embed_image=not no_image)
    total_insns = sum(len(f.insns) for f in an.functions.values())
    unsup = sum(len(f.unsupported()) for f in an.functions.values())
    out = [f"Recompiled {len(an.functions)} functions ({total_insns} instructions)"]
    if elf.plt_imports:
        out.append(f"Imported functions via PLT: {len(elf.plt_imports)}")
    if unsup:
        out.append(f"Unsupported instructions: {unsup} (they log and continue at runtime)")
    for w in warnings:
        out.append(f"  warning: {w}")
    out.append("")
    out.append("Files ready for download:")
    out.append(f"  {stem}.cpp")
    out.append("  arm64_runtime.hpp")
    artifacts = [{"name": f"{stem}.cpp", "content": code}]
    runtime = Path(__file__).resolve().parent.parent / "runtime" / "arm64_runtime.hpp"
    if runtime.is_file():
        artifacts.append({"name": "arm64_runtime.hpp", "content": runtime.read_text(encoding="utf-8")})
    else:
        out.append("Runtime header runtime/arm64_runtime.hpp not found; copy it next to the output file.")
    return "\n".join(out), artifacts


# --------------------------------------------------------------------- HTTP
PAGE = r'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ARM64Recomp Web</title>
<style>
  :root { --bg:#f5f7fb; --panel:#ffffff; --ink:#172033; --muted:#5b667a; --line:#dbe1ec;
          --accent:#2b59c3; --accent2:#1d4297; --ok:#146c43; --bad:#b42318; }
  * { box-sizing: border-box; }
  body { margin:0; font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--ink); }
  header { background:#172033; color:#fff; padding:18px 24px; }
  header h1 { margin:0; font-size:21px; font-weight:650; }
  header p { margin:4px 0 0; color:#c8d1e3; font-size:13px; }
  main { max-width:1180px; margin:0 auto; padding:20px; display:grid; gap:16px; grid-template-columns: 380px 1fr; }
  @media (max-width: 900px) { main { grid-template-columns: 1fr; } }
  .card { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:16px; }
  h2 { margin:0 0 10px; font-size:16px; }
  label { display:block; font-size:13px; color:var(--muted); margin:8px 0 3px; }
  input[type=text], input[type=number], select { width:100%; padding:7px 9px; border:1px solid var(--line); border-radius:6px; font:inherit; background:#fff; }
  .row { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
  .row > * { flex:1 1 140px; }
  button { background:var(--accent); color:#fff; border:0; border-radius:6px; padding:8px 12px; font:inherit; cursor:pointer; }
  button:hover { background:var(--accent2); }
  button.sec { background:#e8edf8; color:#1d3f8f; }
  button.sec:hover { background:#dbe4f6; }
  button:disabled { opacity:.45; cursor:not-allowed; }
  .status { font-size:13px; margin-top:10px; min-height:20px; color:var(--muted); }
  .status.err { color:var(--bad); }
  .status.ok { color:var(--ok); }
  .hidden { display:none !important; }
  .btn-grid { display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-top:10px; }
  .btn-grid button { width:100%; }
  pre#out { margin:0; background:#0f172a; color:#dbe7ff; padding:14px; border-radius:8px; overflow:auto;
            min-height:360px; max-height:68vh; white-space:pre; font:13px/1.5 ui-monospace,Consolas,monospace; tab-size:4; }
  .hint { font-size:12px; color:var(--muted); margin-top:8px; }
  .file-info { margin-top:10px; font-size:13px; padding:8px 10px; background:#eef2fb; border-radius:6px; }
  a.dl { display:inline-block; margin:6px 8px 0 0; padding:6px 10px; border-radius:6px; background:var(--ok); color:#fff; text-decoration:none; font-size:13px; }
  fieldset { border:1px solid var(--line); border-radius:8px; padding:10px 12px; margin:12px 0 0; }
  legend { font-size:13px; font-weight:600; padding:0 4px; }
  .check { display:flex; align-items:center; gap:7px; font-size:13px; color:var(--ink); margin-top:8px; }
  .check input { margin:0; }
</style>
</head>
<body>
<header>
  <h1>ARM64Recomp Web</h1>
  <p>Inspect Android APKs, DEX files and ARM64 libraries. Disassemble and recompile AArch64 code to C++ in your browser.</p>
</header>
<main>
  <section class="card">
    <h2>1. Upload a file</h2>
    <label for="file">APK or ARM64 ELF library (.so)</label>
    <input type="file" id="file" accept=".apk,.so,.elf,.bin" style="width:100%">
    <label for="kind">File type</label>
    <select id="kind">
      <option value="auto">Detect automatically</option>
      <option value="apk">APK</option>
      <option value="elf">ARM64 ELF (.so)</option>
    </select>
    <div style="margin-top:12px"><button id="uploadBtn" onclick="upload()">Upload</button></div>
    <div style="margin-top:8px"><button class="sec" onclick="runQuick()">Quick analyze</button></div>
    <div id="fileInfo" class="file-info">No file uploaded.</div>

    <fieldset id="apkPanel" class="hidden">
      <legend>APK tools</legend>
      <div class="btn-grid">
        <button class="sec" onclick="run('info')">Info</button>
        <button class="sec" onclick="run('manifest')">Manifest XML</button>
        <button class="sec" onclick="run('libs')">Native libraries</button>
      </div>
      <label for="dexMethods">DEX: method filter</label>
      <input type="text" id="dexMethods" placeholder="e.g. nativeAdd">
      <label for="dexClasses">DEX: class filter</label>
      <input type="text" id="dexClasses" placeholder="e.g. MainActivity">
      <label class="check"><input type="checkbox" id="dexVerbose"> Show every class</label>
      <label class="check"><input type="checkbox" id="dexCodeOn"> Disassemble Dalvik bytecode</label>
      <input type="text" id="dexCode" placeholder="bytecode filter (leave empty for all)">
      <div style="margin-top:10px"><button class="sec" onclick="runDex()">Run DEX tools</button></div>
    </fieldset>

    <fieldset id="elfPanel" class="hidden">
      <legend>Native library tools</legend>
      <div class="btn-grid">
        <button class="sec" onclick="runElf('libinfo')">Library info</button>
        <button class="sec" onclick="runElf('functions')">Functions</button>
      </div>
      <label class="check"><input type="checkbox" id="symbols"> Include exported/imported symbols</label>
      <label for="disFunc">Disasm: function name or address</label>
      <input type="text" id="disFunc" placeholder="e.g. sum_to or 0x1010">
      <label for="disStart">Disasm: or start address (hex) and count</label>
      <div class="row">
        <input type="text" id="disStart" placeholder="0x1000">
        <input type="number" id="disCount" value="32" min="1" max="4096">
      </div>
      <div style="margin-top:10px"><button class="sec" onclick="runDisasm()">Disassemble</button></div>
      <label class="check"><input type="checkbox" id="noImage"> Recompile without embedded data segments</label>
      <div style="margin-top:10px"><button onclick="runRecompile()">Recompile to C++17</button></div>
      <div id="downloads"></div>
    </fieldset>
    <p class="hint">Files stay in a temporary folder on this computer. The server listens on localhost only by default.</p>
  </section>
  <section class="card">
    <h2>2. Output</h2>
    <div id="status" class="status">Upload a file to start.</div>
    <pre id="out">No output yet.</pre>
    <div style="margin-top:8px">
      <button class="sec" onclick="copyOutput()">Copy output</button>
      <button class="sec" onclick="clearOutput()">Clear output</button>
    </div>
  </section>
</main>
<script>
let current = null;

function setStatus(text, cls) {
  const el = document.getElementById('status');
  el.textContent = text;
  el.className = 'status' + (cls ? ' ' + cls : '');
}
function showOutput(text) { document.getElementById('out').textContent = text; }
function clearDownloads() { document.getElementById('downloads').innerHTML = ''; }

async function upload() {
  const input = document.getElementById('file');
  if (!input.files.length) { setStatus('Choose a file first.', 'err'); return; }
  const f = input.files[0];
  const kind = document.getElementById('kind').value;
  setStatus('Uploading ' + f.name + ' ...');
  try {
    const res = await fetch('/api/upload?kind=' + encodeURIComponent(kind) + '&name=' + encodeURIComponent(f.name),
                            { method: 'POST', body: f });
    const data = await res.json();
    if (!res.ok || !data.ok) throw new Error(data.error || 'Upload failed');
    current = data.file;
    document.getElementById('fileInfo').textContent =
      data.file.name + '  -  ' + data.file.kind.toUpperCase() + '  -  ' + (data.file.size / 1024).toFixed(1) + ' KiB';
    document.getElementById('apkPanel').classList.toggle('hidden', current.kind !== 'apk');
    document.getElementById('elfPanel').classList.toggle('hidden', current.kind !== 'elf');
    clearDownloads();
    showOutput('No output yet.');
    setStatus('Ready. Use the tools on the left.', 'ok');
  } catch (e) { setStatus(e.message, 'err'); }
}

async function callRun(payload, okText) {
  if (!current) { setStatus('Upload a file first.', 'err'); return null; }
  setStatus('Working ...');
  clearDownloads();
  try {
    const res = await fetch('/api/run', { method: 'POST', headers: {'Content-Type': 'application/json'},
                                          body: JSON.stringify(Object.assign({ id: current.id }, payload)) });
    const data = await res.json();
    if (!res.ok || !data.ok) throw new Error(data.error || 'Request failed');
    showOutput(data.output || '(empty)');
    setStatus(okText || 'Done.', 'ok');
    return data;
  } catch (e) { setStatus(e.message, 'err'); return null; }
}

function run(op) { callRun({ op }, 'Done.'); }

async function runQuick() {
  if (!current) { setStatus('Upload a file first.', 'err'); return; }
  if (current.kind === 'apk') {
    await callRun({ op: 'info' }, 'Done.');
  } else {
    await callRun({ op: 'libinfo', symbols: false }, 'Done.');
    await callRun({ op: 'functions' }, 'Done.');
  }
}

function copyOutput() {
  navigator.clipboard.writeText(document.getElementById('out').textContent);
  setStatus('Copied output.', 'ok');
}

function clearOutput() {
  showOutput('No output yet.');
  clearDownloads();
  setStatus('Output cleared.', 'ok');
}

function runDex() {
  const codeOn = document.getElementById('dexCodeOn').checked;
  callRun({
    op: 'dex',
    methods: document.getElementById('dexMethods').value || null,
    classes: document.getElementById('dexClasses').value || null,
    verbose: document.getElementById('dexVerbose').checked,
    code: codeOn ? (document.getElementById('dexCode').value || '') : null
  }, 'Done.');
}

function runElf(op) { callRun({ op, symbols: document.getElementById('symbols').checked }, 'Done.'); }

function runDisasm() {
  callRun({
    op: 'disasm',
    func: document.getElementById('disFunc').value || null,
    start: document.getElementById('disStart').value || null,
    count: document.getElementById('disCount').value
  }, 'Done.');
}

async function runRecompile() {
  const data = await callRun({ op: 'recompile', no_image: document.getElementById('noImage').checked },
                             'Recompiled. Download the files below.');
  if (!data || !data.artifacts) return;
  const box = document.getElementById('downloads');
  box.innerHTML = '';
  for (const art of data.artifacts) {
    const blob = new Blob([art.content], { type: art.name.endsWith('.cpp') ? 'text/x-c++src' : 'text/plain' });
    const a = document.createElement('a');
    a.className = 'dl';
    a.href = URL.createObjectURL(blob);
    a.download = art.name;
    a.textContent = 'Download ' + art.name;
    box.appendChild(a);
  }
}
</script>
</body>
</html>
'''


class WebServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr: tuple[str, int]):
        self.base_dir = Path(tempfile.mkdtemp(prefix="a64r_web_"))
        self.files: dict[str, dict] = {}
        self.lock = threading.Lock()
        super().__init__(addr, Handler)

    def server_close(self) -> None:
        super().server_close()
        shutil.rmtree(self.base_dir, ignore_errors=True)


class Handler(BaseHTTPRequestHandler):
    server: WebServer
    server_version = "ARM64Recomp"

    def log_message(self, fmt: str, *args) -> None:  # keep console quiet
        pass

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, text: str) -> None:
        body = text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self._send_html(PAGE)
            return
        self._send_json(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        try:
            if parsed.path == "/api/upload":
                self._handle_upload(parsed.query)
            elif parsed.path == "/api/run":
                self._handle_run()
            elif parsed.path == "/api/delete":
                self._handle_delete()
            else:
                self._send_json(404, {"ok": False, "error": "not found"})
        except Exception as e:  # noqa: BLE001 - return error to web UI
            self._send_json(400, {"ok": False, "error": str(e)})

    def _handle_upload(self, query: str) -> None:
        qs = parse_qs(query)
        kind = (qs.get("kind", ["auto"])[0] or "auto").lower()
        raw_name = qs.get("name", ["upload.bin"])[0]
        name = Path(raw_name.replace("\\", "/")).name or "upload.bin"
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            self._send_json(400, {"ok": False, "error": "empty upload"})
            return
        if length > MAX_UPLOAD:
            self._send_json(413, {"ok": False, "error": "file is too large (limit 512 MiB)"})
            return
        data = self.rfile.read(length)
        if len(data) != length:
            self._send_json(400, {"ok": False, "error": "upload was interrupted"})
            return
        if kind == "auto":
            if data[:4] == b"PK\x03\x04":
                kind = "apk"
            elif data[:4] == b"\x7fELF":
                kind = "elf"
            elif name.lower().endswith(".apk"):
                kind = "apk"
            else:
                kind = "elf"
        if kind not in ("apk", "elf"):
            self._send_json(400, {"ok": False, "error": "unknown file type"})
            return
        suffix = ".apk" if kind == "apk" else ".so"
        file_id = uuid.uuid4().hex
        target = self.server.base_dir / (file_id + suffix)
        target.write_bytes(data)
        entry = {"id": file_id, "name": name, "kind": kind, "size": len(data), "path": target}
        with self.server.lock:
            self.server.files[file_id] = entry
        self._send_json(200, {"ok": True, "file": {
            "id": file_id, "name": name, "kind": kind, "size": len(data)}})

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > 1024 * 1024:
            raise ValueError("invalid request body")
        body = self.rfile.read(length)
        obj = json.loads(body.decode("utf-8"))
        if not isinstance(obj, dict):
            raise ValueError("invalid request body")
        return obj

    def _lookup(self, file_id: str) -> dict:
        with self.server.lock:
            entry = self.server.files.get(file_id)
        if entry is None:
            raise ValueError("uploaded file not found or server was restarted")
        return entry

    def _handle_delete(self) -> None:
        body = self._read_json()
        file_id = str(body.get("id", ""))
        with self.server.lock:
            entry = self.server.files.pop(file_id, None)
        if entry is not None:
            try:
                entry["path"].unlink(missing_ok=True)
            except OSError:
                pass
        self._send_json(200, {"ok": True})

    def _handle_run(self) -> None:
        body = self._read_json()
        entry = self._lookup(str(body.get("id", "")))
        op = str(body.get("op", ""))
        path: Path = entry["path"]
        kind = entry["kind"]
        artifacts: list[dict] = []
        if kind == "apk":
            if op == "info":
                output = _apk_info(path)
            elif op == "manifest":
                output = _apk_manifest(path)
            elif op == "libs":
                output = _apk_libs(path)
            elif op == "dex":
                output = _apk_dex(path, body)
            else:
                raise ValueError(f"unsupported APK action: {op}")
        else:
            if op == "libinfo":
                output = _elf_libinfo(path, body)
            elif op == "functions":
                output = _elf_functions(path)
            elif op == "disasm":
                output = _elf_disasm(path, body)
            elif op == "recompile":
                output, artifacts = _elf_recompile(path, body, entry["name"])
            else:
                raise ValueError(f"unsupported ELF action: {op}")
        self._send_json(200, {"ok": True, "output": output, "artifacts": artifacts})


def make_server(host: str = "127.0.0.1", port: int = 8080) -> WebServer:
    return WebServer((host, port))


def serve(host: str = "127.0.0.1", port: int = 8080) -> int:
    server = make_server(host, port)
    shown_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    actual_port = server.server_address[1]
    print(f"ARM64Recomp web UI: http://{shown_host}:{actual_port}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server.")
    finally:
        server.server_close()
    return 0
