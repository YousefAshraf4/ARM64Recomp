"""Function discovery for AArch64 ELF64 images (recursive traversal)."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from .arm64 import Insn, parse_insn
from .elf import Elf64


@dataclass
class Function:
    start: int
    name: str = ""
    symbol_size: int = 0
    insns: dict[int, Insn] = field(default_factory=dict)
    has_indirect_branch: bool = False
    has_indirect_call: bool = False

    @property
    def lo(self) -> int:
        if not self.insns:
            return self.start
        cached = getattr(self, "_lo_cache", None)
        if cached is None:
            cached = min(self.insns)
            self._lo_cache = cached
        return cached

    @property
    def hi(self) -> int:
        if not self.insns:
            return self.start
        cached = getattr(self, "_hi_cache", None)
        if cached is None:
            cached = max(self.insns) + 4
            self._hi_cache = cached
        return cached

    def unsupported(self) -> list[Insn]:
        cached = getattr(self, "_unsupported_cache", None)
        if cached is None:
            cached = [i for i in self.insns.values() if not i.supported]
            self._unsupported_cache = cached
        return cached


@dataclass
class Analysis:
    elf: Elf64
    functions: dict[int, Function]

    def sorted_functions(self) -> list[Function]:
        cached = getattr(self, "_sorted_functions", None)
        if cached is None:
            cached = [self.functions[k] for k in sorted(self.functions)]
            self._sorted_functions = cached
        return cached

    def function_at(self, addr: int) -> Function | None:
        import bisect
        starts = getattr(self, "_starts", None)
        if starts is None:
            starts = sorted(self.functions)
            self._starts = starts
        idx = bisect.bisect_right(starts, addr) - 1
        if idx < 0:
            return None
        fn = self.functions[starts[idx]]
        if fn.lo <= addr < fn.hi:
            return fn
        return None

    def _name_lookup(self) -> tuple[dict[str, Function], list[tuple[str, Function]]]:
        cached = getattr(self, "_name_lookup_cache", None)
        if cached is None:
            exact: dict[str, Function] = {}
            partial: list[tuple[str, Function]] = []
            for fn in self.sorted_functions():
                low = fn.name.lower()
                if low and low not in exact:
                    exact[low] = fn
                partial.append((low, fn))
            cached = (exact, partial)
            self._name_lookup_cache = cached
        return cached

    def find_function(self, spec: str) -> Function | None:
        if spec.startswith("0x") or spec.startswith("0X"):
            try:
                addr = int(spec, 16)
            except ValueError:
                return None
            return self.functions.get(addr) or self.function_at(addr)
        low = spec.lower()
        exact, partial = self._name_lookup()
        found = exact.get(low)
        if found is not None:
            return found
        for lname, fn in partial:
            if low in lname:
                return fn
        return None


def analyze(elf: Elf64) -> Analysis:
    names: dict[int, str] = {}
    sizes: dict[int, int] = {}
    seeds: list[int] = []
    seed_set: set[int] = set()

    def add_seed(addr: int, name: str = "", size: int = 0) -> None:
        if not elf.is_code_address(addr):
            return
        if addr not in names and name:
            names[addr] = name
        if size:
            sizes[addr] = max(sizes.get(addr, 0), size)
        if addr not in seed_set:
            seed_set.add(addr)
            seeds.append(addr)

    for sym in elf.func_symbols():
        add_seed(sym.value, sym.name, sym.size)
    for arr in (elf.init_array, elf.fini_array):
        for a in arr:
            add_seed(a & 0xFFFFFFFFFFFFFFFF)
    for start, _size in elf.eh_frames:
        if elf.is_code_address(start):
            add_seed(start & 0xFFFFFFFFFFFFFFFF)
    if elf.e_type == 2 and elf.e_entry:
        add_seed(elf.e_entry, "_start")

    known_starts: set[int] = set(seeds)
    queue: deque[int] = deque(seeds)
    owner: dict[int, int] = {}
    funcs: dict[int, Function] = {}

    while queue:
        start = queue.popleft()
        if start in funcs:
            continue
        fn = Function(start=start, name=names.get(start, ""), symbol_size=sizes.get(start, 0))
        work = [start]
        while work:
            a = work.pop()
            if a in fn.insns:
                continue
            if a != start and a in known_starts:
                continue
            if a in owner and owner[a] != start:
                continue
            if not elf.is_code_address(a):
                continue
            word = elf.read32(a)
            if word is None:
                continue
            ins = parse_insn(word, a)
            fn.insns[a] = ins
            owner[a] = start
            k = ins.kind
            if k == "b":
                t = ins.target
                if elf.is_code_address(t) and t not in known_starts:
                    work.append(t)
            elif k == "bl":
                t = ins.target
                if elf.is_code_address(t) and t not in known_starts:
                    known_starts.add(t)
                    queue.append(t)
                work.append(a + 4)
            elif k in ("bcond", "cbz", "cbnz", "tbz", "tbnz"):
                for t in (a + 4, ins.target):
                    if not elf.is_code_address(t):
                        continue
                    if t != start and t in known_starts:
                        continue
                    work.append(t)
            elif k == "br":
                fn.has_indirect_branch = True
            elif k == "blr":
                fn.has_indirect_call = True
                work.append(a + 4)
            elif k == "ret":
                pass
            elif k == "unsupported":
                work.append(a + 4)
            else:
                work.append(a + 4)
        if fn.insns:
            funcs[start] = fn

    # Functions that start on a known symbol but were only entered through a
    # branch target are already covered by the seeds above.
    return Analysis(elf=elf, functions=funcs)
