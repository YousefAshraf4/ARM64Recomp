"""ELF64 (AArch64) loader: segments, sections, symbols and dynamic data."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

PT_LOAD = 1
PF_X = 1
SHT_SYMTAB = 2
SHT_DYNSYM = 11
SHT_DYNAMIC = 6
STT_FUNC = 2
EM_AARCH64 = 183


class ElfError(Exception):
    pass


@dataclass
class Segment:
    p_type: int
    flags: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int
    data: bytes

    @property
    def executable(self) -> bool:
        return bool(self.flags & PF_X)


@dataclass
class Section:
    name: str
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    entsize: int
    data: bytes


@dataclass
class Symbol:
    name: str
    value: int
    size: int
    stype: int
    bind: int
    shndx: int

    @property
    def is_func(self) -> bool:
        return self.stype == STT_FUNC and self.shndx != 0


@dataclass
class Elf64:
    path: str
    data: bytes
    e_type: int
    e_machine: int
    e_entry: int
    e_flags: int
    is_dll: bool = False
    soname: str = ""
    segments: list[Segment] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)
    symbols: list[Symbol] = field(default_factory=list)
    dynsyms: list[Symbol] = field(default_factory=list)
    needed: list[str] = field(default_factory=list)
    init_array: list[int] = field(default_factory=list)
    fini_array: list[int] = field(default_factory=list)

    @classmethod
    def from_bytes(cls, data: bytes, path: str = "<memory>") -> "Elf64":
        if len(data) < 64 or data[:4] != b"\x7fELF":
            raise ElfError("not an ELF file")
        if data[4] != 2:
            raise ElfError("not a 64-bit ELF (only ELF64 is supported)")
        if data[5] != 1:
            raise ElfError("not a little-endian ELF")
        hdr = struct.unpack_from("<16sHHIQQQIHHHHHH", data, 0)
        (_, e_type, e_machine, _, e_entry, e_phoff, e_shoff, e_flags, _,
         _phentsize, e_phnum, _shentsize, e_shnum, e_shstrndx) = hdr
        if e_machine != EM_AARCH64:
            raise ElfError(f"unsupported machine {e_machine} (only AArch64 / ARM64 is supported)")
        self = cls(path=path, data=data, e_type=e_type, e_machine=e_machine,
                   e_entry=e_entry, e_flags=e_flags)
        self.is_dll = e_type == 3

        # Program headers
        for i in range(e_phnum):
            off = e_phoff + i * 56
            if off + 56 > len(data):
                break
            p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = \
                struct.unpack_from("<IIQQQQQQ", data, off)
            if p_type == PT_LOAD:
                seg = data[p_offset:p_offset + p_filesz]
                self.segments.append(Segment(p_type, p_flags, p_offset, p_vaddr,
                                             p_filesz, p_memsz, seg))

        # Section headers
        raw_sections = []
        for i in range(e_shnum):
            off = e_shoff + i * 64
            if off + 64 > len(data):
                break
            (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link,
             sh_info, _align, sh_entsize) = struct.unpack_from("<IIQQQQIIQQ", data, off)
            raw_sections.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset,
                                 sh_size, sh_link, sh_info, sh_entsize))

        shstr = b""
        if 0 <= e_shstrndx < len(raw_sections):
            s = raw_sections[e_shstrndx]
            shstr = data[s[4]:s[4] + s[5]]

        def cstr(blob: bytes, off: int) -> str:
            if off < 0 or off >= len(blob):
                return ""
            end = blob.find(b"\x00", off)
            if end < 0:
                end = len(blob)
            return blob[off:end].decode("utf-8", "replace")

        for (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link,
             _info, sh_entsize) in raw_sections:
            self.sections.append(Section(cstr(shstr, sh_name), sh_type, sh_flags, sh_addr,
                                         sh_offset, sh_size, sh_link, sh_entsize,
                                         data[sh_offset:sh_offset + sh_size]))

        self._parse_symbols(SHT_DYNSYM, self.dynsyms)
        self._parse_symbols(SHT_SYMTAB, self.symbols)
        self._parse_dynamic()
        return self

    @classmethod
    def from_file(cls, path: str) -> "Elf64":
        with open(path, "rb") as f:
            return cls.from_bytes(f.read(), path)

    def _parse_symbols(self, sh_type: int, out: list[Symbol]) -> None:
        for sec in self.sections:
            if sec.type != sh_type or not sec.entsize:
                continue
            strtab = self.sections[sec.link].data if 0 <= sec.link < len(self.sections) else b""
            for off in range(0, len(sec.data) - 23, sec.entsize):
                st_name, st_info, _other, st_shndx, st_value, st_size = \
                    struct.unpack_from("<IBBHQQ", sec.data, off)
                name = ""
                if st_name < len(strtab):
                    end = strtab.find(b"\x00", st_name)
                    if end < 0:
                        end = len(strtab)
                    name = strtab[st_name:end].decode("utf-8", "replace")
                out.append(Symbol(name, st_value, st_size, st_info & 0xF,
                                  st_info >> 4, st_shndx))

    def _parse_dynamic(self) -> None:
        dyn = next((s for s in self.sections if s.type == SHT_DYNAMIC), None)
        if dyn is None:
            return
        strtab = self.sections[dyn.link].data if 0 <= dyn.link < len(self.sections) else b""

        def dstr(off: int) -> str:
            if off >= len(strtab):
                return ""
            end = strtab.find(b"\x00", off)
            if end < 0:
                end = len(strtab)
            return strtab[off:end].decode("utf-8", "replace")

        init_off = init_sz = fini_off = fini_sz = 0
        for off in range(0, len(dyn.data) - 15, 16):
            tag, val = struct.unpack_from("<qQ", dyn.data, off)
            if tag == 0:
                break
            if tag == 1:
                self.needed.append(dstr(val))
            elif tag == 14:
                self.soname = dstr(val)
            elif tag == 24:
                self.e_init = val
            elif tag == 25:
                init_off = val
            elif tag == 27:
                init_sz = val
            elif tag == 26:
                fini_off = val
            elif tag == 28:
                fini_sz = val
        if init_off and init_sz:
            blob = self.read(init_off, init_sz)
            self.init_array = list(struct.unpack(f"<{len(blob) // 8}Q", blob[:len(blob) // 8 * 8]))
        if fini_off and fini_sz:
            blob = self.read(fini_off, fini_sz)
            self.fini_array = list(struct.unpack(f"<{len(blob) // 8}Q", blob[:len(blob) // 8 * 8]))

    def read(self, vaddr: int, size: int) -> bytes:
        """Read guest memory by virtual address from the loaded segments."""
        out = bytearray()
        cur = vaddr
        remaining = size
        while remaining > 0:
            seg = self.segment_for(cur)
            if seg is None:
                out.extend(b"\x00" * remaining)
                break
            delta = cur - seg.vaddr
            take = min(remaining, seg.memsz - delta)
            if delta < len(seg.data):
                chunk = seg.data[delta:min(len(seg.data), delta + take)]
                out.extend(chunk)
                if len(chunk) < take:
                    out.extend(b"\x00" * (take - len(chunk)))
            else:
                out.extend(b"\x00" * take)
            cur += take
            remaining -= take
        return bytes(out)

    def read32(self, vaddr: int) -> int | None:
        if self.segment_for(vaddr) is None:
            return None
        return struct.unpack("<I", self.read(vaddr, 4))[0]

    def segment_for(self, vaddr: int) -> Segment | None:
        for seg in self.segments:
            if seg.vaddr <= vaddr < seg.vaddr + seg.memsz:
                return seg
        return None

    def is_exec(self, vaddr: int) -> bool:
        seg = self.segment_for(vaddr)
        return seg is not None and seg.executable

    def is_code_address(self, vaddr: int) -> bool:
        """Mapped address in an executable segment with real file bytes."""
        seg = self.segment_for(vaddr)
        if seg is None or not seg.executable:
            return False
        return (vaddr - seg.vaddr) + 4 <= seg.filesz and (vaddr & 3) == 0

    def has_bytes(self, vaddr: int, n: int = 4) -> bool:
        seg = self.segment_for(vaddr)
        if seg is None:
            return False
        return (vaddr - seg.vaddr) + n <= seg.filesz

    def func_symbols(self) -> list[Symbol]:
        seen: dict[int, Symbol] = {}
        for sym in self.dynsyms + self.symbols:
            if sym.is_func and self.is_code_address(sym.value):
                if sym.value not in seen or (not seen[sym.value].name and sym.name):
                    seen[sym.value] = sym
        return sorted(seen.values(), key=lambda s: s.value)

    def imports(self) -> list[str]:
        names = []
        for sym in self.dynsyms:
            if sym.shndx == 0 and sym.name and sym.stype == STT_FUNC:
                names.append(sym.name)
        return sorted(set(names))

    def executable_size(self) -> int:
        return sum(s.filesz for s in self.segments if s.executable)
