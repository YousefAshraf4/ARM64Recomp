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
    plt_imports: dict[int, str] = field(default_factory=dict)
    got_imports: dict[int, str] = field(default_factory=dict)
    relocs: list[tuple[int, int, int, int]] = field(default_factory=list)
    eh_frames: list[tuple[int, int]] = field(default_factory=list)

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

        self.segments.sort(key=lambda s: s.vaddr)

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
        self._parse_relocs()
        self._parse_plt()
        self._parse_eh_frame()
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

    def _parse_plt(self) -> None:
        """Map PLT stub addresses to imported function names via .rela.plt + GOT addresses."""
        rela = next((s for s in self.sections if s.name == ".rela.plt" or s.name == ".rela.plt.sec"), None)
        if rela is None:
            return
        got_to_name: dict[int, str] = {}
        for off in range(0, len(rela.data) - 23, 24):
            r_offset, r_info, _addend = struct.unpack_from("<QQq", rela.data, off)
            rtype = r_info & 0xFFFFFFFF
            sym_idx = r_info >> 32
            if rtype in (1026, 1025) and sym_idx < len(self.dynsyms) and self.dynsyms[sym_idx].name:
                got_to_name[r_offset] = self.dynsyms[sym_idx].name
        if not got_to_name:
            return
        self.got_imports = dict(got_to_name)
        for sec in self.sections:
            if not sec.name.startswith(".plt"):
                continue
            data = sec.data
            for off in range(0, len(data) - 7, 4):
                w = struct.unpack_from("<I", data, off)[0]
                # ADRP X16, page
                if (w & 0x9F00001F) != 0x90000010:
                    continue
                w2 = struct.unpack_from("<I", data, off + 4)[0]
                # LDR X17, [X16, #imm12*8]
                if (w2 & 0xFFC00000) != 0xF9400000:
                    continue
                if ((w2 >> 5) & 31) != 16 or (w2 & 31) != 17:
                    continue
                immlo = (w >> 29) & 3
                immhi = (w >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= (1 << 21)
                page = (sec.addr + off) & ~0xFFF
                imm12 = (w2 >> 10) & 0xFFF
                got = page + (imm << 12) + imm12 * 8
                name = got_to_name.get(got)
                if name:
                    self.plt_imports[sec.addr + off] = name

    def _parse_relocs(self) -> None:
        """Collect RELA entries as (offset, type, symbol index, addend)."""
        for sec in self.sections:
            if sec.type != 4 or not sec.entsize:
                continue
            for off in range(0, len(sec.data) - 23, sec.entsize):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", sec.data, off)
                self.relocs.append((r_offset, r_info & 0xFFFFFFFF, r_info >> 32, r_addend))

    def _parse_eh_frame(self) -> None:
        """Collect function ranges from .eh_frame (DWARF unwind tables)."""
        sec = next((s for s in self.sections if s.name == ".eh_frame"), None)
        if sec is None or len(sec.data) < 16:
            return
        data = sec.data
        base = sec.addr

        def uleb(p: int) -> tuple[int, int]:
            v = 0
            shift = 0
            while p < len(data):
                b = data[p]; p += 1
                v |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            return v, p

        def sleb(p: int) -> tuple[int, int]:
            v = 0
            shift = 0
            b = 0
            while p < len(data):
                b = data[p]; p += 1
                v |= (b & 0x7F) << shift
                shift += 7
                if not (b & 0x80):
                    break
            if b & 0x40:
                v -= (1 << shift)
            return v, p

        def encoded_size(enc: int) -> int:
            fmt = enc & 0x0F
            return {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}.get(fmt, 0)

        def read_encoded(p: int, enc: int) -> tuple[int | None, int]:
            fmt = enc & 0x0F
            pcrel = bool(enc & 0x10)
            field_addr = base + p
            if fmt == 0x00 or fmt == 0x04:
                if p + 8 > len(data):
                    return None, p
                val = struct.unpack_from("<Q", data, p)[0]; p += 8
            elif fmt == 0x03:
                if p + 4 > len(data):
                    return None, p
                val = struct.unpack_from("<I", data, p)[0]; p += 4
            elif fmt == 0x0B:
                if p + 4 > len(data):
                    return None, p
                val = struct.unpack_from("<i", data, p)[0]; p += 4
            elif fmt == 0x0C:
                if p + 8 > len(data):
                    return None, p
                val = struct.unpack_from("<q", data, p)[0]; p += 8
            elif fmt == 0x02:
                if p + 2 > len(data):
                    return None, p
                val = struct.unpack_from("<H", data, p)[0]; p += 2
            elif fmt == 0x0A:
                if p + 2 > len(data):
                    return None, p
                val = struct.unpack_from("<h", data, p)[0]; p += 2
            elif fmt == 0x01:
                val, p = uleb(p)
            elif fmt == 0x09:
                val, p = sleb(p)
            else:
                return None, p
            if pcrel:
                val += field_addr
            return val, p

        cies: dict[int, int] = {}
        pos = 0
        while pos + 4 <= len(data):
            rec_start = pos
            length = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            if length == 0:
                break
            if length == 0xFFFFFFFF:
                if pos + 8 > len(data):
                    break
                length = struct.unpack_from("<Q", data, pos)[0]
                pos += 8
            rec_end = pos + length
            if rec_end > len(data) or pos + 4 > rec_end:
                break
            cie_id = struct.unpack_from("<I", data, pos)[0]
            cie_field = pos
            pos += 4
            if cie_id == 0:  # CIE
                if pos + 2 > rec_end:
                    pos = rec_end
                    continue
                version = data[pos]; pos += 1
                z = data.find(b"\x00", pos, rec_end)
                if z < 0:
                    pos = rec_end
                    continue
                aug = data[pos:z].decode("latin1")
                pos = z + 1
                _code_align, pos = uleb(pos)
                _data_align, pos = sleb(pos)
                if version == 1:
                    pos += 1
                else:
                    _ra, pos = uleb(pos)
                enc = 0x00
                if "z" in aug and pos < rec_end:
                    aug_len, pos = uleb(pos)
                    aug_end = min(rec_end, pos + aug_len)
                    p = pos
                    for ch in aug[1:]:
                        if ch == "L":
                            p += 1
                        elif ch == "P":
                            if p >= aug_end:
                                break
                            penc = data[p]; p += 1
                            if (penc & 0x70) == 0x50:
                                _skip = 8 if penc & 0x80 else 4
                                p += _skip
                            else:
                                p += encoded_size(penc) or 8
                        elif ch == "R":
                            if p < aug_end:
                                enc = data[p]; p += 1
                        elif ch == "S":
                            pass
                    pos = aug_end
                cies[rec_start] = enc
            else:  # FDE
                cie_start = cie_field - cie_id
                enc = cies.get(cie_start)
                if enc is not None:
                    start, p2 = read_encoded(pos, enc)
                    if start is not None:
                        # Address range uses the same format without the pcrel bit.
                        rng, p2 = read_encoded(p2, enc & ~0x70)
                        if rng is not None and rng > 0:
                            self.eh_frames.append((start & 0xFFFFFFFFFFFFFFFF, rng))
            pos = rec_end

    def read(self, vaddr: int, size: int) -> bytes:
        """Read guest memory by virtual address from the loaded segments."""
        if size <= 0:
            return b""
        seg = self.segment_for(vaddr)
        if seg is not None:
            delta = vaddr - seg.vaddr
            if delta + size <= len(seg.data):
                return bytes(seg.data[delta:delta + size])
            if delta + size <= seg.memsz and delta >= len(seg.data):
                return b"\x00" * size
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
        seg = self.segment_for(vaddr)
        if seg is None:
            return None
        delta = vaddr - seg.vaddr
        if delta + 4 > len(seg.data):
            # Keep the old behavior for bytes that are only in memory, not file.
            data = self.read(vaddr, 4)
            return struct.unpack("<I", data)[0]
        return struct.unpack("<I", seg.data[delta:delta + 4])[0]

    def segment_for(self, vaddr: int) -> Segment | None:
        import bisect
        starts = getattr(self, "_segment_starts", None)
        if starts is None:
            starts = [s.vaddr for s in self.segments]
            self._segment_starts = starts
        idx = bisect.bisect_right(starts, vaddr) - 1
        if idx < 0:
            return None
        seg = self.segments[idx]
        if seg.vaddr <= vaddr < seg.vaddr + seg.memsz:
            return seg
        return None

    def is_exec(self, vaddr: int) -> bool:
        seg = self.segment_for(vaddr)
        return seg is not None and seg.executable

    def is_code_address(self, vaddr: int) -> bool:
        """Mapped address in an executable segment with real file bytes."""
        cache = getattr(self, "_code_address_cache", None)
        if cache is None:
            cache = {}
            self._code_address_cache = cache
        cached = cache.get(vaddr)
        if cached is not None:
            return cached
        seg = self.segment_for(vaddr)
        result = (seg is not None and seg.executable and
                  (vaddr - seg.vaddr) + 4 <= seg.filesz and (vaddr & 3) == 0)
        cache[vaddr] = result
        return result

    def has_bytes(self, vaddr: int, n: int = 4) -> bool:
        seg = self.segment_for(vaddr)
        if seg is None:
            return False
        return (vaddr - seg.vaddr) + n <= seg.filesz

    def func_symbols(self) -> list[Symbol]:
        cached = getattr(self, "_func_symbols", None)
        if cached is None:
            seen: dict[int, Symbol] = {}
            for sym in self.dynsyms + self.symbols:
                if sym.is_func and self.is_code_address(sym.value):
                    if sym.value not in seen or (not seen[sym.value].name and sym.name):
                        seen[sym.value] = sym
            cached = sorted(seen.values(), key=lambda s: s.value)
            self._func_symbols = cached
        return cached

    def imports(self) -> list[str]:
        cached = getattr(self, "_imports", None)
        if cached is None:
            names = []
            for sym in self.dynsyms:
                if sym.shndx == 0 and sym.name and sym.stype == STT_FUNC:
                    names.append(sym.name)
            cached = sorted(set(names))
            self._imports = cached
        return cached

    def executable_size(self) -> int:
        cached = getattr(self, "_executable_size", None)
        if cached is None:
            cached = sum(s.filesz for s in self.segments if s.executable)
            self._executable_size = cached
        return cached
