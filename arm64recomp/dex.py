"""DEX file parser: classes, methods, fields and strings."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

ACC_PUBLIC = 0x0001
ACC_PRIVATE = 0x0002
ACC_PROTECTED = 0x0004
ACC_STATIC = 0x0008
ACC_FINAL = 0x0010
ACC_NATIVE = 0x0100
ACC_ABSTRACT = 0x0400

PRIMITIVES = {
    "V": "void", "Z": "boolean", "B": "byte", "S": "short", "C": "char",
    "I": "int", "J": "long", "F": "float", "D": "double",
}


class DexError(Exception):
    pass


@dataclass
class DexField:
    name: str
    type_name: str
    access: int


@dataclass
class DexMethod:
    name: str
    descriptor: str        # (params)return
    access: int
    has_code: bool = False
    code_units: int = 0
    code_off: int = 0

    @property
    def is_native(self) -> bool:
        return bool(self.access & ACC_NATIVE)


@dataclass
class DexClass:
    descriptor: str
    superclass: str
    source_file: str
    access: int
    methods: list[DexMethod] = field(default_factory=list)
    fields: list[DexField] = field(default_factory=list)

    @property
    def java_name(self) -> str:
        return java_type(self.descriptor)


def java_type(desc: str) -> str:
    """Turn a DEX type descriptor into a Java-like type name."""
    dims = 0
    while desc.startswith("["):
        dims += 1
        desc = desc[1:]
    if desc.startswith("L") and desc.endswith(";"):
        base = desc[1:-1].replace("/", ".")
    else:
        base = PRIMITIVES.get(desc, desc)
    return base + "[]" * dims


def java_method(desc: str) -> tuple[str, str]:
    """Split '(I[Ljava/lang/String;)V' into ('int, java.lang.String[]', 'void')."""
    if not desc.startswith("(") or ")" not in desc:
        return desc, ""
    params, ret = desc[1:].split(")", 1)
    out: list[str] = []
    i = 0
    while i < len(params):
        j = i
        while params[j] == "[":
            j += 1
        if params[j] == "L":
            j = params.index(";", j) + 1
        else:
            j += 1
        out.append(java_type(params[i:j]))
        i = j
    return ", ".join(out), java_type(ret)


def uleb128(data: bytes, off: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if off >= len(data):
            raise DexError("truncated uleb128")
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, off
        shift += 7
        if shift > 35:
            raise DexError("bad uleb128")


def _mutf8(raw: bytes) -> str:
    # MUTF-8 encodes NUL as C0 80 and supplementary chars as surrogates.
    try:
        return raw.replace(b"\xc0\x80", b"\x00").decode("utf-8", "replace")
    except Exception:
        return raw.decode("utf-8", "replace")


class DexFile:
    def __init__(self, data: bytes, name: str = "classes.dex"):
        self.name = name
        self.data = data
        if len(data) < 0x70 or data[:4] != b"dex\n":
            raise DexError("not a DEX file")
        self.version = data[4:7].decode("ascii", "replace")
        (self.file_size, self.header_size, self.endian_tag, _link_size, _link_off,
         _map_off, self.string_ids_size, self.string_ids_off,
         self.type_ids_size, self.type_ids_off, self.proto_ids_size, self.proto_ids_off,
         self.field_ids_size, self.field_ids_off, self.method_ids_size, self.method_ids_off,
         self.class_defs_size, self.class_defs_off, self.data_size, self.data_off) = \
            struct.unpack_from("<20I", data, 0x20)
        self.strings: list[str] = []
        self.types: list[str] = []
        self.protos: list[str] = []
        self.method_ids: list[tuple[int, int, str]] = []   # class_idx, proto_idx, name
        self.field_ids: list[tuple[int, int, str]] = []
        self.classes: list[DexClass] = []
        self._load()

    @classmethod
    def from_file(cls, path: str) -> "DexFile":
        with open(path, "rb") as f:
            return cls(f.read(), path)

    def _load(self) -> None:
        d = self.data
        for i in range(self.string_ids_size):
            off = struct.unpack_from("<I", d, self.string_ids_off + i * 4)[0]
            _utf16_len, pos = uleb128(d, off)
            end = d.find(b"\x00", pos)
            if end < 0:
                end = len(d)
            # A 0 byte can also be the second byte of a two-byte MUTF-8 sequence;
            # step over continuation bytes to find the real terminator.
            while end > pos and end < len(d) - 1 and d[end + 1] & 0xC0 == 0x80:
                end = d.find(b"\x00", end + 1)
            self.strings.append(_mutf8(d[pos:end]))

        for i in range(self.type_ids_size):
            idx = struct.unpack_from("<I", d, self.type_ids_off + i * 4)[0]
            self.types.append(self.strings[idx] if idx < len(self.strings) else "")

        for i in range(self.proto_ids_size):
            shorty_idx, ret_idx, params_off = struct.unpack_from("<III", d, self.proto_ids_off + i * 12)
            ret = self.types[ret_idx] if ret_idx < len(self.types) else "V"
            params = ""
            if params_off:
                size = struct.unpack_from("<I", d, params_off)[0]
                for k in range(size):
                    tidx = struct.unpack_from("<H", d, params_off + 4 + k * 2)[0]
                    params += self.types[tidx] if tidx < len(self.types) else ""
            self.protos.append(f"({params}){ret}")

        for i in range(self.method_ids_size):
            class_idx, proto_idx, name_idx = struct.unpack_from("<HHI", d, self.method_ids_off + i * 8)
            self.method_ids.append((class_idx, proto_idx,
                                    self.strings[name_idx] if name_idx < len(self.strings) else "?"))

        for i in range(self.field_ids_size):
            class_idx, type_idx, name_idx = struct.unpack_from("<HHI", d, self.field_ids_off + i * 8)
            self.field_ids.append((class_idx, type_idx,
                                   self.strings[name_idx] if name_idx < len(self.strings) else "?"))

        for i in range(self.class_defs_size):
            (class_idx, access, super_idx, _interfaces, source_idx, _annotations,
             class_data_off, _static_values) = struct.unpack_from("<8I", d, self.class_defs_off + i * 32)
            cls = DexClass(
                descriptor=self.types[class_idx] if class_idx < len(self.types) else "?",
                superclass=(self.types[super_idx] if super_idx < len(self.types) else ""),
                source_file=(self.strings[source_idx] if source_idx < len(self.strings) else ""),
                access=access,
            )
            if class_data_off:
                self._parse_class_data(cls, class_data_off)
            self.classes.append(cls)

    def _method_code(self, code_off: int) -> tuple[bool, int, int]:
        if not code_off:
            return False, 0, 0
        try:
            insns_size = struct.unpack_from("<I", self.data, code_off + 12)[0]
            return True, insns_size, code_off
        except struct.error:
            return bool(code_off), 0, code_off

    def code_units(self, method: DexMethod) -> list[int]:
        """Return the 16-bit instruction units of a method's code item."""
        if not method.code_off:
            return []
        try:
            size = struct.unpack_from("<I", self.data, method.code_off + 12)[0]
        except struct.error:
            return []
        base = method.code_off + 16
        if base + size * 2 > len(self.data):
            size = max(0, (len(self.data) - base) // 2)
        if size == 0:
            return []
        return list(struct.unpack_from(f"<{size}H", self.data, base))

    def _parse_class_data(self, cls: DexClass, off: int) -> None:
        d = self.data
        sf, off = uleb128(d, off)
        inf, off = uleb128(d, off)
        dm, off = uleb128(d, off)
        vm, off = uleb128(d, off)

        # Fields (static, then instance); the index is a delta from the previous one.
        idx = 0
        for count in (sf, inf):
            for _ in range(count):
                diff, off = uleb128(d, off)
                access, off = uleb128(d, off)
                idx += diff
                if idx < len(self.field_ids):
                    _c, type_idx, name = self.field_ids[idx]
                    type_name = self.types[type_idx] if type_idx < len(self.types) else "?"
                    cls.fields.append(DexField(name, type_name, access))

        # Direct methods, then virtual methods.
        idx = 0
        for count in (dm, vm):
            for _ in range(count):
                diff, off = uleb128(d, off)
                access, off = uleb128(d, off)
                code_off, off = uleb128(d, off)
                idx += diff
                if idx < len(self.method_ids):
                    _c, proto_idx, name = self.method_ids[idx]
                    desc = self.protos[proto_idx] if proto_idx < len(self.protos) else "()V"
                    has_code, units, coff = self._method_code(code_off)
                    cls.methods.append(DexMethod(name, desc, access, has_code, units, coff))
