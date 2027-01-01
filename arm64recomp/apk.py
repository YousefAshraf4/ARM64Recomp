"""APK container, binary AndroidManifest.xml (AXML) decoder and summaries."""
from __future__ import annotations

import struct
import zipfile
from dataclasses import dataclass, field
from xml.sax.saxutils import escape as _xml_escape

ANDROID_NS = "http://schemas.android.com/apk/res/android"

RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104

TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12


class ApkError(Exception):
    pass


@dataclass
class XmlNode:
    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    children: list["XmlNode"] = field(default_factory=list)
    text: str = ""

    def get(self, name: str, default: str = "") -> str:
        if name in self.attrs:
            return self.attrs[name]
        return self.attrs.get("android:" + name, default)

    def child(self, tag: str) -> "XmlNode | None":
        return next((c for c in self.children if c.tag == tag), None)

    def iter(self, tag: str):
        for c in self.children:
            if c.tag == tag:
                yield c
            yield from c.iter(tag)


def _decode_value(strings: list[str], dtype: int, data: int) -> str:
    if dtype == TYPE_NULL:
        return ""
    if dtype == TYPE_STRING:
        return strings[data] if 0 <= data < len(strings) else ""
    if dtype == TYPE_REFERENCE:
        return f"@0x{data:08x}"
    if dtype == TYPE_ATTRIBUTE:
        return f"?0x{data:08x}"
    if dtype == TYPE_FLOAT:
        return repr(struct.unpack("<f", struct.pack("<I", data))[0])
    if dtype == TYPE_INT_DEC:
        signed = data - 0x100000000 if data & 0x80000000 else data
        return str(signed)
    if dtype == TYPE_INT_HEX:
        return f"0x{data:x}"
    if dtype == TYPE_INT_BOOLEAN:
        return "true" if data else "false"
    if dtype in (TYPE_DIMENSION, TYPE_FRACTION):
        return f"0x{data:08x}"
    return f"0x{data:08x}"


def _parse_string_pool(chunk: bytes) -> list[str]:
    _type, header_size, _size = struct.unpack_from("<HHI", chunk, 0)
    count, style_count, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", chunk, 8)
    offsets = struct.unpack_from(f"<{count}I", chunk, header_size)
    utf8 = bool(flags & (1 << 8))
    base = strings_start
    out: list[str] = []
    for off in offsets:
        p = base + off
        if p >= len(chunk):
            out.append("")
            continue
        if utf8:
            # u16 length, then u8 length, each 1 or 2 bytes
            n = chunk[p]; p += 1
            if n & 0x80:
                p += 1
            n = chunk[p]; p += 1
            if n & 0x80:
                n = ((n & 0x7F) << 8) | chunk[p]; p += 1
            raw = chunk[p:p + n]
            out.append(raw.replace(b"\xc0\x80", b"\x00").decode("utf-8", "replace"))
        else:
            n = struct.unpack_from("<H", chunk, p)[0]; p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", chunk, p)[0]; p += 2
            raw = chunk[p:p + n * 2]
            out.append(raw.decode("utf-16-le", "replace"))
    return out


def parse_axml(data: bytes) -> XmlNode:
    """Decode a binary AndroidManifest.xml into a tree of XmlNode."""
    if len(data) < 8:
        raise ApkError("AndroidManifest.xml is too short")
    ctype, header_size, total_size = struct.unpack_from("<HHI", data, 0)
    if ctype != RES_XML_TYPE:
        raise ApkError("not a binary AndroidManifest.xml (bad chunk type)")
    end = min(len(data), total_size or len(data))
    strings: list[str] = []
    res_ids: list[int] = []
    prefixes: dict[str, str] = {}
    root: XmlNode | None = None
    stack: list[XmlNode] = []

    def s(idx: int) -> str:
        return strings[idx] if 0 <= idx < len(strings) else ""

    pos = header_size
    while pos + 8 <= end:
        ctype, chdr, csize = struct.unpack_from("<HHI", data, pos)
        if csize < 8 or pos + csize > end:
            break
        chunk = data[pos:pos + csize]
        if ctype == RES_STRING_POOL_TYPE:
            strings = _parse_string_pool(chunk)
        elif ctype == RES_XML_RESOURCE_MAP_TYPE:
            n = (csize - chdr) // 4
            res_ids = list(struct.unpack_from(f"<{n}I", data, pos + chdr))
        elif ctype == RES_XML_START_NAMESPACE_TYPE:
            prefix_idx, uri_idx = struct.unpack_from("<II", data, pos + chdr)
            prefixes[s(uri_idx)] = s(prefix_idx)
        elif ctype == RES_XML_START_ELEMENT_TYPE:
            ext = pos + chdr
            ns_idx, name_idx = struct.unpack_from("<II", data, ext)
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, ext + 8)
            node = XmlNode(tag=s(name_idx))
            attr_base = ext + attr_start
            for i in range(attr_count):
                a = attr_base + i * attr_size
                if a + 20 > len(data):
                    break
                ans, aname, raw_idx, _vsize, _res0, dtype, val = \
                    struct.unpack_from("<IIIHBBI", data, a)
                local = s(aname)
                if raw_idx != 0xFFFFFFFF:
                    value = s(raw_idx)
                else:
                    value = _decode_value(strings, dtype, val)
                if ans:
                    prefix = prefixes.get(s(ans), "ns")
                    key = f"{prefix}:{local}" if prefix else local
                else:
                    key = local
                node.attrs[key] = value
                if not ans:
                    node.attrs[local] = value
            if stack:
                stack[-1].children.append(node)
            else:
                root = node
            stack.append(node)
        elif ctype == RES_XML_END_ELEMENT_TYPE:
            if stack:
                stack.pop()
        elif ctype == RES_XML_CDATA_TYPE:
            ext = pos + chdr
            text_idx = struct.unpack_from("<I", data, ext)[0]
            if stack:
                stack[-1].text += s(text_idx)
        pos += csize

    if root is None:
        raise ApkError("AndroidManifest.xml has no root element")
    return root


def node_to_xml(node: XmlNode, indent: int = 0, declared_ns: set[str] | None = None) -> str:
    declared_ns = declared_ns if declared_ns is not None else set()
    pad = "  " * indent
    attrs = []
    if indent == 0:
        has_android = any(k.startswith("android:") for k in node.attrs)
        if has_android or any(c for c in node.iter("*") if False):
            pass
    for key, value in node.attrs.items():
        if ":" in key:
            continue  # namespaced version is printed once below
    lines_attrs = []
    seen = set()
    for key, value in node.attrs.items():
        if key in seen:
            continue
        if ":" in key and key.split(":", 1)[1] in node.attrs:
            # Prefer the namespaced key; mark local duplicate as seen.
            seen.add(key.split(":", 1)[1])
        lines_attrs.append(f'{key}="{_xml_escape(str(value))}"')
    root_ns = ""
    if indent == 0:
        root_ns = f' xmlns:android="{ANDROID_NS}"'
    attr_text = (" " + " ".join(lines_attrs)) if lines_attrs else ""
    open_tag = f"{pad}<{node.tag}{root_ns}{attr_text}"
    children = [c for c in node.children]
    if not children and not node.text:
        return open_tag + "/>"
    out = [open_tag + ">"]
    if node.text:
        out.append(pad + "  " + _xml_escape(node.text))
    for c in children:
        out.append(node_to_xml(c, indent + 1, declared_ns))
    out.append(f"{pad}</{node.tag}>")
    return "\n".join(out)


class Apk:
    def __init__(self, path: str):
        self.path = path
        try:
            self._zip = zipfile.ZipFile(path)
        except (OSError, zipfile.BadZipFile) as e:
            raise ApkError(f"cannot open APK: {e}") from e
        self.infos = {i.filename: i for i in self._zip.infolist()}
        self._manifest_tree: XmlNode | None = None
        self._manifest_xml: str | None = None
        self._native_libs: dict[str, list[tuple[str, int]]] | None = None
        self._dex_names: list[str] | None = None
        self._summary: dict | None = None

    def has(self, name: str) -> bool:
        return name in self.infos

    def read(self, name: str) -> bytes:
        return self._zip.read(name)

    def manifest_bytes(self) -> bytes:
        if not self.has("AndroidManifest.xml"):
            raise ApkError("APK has no AndroidManifest.xml")
        return self.read("AndroidManifest.xml")

    def manifest_tree(self) -> XmlNode:
        if self._manifest_tree is None:
            self._manifest_tree = parse_axml(self.manifest_bytes())
        return self._manifest_tree

    def manifest_xml(self) -> str:
        if self._manifest_xml is None:
            self._manifest_xml = '<?xml version="1.0" encoding="utf-8"?>\n' + node_to_xml(self.manifest_tree())
        return self._manifest_xml

    def native_libs(self) -> dict[str, list[tuple[str, int]]]:
        if self._native_libs is None:
            out: dict[str, list[tuple[str, int]]] = {}
            for name, info in sorted(self.infos.items()):
                parts = name.split("/")
                if len(parts) == 3 and parts[0] == "lib" and (parts[2].endswith(".so") or ".so." in parts[2]):
                    out.setdefault(parts[1], []).append((parts[2], info.file_size))
            self._native_libs = out
        return self._native_libs

    def dex_names(self) -> list[str]:
        if self._dex_names is None:
            names = [n for n in self.infos if n.startswith("classes") and n.endswith(".dex")]
            def key(n: str):
                stem = n[:-4]
                tail = stem[len("classes"):]
                return (0, 0) if not tail else (1, int(tail) if tail.isdigit() else 999)
            self._dex_names = sorted(names, key=key)
        return self._dex_names

    def summary(self) -> dict:
        if self._summary is not None:
            return self._summary
        tree = self.manifest_tree()
        res: dict = {"package": tree.get("package"), "version_name": tree.get("versionName"),
                     "version_code": tree.get("versionCode")}
        sdk = tree.child("uses-sdk")
        if sdk:
            res["min_sdk"] = sdk.get("minSdkVersion")
            res["target_sdk"] = sdk.get("targetSdkVersion")
        app = tree.child("application")
        if app:
            res["app_label"] = app.get("label")
            res["app_class"] = app.get("name")
            res["debuggable"] = app.get("debuggable")
            res["extract_native_libs"] = app.get("extractNativeLibs")
        res["activities"] = []
        for tag in ("activity", "activity-alias"):
            for act in tree.iter(tag):
                actions = []
                for f in act.children:
                    if f.tag == "intent-filter":
                        actions.extend(a.get("name") for a in f.children if a.tag == "action")
                res["activities"].append({"name": act.get("name"), "actions": actions})
        res["services"] = [s.get("name") for s in tree.iter("service")]
        res["permissions"] = sorted({p.get("name") for p in tree.children
                                     if p.tag == "uses-permission" and p.get("name")})
        res["features"] = sorted({p.get("name") for p in tree.children
                                  if p.tag == "uses-feature" and p.get("name")})
        res["libraries"] = [n for n in self.native_libs()]
        res["dex_files"] = self.dex_names()
        res["entry_count"] = len(self.infos)
        self._summary = res
        return res
