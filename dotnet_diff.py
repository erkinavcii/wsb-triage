"""Compares two builds of a .NET program method by method. Tools that patch .NET files write the whole file again, so its
bytes say nothing; the methods, their instructions and the names they use do. Only reads the files (ECMA-335 metadata).

Finding texts are Turkish like the rest of the backend (English in static/i18n_backend_en.json)."""
from __future__ import annotations

import hashlib
import re
import struct
import time
from collections import Counter
from difflib import SequenceMatcher
from typing import Any, Dict, Iterator, List, Optional, Tuple

import pefile

BUDGET_SEC = 45
_MAX_METHODS = 200_000
_MAX_CODE = 2 * 1024 * 1024

Ins = Tuple[str, Any]           # (instruction, operand) in one spelling: "br.s 4" and "br 4" are the same


class NotDotnet(ValueError):
    pass


# ---------------------------------------------------------------- metadata tables: column kinds per table (ECMA-335 II.22)
# a number = that many bytes, S / G / B = index into #Strings / #GUID / #Blob, tNN = row of table 0xNN, others = coded index
_SCHEMA: Dict[int, str] = {
    0x00: "2 S G G G", 0x01: "ResolutionScope S S", 0x02: "4 S S TypeDefOrRef t04 t06", 0x03: "t04", 0x04: "2 S B", 0x05: "t06",
    0x06: "4 2 2 S B t08", 0x07: "t08", 0x08: "2 2 S", 0x09: "t02 TypeDefOrRef", 0x0A: "MemberRefParent S B", 0x0B: "2 HasConstant B",
    0x0C: "HasCustomAttribute CustomAttributeType B", 0x0D: "HasFieldMarshal B", 0x0E: "2 HasDeclSecurity B", 0x0F: "2 4 t02",
    0x10: "4 t04", 0x11: "B", 0x12: "t02 t14", 0x13: "t14", 0x14: "2 S TypeDefOrRef", 0x15: "t02 t17", 0x16: "t17", 0x17: "2 S B",
    0x18: "2 t06 HasSemantics", 0x19: "t02 MethodDefOrRef MethodDefOrRef", 0x1A: "S", 0x1B: "B", 0x1C: "2 MemberForwarded S t1A",
    0x1D: "4 t04", 0x1E: "4 4", 0x1F: "4", 0x20: "4 2 2 2 2 4 B S S", 0x21: "4", 0x22: "4 4 4", 0x23: "2 2 2 2 4 B S S B",
    0x24: "4 t23", 0x25: "4 4 4 t23", 0x26: "4 S B", 0x27: "4 4 S S Implementation", 0x28: "4 4 S Implementation", 0x29: "t02 t02",
    0x2A: "2 2 TypeOrMethodDef S", 0x2B: "MethodDefOrRef B", 0x2C: "t2A TypeDefOrRef",
}
_CODED: Dict[str, Tuple[int, List[int]]] = {
    "TypeDefOrRef": (2, [0x02, 0x01, 0x1B]), "HasConstant": (2, [0x04, 0x08, 0x17]),
    "HasCustomAttribute": (5, [0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27,
                               0x28, 0x2A, 0x2C, 0x2B]),
    "HasFieldMarshal": (1, [0x04, 0x08]), "HasDeclSecurity": (2, [0x02, 0x06, 0x20]),
    "MemberRefParent": (3, [0x02, 0x01, 0x1A, 0x06, 0x1B]), "HasSemantics": (1, [0x14, 0x17]), "MethodDefOrRef": (1, [0x06, 0x0A]),
    "MemberForwarded": (1, [0x04, 0x06]), "Implementation": (2, [0x26, 0x23, 0x27]), "CustomAttributeType": (3, [0x06, 0x0A]),
    "ResolutionScope": (2, [0x00, 0x1A, 0x23, 0x01]), "TypeOrMethodDef": (1, [0x02, 0x06]),
}
_ELEMENT = {0x01: "void", 0x02: "bool", 0x03: "char", 0x04: "sbyte", 0x05: "byte", 0x06: "short", 0x07: "ushort", 0x08: "int", 0x09: "uint",
            0x0A: "long", 0x0B: "ulong", 0x0C: "float", 0x0D: "double", 0x0E: "string", 0x16: "typedref", 0x18: "nint", 0x19: "nuint", 0x1C: "object"}


class Assembly:
    def __init__(self, data: bytes, pe: Optional[pefile.PE] = None):
        try:
            self.pe = pe or pefile.PE(data=data, fast_load=True)
        except pefile.PEFormatError as e:
            raise NotDotnet() from e
        dirs = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(dirs) < 15 or not dirs[14].VirtualAddress:
            raise NotDotnet()
        try:
            cli = self.pe.get_data(dirs[14].VirtualAddress, 72)
            md_rva, md_size = struct.unpack_from("<II", cli, 8)
            self.flags, self.entry = struct.unpack_from("<II", cli, 16)
            self.native = struct.unpack_from("<I", cli, 64)[0] != 0        # carries precompiled machine code as well
            self._streams(self.pe.get_data(md_rva, md_size))
            self._tables()
        except (pefile.PEFormatError, struct.error, IndexError, UnicodeError) as e:
            raise NotDotnet() from e
        self._names: Dict[int, str] = {}
        self._owner = self._method_owners()

    # -- heaps
    def _streams(self, md: bytes) -> None:
        if md[:4] != b"BSJB":
            raise NotDotnet()
        pos = 16 + struct.unpack_from("<I", md, 12)[0]
        count = struct.unpack_from("<H", md, pos + 2)[0]
        pos += 4
        self.heaps: Dict[str, bytes] = {}
        for _ in range(min(count, 16)):
            off, size = struct.unpack_from("<II", md, pos)
            end = md.index(b"\0", pos + 8)
            name = md[pos + 8:end].decode("latin-1")
            pos = (end + 4) & ~3
            self.heaps.setdefault(name, md[off:off + size])

    def _string(self, i: int) -> str:
        heap = self.heaps.get("#Strings", b"")
        end = heap.find(b"\0", i)
        return heap[i:end if end >= 0 else None].decode("utf-8", "replace")

    @staticmethod
    def _packed(b: bytes, i: int) -> Tuple[int, int]:
        """A compressed number at i -> (value, next position)."""
        if b[i] < 0x80:
            return b[i], i + 1
        if b[i] < 0xC0:
            return (b[i] & 0x3F) << 8 | b[i + 1], i + 2
        return (b[i] & 0x1F) << 24 | b[i + 1] << 16 | b[i + 2] << 8 | b[i + 3], i + 4

    def _blob(self, i: int, heap: str = "#Blob") -> bytes:
        b = self.heaps.get(heap, b"")
        if not 0 < i < len(b):
            return b""
        n, i = self._packed(b, i)
        return b[i:i + n]

    # -- tables
    def _tables(self) -> None:
        t = self.heaps.get("#~") or self.heaps.get("#-") or b""
        wide = t[6]
        valid = struct.unpack_from("<Q", t, 8)[0]
        pos = 24
        self.rows: Dict[int, int] = {}
        for n in range(64):
            if valid >> n & 1:
                self.rows[n] = struct.unpack_from("<I", t, pos)[0]
                pos += 4
        if wide & 0x40:                         # an extra number some protectors add
            pos += 4
        self._data, self._at, self._cols = t, {}, {}
        for n in sorted(self.rows):
            if n not in _SCHEMA:
                raise NotDotnet()
            cols, size = [], 0
            for kind in _SCHEMA[n].split():
                if kind.isdigit():
                    w = int(kind)
                elif kind in "SGB":
                    w = 4 if wide >> "SGB".index(kind) & 1 else 2
                elif kind[0] == "t":
                    w = 4 if self.rows.get(int(kind[1:], 16), 0) >= 0x10000 else 2
                else:
                    bits, tables = _CODED[kind]
                    w = 4 if max(self.rows.get(x, 0) for x in tables) >= 1 << (16 - bits) else 2
                cols.append((kind, size, w))
                size += w
            self._cols[n], self._at[n] = (cols, size), pos
            pos += size * self.rows[n]
        if pos > len(t) + 64:                               # a made-up row count would keep every loop below busy for hours
            raise NotDotnet()

    def row(self, table: int, i: int) -> List[int]:
        """The columns of row i (counted from 1)."""
        if not 1 <= i <= self.rows.get(table, 0):
            raise IndexError(i)
        cols, size = self._cols[table]
        base = self._at[table] + (i - 1) * size
        return [int.from_bytes(self._data[base + off:base + off + w], "little") for _, off, w in cols]

    @staticmethod
    def _coded(kind: str, v: int) -> Tuple[int, int]:
        bits, tables = _CODED[kind]
        tag = v & ((1 << bits) - 1)
        if kind == "CustomAttributeType":
            tag -= 2
        return (tables[tag] if 0 <= tag < len(tables) else -1), v >> bits

    def _method_owners(self) -> List[int]:
        """The type each method belongs to; index 0 is unused."""
        n, types = min(self.rows.get(0x06, 0), _MAX_METHODS), self.rows.get(0x02, 0)
        out = [0] * (n + 1)
        firsts = [self.row(0x02, t)[5] for t in range(1, types + 1)] + [n + 1]
        for t in range(types):
            for m in range(max(1, firsts[t]), min(n + 1, firsts[t + 1])):
                out[m] = t + 1
        self._outer = {}
        for i in range(1, self.rows.get(0x29, 0) + 1):
            inner, outer = self.row(0x29, i)
            self._outer[inner] = outer
        return out

    # -- names
    def name(self, token: int, depth: int = 0) -> str:
        """A readable name for a metadata token, the same in both files whatever number it has there."""
        got = self._names.get(token)
        if got is None:
            if depth >= 12:
                return "?"
            self._names[token] = "?"                    # a type that refers to itself ends here
            try:
                got = self._name(token, depth)
            except (IndexError, struct.error):
                got = f"?{token >> 24:X}"
            if len(got) > 500:                          # nested generic types can be made to grow without end
                got = f"{got[:400]}~{hashlib.sha1(got.encode('utf-8', 'replace')).hexdigest()[:12]}"
            self._names[token] = got
        return got

    def _name(self, token: int, depth: int) -> str:
        table, i = token >> 24, token & 0xFFFFFF
        if table == 0x70:
            return repr(self.user_string(i))
        if table == 0x02:
            _, name, ns = self.row(table, i)[:3]
            own = self._string(name)
            outer = self._outer.get(i)
            if outer and outer != i:
                return f"{self.name(0x02 << 24 | outer, depth + 1)}/{own}"
            return f"{self._string(ns)}.{own}" if ns else own
        if table == 0x01:
            scope, name, ns = self.row(table, i)
            t, r = self._coded("ResolutionScope", scope)
            own = self._string(name)
            if t == 0x01 and r != i:
                return f"{self.name(0x01 << 24 | r, depth + 1)}/{own}"
            return f"{self._string(ns)}.{own}" if ns else own
        if table == 0x1B:
            return self._type(self._blob(self.row(table, i)[0]), 0, depth)[0]
        if table == 0x06:
            r = self.row(table, i)
            owner = self._owner[i] if i < len(self._owner) else 0
            return f"{self.name(0x02 << 24 | owner, depth + 1)}::{self._string(r[3])}{self._signature(r[4], depth)}"
        if table == 0x04:
            return f"{self._field_owner(i, depth)}::{self._string(self.row(table, i)[1])}"
        if table == 0x0A:
            parent, name, sig = self.row(table, i)
            t, r = self._coded("MemberRefParent", parent)
            blob = self._blob(sig)
            shown = "" if blob[:1] == b"\x06" else self._signature(sig, depth)
            return f"{self.name(t << 24 | r, depth + 1) if t > 0 else '?'}::{self._string(name)}{shown}"
        if table == 0x2B:
            method, sig = self.row(table, i)
            t, r = self._coded("MethodDefOrRef", method)
            blob, args, pos = self._blob(sig), [], 2
            for _ in range(blob[1] if len(blob) > 1 else 0):
                a, pos = self._type(blob, pos, depth)
                args.append(a)
            return f"{self.name(t << 24 | r, depth + 1)}<{','.join(args)}>"
        if table == 0x1A:
            return self._string(self.row(table, i)[0])
        if table == 0x11:
            return self._signature(self.row(table, i)[0], depth)
        return f"?{table:X}"

    def _field_owner(self, field: int, depth: int) -> str:
        lo, hi = 1, self.rows.get(0x02, 0)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.row(0x02, mid)[4] <= field:
                lo = mid
            else:
                hi = mid - 1
        return self.name(0x02 << 24 | lo, depth + 1)

    def _signature(self, blob_at: int, depth: int) -> str:
        b = self._blob(blob_at)
        try:
            pos = 1
            if b[0] & 0x10:
                _, pos = self._packed(b, pos)
            count, pos = self._packed(b, pos)
            _, pos = self._type(b, pos, depth)
            args = []
            for _ in range(min(count, 256)):
                a, pos = self._type(b, pos, depth)
                args.append(a)
            return f"({','.join(args)})"
        except IndexError:
            return "(?)"

    def _type(self, b: bytes, i: int, depth: int) -> Tuple[str, int]:
        """The type written at i in a signature -> (name, next position)."""
        if depth > 12 or i >= len(b):
            return "?", i + 1
        k = b[i]
        i += 1
        if k in _ELEMENT:
            return _ELEMENT[k], i
        if k in (0x11, 0x12):
            v, i = self._packed(b, i)
            t, r = self._coded("TypeDefOrRef", v)
            return (self.name(t << 24 | r, depth + 1) if t > 0 else "?"), i
        if k in (0x0F, 0x10, 0x1D, 0x45):
            name, i = self._type(b, i, depth + 1)
            return name + {0x0F: "*", 0x10: "&", 0x1D: "[]", 0x45: ""}[k], i
        if k in (0x13, 0x1E):
            v, i = self._packed(b, i)
            return ("!" if k == 0x13 else "!!") + str(v), i
        if k in (0x1F, 0x20):                               # modreq / modopt
            _, i = self._packed(b, i)
            return self._type(b, i, depth + 1)
        if k == 0x41:
            return self._type(b, i, depth + 1)
        if k == 0x15:
            name, i = self._type(b, i, depth + 1)
            n, i = self._packed(b, i)
            args = []
            for _ in range(min(n, 64)):
                a, i = self._type(b, i, depth + 1)
                args.append(a)
            return f"{name}<{','.join(args)}>", i
        if k == 0x14:
            name, i = self._type(b, i, depth + 1)
            rank, i = self._packed(b, i)
            for _ in range(2):
                n, i = self._packed(b, i)
                for _ in range(min(n, 64)):
                    _, i = self._packed(b, i)
            return f"{name}[{',' * (rank - 1)}]", i
        if k == 0x1B:
            pos = i + 1
            n, pos = self._packed(b, pos)
            for _ in range(min(n, 256) + 1):
                _, pos = self._type(b, pos, depth + 1)
            return "fnptr", pos
        return f"?{k:X}", i

    def user_string(self, i: int) -> str:
        return self._blob(i, "#US")[:-1 or None].decode("utf-16le", "replace")

    # -- what the assembly holds
    def methods(self) -> Dict[str, List[int]]:
        """Name with parameter types -> its rows (more than one only in obfuscated files)."""
        out: Dict[str, List[int]] = {}
        for i in range(1, len(self._owner)):
            out.setdefault(self.name(0x06 << 24 | i), []).append(i)
        return out

    def native_imports(self) -> Dict[str, set]:
        out: Dict[str, set] = {}
        for i in range(1, self.rows.get(0x1C, 0) + 1):
            _, _, name, module = self.row(0x1C, i)
            out.setdefault(self.name(0x1A << 24 | module).lower(), set()).add(self._string(name))
        return out

    def references(self) -> set:
        return {self._string(self.row(0x23, i)[6]) for i in range(1, self.rows.get(0x23, 0) + 1)}

    def resources(self) -> set:
        return {self._string(self.row(0x28, i)[2]) for i in range(1, self.rows.get(0x28, 0) + 1)}

    def code(self, method: int) -> bytes:
        rva = self.row(0x06, method)[0]
        if not rva:
            return b""
        try:
            head = self.pe.get_data(rva, 12)
            if head[0] & 3 == 2:
                return self.pe.get_data(rva + 1, head[0] >> 2)
            size = struct.unpack_from("<I", head, 4)[0]
            return self.pe.get_data(rva + (head[1] >> 4) * 4, min(size, _MAX_CODE))
        except (pefile.PEFormatError, struct.error, IndexError):
            return b""

    def instructions(self, method: int) -> List[Ins]:
        return list(decode(self.code(method), self.name))


# ---------------------------------------------------------------- instructions
_TOKEN_OPS = {0x27: "jmp", 0x28: "call", 0x29: "calli", 0x6F: "callvirt", 0x70: "cpobj", 0x71: "ldobj", 0x72: "ldstr", 0x73: "newobj",
              0x74: "castclass", 0x75: "isinst", 0x79: "unbox", 0x7B: "ldfld", 0x7C: "ldflda", 0x7D: "stfld", 0x7E: "ldsfld", 0x7F: "ldsflda",
              0x80: "stsfld", 0x81: "stobj", 0x8C: "box", 0x8D: "newarr", 0x8F: "ldelema", 0xA3: "ldelem", 0xA4: "stelem", 0xA5: "unbox.any",
              0xC2: "refanyval", 0xC6: "mkrefany", 0xD0: "ldtoken", 0xFE06: "ldftn", 0xFE07: "ldvirtftn", 0xFE15: "initobj",
              0xFE16: "constrained", 0xFE1C: "sizeof"}
_BRANCHES = ("br", "brfalse", "brtrue", "beq", "bge", "bgt", "ble", "blt", "bne.un", "bge.un", "bgt.un", "ble.un", "blt.un")
_VAR_OPS = {0x0E: "ldarg", 0x0F: "ldarga", 0x10: "starg", 0x11: "ldloc", 0x12: "ldloca", 0x13: "stloc",
            0xFE09: "ldarg", 0xFE0A: "ldarga", 0xFE0B: "starg", 0xFE0C: "ldloc", 0xFE0D: "ldloca", 0xFE0E: "stloc"}
_PLAIN = {0x00: "nop", 0x01: "break", 0x14: "ldnull", 0x25: "dup", 0x26: "pop", 0x2A: "ret", 0x7A: "throw", 0xDC: "endfinally", 0xFE1A: "rethrow",
          0xFE01: "ceq", 0xFE02: "cgt", 0xFE04: "clt", 0x65: "neg", 0x66: "not", 0x61: "xor", 0x5F: "and", 0x60: "or"}


def decode(code: bytes, name) -> Iterator[Ins]:
    """Instructions with short and long spellings made equal and jump targets as instruction numbers."""
    out: List[Tuple[int, str, Any]] = []
    i, n = 0, len(code)
    try:
        while i < n:
            at, op = i, code[i]
            i += 1
            if op == 0xFE and i < n:
                op = 0xFE00 | code[i]
                i += 1
            if op in _TOKEN_OPS:
                out.append((at, _TOKEN_OPS[op], name(struct.unpack_from("<I", code, i)[0])))
                i += 4
            elif 0x02 <= op <= 0x0D:
                out.append((at, ("ldarg", "ldloc", "stloc")[(op - 2) // 4], (op - 2) % 4))
            elif op in _VAR_OPS:
                w = 2 if op > 0xFF else 1
                out.append((at, _VAR_OPS[op], int.from_bytes(code[i:i + w], "little")))
                i += w
            elif 0x15 <= op <= 0x1E:
                out.append((at, "ldc", op - 0x16))
            elif op == 0x1F:
                out.append((at, "ldc", struct.unpack_from("<b", code, i)[0]))
                i += 1
            elif op == 0x20:
                out.append((at, "ldc", struct.unpack_from("<i", code, i)[0]))
                i += 4
            elif op in (0x21, 0x23, 0x22):
                w = 4 if op == 0x22 else 8
                out.append((at, {0x21: "ldc.i8", 0x22: "ldc.r4", 0x23: "ldc.r8"}[op], code[i:i + w].hex()))
                i += w
            elif 0x2B <= op <= 0x37 or op == 0xDE:
                rel = struct.unpack_from("<b", code, i)[0]
                i += 1
                out.append((at, "leave" if op == 0xDE else _BRANCHES[op - 0x2B], ("to", i + rel)))
            elif 0x38 <= op <= 0x44 or op == 0xDD:
                rel = struct.unpack_from("<i", code, i)[0]
                i += 4
                out.append((at, "leave" if op == 0xDD else _BRANCHES[op - 0x38], ("to", i + rel)))
            elif op == 0x45:
                count = struct.unpack_from("<I", code, i)[0]
                if count > n:
                    break
                rels = struct.unpack_from(f"<{count}i", code, i + 4)
                i += 4 + 4 * count
                out.append((at, "switch", ("table", tuple(i + r for r in rels))))
            else:
                if op in (0xFE12, 0xFE19):
                    i += 1
                out.append((at, _PLAIN.get(op) or f"op{op:X}", None))
    except struct.error:
        pass
    number = {at: k for k, (at, _, _) in enumerate(out)}
    for _, op, arg in out:
        if isinstance(arg, tuple):
            arg = number.get(arg[1], -1) if arg[0] == "to" else tuple(number.get(x, -1) for x in arg[1])
        yield op, arg


# ---------------------------------------------------------------- what changed
_CALLS = ("call", "callvirt", "newobj", "ldftn")
_COND = {"brfalse", "brtrue", "beq", "bge", "bgt", "ble", "blt", "bne.un", "bge.un", "bgt.un", "ble.un", "blt.un"}
_OPPOSITE = {frozenset(x) for x in (("brfalse", "brtrue"), ("beq", "bne.un"), ("bge", "blt"), ("bgt", "ble"), ("bge", "blt.un"), ("bgt", "ble.un"),
                                    ("bge.un", "blt.un"), ("bgt.un", "ble.un"), ("bge.un", "blt"), ("bgt.un", "ble"))}
# New calls to these from a patched program are not what switching off a licence check needs
_RISKY = (("System.Diagnostics.Process::Start", "program başlatıyor"), ("System.Net.WebClient::Download", "internetten dosya indiriyor"),
          ("System.Net.Http.HttpClient::", "internete bağlanıyor"), ("System.Net.WebRequest::Create", "internete bağlanıyor"),
          ("System.Net.Sockets.", "internete bağlanıyor"), ("System.Reflection.Assembly::Load", "bellekten kod yüklüyor"),
          ("Microsoft.Win32.Registry", "kayıt defterine erişiyor"), ("System.IO.File::WriteAll", "dosya yazıyor"),
          ("System.Runtime.InteropServices.Marshal::GetDelegateForFunctionPointer", "bellekten kod çalıştırıyor"))


def _constant(code: List[Ins]) -> Optional[str]:
    """What a method that does nothing but return gives back; None when it does more."""
    code = [x for x in code[:40] if x[0] != "nop"]
    end = next((i for i, x in enumerate(code[:5]) if x[0] == "ret"), None)
    if end is not None:                                     # what a byte patch left behind after its return never runs
        code = code[:end + 1]
    # Compilers of debug builds store the value and jump to the end first
    if len(code) == 5 and code[1][0] == "stloc" and code[2][0] == "br" and code[3][0] == "ldloc" and code[4][0] == "ret":
        code = [code[0], code[4]]
    if len(code) == 1 and code[0][0] == "ret":
        return ""
    if len(code) in (2, 3) and code[-1][0] == "ret":
        op, arg = code[0]
        if len(code) == 3 and not code[1][0].startswith(("op6", "op8", "conv")):
            return None
        if op in ("ldc", "ldstr"):
            return str(arg)[:60]
        if op == "ldnull":
            return "null"
    return None


def _show(code: List[Ins]) -> str:
    return "; ".join(op if arg is None else f"{op} {_leaf(str(arg)) if op in _CALLS else str(arg)[:40]}" for op, arg in code[:6]) + ("; …" if len(code) > 6 else "")


def _leaf(name: str) -> str:
    return re.sub(r"\(.*$", "", name, flags=re.S).split(".")[-1][:60]


def _describe(old: List[Ins], new: List[Ins]) -> Tuple[str, str]:
    now, was = _constant(new), _constant(old)
    if now is not None and was is None:
        return ("return", f"fonksiyon hiçbir şey yapmadan sabit değer döndürüyor ({now})") if now else ("return", "fonksiyonun içi boşaltılmış")
    if now is not None and was is not None and now != was:
        return "return", f"döndürülen sabit değer değiştirilmiş ({was} → {now})"
    changes = [c for c in SequenceMatcher(None, [str(x[0]) for x in old], [str(x[0]) for x in new], autojunk=False).get_opcodes() if c[0] != "equal"] \
        if len(old) + len(new) < 6000 else []
    if len(changes) == 1:
        _, a, b, c, d = changes[0]
        gone, came = old[a:b], new[c:d]
        if len(gone) == len(came) == 1 and frozenset((gone[0][0], came[0][0])) in _OPPOSITE:
            return "jump", "koşul tersine çevrilmiş"
        if gone and gone[0][0] in _COND and all(x[0] in ("br", "pop", "nop") for x in came):
            if any(x[0] == "br" for x in came):
                return "jump", "koşullu atlama her zaman yapılıyor (kontrol atlanıyor)"
            return "nop", "koşullu atlama silinmiş (kontrol sonucu artık önemsenmiyor)"
    elif not changes and len(old) == len(new):
        pairs = [(x, y) for x, y in zip(old, new) if x != y]
        if pairs and all(x[0] == "ldstr" for x, _ in pairs):
            return "text", f"metin değişmiş: {str(pairs[0][0][1])[:100]} → {str(pairs[0][1][1])[:100]}"
    lost = Counter(x[1] for x in old if x[0] in _CALLS) - Counter(x[1] for x in new if x[0] in _CALLS)
    if lost and not Counter(x[1] for x in new if x[0] in _CALLS) - Counter(x[1] for x in old if x[0] in _CALLS):
        return "nop", f"çağrı silinmiş: {_leaf(next(iter(lost)))}"
    return "code", f"kod değiştirilmiş ({len(old)} komuttan {len(new)} komuta)"


def compare(a: Assembly, b: Assembly) -> Dict[str, Any]:
    """{"methods": total, "changed": [row], "added": [name], "removed": n, "signs": [text], "structural": bool}. Raises ValueError when
    it takes too long."""
    end = time.monotonic() + BUDGET_SEC
    ma, mb = a.methods(), b.methods()
    # Equal tables mean equal token numbers, so a method whose raw code is the same needs no decoding
    same_numbers = a.rows == b.rows and all(a.heaps.get(h) == b.heaps.get(h) for h in ("#US", "#Strings"))
    changed: List[Dict[str, Any]] = []
    risky: Dict[str, str] = {}
    added: List[str] = []

    def look_for_risk(before: List[Ins], after: List[Ins]) -> None:
        have = {x[1] for x in before if x[0] in _CALLS}
        for op, arg in after:
            if op in _CALLS and arg not in have:
                for start, what in _RISKY:
                    if str(arg).startswith(start):
                        risky.setdefault(what, _leaf(str(arg)))

    removed = [k for k, rows in ma.items() if len(rows) > len(mb.get(k, []))]
    for key, rows in mb.items():
        if time.monotonic() > end:
            raise ValueError("Karşılaştırma çok uzun sürdü (program çok büyük).")
        before = ma.get(key, [])
        for n, m in enumerate(rows):
            if n >= len(before):
                added.append(key)
                look_for_risk([], b.instructions(m))
                continue
            raw_a, raw_b = a.code(before[n]), b.code(m)
            if raw_a == raw_b and (same_numbers or not raw_a):
                continue
            old, new = a.instructions(before[n]), b.instructions(m)
            if old == new:
                continue
            look_for_risk(old, new)
            kind, text = _describe(old, new)
            changed.append({"section": ".NET", "rva": a.row(0x06, before[n])[0], "size": len(raw_b), "old": _show(old), "new": _show(new),
                            "func": key.split("(", 1)[0][-120:], "kind": kind, "text": text})
    signs: List[str] = []
    ia, ib = a.native_imports(), b.native_imports()
    new_dlls = sorted(d for d in ib if d not in ia)
    new_funcs = sorted(f"{d}!{f}" for d in ib if d in ia for f in ib[d] - ia[d])
    starts_first = "<Module>::.cctor()" in mb and "<Module>::.cctor()" not in ma
    if new_dlls:
        signs.append(f"yeni DLL yükletiyor: {', '.join(new_dlls[:5])}")
    if new_funcs:
        signs.append(f"yeni Windows işlevleri kullanıyor: {', '.join(new_funcs[:6])}")
    if starts_first:
        signs.append("programdan önce çalışan kod eklenmiş (modül başlatıcısı)")
    if a.entry and b.entry and a.name(a.entry) != b.name(b.entry):
        signs.append("programın başlangıç noktası değiştirilmiş")
    signs += [f"yeni eklenen kod {what} ({call})" for what, call in sorted(risky.items())]
    if added:
        names = list(dict.fromkeys(k.split("(", 1)[0][-80:] for k in added))
        signs.append(f"yeni fonksiyon eklenmiş: {', '.join(names[:4])}" + (f" (toplam {len(added)})" if len(added) > 4 else ""))
    new_refs = sorted(b.references() - a.references())
    if new_refs and (added or changed):
        signs.append(f"yeni .NET kitaplığı kullanıyor: {', '.join(new_refs[:5])}")
    new_res = sorted(b.resources() - a.resources())
    if new_res:
        signs.append(f"içine yeni kaynak dosyası konmuş: {', '.join(new_res[:4])}")
    return {"methods": sum(len(v) for v in ma.values()), "changed": changed, "added": added, "removed": removed, "signs": signs,
            "structural": bool(new_dlls or starts_first or risky)}
