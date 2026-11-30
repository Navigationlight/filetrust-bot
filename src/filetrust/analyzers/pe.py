"""Статичний розбір виконуваних файлів Windows (PE: exe та dll) без запуску."""

import hashlib
import math
import struct

from filetrust.models import FileInfo, Finding

MAX_READ = 20 * 1024 * 1024
MAX_SECTIONS = 96
MAX_IMPORT_DLLS = 256
MAX_IMPORT_FUNCS = 8000

PACKER_SECTIONS = {
    b"upx0", b"upx1", b"upx2", b".aspack", b".adata", b".themida",
    b".vmp0", b".vmp1", b".petite", b"mpress1", b"mpress2",
    b".nsp0", b".nsp1", b".enigma1", b".boom",
}
IGNORE_ENTROPY = {b".rsrc", b".reloc"}

INJECTION = {
    "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
    "SetThreadContext", "QueueUserAPC", "NtWriteVirtualMemory", "ResumeThread", "NtCreateThreadEx",
}
DOWNLOAD = {
    "URLDownloadToFileA", "URLDownloadToFileW", "InternetReadFile",
    "InternetOpenUrlA", "InternetOpenUrlW", "WinHttpReadData",
}
RUN = {
    "WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA",
    "ShellExecuteExW", "CreateProcessA", "CreateProcessW",
}
HOOK = {"SetWindowsHookExA", "SetWindowsHookExW"}
KEYS = {"GetAsyncKeyState", "GetKeyState", "GetKeyboardState"}


def entropy(chunk: bytes) -> float:
    """Обчислює ентропію Шеннона для фрагмента байтів."""
    if not chunk:
        return 0.0
    counts = [0] * 256
    for byte in chunk:
        counts[byte] += 1
    n = len(chunk)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


class _PE:
    """Мінімальний парсер заголовків, секцій та таблиці імпортів формату PE."""

    def __init__(self, data: bytes):
        if len(data) < 0x40:
            raise ValueError("file too short")
        self.d = data
        self.pairs: list[tuple[str, str]] = []
        e = struct.unpack_from("<I", data, 0x3C)[0]
        if e + 26 > len(data) or data[e:e + 4] != b"PE\0\0":
            raise ValueError("no PE signature")

        (self.machine, self.nsec, self.stamp, _, _, self.optsize, self.chars) = struct.unpack_from(
            "<HHIIIHH", data, e + 4
        )
        o = e + 24
        self.magic = struct.unpack_from("<H", data, o)[0]
        if self.magic not in (0x10B, 0x20B):
            raise ValueError("bad optional header")
        if o + 20 > len(data):
            raise ValueError("truncated optional header")

        self.entry = struct.unpack_from("<I", data, o + 16)[0]
        dd_off = o + (96 if self.magic == 0x10B else 112)
        if dd_off > len(data):
            raise ValueError("truncated data directories")
        ndd = min(struct.unpack_from("<I", data, dd_off - 4)[0], 16)
        self.dd = [
            struct.unpack_from("<II", data, dd_off + 8 * i)
            for i in range(ndd)
            if dd_off + 8 * (i + 1) <= len(data)
        ]

        so = o + self.optsize
        if self.nsec > MAX_SECTIONS:
            raise ValueError("too many sections")
        self.sections = []
        for i in range(self.nsec):
            name, vsize, va, rsize, roff, *_, flags = struct.unpack_from("<8sIIIIIIHHI", data, so + 40 * i)
            self.sections.append((name.rstrip(b"\0").lower(), vsize, va, rsize, roff, flags))

    def rva_to_off(self, rva: int) -> int | None:
        """Переводить відносну віртуальну адресу (RVA) у зміщення в файлі."""
        for _, vsize, va, rsize, roff, _ in self.sections:
            if va <= rva < va + max(vsize, rsize):
                return roff + (rva - va)
        return None

    def cstr(self, off: int, limit: int = 256) -> str:
        """Читає нуль-термінований рядок із файлу за вказаним зміщенням."""
        if off < 0 or off >= len(self.d):
            return ""
        end = self.d.find(b"\0", off, off + limit)
        return self.d[off:end if end != -1 else off + limit].decode("latin-1")

    def imphash(self) -> str:
        """Обчислює MD5-відбиток таблиці імпортів (imphash) для групування споріднених зразків."""
        parts = []
        for dll, fn in self.pairs:
            base = dll.rsplit(".", 1)[0] if dll.endswith((".dll", ".ocx", ".sys")) else dll
            parts.append(f"{base}.{fn.lower()}")
        return hashlib.md5(",".join(parts).encode()).hexdigest() if parts else ""

    def imports(self) -> list[str]:
        """Витягує назви імпортованих системних функцій Windows із таблиці імпортів."""
        if len(self.dd) < 2 or not self.dd[1][0]:
            return []
        off = self.rva_to_off(self.dd[1][0])
        names: list[str] = []
        self.pairs = []
        if off is None:
            return names

        step = 8 if self.magic == 0x20B else 4
        for i in range(MAX_IMPORT_DLLS):
            if off + 20 * (i + 1) > len(self.d):
                break
            ilt, _, _, name_rva, iat = struct.unpack_from("<IIIII", self.d, off + 20 * i)
            if not name_rva:
                break
            dll_off = self.rva_to_off(name_rva)
            dll = self.cstr(dll_off).lower() if dll_off is not None else "?"
            t = self.rva_to_off(ilt or iat)
            while t is not None and t + step <= len(self.d) and len(names) < MAX_IMPORT_FUNCS:
                v = int.from_bytes(self.d[t:t + step], "little")
                if v == 0:
                    break
                if v >> (step * 8 - 1):
                    t += step
                    names.append("")
                    self.pairs.append((dll, f"ord{v & 0xFFFF}"))
                    continue
                n = self.rva_to_off(v)
                if n is None or n + 2 >= len(self.d):
                    break
                fn = self.cstr(n + 2)
                names.append(fn)
                self.pairs.append((dll, fn))
                t += step
        return names


def check_pe(info: FileInfo) -> list[Finding]:
    """Перевіряє структуру, ентропію секцій, підпис та імпорти виконуваного файлу PE."""
    try:
        with info.path.open("rb") as f:
            data = f.read(MAX_READ)
    except OSError:
        return []

    try:
        pe = _PE(data)
    except (ValueError, struct.error):
        return [Finding("PE_MALFORMED", 15, "Заголовок виконуваного файлу пошкоджений або підроблений")]

    out: list[Finding] = []
    try:
        out += _structure(pe, data)
        out += _imports(pe, len(data))
    except (struct.error, IndexError, ValueError):
        out.append(Finding("PE_MALFORMED", 15, "Структура виконуваного файлу пошкоджена"))
    return out


def _structure(pe: _PE, data: bytes) -> list[Finding]:
    """Аналізує секції, точку входу, упаковку, цифровий підпис та оверлей PE."""
    out: list[Finding] = []
    packed = [n for n, *_ in pe.sections if n in PACKER_SECTIONS]
    hot = []
    for n, _vsize, _va, rsize, roff, _flags in pe.sections:
        if n in IGNORE_ENTROPY or rsize < 1024:
            continue
        if entropy(data[roff:roff + min(rsize, 1_000_000)]) >= 7.2:
            hot.append(n.decode("latin-1", "replace"))

    if packed or hot:
        what = ", ".join(n.decode("latin-1", "replace") for n in packed) or ", ".join(hot)
        out.append(Finding("PE_PACKED", 30, f"Код схожий на упакований або зашифрований, секції {what}"))

    if any(f & 0x20000000 and f & 0x80000000 for *_, f in pe.sections):
        out.append(Finding("PE_WX_SECTION", 15, "Є секція, яку можна і виконувати, і змінювати"))

    if pe.entry:
        hit = next(
            (i for i, (_, vs, va, rs, _, _) in enumerate(pe.sections) if va <= pe.entry < va + max(vs, rs)),
            None,
        )
        if hit is None:
            out.append(Finding("PE_EP_ANOMALY", 20, "Точка входу лежить поза секціями файлу"))
        elif hit == len(pe.sections) - 1 and len(pe.sections) > 1 and pe.sections[hit][0] not in (b".text", b"code"):
            out.append(Finding("PE_EP_ANOMALY", 10, "Виконання починається в останній секції"))

    end = max((s[4] + s[3] for s in pe.sections), default=0)
    sec = pe.dd[4] if len(pe.dd) > 4 else (0, 0)
    overlay = len(data) - end - (sec[1] if sec[0] else 0)
    if overlay > 1_000_000 and overlay > len(data) // 2:
        out.append(Finding("PE_OVERLAY", 10, "Після кінця програми дописано великий блок даних"))

    if not (sec[0] and sec[1]):
        out.append(Finding("PE_NO_SIGNATURE", 5, "Немає цифрового підпису видавця"))
    return out


def _imports(pe: _PE, size: int) -> list[Finding]:
    """Перевіряє імпортовані функції на ознаки інжекту коду, завантажувача чи кейлогера."""
    names = [n for n in pe.imports() if n]
    imported = set(names)
    out: list[Finding] = []

    if len(imported & INJECTION) >= 3:
        out.append(Finding("PE_INJECTION_APIS", 30, "Імпортує набір функцій для впровадження коду в чужі процеси"))
    if imported & DOWNLOAD and imported & RUN:
        out.append(Finding("PE_DOWNLOADER_APIS", 20, "Вміє завантажувати з мережі та запускати програми"))
    if imported & HOOK and imported & KEYS:
        out.append(Finding("PE_KEYLOG_APIS", 20, "Імпортує функції, типові для перехоплення клавіатури"))
    if len(names) <= 3 and size > 10_000 and pe.sections:
        out.append(Finding("PE_FEW_IMPORTS", 10, "Майже немає імпортів, функції можуть підвантажуватись приховано"))
    return out
