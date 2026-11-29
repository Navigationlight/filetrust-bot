# Перевірка архівів RAR 4 і 5. Назви файлів, розміри й шифрування беремо з заголовків.
import struct

from filetrust.analyzers.archive import MAX_ENTRIES, Entry, analyze_entries
from filetrust.models import FileInfo, Finding

SIG4 = b"Rar!\x1a\x07\x00"
SIG5 = b"Rar!\x1a\x07\x01\x00"
MAX_READ = 8 * 1024 * 1024


# Читає число змінної довжини з формату RAR 5: у кожному байті 7 корисних біт,
# старший біт каже, що далі є ще байт.
def _vint(buf: bytes, pos: int):
    val = shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not b & 0x80:
            return val, pos
        shift += 7
        if shift > 63:
            raise ValueError("vint")


def parse_rar4(data: bytes):
    """Читає заголовки RAR 4. Повертає (список записів, чи зашифровані заголовки)."""
    pos, entries, hdr_enc = 7, [], False
    while pos + 7 <= len(data) and len(entries) < MAX_ENTRIES:
        _crc, typ, flags, size = struct.unpack_from("<HBHH", data, pos)
        if size < 7:
            break
        add = 0
        if flags & 0x8000 or typ == 0x74:
            add = struct.unpack_from("<I", data, pos + 7)[0]
        if typ == 0x73 and flags & 0x0080:        # заголовки зашифровано
            hdr_enc = True
            break
        if typ == 0x74:                            # файл
            unp = struct.unpack_from("<I", data, pos + 11)[0]
            nlen = struct.unpack_from("<H", data, pos + 26)[0]
            nstart = pos + 32 + (8 if flags & 0x100 else 0)
            name = data[nstart:nstart + nlen]
            name = name.split(b"\x00")[0].decode("utf-8", "replace") if flags & 0x200 else name.decode("latin-1")
            if not flags & 0xE0 == 0xE0:           # не каталог
                entries.append(Entry(name, unp, bool(flags & 0x4)))
        pos += size + add
    return entries, hdr_enc


# Читає заголовки RAR 5 по черзі (у кожного є довжина, тип і прапорці).
# Збирає список файлів і дізнається, чи зашифровані назви (тоді вміст бачити не можна).
def parse_rar5(data: bytes):
    pos, entries, hdr_enc = 8, [], False
    while pos + 8 <= len(data) and len(entries) < MAX_ENTRIES:
        pos += 4                                   # CRC32
        hsize, p = _vint(data, pos)
        body_end = p + hsize
        typ, p = _vint(data, p)
        hflags, p = _vint(data, p)
        extra = 0
        if hflags & 1:
            extra, p = _vint(data, p)
        dsize = 0
        if hflags & 2:
            dsize, p = _vint(data, p)
        if typ == 4:                               # заголовок шифрування архіву
            hdr_enc = True
            break
        if typ == 2:                               # файл
            fflags, p = _vint(data, p)
            usize, p = _vint(data, p)
            _attr, p = _vint(data, p)
            if fflags & 0x2:
                p += 4
            if fflags & 0x4:
                p += 4
            _comp, p = _vint(data, p)
            _os, p = _vint(data, p)
            nlen, p = _vint(data, p)
            name = data[p:p + nlen].decode("utf-8", "replace")
            enc = False
            ep = body_end - extra
            while ep < body_end:                   # додаткові записи, тип 1 це шифрування
                rsize, q = _vint(data, ep)
                rtype, _ = _vint(data, q)
                enc = enc or rtype == 1
                ep = q + rsize
            if not fflags & 0x1:                   # не каталог
                entries.append(Entry(name, usize, enc))
        pos = body_end + dsize
    return entries, hdr_enc


# Перевіряє RAR. Бібліотеки для RAR немає, тому заголовки читаємо самі (RAR 4 або 5)
# і віддаємо список файлів у спільну перевірку архівів. Пошкоджений або зашифрований архів дає окрему знахідку.
def check_rar(info: FileInfo) -> list[Finding]:
    with info.path.open("rb") as f:
        data = f.read(MAX_READ)
    try:
        if data.startswith(SIG5):
            entries, hdr_enc = parse_rar5(data)
        elif data.startswith(SIG4):
            entries, hdr_enc = parse_rar4(data)
        else:
            raise ValueError("сигнатура")
    except (ValueError, struct.error, IndexError):
        return [Finding("ARCHIVE_UNREADABLE", 20,
                        "Архів пошкоджений або має нестандартну структуру")]
    if hdr_enc:
        return [Finding("ARCHIVE_ENCRYPTED", 40,
                        "Архів RAR зашифровано разом із назвами файлів, вміст перевірити неможливо")]
    return analyze_entries(entries, info.size)
