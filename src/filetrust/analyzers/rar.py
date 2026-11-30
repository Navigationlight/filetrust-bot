"""Аналіз заголовків архівів RAR 4 та RAR 5 без розпакування вмісту."""

import struct

from filetrust.analyzers.archive import MAX_ENTRIES, Entry, analyze_entries
from filetrust.models import FileInfo, Finding

SIG4 = b"Rar!\x1a\x07\x00"
SIG5 = b"Rar!\x1a\x07\x01\x00"
MAX_READ = 8 * 1024 * 1024


def _vint(buf: bytes, pos: int) -> tuple[int, int]:
    """Читає ціле число змінної довжини (vint) формату RAR 5."""
    val = shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("vint eof")
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
        if shift > 63:
            raise ValueError("vint overflow")


def parse_rar4(data: bytes) -> tuple[list[Entry], bool]:
    """Розбирає заголовки блоків RAR 4 і повертає перелік файлів та прапорець шифрування."""
    pos, entries, hdr_enc = 7, [], False
    while pos + 7 <= len(data) and len(entries) < MAX_ENTRIES:
        _crc, typ, flags, size = struct.unpack_from("<HBHH", data, pos)
        if size < 7:
            break
        add = 0
        if flags & 0x8000 or typ == 0x74:
            if pos + 11 > len(data):
                break
            add = struct.unpack_from("<I", data, pos + 7)[0]
        if typ == 0x73 and flags & 0x0080:
            hdr_enc = True
            break
        if typ == 0x74:
            if pos + 32 > len(data):
                break
            unp = struct.unpack_from("<I", data, pos + 11)[0]
            nlen = struct.unpack_from("<H", data, pos + 26)[0]
            nstart = pos + 32 + (8 if flags & 0x100 else 0)
            if nstart + nlen > len(data):
                break
            raw_name = data[nstart:nstart + nlen]
            name = (
                raw_name.split(b"\x00")[0].decode("utf-8", "replace")
                if flags & 0x200
                else raw_name.decode("latin-1")
            )
            if (flags & 0xE0) != 0xE0:
                entries.append(Entry(name, unp, bool(flags & 0x4)))
        next_pos = pos + size + add
        if next_pos <= pos:
            break
        pos = next_pos
    return entries, hdr_enc


def parse_rar5(data: bytes) -> tuple[list[Entry], bool]:
    """Розбирає заголовки блоків RAR 5 і повертає перелік файлів та прапорець шифрування."""
    pos, entries, hdr_enc = 8, [], False
    while pos + 8 <= len(data) and len(entries) < MAX_ENTRIES:
        pos += 4
        hsize, p = _vint(data, pos)
        body_end = p + hsize
        if body_end > len(data):
            break
        typ, p = _vint(data, p)
        hflags, p = _vint(data, p)
        extra = 0
        if hflags & 1:
            extra, p = _vint(data, p)
        dsize = 0
        if hflags & 2:
            dsize, p = _vint(data, p)

        if typ == 4:
            hdr_enc = True
            break
        if typ == 2:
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
            if p + nlen > body_end:
                break
            name = data[p:p + nlen].decode("utf-8", "replace")
            enc = False
            ep = body_end - extra
            while ep < body_end:
                rsize, q = _vint(data, ep)
                rtype, _ = _vint(data, q)
                enc = enc or (rtype == 1)
                next_ep = q + rsize
                if next_ep <= ep:
                    break
                ep = next_ep
            if not (fflags & 0x1):
                entries.append(Entry(name, usize, enc))

        next_pos = body_end + dsize
        if next_pos <= pos:
            break
        pos = next_pos
    return entries, hdr_enc


def check_rar(info: FileInfo) -> list[Finding]:
    """Читає заголовки архіву RAR 4 або 5 та передає записи у спільний аналізатор архівів."""
    try:
        with info.path.open("rb") as f:
            data = f.read(MAX_READ)
    except OSError:
        return []

    try:
        if data.startswith(SIG5):
            entries, hdr_enc = parse_rar5(data)
        elif data.startswith(SIG4):
            entries, hdr_enc = parse_rar4(data)
        else:
            raise ValueError("сигнатура")
    except (ValueError, struct.error, IndexError):
        return [Finding(
            "ARCHIVE_UNREADABLE",
            20,
            "Архів пошкоджений або має нестандартну структуру",
        )]

    if hdr_enc:
        return [Finding(
            "ARCHIVE_ENCRYPTED",
            40,
            "Архів RAR зашифровано разом із назвами файлів, вміст перевірити неможливо",
        )]

    return analyze_entries(entries, info.size)
