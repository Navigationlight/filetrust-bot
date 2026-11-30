# Визначення справжнього типу файлу за вмістом.
import hashlib
import re
from pathlib import Path

import magic

from filetrust.models import FileInfo

MAGIC_BYTES = 4 * 1024
HTML_PREFIXES = (
    b"<!doctype html",
    b"<html",
    b"<head",
    b"<body",
    b"<script",
    b"<meta",
    b"<form",
)

MIME_RULES = [
    ("application/x-dosexec", "exe"),
    ("application/vnd.microsoft.portable-executable", "exe"),
    ("application/x-msdownload", "exe"),
    ("application/x-executable", "elf"),
    ("application/x-pie-executable", "elf"),
    ("application/pdf", "pdf"),
    ("application/vnd.openxmlformats-officedocument", "ooxml"),
    ("application/vnd.ms-word.", "ooxml"),         # docm, dotm
    ("application/vnd.ms-excel.", "ooxml"),        # xlsm, xlsb
    ("application/vnd.ms-powerpoint.", "ooxml"),   # pptm
    ("application/vnd.ms-cab", "cab"),
    ("application/msword", "ole"),
    ("application/vnd.ms-", "ole"),
    ("application/x-ole-storage", "ole"),
    ("application/cdfv2", "ole"),
    ("application/zip", "zip"),
    ("application/x-zip-compressed", "zip"),
    ("application/vnd.rar", "rar"),
    ("application/x-rar", "rar"),
    ("application/x-7z-compressed", "7z"),
    ("application/gzip", "gz"),
    ("application/x-gzip", "gz"),
    ("application/x-tar", "tar"),
    ("application/x-bzip2", "tar"),
    ("application/x-xz", "tar"),
    ("application/x-iso9660-image", "iso"),
    ("text/rtf", "rtf"),
    ("application/rtf", "rtf"),
    ("image/svg", "svg"),
    ("text/x-msdos-batch", "script"),
    ("text/x-shellscript", "script"),
    ("application/javascript", "script"),
    ("text/javascript", "script"),
    ("application/x-ms-shortcut", "lnk"),
    ("text/html", "html"),
    ("image/", "image"),
    ("text/", "text"),
]


# Переводить тип вмісту у наш короткий вид файлу.
def kind_from_mime(mime: str) -> str:
    m = mime.lower()
    for prefix, kind in MIME_RULES:
        if m.startswith(prefix):
            return kind
    return "unknown"


# Рахує контрольну суму файлу шматками щоб не тримати його в пам яті.
def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


PDF_HEAD_WINDOW = 1024
LNK_MAGIC = b"\x4c\x00\x00\x00\x01\x14\x02\x00"


# Переглядачі відкривають PDF із сміттям перед %PDF- (до 1024 байтів) і навіть без заголовка,
# якщо видно структуру (obj, /Root, trailer). libmagic бачить лише початок і каже "text".
def looks_like_pdf(head: bytes) -> bool:
    if b"%PDF-" in head[:PDF_HEAD_WINDOW]:
        return True
    return (re.search(rb"\d\s*obj", head) is not None and b"/Root" in head
            and (b"trailer" in head or b"xref" in head))


# Образ ISO: слово CD001 лежить на зсуві 0x8001 (libmagic на Windows його не завжди бачить).
def _is_iso(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            f.seek(0x8001)
            return f.read(5) == b"CD001"
    except OSError:
        return False


# Збирає основні дані про файл. Розмір, хеш, справжній тип за вмістом.
def inspect_file(path: Path, name: str) -> FileInfo:
    with path.open("rb") as f:
        head = f.read(MAGIC_BYTES)
    probe = head[:512].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if probe.startswith(HTML_PREFIXES):
        mime = "text/html"
    else:
        mime = magic.from_buffer(head, mime=True)
    kind = kind_from_mime(mime)
    if kind == "unknown" and _is_iso(path):
        mime, kind = "application/x-iso9660-image", "iso"
    # Старий libmagic на Windows не знає ярлики .lnk, тому дивимось на сигнатуру самі
    if head.startswith(LNK_MAGIC):
        mime, kind = "application/x-ms-shortcut", "lnk"
    if kind in ("text", "unknown"):
        with path.open("rb") as f:
            big = f.read(64 * 1024)
        if looks_like_pdf(big):
            mime, kind = "application/pdf", "pdf"
    if kind == "unknown" and head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        kind = "zip"
        if mime == "application/octet-stream":
            mime = "application/zip"
    return FileInfo(
        name=name, path=path, size=path.stat().st_size,
        sha256=sha256_of(path), mime=mime, kind=kind,
    )
