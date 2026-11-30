"""Перевірка зображень на приховані файли після кінця картинки та небезпечні QR-коди."""

import os
import struct

from filetrust.analyzers.urlcheck import check_url
from filetrust.models import FileInfo, Finding

MAX_READ = 25 * 1024 * 1024
MAX_PIXELS = 40_000_000     # не декодуємо надвеликі картинки, захист від переповнення пам'яті

HIDDEN_SIGNS = (
    (b"MZ", "виконуваний файл Windows"),
    (b"\x7fELF", "виконуваний файл Linux"),
    (b"PK\x03\x04", "архів або документ Office"),
    (b"%PDF-", "PDF"),
    (b"Rar!", "архів RAR"),
    (b"7z\xbc\xaf", "архів 7z"),
    (b"\xd0\xcf\x11\xe0", "документ Office (старий)"),
    (b"<script", "скрипт"),
    (b"<html", "HTML-сторінка"),
    (b"#!", "скрипт"),
)

BENIGN_TRAILER = (b"ftyp", b"SEFH", b"MotionPhoto", b"Exif", b"XMP", b"ICC_PROFILE")


def _image_end(data: bytes) -> int | None:
    """Знаходить кінець зображення PNG або JPEG. Усе після цієї позиції є дописаними даними."""
    if data.startswith(b"\x89PNG"):
        idx = data.rfind(b"IEND")
        return idx + 8 if idx != -1 else None
    if data.startswith(b"\xff\xd8"):
        idx = data.rfind(b"\xff\xd9")
        return idx + 2 if idx != -1 else None
    return None


def _is_pe(buf: bytes, offset: int) -> bool:
    """Перевіряє, чи справді за сигнатурою MZ іде заголовок PE."""
    if len(buf) < offset + 0x40:
        return False
    pe_off = int.from_bytes(buf[offset + 0x3C:offset + 0x40], "little")
    return pe_off < 4096 and buf[offset + pe_off:offset + pe_off + 4] == b"PE\0\0"


def _find_sign(tail: bytes) -> str | None:
    """Шукає у дописаному хвості сигнатуру відомого виконуваного файлу, архіву чи скрипту."""
    head = tail.lstrip(b"\x00\r\n ")
    for sig, desc in HIDDEN_SIGNS:
        if head.startswith(sig):
            return desc

    window = tail[:4096]
    for sig, desc in HIDDEN_SIGNS[:7]:
        idx = window.find(sig)
        if idx == -1 or (sig == b"MZ" and not _is_pe(window, idx)):
            continue
        return desc
    return None


def _pixels(data: bytes) -> int | None:
    """Читає ширину й висоту PNG або JPEG із заголовка без декодування пікселів."""
    if data.startswith(b"\x89PNG") and len(data) >= 24:
        w, h = struct.unpack(">II", data[16:24])
        return w * h

    if data.startswith(b"\xff\xd8"):
        i = 2
        while i + 9 < len(data):
            if data[i] != 0xFF:
                i += 1
                continue
            marker = data[i + 1]
            if marker == 0xFF:
                i += 1
            elif marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
                i += 2
            elif marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                h, w = struct.unpack(">HH", data[i + 5:i + 9])
                return w * h
            else:
                seg_len = struct.unpack(">H", data[i + 2:i + 4])[0]
                if seg_len < 2:
                    break
                i += 2 + seg_len
    return None


def check_image(info: FileInfo) -> list[Finding]:
    """Перевіряє зображення на дописані в кінець файли та QR-коди зі шкідливими посиланнями."""
    try:
        with info.path.open("rb") as f:
            data = f.read(MAX_READ)
    except OSError:
        return []

    out: list[Finding] = []
    complete = info.size <= MAX_READ
    end = _image_end(data) if complete else None

    if end is not None and len(data) - end > 16:
        tail = data[end:]
        sign = _find_sign(tail)
        if sign:
            out.append(Finding(
                "IMAGE_HIDDEN_FILE",
                70,
                f"Після кінця зображення дописаний ще один файл, {sign}",
            ))
        elif len(tail) > 4096 and not any(b in tail[:4096] for b in BENIGN_TRAILER):
            out.append(Finding(
                "IMAGE_TRAILING_DATA",
                15,
                "Після кінця зображення є зайві дані",
            ))

    if complete:
        out += _qr_findings(data)
    return out


def _qr_findings(data: bytes) -> list[Finding]:
    """Розпізнає QR-код на картинці та перевіряє витягнуте посилання."""
    px = _pixels(data)
    if px is None or px > MAX_PIXELS:
        return []

    try:
        os.environ.setdefault("OPENCV_LOG_LEVEL", "SILENT")
        import cv2
        import numpy as np
    except ImportError:
        return []

    try:
        cv2.utils.logging.setLogLevel(cv2.utils.logging.LOG_LEVEL_SILENT)
    except Exception:
        pass

    try:
        img = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_COLOR)
        if img is None:
            return []
        text, _, _ = cv2.QRCodeDetector().detectAndDecode(img)
    except Exception:
        return []

    if not text:
        return []

    found = check_url(text)
    if found:
        found.append(Finding("IMAGE_QR_LINK", 20, "QR-код на картинці веде на підозріле посилання"))
    return found
