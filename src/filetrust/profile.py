"""Збір технічних метрик і структурних характеристик файлу для звіту."""

import hashlib
import html
import ipaddress
import math
import re
import struct
import time
import zipfile
from collections import Counter
from pathlib import Path, PurePosixPath

from filetrust.analyzers.common import EXEC_EXTS
from filetrust.models import FileInfo

MAX_READ = 16 * 1024 * 1024
BLOCK = 4096
MAX_ENTRIES = 5000
MAX_AT = 2000

ARCH = {0x14C: "x86", 0x8664: "x64", 0x1C0: "ARM", 0xAA64: "ARM64"}
EXEC_IN_ARCHIVE = EXEC_EXTS | {".pif", ".dll", ".vhd", ".iso"}

URL_RE = re.compile(rb"https?://[^\s\"'<>)]{4,200}", re.I)
IP_RE = re.compile(rb"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
MAIL_RE = re.compile(rb"[A-Za-z0-9._%+-]{2,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,24}")

PDF_KEYS = (
    b"/JS", b"/JavaScript", b"/OpenAction", b"/AA", b"/Launch",
    b"/EmbeddedFile", b"/URI", b"/AcroForm", b"/XFA", b"/RichMedia",
    b"/ObjStm", b"/Encrypt",
)


def _entropy(chunk: bytes) -> float:
    """Обчислює ентропію Шеннона для фрагмента байтів у межах від 0 до 8."""
    n = len(chunk)
    if n == 0:
        return 0.0
    counts = Counter(chunk)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _short(text: str, limit: int = 60) -> str:
    """Декодує HTML-сутності й обрізає службовий рядок метаданих."""
    return html.unescape(text).strip()[:limit]


def _stats(data: bytes, meta: dict) -> None:
    """Рахує загальну та блокову ентропію, частку друкованих символів і нулів."""
    n = len(data)
    meta["entropy"] = round(_entropy(data), 2)
    if n:
        printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
        nulls = data.count(0)
        meta["printable"] = round(100 * printable / n)
        meta["nulls"] = round(100 * nulls / n)

    blocks = [_entropy(data[i:i + BLOCK]) for i in range(0, n - BLOCK + 1, BLOCK)]
    if len(blocks) >= 2:
        max_ent = max(blocks)
        meta["ent_max"] = round(max_ent, 2)
        meta["hot_pct"] = round(100 * sum(b >= 7.5 for b in blocks) / len(blocks))
        meta["ent_max_at"] = round(100 * blocks.index(max_ent) / len(blocks))

    # Карта ентропії ділить файл на 16 рівних відрізків від початку до кінця.
    if n >= 16 * 256:
        step = n // 16
        meta["ent_map"] = [
            round(_entropy(data[i * step:(i + 1) * step if i < 15 else n]), 1)
            for i in range(16)
        ]


def _hashes(path: Path, meta: dict) -> None:
    """Додає MD5 та SHA-1 для звірки зі сторонніми базами індикаторів."""
    md5, sha1 = hashlib.md5(), hashlib.sha1()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            md5.update(chunk)
            sha1.update(chunk)
    meta["md5"], meta["sha1"] = md5.hexdigest(), sha1.hexdigest()


def _zip(path: Path, meta: dict, ooxml: bool) -> None:
    """Збирає статистику вмісту ZIP-архіву та метадані документів Office."""
    with zipfile.ZipFile(path) as zf:
        infos = zf.infolist()[:MAX_ENTRIES]
        names = [i.filename for i in infos]
        files = [i for i in infos if not i.is_dir()]
        meta["entries"] = len(files)
        meta["unpacked"] = sum(i.file_size for i in files)
        meta["encrypted"] = sum(1 for i in files if i.flag_bits & 1)
        meta["execs"] = sum(
            1 for n in names if PurePosixPath(n).suffix.lower() in EXEC_IN_ARCHIVE
        )

        if ooxml:
            meta["macro"] = any(n.lower().endswith("vbaproject.bin") for n in names)
            meta["activex"] = any("/activex/" in n.lower() for n in names)
            meta["embedded"] = sum(1 for n in names if "/embeddings/" in n.lower())
            meta["external_rels"] = _external_rels(zf, names)
            core = _read(zf, "docProps/core.xml")
            app = _read(zf, "docProps/app.xml")
            for key, pattern, src in (
                ("author", r"<dc:creator>(.*?)</dc:creator>", core),
                ("modified_by", r"<cp:lastModifiedBy>(.*?)</cp:lastModifiedBy>", core),
                ("created", r"<dcterms:created[^>]*>(.*?)<", core),
                ("modified", r"<dcterms:modified[^>]*>(.*?)<", core),
                ("app", r"<Application>(.*?)</Application>", app),
            ):
                found = re.search(pattern, src, re.S)
                if found and found.group(1).strip():
                    meta[key] = _short(found.group(1))


def _listing(info: FileInfo, meta: dict) -> None:
    """Формує дерево записів архіву для інтерактивної кнопки в Telegram."""
    from filetrust import archive_view

    listing = archive_view.collect(info.path, info.kind)
    if listing is None:
        return
    meta["listing"] = listing
    if info.kind == "7z" and not listing.get("locked"):
        meta["entries"] = listing["files"]
        meta["unpacked"] = listing["unpacked"]
        meta["execs"] = listing["bad"]
        meta["encrypted"] = listing["encrypted"]


def _read(zf: zipfile.ZipFile, name: str) -> str:
    """Безпечно читає текстовий XML-компонент усередині ZIP-контейнера."""
    try:
        with zf.open(name) as f:
            return f.read(65536).decode("utf-8", "ignore")
    except (KeyError, RuntimeError, zipfile.BadZipFile):
        return ""


def _external_rels(zf: zipfile.ZipFile, names: list[str]) -> int:
    """Рахує кількість зовнішніх посилань у файлах зв'язків .rels."""
    count = 0
    for name in names:
        if name.lower().endswith(".rels") and count < 1000:
            count += _read(zf, name).count('TargetMode="External"')
    return count


def _pdf(data: bytes, meta: dict, complete: bool) -> None:
    """Витягує версію, кількість сторінок, об'єктів та хвіст після %%EOF у PDF."""
    version = re.search(rb"%PDF-(\d\.\d)", data[:1024])
    if version:
        meta["version"] = version.group(1).decode()
    meta["pages"] = len(re.findall(rb"/Type\s*/Page(?![s\w])", data))
    meta["objects"] = len(re.findall(rb"\d+\s+\d+\s+obj\b", data))
    meta["pdf_links"] = data.count(b"/URI")
    meta["pdf_encrypted"] = b"/Encrypt" in data
    eof = data.rfind(b"%%EOF")
    if complete and eof != -1:
        meta["tail"] = len(data[eof + 5:].strip())


def _pdf_keys(data: bytes, meta: dict) -> None:
    """Рахує службові ключові слова PDF та обфусковані імена через #xx."""
    counts = {
        k.decode(): len(re.findall(re.escape(k) + rb"(?![A-Za-z])", data))
        for k in PDF_KEYS
    }
    meta["pdf_keys"] = {k: v for k, v in counts.items() if v}
    meta["pdf_hex_names"] = len(re.findall(rb"/[A-Za-z]*#[0-9A-Fa-f]{2}", data))


def _mails(chunk: bytes) -> set[str]:
    """Шукає електронні адреси у вікнах навколо символу @ за лінійний час."""
    found: set[str] = set()
    pos = 0
    for _ in range(MAX_AT):
        at = chunk.find(b"@", pos)
        if at == -1:
            break
        window = chunk[max(0, at - 70):at + 120]
        for match in MAIL_RE.findall(window):
            found.add(match.decode("latin-1")[:80])
        pos = at + 1
    return found


def _iocs(data: bytes, meta: dict) -> None:
    """Витягує URL, публічні IP-адреси та пошту зі вмісту неконтейнерних файлів."""
    chunk = data[:2_000_000]
    urls = sorted({u.decode("latin-1")[:120] for u in URL_RE.findall(chunk)})
    ips: list[str] = []
    for raw in set(IP_RE.findall(chunk)):
        try:
            addr = raw.decode()
            if ipaddress.ip_address(addr).is_global:
                ips.append(addr)
        except ValueError:
            continue

    mails = sorted(_mails(chunk))
    if urls or ips or mails:
        meta["iocs"] = {
            "urls": len(urls),
            "ips": len(ips),
            "mails": len(mails),
            "sample": urls[:2] + sorted(ips)[:2] + mails[:1],
        }


def _html(data: bytes, meta: dict) -> None:
    """Підраховує скрипти, фрейми, форми та зовнішні адреси в HTML-документі."""
    low = data[:2_000_000].lower()
    meta["scripts"] = low.count(b"<script")
    meta["iframes"] = low.count(b"<iframe")
    meta["forms"] = low.count(b"<form")
    meta["urls"] = len(set(URL_RE.findall(data[:2_000_000])))


def _image(data: bytes, meta: dict, complete: bool) -> None:
    """Визначає розміри PNG і наявність дописаних даних після кінця зображення."""
    from filetrust.analyzers import image

    if data.startswith(b"\x89PNG") and len(data) >= 24:
        meta["width"], meta["height"] = struct.unpack(">II", data[16:24])
    end = image._image_end(data) if complete else None
    if end is not None:
        meta["tail"] = max(0, len(data) - end)


def _pe(data: bytes, meta: dict) -> None:
    """Збирає архітектуру, дату компіляції, секції, підпис та імпорти PE-файлу."""
    from filetrust.analyzers.pe import _PE

    try:
        pe = _PE(data)
    except (ValueError, struct.error):
        meta["pe_broken"] = True
        return

    meta["arch"] = ARCH.get(pe.machine, hex(pe.machine))
    if pe.stamp:
        meta["compiled"] = time.strftime("%Y-%m-%d", time.gmtime(pe.stamp))
        meta["compiled_fake"] = pe.stamp > time.time() or pe.stamp < 631152000

    meta["sections"] = len(pe.sections)
    sec = []
    for name, _, _, rsize, roff, _ in pe.sections:
        if rsize >= 512:
            slice_data = data[roff:roff + min(rsize, 1_000_000)]
            if slice_data:
                sec.append([name.decode("latin-1")[:8], round(_entropy(slice_data), 2)])
    meta["sec_ent"] = sec[:8]

    cert = pe.dd[4] if len(pe.dd) > 4 else (0, 0)
    meta["signed"] = bool(cert[0] and cert[1])
    try:
        meta["imports"] = len([n for n in pe.imports() if n])
        meta["imphash"] = pe.imphash()
    except (struct.error, IndexError, ValueError):
        pass

    end = max((s[4] + s[3] for s in pe.sections), default=0)
    meta["overlay"] = max(0, len(data) - end - (cert[1] if cert[0] else 0))


def build(info: FileInfo) -> dict:
    """Формує словник технічних характеристик файлу для звіту."""
    meta: dict = {}
    try:
        with info.path.open("rb") as f:
            data = f.read(MAX_READ)
    except OSError:
        return meta

    complete = info.size <= MAX_READ
    suffixes = [s.lower() for s in PurePosixPath(info.name).suffixes[-3:]]
    meta["ext_chain"] = "".join(suffixes)
    meta["magic"] = data[:8].hex(" ").upper()
    if not complete:
        meta["sampled_mb"] = MAX_READ // (1024 * 1024)

    steps = [lambda: _hashes(info.path, meta), lambda: _stats(data, meta)]
    kind = info.kind
    if kind in ("zip", "ooxml"):
        steps.append(lambda: _zip(info.path, meta, kind == "ooxml"))
    if kind in ("zip", "7z"):
        steps.append(lambda: _listing(info, meta))
    elif kind == "pdf":
        steps.append(lambda: _pdf(data, meta, complete))
        steps.append(lambda: _pdf_keys(data, meta))
    elif kind == "html":
        steps.append(lambda: _html(data, meta))
    elif kind == "image":
        steps.append(lambda: _image(data, meta, complete))
    elif kind == "exe":
        steps.append(lambda: _pe(data, meta))

    if kind not in ("zip", "ooxml", "7z", "image"):
        steps.append(lambda: _iocs(data, meta))

    for step in steps:
        try:
            step()
        except Exception:
            continue

    return meta
