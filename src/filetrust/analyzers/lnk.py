"""Статичний розбір ярликів Windows (.lnk) без виконання команд."""

import re
import struct

from filetrust.models import FileInfo, Finding

MAX_READ = 2 * 1024 * 1024
LNK_MAGIC = b"\x4c\x00\x00\x00\x01\x14\x02\x00"

SHELLS = (
    "cmd.exe", "cmd", "powershell", "pwsh", "mshta", "wscript", "cscript",
    "rundll32", "regsvr32", "certutil", "bitsadmin", "msiexec", "curl", "wmic", "forfiles",
)
_ENC_RE = re.compile(r"(?:^|\s)-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", re.I)
_URL_RE = re.compile(r"https?://[^\s\"']+", re.I)
_DOC_ICON = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png)\b|imageres|shell32", re.I)


def _read_string(buf: bytes, pos: int, is_unicode: bool) -> tuple[str, int]:
    """Читає один рядок зі структури LNK за префіксом довжини в символах."""
    if pos + 2 > len(buf):
        raise ValueError("обрив")
    count = struct.unpack_from("<H", buf, pos)[0]
    pos += 2
    size = count * (2 if is_unicode else 1)
    if pos + size > len(buf):
        raise ValueError("обрив")
    raw = buf[pos:pos + size]
    return raw.decode("utf-16-le" if is_unicode else "latin-1", "replace"), pos + size


def parse_lnk(data: bytes) -> dict:
    """Розбирає заголовок і рядкові поля ярлика Windows у словник параметрів."""
    if len(data) < 76 or data[:8] != LNK_MAGIC:
        raise ValueError("не ярлик")

    flags = struct.unpack_from("<I", data, 0x14)[0]
    show = struct.unpack_from("<I", data, 0x3C)[0]
    pos = 76

    if flags & 0x1:
        if pos + 2 > len(data):
            raise ValueError("обрив")
        id_size = struct.unpack_from("<H", data, pos)[0]
        pos += 2 + id_size

    target = ""
    if flags & 0x2:
        if pos + 4 > len(data):
            raise ValueError("обрив")
        size = struct.unpack_from("<I", data, pos)[0]
        if size < 4 or pos + size > len(data):
            raise ValueError("обрив")
        link_info = data[pos:pos + size]
        if len(link_info) >= 20 and struct.unpack_from("<I", link_info, 8)[0] & 1:
            off = struct.unpack_from("<I", link_info, 16)[0]
            end = link_info.find(b"\x00", off)
            target = link_info[off:end if end != -1 else None].decode("latin-1", "replace")
        pos += size

    is_unicode = bool(flags & 0x80)
    out = {"target": target, "show": show}
    for bit, key in (
        (0x4, "name"),
        (0x8, "relative"),
        (0x10, "workdir"),
        (0x20, "args"),
        (0x40, "icon"),
    ):
        out[key] = ""
        if flags & bit:
            out[key], pos = _read_string(data, pos, is_unicode)
    return out


def check_lnk(info: FileInfo) -> list[Finding]:
    """Перевіряє ярлик Windows на запуск оболонок, закодовані команди та підміну значка."""
    try:
        with info.path.open("rb") as f:
            data = f.read(MAX_READ)
    except OSError:
        return []

    try:
        lnk = parse_lnk(data)
    except (ValueError, struct.error):
        return [Finding("LNK_UNREADABLE", 15, "Ярлик пошкоджений або має незвичну структуру")]

    target = (lnk["target"] or lnk["relative"]).replace("/", "\\").lower()
    base = target.rsplit("\\", 1)[-1]
    args = lnk["args"]
    findings: list[Finding] = []

    shell = next(
        (s for s in SHELLS if base in (s, s + ".exe") or re.search(rf"\b{s}(\.exe)?\b", args.lower())),
        None,
    )
    if shell:
        findings.append(Finding(
            "LNK_SHELL",
            40,
            f"Ярлик запускає командний інтерпретатор або системну утиліту ({shell})",
        ))
    if _ENC_RE.search(args):
        findings.append(Finding(
            "LNK_ENCODED_CMD",
            50,
            "У ярлику закодована команда PowerShell (-enc), так ховають код",
        ))
    urls = _URL_RE.findall(args)
    if urls and shell:
        findings.append(Finding(
            "LNK_DOWNLOAD",
            40,
            f"Ярлик звертається до адреси в інтернеті {urls[0][:80]}",
        ))
    if len(args) > 260:
        findings.append(Finding(
            "LNK_LONG_ARGS",
            20,
            f"Дуже довгі аргументи ({len(args)} символів), схоже на приховану команду",
        ))
    if shell and lnk["icon"] and _DOC_ICON.search(lnk["icon"]):
        findings.append(Finding(
            "LNK_ICON_SPOOF",
            30,
            "Значок ярлика схожий на документ, а запускає він програму",
        ))
    if shell and lnk["show"] in (2, 7):
        findings.append(Finding(
            "LNK_HIDDEN_WINDOW",
            10,
            "Ярлик запускає програму згорнутою, без помітного вікна",
        ))
    return findings
