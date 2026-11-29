"""Ярлики Windows (.lnk): головний вектор доставки. Файл лише читається."""
import re
import struct

from filetrust.models import FileInfo, Finding

MAX_READ = 2 * 1024 * 1024
LNK_MAGIC = b"\x4c\x00\x00\x00\x01\x14\x02\x00"

SHELLS = ("cmd.exe", "cmd", "powershell", "pwsh", "mshta", "wscript", "cscript",
          "rundll32", "regsvr32", "certutil", "bitsadmin", "msiexec", "curl", "wmic", "forfiles")
_ENC_RE = re.compile(r"(?:^|\s)-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", re.I)
_URL_RE = re.compile(r"https?://[^\s\"']+", re.I)
_DOC_ICON = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png)\b|imageres|shell32", re.I)


# Читає один рядок із ярлика. Спочатку 2 байти довжини (у символах), потім самі символи.
# unicode_ каже, чи кожен символ займає 2 байти.
def _read_string(buf: bytes, pos: int, unicode_: bool):
    if pos + 2 > len(buf):
        raise ValueError("обрив")
    n = struct.unpack_from("<H", buf, pos)[0]
    pos += 2
    size = n * (2 if unicode_ else 1)
    raw = buf[pos:pos + size]
    return raw.decode("utf-16-le" if unicode_ else "latin-1", "replace"), pos + size


def parse_lnk(data: bytes) -> dict:
    """Повертає target, name, relative, workdir, args, icon, show. Кидає ValueError."""
    if len(data) < 76 or data[:8] != LNK_MAGIC:
        raise ValueError("не ярлик")
    flags = struct.unpack_from("<I", data, 0x14)[0]
    show = struct.unpack_from("<I", data, 0x3C)[0]
    pos = 76
    if flags & 0x1:                                    # IDList
        pos += 2 + struct.unpack_from("<H", data, pos)[0]
    target = ""
    if flags & 0x2:                                    # LinkInfo
        size = struct.unpack_from("<I", data, pos)[0]
        li = data[pos:pos + size]
        if len(li) >= 20 and struct.unpack_from("<I", li, 8)[0] & 1:
            off = struct.unpack_from("<I", li, 16)[0]
            end = li.find(b"\x00", off)
            target = li[off:end if end != -1 else None].decode("latin-1", "replace")
        pos += size
    uni = bool(flags & 0x80)
    out = {"target": target, "show": show}
    for bit, key in ((0x4, "name"), (0x8, "relative"), (0x10, "workdir"),
                     (0x20, "args"), (0x40, "icon")):
        out[key] = ""
        if flags & bit:
            out[key], pos = _read_string(data, pos, uni)
    return out


# Перевіряє ярлик Windows (.lnk). Ярлик це маленький файл, у якому записано, яку програму
# запустити і з якими аргументами. Зловмисники роблять ярлик зі значком документа, який насправді
# запускає cmd чи PowerShell із прихованою командою. Ми нічого не запускаємо, лише читаємо ціль і аргументи.
def check_lnk(info: FileInfo) -> list[Finding]:
    with info.path.open("rb") as f:
        data = f.read(MAX_READ)
    try:
        lnk = parse_lnk(data)
    except (ValueError, struct.error):
        return [Finding("LNK_UNREADABLE", 15, "Ярлик пошкоджений або має незвичну структуру")]

    target = (lnk["target"] or lnk["relative"]).replace("/", "\\").lower()
    base = target.rsplit("\\", 1)[-1]
    args = lnk["args"]
    cmdline = (base + " " + args).lower()
    findings: list[Finding] = []

    shell = next((s for s in SHELLS if base in (s, s + ".exe") or re.search(rf"\b{s}(\.exe)?\b", args.lower())), None)
    if shell:
        findings.append(Finding(
            "LNK_SHELL", 40,
            f"Ярлик запускає командний інтерпретатор або системну утиліту ({shell})"))
    if _ENC_RE.search(args):
        findings.append(Finding(
            "LNK_ENCODED_CMD", 50, "У ярлику закодована команда PowerShell (-enc): так ховають код"))
    urls = _URL_RE.findall(args)
    if urls and shell:
        findings.append(Finding(
            "LNK_DOWNLOAD", 40, f"Ярлик звертається до адреси в інтернеті: {urls[0][:80]}"))
    if len(args) > 260:
        findings.append(Finding(
            "LNK_LONG_ARGS", 20, f"Дуже довгі аргументи ({len(args)} символів): схоже на приховану команду"))
    if shell and lnk["icon"] and _DOC_ICON.search(lnk["icon"]):
        findings.append(Finding(
            "LNK_ICON_SPOOF", 30, "Значок ярлика схожий на документ, а запускає він програму"))
    if shell and lnk["show"] in (2, 7):
        findings.append(Finding(
            "LNK_HIDDEN_WINDOW", 10, "Ярлик запускає програму згорнутою, без помітного вікна"))
    return findings
