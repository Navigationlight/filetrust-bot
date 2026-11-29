import re
from filetrust.models import FileInfo, Finding

MAX_READ = 1024 * 1024
MARKERS = [
    # Закодована команда це прапорець -enc і довгий блок base64 одразу після нього. Саме слово -enc у тексті не рахуємо.
    (r"powershell(?:\.exe)?\s[^\r\n]{0,200}?-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}",
     "закодована команда PowerShell"),
    (r"downloadstring\s*\(|downloadfile\s*\(|frombase64string\s*\(|\biex\s*\(|\|\s*iex\b"
     r"|invoke-expression\s*[(|$]|invoke-webrequest\s+(?:-uri\s+)?https?://|start-bitstransfer\s+-source",
     "завантаження й запуск через PowerShell"),
    (r"\bmshta(?:\.exe)?\s+(?:https?:|vbscript:|javascript:)", "mshta з віддаленим кодом"),
    (r"regsvr32[^\r\n]{0,80}/i:https?://", "regsvr32 з віддаленим сценарієм"),
    (r"certutil[^\r\n]{0,80}-urlcache", "certutil завантажує файл"),
    (r"bitsadmin[^\r\n]{0,80}/transfer", "bitsadmin завантажує файл"),
    (r"wscript\.shell|createobject\s*\(\s*[\"']wscript|adodb\.stream|msxml2\.xmlhttp",
     "сценарій Windows Script Host"),
    (r"\bcmd(?:\.exe)?\s+/[ck]\s", "запуск cmd /c"),
    (r"\b(?:curl|wget)\b[^\r\n]{0,120}\|\s*(?:sh|bash)\b", "завантаження й запуск у shell"),
    (r"reg\s+add\s+[^\r\n]{0,100}\\run\b", "запис в автозапуск"),
]
WEAK = {"запуск cmd /c", "сценарій Windows Script Host",
        "завантаження й запуск у shell", "запис в автозапуск"}   # трапляються в інструкціях і .bat
COMPILED = [(re.compile(p, re.I), why) for p, why in MARKERS]
SVG_EVENT_RE = re.compile(r"\son(?:load|click|mouseover|error|begin|end|focus)\s*=", re.I)


def check_text(info: FileInfo) -> list[Finding]:
    """Текст чи скрипт, у якому є команди для завантаження й запуску програм."""
    with info.path.open("rb") as f:
        text = f.read(MAX_READ).decode("latin-1")
    hits = [why for rx, why in COMPILED if rx.search(text)]
    if not hits:
        return []
    return [Finding(
        "TEXT_SCRIPT", 55 if len(hits) >= 2 else (25 if hits[0] in WEAK else 35),
        "У файлі команди, які завантажують або запускають програми: "
        + ", ".join(hits[:3]))]


def check_svg(info: FileInfo) -> list[Finding]:
    """SVG це XML, у який можна вбудувати скрипт."""
    with info.path.open("rb") as f:
        low = f.read(2 * 1024 * 1024).decode("utf-8", "ignore").lower()
    findings: list[Finding] = []
    if "<script" in low or "javascript:" in low or SVG_EVENT_RE.search(low):
        findings.append(Finding(
            "SVG_SCRIPT", 50, "У SVG-картинці є скрипт: звичайне зображення так не виглядає"))
    if "<foreignobject" in low:
        findings.append(Finding(
            "SVG_FOREIGN", 25, "У SVG вбудований HTML (foreignObject)"))
    return findings
