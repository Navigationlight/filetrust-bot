"""Базові перевірки, які виконуються для кожного файлу незалежно від його типу.

Тут шукаємо **маскування**. Це коли файл вдає із себе безпечний документ
чи картинку, а насправді є програмою або скриптом.
"""

import re
from pathlib import PurePath

from filetrust.models import FileInfo, Finding

# Розширення, за якими Windows запускає код. Саме їх ховають за іконкою документа.
EXEC_EXTS = {".exe", ".scr", ".com", ".bat", ".cmd", ".js",
             ".vbs", ".ps1", ".hta", ".lnk", ".jar", ".msi"}

# Розширення, які людина вважає безпечними. Для подвійного розширення на кшталт
# invoice.pdf.exe важливо, що перед справжнім розширенням стоїть саме одне з цих.
DOC_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
            ".txt", ".jpg", ".jpeg", ".png", ".zip", ".rar"}

# Який *реальний вид* файлу очікуємо за розширенням в назві.
EXPECTED_KIND = {
    ".pdf": "pdf",
    ".docx": "ooxml", ".xlsx": "ooxml", ".pptx": "ooxml",
    ".docm": "ooxml", ".xlsm": "ooxml",
    ".doc": "ole", ".xls": "ole", ".ppt": "ole",
    ".zip": "zip", ".rar": "rar", ".7z": "7z",
    ".html": "html", ".htm": "html",
    ".jpg": "image", ".jpeg": "image", ".png": "image", ".gif": "image",
    ".txt": "text", ".exe": "exe", ".apk": "zip",
}

# Які реальні види вважаємо нормальними для очікуваного. Це потрібно, бо
# бібліотека libmagic іноді бачить docx просто як zip, і це не є ознакою атаки.
COMPATIBLE = {
    "ooxml": {"ooxml", "zip"},
    "ole": {"ole", "ooxml"},
    "html": {"html", "text"},
}

# Види, які справді можуть бути запущені як програма.
REAL_EXEC_KINDS = {"exe", "elf", "lnk"}

# Невидимі символи та керування напрямком тексту. Ними ховають справжнє
# розширення або змінюють порядок літер, щоб назва виглядала безпечною.
_INVISIBLE_RE = re.compile("[\u200b-\u200f\u2060\ufeff\u00ad]")
_BIDI_CONTROLS = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"


def normalize_name(name: str) -> str:
    """Повертає назву так, як її побачить і виконає Windows.

    Windows відкидає невидимі символи, а також пробіли й крапки в кінці назви.
    Тому файл invoice.pdf.exe з крапкою наприкінці все одно запуститься як exe.
    """
    return _INVISIBLE_RE.sub("", name).rstrip(" .")


def check_name(name: str) -> list[Finding]:
    """Шукає підозрілі ознаки лише в назві файлу (**RTLO** і подвійне розширення)."""
    findings = []
    suffixes = [s.lower().strip() for s in PurePath(normalize_name(name)).suffixes]
    if any(c in name for c in _BIDI_CONTROLS):
        findings.append(Finding(
            "RTLO", 60,
            "У назві прихований символ, що перевертає розширення (прийом RTLO)"))
    if (len(suffixes) >= 2 and suffixes[-1] in EXEC_EXTS
            and suffixes[-2] in DOC_EXTS):
        findings.append(Finding(
            "DOUBLE_EXT", 60,
            f"Подвійне розширення: виглядає як документ, "
            f"а насправді {suffixes[-1]}"))
    return findings


def _pdf_header_near_start(info: FileInfo) -> bool:
    """Перевіряє, чи є сигнатура PDF у перших 1024 байтах файлу."""
    try:
        with info.path.open("rb") as f:
            return b"%PDF-" in f.read(1024)
    except OSError:
        return False


def check_type(info: FileInfo) -> list[Finding]:
    """Порівнює розширення з реальним типом за вмістом (*magic bytes*)."""
    ext = PurePath(normalize_name(info.name)).suffix.lower().strip()
    expected = EXPECTED_KIND.get(ext)
    if expected is None or info.kind == "unknown":
        return []
    if info.kind in COMPATIBLE.get(expected, {expected}):
        return []
    # Програми для перегляду відкривають PDF, якщо сигнатура є в перших 1024 байтах,
    # а не обовʼязково з першого. Таке не вважаємо розбіжністю типу.
    if expected == "pdf" and _pdf_header_near_start(info):
        return []
    if info.kind in REAL_EXEC_KINDS:
        return [Finding(
            "DISGUISED_EXEC", 70,
            f"Розширення {ext}, але всередині виконуваний файл ({info.kind})")]
    return [Finding(
        "TYPE_MISMATCH", 30,
        f"Розширення {ext}, але вміст виглядає як «{info.kind}»")]


def check_exec(info: FileInfo) -> list[Finding]:
    """Позначає файл, який є виконуваним за розширенням або за реальним вмістом."""
    ext = PurePath(normalize_name(info.name)).suffix.lower().strip()
    if ext not in EXEC_EXTS and info.kind not in REAL_EXEC_KINDS:
        return []
    return [Finding(
        "EXEC_FILE", 60,
        "Це виконуваний файл або скрипт: запускайте його лише тоді, "
        "коли повністю довіряєте відправнику")]


def check(info: FileInfo) -> list[Finding]:
    """Запускає всі базові перевірки та обʼєднує результат."""
    findings = check_name(info.name) + check_type(info)
    # DISGUISED_EXEC вже повідомляє, що це програма, тому EXEC_FILE не дублюємо.
    if not any(f.id == "DISGUISED_EXEC" for f in findings):
        findings += check_exec(info)
    return findings
