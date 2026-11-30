"""Базові перевірки, які виконуються для кожного файлу незалежно від типу.

Тут виявляємо маскування, коли файл вдає із себе безпечний документ
чи зображення, а насправді є виконуваною програмою або скриптом.
"""

import re
from pathlib import PurePosixPath

from filetrust.models import FileInfo, Finding

# Розширення виконуваних програм і скриптів, які одразу запускають код.
EXEC_EXTS = {
    ".exe", ".scr", ".pif", ".com", ".bat", ".cmd",
    ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh",
    ".ps1", ".hta", ".lnk", ".jar", ".msi",
}

# Розширення образів і системних файлів, якими часто доставляють шкідливе ПЗ.
RISKY_EXTS = {
    ".iso", ".img", ".vhd", ".vhdx", ".reg", ".chm", ".msix", ".appx", ".dll", ".url",
}
# Розширення звичних документів, якими прикривають атаку при подвійному розширенні.
DOC_EXTS = {
    ".pdf", ".doc", ".docx", ".rtf",
    ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".jpg", ".jpeg", ".png",
    ".zip", ".rar", ".7z",
}

# Очікуваний внутрішній тип файлу за його розширенням у назві.
EXPECTED_KIND = {
    ".pdf": "pdf",
    ".rtf": "rtf",
    ".docx": "ooxml", ".xlsx": "ooxml", ".pptx": "ooxml",
    ".docm": "ooxml", ".xlsm": "ooxml",
    ".doc": "ole", ".xls": "ole", ".ppt": "ole",
    ".zip": "zip", ".rar": "rar", ".7z": "7z",
    ".html": "html", ".htm": "html",
    ".jpg": "image", ".jpeg": "image", ".png": "image", ".gif": "image",
    ".txt": "text", ".exe": "exe", ".apk": "zip",
}

# Сумісні реальні типи для очікуваного формату. Наприклад, libmagic часто
# визначає docx як звичайний zip, і це не є ознакою підміни.
COMPATIBLE = {
    "ooxml": {"ooxml", "zip"},
    "ole": {"ole", "ooxml"},
    "html": {"html", "text"},
}

# Типи вмісту, які операційна система запускає як виконуваний код.
REAL_EXEC_KINDS = {"exe", "elf", "lnk"}

# Невидимі символи та керування напрямком тексту для підміни вигляду назви.
_INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff\u00ad]")
_BIDI_CONTROLS = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"


def normalize_name(name: str) -> str:
    """Повертає назву в тому вигляді, в якому її обробить Windows.

    Windows відкидає невидимі символи, а також пробіли й крапки наприкінці назви,
    тому файл invoice.pdf.exe з крапкою в кінці все одно запуститься як exe.
    """
    return _INVISIBLE_RE.sub("", name).rstrip(" .")


def check_name(name: str) -> list[Finding]:
    """Перевіряє назву файлу на прийом RTLO та подвійне розширення."""
    findings: list[Finding] = []
    clean = normalize_name(name)
    suffixes = [s.lower().strip() for s in PurePosixPath(clean).suffixes]
    dangerous_exts = EXEC_EXTS | RISKY_EXTS

    if any(ch in name for ch in _BIDI_CONTROLS):
        findings.append(Finding(
            "RTLO",
            60,
            "У назві прихований символ, що перевертає розширення (прийом RTLO)",
        ))

    if len(suffixes) >= 2 and suffixes[-1] in dangerous_exts and suffixes[-2] in DOC_EXTS:
        findings.append(Finding(
            "DOUBLE_EXT",
            60,
            f"Подвійне розширення, виглядає як документ, а насправді {suffixes[-1]}",
        ))

    return findings


def _pdf_header_near_start(info: FileInfo) -> bool:
    """Перевіряє, чи є сигнатура PDF у перших 1024 байтах файлу."""
    try:
        with info.path.open("rb") as f:
            return b"%PDF-" in f.read(1024)
    except OSError:
        return False


def check_type(info: FileInfo) -> list[Finding]:
    """Порівнює розширення файлу з реальним типом його вмісту."""
    ext = PurePosixPath(normalize_name(info.name)).suffix.lower().strip()
    expected = EXPECTED_KIND.get(ext)
    if expected is None or info.kind == "unknown":
        return []

    if info.kind in COMPATIBLE.get(expected, {expected}):
        return []

    # Переглядачі PDF відкривають файл, якщо сигнатура є в перших 1024 байтах,
    # навіть якщо перед нею є сміттєві байти. Не вважаємо це підміною типу.
    if expected == "pdf" and _pdf_header_near_start(info):
        return []

    if info.kind in REAL_EXEC_KINDS:
        return [Finding(
            "DISGUISED_EXEC",
            70,
            f"Розширення {ext}, але всередині виконуваний файл ({info.kind})",
        )]

    return [Finding(
        "TYPE_MISMATCH",
        30,
        f"Розширення {ext}, але вміст виглядає як {info.kind}",
    )]


def check_exec(info: FileInfo) -> list[Finding]:
    """Позначає файл, якщо він виконуваний або належить до ризикових образів і форматів."""
    ext = PurePosixPath(normalize_name(info.name)).suffix.lower().strip()
    if ext in EXEC_EXTS or info.kind in REAL_EXEC_KINDS:
        return [Finding(
            "EXEC_FILE",
            60,
            "Це виконуваний файл або скрипт, запускайте його лише тоді, "
            "коли повністю довіряєте відправнику",
        )]
    if ext in RISKY_EXTS:
        return [Finding(
            "RISKY_FILE",
            45,
            "Це образ диска або системний файл, через які часто поширюють шкідливе ПЗ",
        )]
    return []


def check(info: FileInfo) -> list[Finding]:
    """Запускає всі базові перевірки та об'єднує знахідки без дублювання."""
    findings = check_name(info.name) + check_type(info)
    # DISGUISED_EXEC уже попереджає про програму, тому EXEC_FILE не дублюємо.
    if not any(f.id == "DISGUISED_EXEC" for f in findings):
        findings += check_exec(info)
    return findings
