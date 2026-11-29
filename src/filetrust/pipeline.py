# Конвеєр перевірки. Тип, аналізатори, результат.
import logging
from pathlib import Path
from typing import Callable

from filetrust import profile
from filetrust.analyzers import common, archive, pdf, html_page, office, image, pe, lnk, rar, rtf, script_text
from filetrust.detect import inspect_file
from filetrust.models import FileInfo, Finding

log = logging.getLogger("filetrust")
Analyzer = Callable[[FileInfo], list[Finding]]


ANALYZERS: dict[str, list[Analyzer]] = {
    "zip": [archive.check_zip, office.check_ooxml],
    "ooxml": [archive.check_zip, office.check_ooxml],
    "7z": [archive.check_7z],
    "ole": [office.check_ole],
    "pdf": [pdf.check_pdf],
    "html": [html_page.check_html],
    "image": [image.check_image],
    "exe": [pe.check_pe],
    "lnk": [lnk.check_lnk],
    "rar": [rar.check_rar],
    "gz": [archive.check_tar],
    "tar": [archive.check_tar],
    "rtf": [rtf.check_rtf],
    "svg": [script_text.check_svg],
    "text": [script_text.check_text],
    "script": [script_text.check_text],
}

# Види без розбору вмісту: лише назва, тип і хеш. Перелічені в README (тест це перевіряє).
NAME_TYPE_ONLY = {"elf", "iso", "cab"}



# Головна точка. Визначає тип, запускає потрібні аналізатори і повертає знахідки.
def analyze(path: Path, name: str) -> tuple[FileInfo, list[Finding]]:
    info = inspect_file(path, name)
    info.meta = profile.build(info)
    findings: list[Finding] = []
    # збій однієї перевірки не повинен губити результат інших
    for fn in [common.check] + ANALYZERS.get(info.kind, []):
        try:
            findings += fn(info)
        except Exception:
            log.exception("перевірка %s завершилась помилкою", fn.__name__)
            findings.append(Finding(
                "ANALYSIS_PARTIAL", 15,
                "Частину перевірок виконати не вдалося: файл пошкоджений або незвичний"))
    return info, findings
