"""Головний конвеєр перевірки файлу: визначення типу, метрики та запуск аналізаторів."""

import logging
from collections.abc import Callable
from pathlib import Path

from filetrust import profile
from filetrust.analyzers import (
    archive,
    common,
    html_page,
    image,
    lnk,
    office,
    pdf,
    pe,
    rar,
    rtf,
    script_text,
)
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

# Типи без глибокого розбору вмісту: перевіряються лише назва, сигнатура та хеш.
NAME_TYPE_ONLY = {"elf", "iso", "cab"}


def analyze(path: Path, name: str) -> tuple[FileInfo, list[Finding]]:
    """Визначає тип файлу, збирає технічні метрики та запускає профільні аналізатори."""
    info = inspect_file(path, name)
    info.meta = profile.build(info)
    findings: list[Finding] = []

    # Помилка одного аналізатора не повинна зривати решту перевірок.
    for fn in [common.check] + ANALYZERS.get(info.kind, []):
        try:
            findings += fn(info)
        except Exception:
            log.exception("перевірка %s завершилась помилкою", fn.__name__)
            findings.append(Finding(
                "ANALYSIS_PARTIAL",
                15,
                "Частину перевірок виконати не вдалося: файл пошкоджений або незвичний",
            ))

    return info, findings
