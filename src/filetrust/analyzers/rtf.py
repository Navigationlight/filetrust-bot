"""Аналіз документів RTF на небезпечні вбудовані об'єкти та зовнішні посилання."""

import re

from filetrust.models import FileInfo, Finding

MAX_READ = 5 * 1024 * 1024

EQUATION_RE = re.compile(rb"\\objclass\s+Equation\b", re.I)
TEMPLATE_RE = re.compile(rb"\\\*\\template\s+(?:https?://|\\\\|//)", re.I)
LINK_RE = re.compile(rb"\\(?:objautlink|objlink)\b", re.I)
OBJDATA_RE = re.compile(rb"\\objdata\b", re.I)


def check_rtf(info: FileInfo) -> list[Finding]:
    """Шукає в RTF експлойт Equation Editor, віддалені шаблони та OLE-об'єкти."""
    try:
        with info.path.open("rb") as f:
            data = f.read(MAX_READ)
    except OSError:
        return []

    findings: list[Finding] = []
    has_equation = bool(EQUATION_RE.search(data))

    if has_equation:
        findings.append(Finding(
            "RTF_EQUATION",
            60,
            "У RTF вбудований Equation Editor: так експлуатували вразливість CVE-2017-11882",
        ))

    if TEMPLATE_RE.search(data):
        findings.append(Finding(
            "RTF_REMOTE_TEMPLATE",
            50,
            "RTF підтягує шаблон із зовнішньої адреси",
        ))

    if LINK_RE.search(data):
        findings.append(Finding(
            "RTF_LINKED_OBJECT",
            35,
            "У RTF є зв'язаний зовнішній об'єкт",
        ))

    if not has_equation and OBJDATA_RE.search(data):
        findings.append(Finding(
            "RTF_EMBEDDED_OBJECT",
            25,
            "У RTF вбудований об'єкт OLE: звичайний текст так не виглядає",
        ))

    return findings
