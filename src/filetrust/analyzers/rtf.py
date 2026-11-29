import re
from filetrust.models import FileInfo, Finding

MAX_READ = 5 * 1024 * 1024
EQUATION_RE = re.compile(rb"\\objclass\s+Equation", re.I)
TEMPLATE_RE = re.compile(rb"\\\*\\template\s+(?:https?://|\\\\|//)", re.I)
LINK_RE = re.compile(rb"\\(?:objautlink|objlink)\b", re.I)


def check_rtf(info: FileInfo) -> list[Finding]:
    """RTF: вбудовані OLE-об'єкти, Equation Editor (CVE-2017-11882), віддалений шаблон."""
    with info.path.open("rb") as f:
        data = f.read(MAX_READ)
    findings: list[Finding] = []
    if EQUATION_RE.search(data):
        findings.append(Finding(
            "RTF_EQUATION", 60,
            "У RTF вбудований Equation Editor: так експлуатували вразливість CVE-2017-11882"))
    if TEMPLATE_RE.search(data):
        findings.append(Finding(
            "RTF_REMOTE_TEMPLATE", 50,
            "RTF підтягує шаблон із зовнішньої адреси"))
    if LINK_RE.search(data):
        findings.append(Finding(
            "RTF_LINKED_OBJECT", 35, "У RTF є зв'язаний зовнішній об'єкт"))
    if b"\\objdata" in data.lower() and not any(
            f.id == "RTF_EQUATION" for f in findings):
        findings.append(Finding(
            "RTF_EMBEDDED_OBJECT", 35,
            "У RTF вбудований об'єкт OLE: звичайний текст так не виглядає"))
    return findings
