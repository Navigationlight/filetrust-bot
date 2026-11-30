"""Перевірка документів Microsoft Office (OOXML та OLE) на макроси, DDE і зовнішні шаблони."""

import re
import zipfile
from pathlib import PurePosixPath

from filetrust.analyzers.common import EXEC_EXTS, normalize_name
from filetrust.analyzers.links import bad_link_reason
from filetrust.models import FileInfo, Finding

MAX_ENTRIES = 10_000
MAX_PART = 5 * 1024 * 1024     # ліміт читання однієї внутрішньої XML-частини
MAX_XML_PARTS = 200            # максимум XML-файлів для перевірки на DDE
MAX_TAG_ATTRS = 4096

NO_MACRO_EXTS = {".docx", ".xlsx", ".pptx"}
REMOTE_TYPES = ("attachedtemplate", "oleobject", "frame", "subdocument", "externallink")
STRONG = (
    "shell", "powershell", "urldownloadtofile", "createobject",
    "xmlhttp", "adodb.stream", "wscript", "cmd",
)

ATTR_RE = re.compile(rb"""(\w+)\s*=\s*["']([^"']*)["']""")
DDE_WORD_TEXT = re.compile(rb"\bDDE(?:AUTO)?\b", re.I)
DDE_XL_TEXT = re.compile(rb"\b(?:cmd|powershell)\s*\|", re.I)
DDE_LINK_RE = re.compile(rb"<(?:\w+:)?ddeLink\b[^>]*", re.I)
DDE_SAFE_SERVICES = (b"excel", b"word", b"winword", b"soffice")


def _relationships(data: bytes):
    """Витягує атрибути тегів Relationship з .rels без повільного XML-парсингу."""
    for frag in data.split(b"<"):
        if frag[:12].lower() != b"relationship":
            continue
        nxt = frag[12:13]
        if nxt.isalnum() or nxt == b"_":
            continue
        head, sep, _ = frag.partition(b">")
        if sep:
            yield head[12:12 + MAX_TAG_ATTRS]


def _has_dde_link(data: bytes) -> bool:
    """Перевіряє, чи посилається зовнішній DDE-зв'язок Excel на сторонню програму."""
    for match in DDE_LINK_RE.finditer(data):
        svc = re.search(rb'ddeService="([^"]*)"', match.group(0), re.I)
        if svc and svc.group(1).lower().strip() not in DDE_SAFE_SERVICES:
            return True
    return False


def _has_dde(data: bytes, word: bool) -> bool:
    """Шукає інструкції запуску команд через поля DDE у тексті Word або формулах Excel."""
    for frag in data.split(b"<"):
        if word:
            if frag[:11].lower() != b"w:instrtext":
                continue
        else:
            c = frag[1:2]
            if frag[:1].lower() != b"f" or not (c == b">" or c.isspace()):
                continue
        _, sep, text = frag.partition(b">")
        if sep and (DDE_WORD_TEXT if word else DDE_XL_TEXT).search(text):
            return True
    return False


def _read(zf: zipfile.ZipFile, name: str) -> bytes:
    """Безпечно читає частину з архіву OOXML у межах ліміту MAX_PART."""
    try:
        with zf.open(name) as f:
            return f.read(MAX_PART)
    except Exception:
        return b""


def _olevba_scan(path) -> tuple[bool, list]:
    """Перевіряє файл на наявність і поведінку VBA-макросів через oletools."""
    try:
        from oletools.olevba import VBA_Parser
    except ImportError:
        return False, []

    try:
        parser = VBA_Parser(str(path))
    except Exception:
        return False, []

    try:
        has_macros = bool(parser.detect_vba_macros())
        results: list = []
        if has_macros:
            try:
                results = list(parser.analyze_macros())
            except Exception:
                results = []
        return has_macros, results
    except Exception:
        return False, []
    finally:
        parser.close()


def macro_findings(results: list) -> list[Finding]:
    """Перетворює звіт olevba на перелік знахідок для системи оцінки."""
    findings = [Finding("OFFICE_MACRO", 40, "У документі є макроси (VBA)")]
    auto = sorted({k for t, k, _ in results if t == "AutoExec"})
    susp = sorted({k for t, k, _ in results if t == "Suspicious"})
    iocs = sorted({k for t, k, _ in results if t == "IOC"})

    if auto:
        findings.append(Finding(
            "OFFICE_MACRO_AUTOEXEC",
            15,
            "Макрос запускається автоматично, " + ", ".join(auto[:3]),
        ))
    if any(s in k.lower() for k in susp for s in STRONG):
        findings.append(Finding(
            "OFFICE_MACRO_SUSPICIOUS",
            35,
            "Макрос виконує підозрілі дії, " + ", ".join(susp[:5]),
        ))
    if iocs:
        findings.append(Finding(
            "OFFICE_MACRO_IOC",
            20,
            "У макросі знайдено адреси або імена файлів, " + ", ".join(iocs[:3]),
        ))
    return findings


def check_ooxml(info: FileInfo) -> list[Finding]:
    """Аналізує сучасні документи Office (docx, xlsx, pptx, docm, xlsm, pptm)."""
    try:
        zf = zipfile.ZipFile(info.path)
    except (zipfile.BadZipFile, NotImplementedError, ValueError, OSError, EOFError, RuntimeError):
        return []

    remote: list[str] = []
    bad_links: list[str] = []
    dde = False

    with zf:
        names = zf.namelist()[:MAX_ENTRIES]
        if "[Content_Types].xml" not in names:
            return []

        macro_names = [n for n in names if n.lower().endswith("vbaproject.bin")]

        for name in names:
            if not name.endswith(".rels"):
                continue
            for raw in _relationships(_read(zf, name)):
                attrs = {
                    k.decode("latin-1").lower(): v.decode("utf-8", "ignore")
                    for k, v in ATTR_RE.findall(raw)
                }
                if attrs.get("targetmode", "").lower() != "external":
                    continue
                rtype = attrs.get("type", "").lower()
                target = attrs.get("target", "")
                if rtype.endswith(REMOTE_TYPES):
                    remote.append(target)
                elif rtype.endswith("externallinkpath") and target.lower().startswith(
                    ("http://", "https://", "\\\\", "//")
                ):
                    remote.append(target)
                elif rtype.endswith("hyperlink"):
                    why = bad_link_reason(target)
                    if why:
                        bad_links.append(f"{target[:60]} ({why})")

        for name in names:
            if name.startswith("xl/externalLinks/") and name.endswith(".xml") and _has_dde_link(_read(zf, name)):
                dde = True
                break

        xlm = any(n.startswith("xl/macrosheets/") for n in names)
        activex = any("/activex/" in n.lower() and n.lower().endswith(".bin") for n in names)

        ppt_run = False
        for name in [x for x in names if x.startswith("ppt/slides/") and x.endswith(".xml")][:MAX_XML_PARTS]:
            if b"ppaction://program" in _read(zf, name):
                ppt_run = True
                break

        bin_exec = []
        for name in [x for x in names if "/embeddings/" in x and x.lower().endswith(".bin")][:10]:
            blob = _read(zf, name)
            if blob[:2] == b"MZ" or b"This program cannot be run" in blob:
                bin_exec.append(PurePosixPath(name).name)

        parts = 0
        for name in names:
            word = name.startswith("word/") and name.endswith(".xml")
            sheet = name.startswith("xl/worksheets/") and name.endswith(".xml")
            if not (word or sheet):
                continue
            parts += 1
            if parts > MAX_XML_PARTS:
                break
            if _has_dde(_read(zf, name), word):
                dde = True
                break

    embedded_exec = [
        PurePosixPath(n).name
        for n in names
        if "/embeddings/" in n and PurePosixPath(n).suffix.lower() in EXEC_EXTS
    ]

    findings: list[Finding] = []
    if macro_names:
        _, results = _olevba_scan(info.path)
        findings += macro_findings(results)
        ext = PurePosixPath(normalize_name(info.name)).suffix.lower().strip()
        if ext in NO_MACRO_EXTS:
            findings.append(Finding(
                "OFFICE_MACRO_HIDDEN_EXT",
                20,
                f"Розширення {ext} обіцяє документ без макросів, але всередині вони є",
            ))
    if remote:
        findings.append(Finding(
            "OFFICE_REMOTE_CONTENT",
            50,
            f"Документ підтягує зовнішній вміст із адреси {remote[0][:80]}",
        ))
    if bad_links:
        findings.append(Finding(
            "OFFICE_SUSPICIOUS_LINK",
            30,
            "Підозрілі посилання, " + "; ".join(bad_links[:3]),
        ))
    if dde:
        findings.append(Finding(
            "OFFICE_DDE",
            50,
            "У документі є поле DDE, так запускають команди без макросів",
        ))
    if embedded_exec:
        findings.append(Finding(
            "OFFICE_EMBEDDED_EXEC",
            60,
            f"У документі вкладено виконуваний файл {embedded_exec[0]}",
        ))
    elif bin_exec:
        findings.append(Finding(
            "OFFICE_EMBEDDED_EXEC",
            60,
            f"Усередині вбудованого об'єкта {bin_exec[0]} лежить виконувана програма",
        ))
    if xlm:
        findings.append(Finding(
            "OFFICE_XLM_MACRO",
            50,
            "У книзі є аркуші макросів Excel 4.0 для запуску коду без VBA",
        ))
    if activex:
        findings.append(Finding(
            "OFFICE_ACTIVEX",
            30,
            "У документі є елементи ActiveX для запуску коду через елемент керування",
        ))
    if ppt_run:
        findings.append(Finding(
            "OFFICE_PPT_PROGRAM",
            50,
            "Кнопка або посилання в презентації запускає програму",
        ))
    return findings


def check_ole(info: FileInfo) -> list[Finding]:
    """Перевіряє старі бінарні документи Office (doc, xls, ppt) на макроси VBA."""
    has_macros, results = _olevba_scan(info.path)
    return macro_findings(results) if has_macros else []
