# Перевірка документів Word, Excel, PowerPoint.
import re
import zipfile
from pathlib import PurePath, PurePosixPath

from filetrust.analyzers.common import EXEC_EXTS
from filetrust.analyzers.links import bad_link_reason
from filetrust.models import FileInfo, Finding

MAX_ENTRIES = 10_000
MAX_PART = 5 * 1024 * 1024     # скільки читаємо з одного файлу всередині
MAX_XML_PARTS = 200            # скільки xml-частин переглядаємо

NO_MACRO_EXTS = {".docx", ".xlsx", ".pptx"}
REMOTE_TYPES = ("attachedtemplate", "oleobject", "frame",
                "subdocument", "externallink")
STRONG = ("shell", "powershell", "urldownloadtofile", "createobject",
          "xmlhttp", "adodb.stream", "wscript", "cmd")

ATTR_RE = re.compile(rb"""(\w+)\s*=\s*["']([^"']*)["']""")
DDE_WORD_TEXT = re.compile(rb"\bDDE(?:AUTO)?\b", re.I)
DDE_XL_TEXT = re.compile(rb"\b(?:cmd|powershell)\s*\|", re.I)
MAX_TAG_ATTRS = 4096


# Дістає зв язки документа. Звідти видно зовнішні шаблони та посилання.
def _relationships(data: bytes):

    for frag in data.split(b"<"):
        if frag[:12].lower() != b"relationship":
            continue
        nxt = frag[12:13]
        if nxt.isalnum() or nxt == b"_":
            continue
        head, sep, _ = frag.partition(b">")
        if sep:
            yield head[12:12 + MAX_TAG_ATTRS]


# Excel зберігає DDE окремо: xl/externalLinks/*.xml, <ddeLink ddeService="cmd" ddeTopic="/c calc">
DDE_LINK_RE = re.compile(rb"<(?:\w+:)?ddeLink\b[^>]*", re.I)
DDE_SAFE_SERVICES = (b"excel", b"word", b"winword", b"soffice")


# Excel: чи є DDE-зв'язок із програмою, яка не є самим Office (наприклад cmd).
# Такий зв'язок означає, що документ намагається виконати команду.
def _has_dde_link(data: bytes) -> bool:
    for m in DDE_LINK_RE.finditer(data):
        svc = re.search(rb'ddeService="([^"]*)"', m.group(0), re.I)
        if svc and svc.group(1).lower().strip() not in DDE_SAFE_SERVICES:
            return True
    return False


# Шукає запуск команд через DDE у тексті документа.
def _has_dde(data: bytes, word: bool) -> bool:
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
    """Читає не більше MAX_PART байтів файлу з архіву; помилка = порожньо."""
    try:
        with zf.open(name) as f:
            return f.read(MAX_PART)
    except Exception:
        return b""


def _olevba_scan(path) -> tuple[bool, list]:
    """(є_макроси, результати аналізу від olevba). Помилка розбору = (False, [])."""
    try:
        from oletools.olevba import VBA_Parser
    except ImportError:
        return False, []
    try:
        parser = VBA_Parser(str(path))
    except Exception:
        return False, []
    try:
        has = bool(parser.detect_vba_macros())
        results: list = []
        if has:
            try:
                results = list(parser.analyze_macros())
            except Exception:
                results = []
        return has, results
    except Exception:
        return False, []
    finally:
        parser.close()


def macro_findings(results: list) -> list[Finding]:
    """results список (тип, ключове слово, опис) від olevba."""
    findings = [Finding("OFFICE_MACRO", 40, "У документі є макроси (VBA)")]
    auto = sorted({k for t, k, _ in results if t == "AutoExec"})
    susp = sorted({k for t, k, _ in results if t == "Suspicious"})
    iocs = sorted({k for t, k, _ in results if t == "IOC"})
    if auto:
        findings.append(Finding(
            "OFFICE_MACRO_AUTOEXEC", 15,
            "Макрос запускається автоматично: " + ", ".join(auto[:3])))
    if any(s in k.lower() for k in susp for s in STRONG):
        findings.append(Finding(
            "OFFICE_MACRO_SUSPICIOUS", 35,
            "Макрос виконує підозрілі дії: " + ", ".join(susp[:5])))
    if iocs:
        findings.append(Finding(
            "OFFICE_MACRO_IOC", 20,
            "У макросі знайдено адреси або імена файлів: " + ", ".join(iocs[:3])))
    return findings


def check_ooxml(info: FileInfo) -> list[Finding]:
    """docx / xlsx / pptx / docm ... це zip з xml усередині."""
    try:
        zf = zipfile.ZipFile(info.path)
    except (zipfile.BadZipFile, NotImplementedError, ValueError, OSError, EOFError, RuntimeError):
        return []   # пошкоджений архів уже позначає archive.check_zip

    remote: list[str] = []
    bad_links: list[str] = []
    dde = False

    with zf:
        names = zf.namelist()[:MAX_ENTRIES]
        if "[Content_Types].xml" not in names:
            return []  # це не документ Office

        macro_names = [n for n in names if n.lower().endswith("vbaproject.bin")]

        # зовнішні звязки, шаблони, обєкти, посилання
        for n in names:
            if not n.endswith(".rels"):
                continue
            for raw in _relationships(_read(zf, n)):
                a = {k.decode("latin-1").lower(): v.decode("utf-8", "ignore")
                     for k, v in ATTR_RE.findall(raw)}
                if a.get("targetmode", "").lower() != "external":
                    continue
                rtype = a.get("type", "").lower()
                target = a.get("target", "")
                if rtype.endswith(REMOTE_TYPES):
                    remote.append(target)
                elif rtype.endswith("externallinkpath") and target.lower().startswith(
                        ("http://", "https://", "\\\\", "//")):
                    remote.append(target)       # Excel тягне дані з книги в інтернеті або на мережевій папці
                elif rtype.endswith("hyperlink"):
                    why = bad_link_reason(target)
                    if why:
                        bad_links.append(f"{target[:60]} ({why})")

        # DDE у Word і Excel
        for n in names:
            if n.startswith("xl/externalLinks/") and n.endswith(".xml") and _has_dde_link(_read(zf, n)):
                dde = True
                break
        xlm = any(n.startswith("xl/macrosheets/") for n in names)           # макроси Excel 4.0, без VBA
        activex = any("/activex/" in n.lower() and n.lower().endswith(".bin") for n in names)
        ppt_run = False                                                    # кнопка в слайді запускає програму
        for n in [x for x in names if x.startswith("ppt/slides/") and x.endswith(".xml")][:MAX_XML_PARTS]:
            if b"ppaction://program" in _read(zf, n):
                ppt_run = True
                break
        bin_exec = []                                                      # справжній exe всередині вбудованого об'єкта
        for n in [x for x in names if "/embeddings/" in x and x.lower().endswith(".bin")][:10]:
            blob = _read(zf, n)
            if blob[:2] == b"MZ" or b"This program cannot be run" in blob:
                bin_exec.append(PurePosixPath(n).name)
        parts = 0
        for n in names:
            word = n.startswith("word/") and n.endswith(".xml")
            sheet = n.startswith("xl/worksheets/") and n.endswith(".xml")
            if not (word or sheet):
                continue
            parts += 1
            if parts > MAX_XML_PARTS:
                break
            data = _read(zf, n)
            if _has_dde(data, word):
                dde = True
                break

    embedded_exec = [
        PurePosixPath(n).name for n in names
        if "/embeddings/" in n and PurePosixPath(n).suffix.lower() in EXEC_EXTS
    ]

    findings: list[Finding] = []
    if macro_names:
        _, results = _olevba_scan(info.path)
        findings += macro_findings(results)
        ext = PurePath(info.name).suffix.lower().strip()
        if ext in NO_MACRO_EXTS:
            findings.append(Finding(
                "OFFICE_MACRO_HIDDEN_EXT", 20,
                f"Розширення {ext} обіцяє документ без макросів, "
                f"але всередині вони є"))
    if remote:
        findings.append(Finding(
            "OFFICE_REMOTE_CONTENT", 50,
            "Документ підтягує зовнішній вміст (шаблон або об'єкт) "
            f"із зовнішньої адреси: {remote[0][:80]}"))
    if bad_links:
        findings.append(Finding(
            "OFFICE_SUSPICIOUS_LINK", 30,
            "Підозрілі посилання: " + "; ".join(bad_links[:3])))
    if dde:
        findings.append(Finding(
            "OFFICE_DDE", 50,
            "У документі є поле DDE: так запускають команди без макросів"))
    if embedded_exec:
        findings.append(Finding(
            "OFFICE_EMBEDDED_EXEC", 60,
            f"У документі вкладено виконуваний файл: «{embedded_exec[0]}»"))
    elif bin_exec:
        findings.append(Finding(
            "OFFICE_EMBEDDED_EXEC", 60,
            f"Усередині вбудованого об'єкта «{bin_exec[0]}» лежить виконувана програма"))
    if xlm:
        findings.append(Finding(
            "OFFICE_XLM_MACRO", 50,
            "У книзі є аркуші макросів Excel 4.0: старий спосіб запускати код без VBA"))
    if activex:
        findings.append(Finding(
            "OFFICE_ACTIVEX", 30, "У документі є елементи ActiveX (запуск коду через елемент керування)"))
    if ppt_run:
        findings.append(Finding(
            "OFFICE_PPT_PROGRAM", 50, "Кнопка або посилання в презентації запускає програму"))
    return findings


def check_ole(info: FileInfo) -> list[Finding]:
    """Старі формати doc xls ppt. Макроси розбирає olevba."""
    has, results = _olevba_scan(info.path)
    return macro_findings(results) if has else []
