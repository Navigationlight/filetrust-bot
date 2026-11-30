"""Групування знахідок за категоріями, виявлення небезпечних комбінацій та формування висновку."""

from dataclasses import dataclass, field

from filetrust.models import Finding
from filetrust.scoring.engine import score

MASK = "Маскування"
CODE = "Виконання коду"
PHISH = "Фішинг"
CONT = "Контейнер"
CHAIN = "Комбінація"
OTHER = "Інше"
ORDER = [MASK, CODE, PHISH, CONT, OTHER, CHAIN]

_CATEGORY = {
    # Маскування під інший формат
    "RTLO": MASK,
    "DOUBLE_EXT": MASK,
    "DISGUISED_EXEC": MASK,
    "TYPE_MISMATCH": MASK,
    "OFFICE_MACRO_HIDDEN_EXT": MASK,
    "IMAGE_HIDDEN_FILE": MASK,
    "LNK_ICON_SPOOF": MASK,
    # Виконуваний код та скрипти
    "EXEC_FILE": CODE,
    "RISKY_FILE": CODE,
    "ARCHIVE_EXEC": CODE,
    "ARCHIVE_RISKY": CODE,
    "TEXT_SCRIPT": CODE,
    "SVG_SCRIPT": CODE,
    "PDF_LAUNCH": CODE,
    "PDF_JAVASCRIPT": CODE,
    "PDF_AUTO_RUN": CODE,
    "PDF_OBFUSCATED": CODE,
    "PDF_EMBEDDED_EXEC": CODE,
    "PDF_XFA_SCRIPT": CODE,
    "OFFICE_MACRO": CODE,
    "OFFICE_MACRO_AUTOEXEC": CODE,
    "OFFICE_MACRO_SUSPICIOUS": CODE,
    "OFFICE_MACRO_IOC": CODE,
    "OFFICE_XLM_MACRO": CODE,
    "OFFICE_ACTIVEX": CODE,
    "OFFICE_PPT_PROGRAM": CODE,
    "OFFICE_DDE": CODE,
    "OFFICE_EMBEDDED_EXEC": CODE,
    "RTF_EQUATION": CODE,
    "RTF_EMBEDDED_OBJECT": CODE,
    "HTML_SMUGGLING": CODE,
    "HTML_OBFUSCATED_JS": CODE,
    "HTML_DATA_URI": CODE,
    "HTML_DANGEROUS_SCHEME": CODE,
    "HTML_PROTOCOL_HANDLER": CODE,
    "HTML_CLICKFIX": CODE,
    "LNK_SHELL": CODE,
    "LNK_ENCODED_CMD": CODE,
    "LNK_LONG_ARGS": CODE,
    "LNK_HIDDEN_WINDOW": CODE,
    "PE_PACKED": CODE,
    "PE_WX_SECTION": CODE,
    "PE_EP_ANOMALY": CODE,
    "PE_FEW_IMPORTS": CODE,
    "PE_INJECTION_APIS": CODE,
    "PE_DOWNLOADER_APIS": CODE,
    "PE_KEYLOG_APIS": CODE,
    "LINK_EXEC_DOWNLOAD": CODE,
    "LINK_DANGEROUS_SCHEME": CODE,
    # Фішинг та зовнішні загрози
    "HTML_PASSWORD_FORM": PHISH,
    "HTML_FORM_EXTERNAL": PHISH,
    "HTML_REDIRECT": PHISH,
    "HTML_HIDDEN_IFRAME": PHISH,
    "HTML_SUSPICIOUS_LINK": PHISH,
    "PDF_SUSPICIOUS_LINK": PHISH,
    "PDF_SUBMIT_FORM": PHISH,
    "PDF_REMOTE_GOTO": PHISH,
    "PDF_UNC_PATH": PHISH,
    "OFFICE_SUSPICIOUS_LINK": PHISH,
    "OFFICE_REMOTE_CONTENT": PHISH,
    "RTF_LINKED_OBJECT": PHISH,
    "RTF_REMOTE_TEMPLATE": PHISH,
    "IMAGE_QR_LINK": PHISH,
    "LNK_DOWNLOAD": PHISH,
    "LINK_PHISH_DB": PHISH,
    "LINK_TYPOSQUAT": PHISH,
    "LINK_SAFEBROWSING": PHISH,
    "LINK_USERINFO": PHISH,
    "LINK_IP": PHISH,
    "LINK_SHORTENER": PHISH,
    "LINK_PUNYCODE": PHISH,
    "LINK_NO_TLS": PHISH,
    "LINK_RISKY_TLD": PHISH,
    "LINK_BRAND": PHISH,
    "LINK_LONG_HOST": PHISH,
    "LINK_TEXT_MISMATCH": PHISH,
    "LINK_ODD_PORT": PHISH,
    # Особливості контейнера
    "ARCHIVE_ENCRYPTED": CONT,
    "ARCHIVE_BOMB": CONT,
    "ARCHIVE_PATH_TRAVERSAL": CONT,
    "ARCHIVE_UNREADABLE": CONT,
    "PDF_EMBEDDED_FILE": CONT,
    "PDF_RICHMEDIA": CONT,
    "PDF_ENCRYPTED": CONT,
    "PDF_HIDDEN_OBJECTS": CONT,
    "IMAGE_TRAILING_DATA": CONT,
    # Інформаційні ознаки
    "PDF_FORM_JS": OTHER,
    "SVG_FOREIGN": OTHER,
    "LNK_UNREADABLE": OTHER,
    "PE_OVERLAY": OTHER,
    "PE_NO_SIGNATURE": OTHER,
    "PE_MALFORMED": OTHER,
}

_STORY = {
    MASK: "маскується під інший тип",
    CODE: "містить код, який може виконатись",
    PHISH: "веде на підозрілі адреси або збирає дані",
    CONT: "має ризиковий вміст чи структуру контейнера",
}


def category_of(fid: str) -> str:
    """Повертає категорію правила для групування знахідок у звіті."""
    if fid in _CATEGORY:
        return _CATEGORY[fid]
    if fid.startswith("CHAIN_"):
        return CHAIN
    if fid.startswith("ARCHIVE_"):
        return _CATEGORY.get(fid[len("ARCHIVE_"):], CONT)
    return OTHER


def _chains(findings: list[Finding]) -> list[Finding]:
    """Додає бонусні бали, коли поєднуються кілька небезпечних ознак різних типів."""
    ids = {f.id for f in findings}
    cats = {category_of(i) for i in ids}
    out: list[Finding] = []

    if MASK in cats and CODE in cats:
        out.append(Finding(
            "CHAIN_MASK_CODE",
            15,
            "Файл маскується під інший тип і водночас містить код, що виконується",
        ))
    if "ARCHIVE_ENCRYPTED" in ids and cats & {MASK, CODE}:
        out.append(Finding(
            "CHAIN_LOCKED_PAYLOAD",
            15,
            "Архів під паролем разом із підозрілим вмістом",
        ))
    if PHISH in cats and CODE in cats:
        out.append(Finding(
            "CHAIN_PHISH_CODE",
            10,
            "Підозрілі адреси разом із виконуваним кодом",
        ))
    return out


@dataclass
class Assessment:
    """Підсумкова оцінка перевірки файлу або посилання."""

    total: int
    verdict: str
    findings: list[Finding]
    categories: dict[str, int] = field(default_factory=dict)
    story: str = ""


def assess(findings: list[Finding]) -> Assessment:
    """Обчислює підсумковий ризик з урахуванням комбінацій та формує текстовий висновок."""
    all_findings = list(findings) + _chains(findings)
    total, verdict = score(all_findings)

    cats: dict[str, int] = {}
    for finding in all_findings:
        cat = category_of(finding.id)
        cats[cat] = cats.get(cat, 0) + finding.points

    parts = [_STORY[c] for c in (MASK, CODE, PHISH, CONT) if c in cats]
    story = ("Висновок. Файл " + ", ".join(parts) + ".") if parts else ""
    return Assessment(total, verdict, all_findings, cats, story)
