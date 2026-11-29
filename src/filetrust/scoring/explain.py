# Пояснення результату простою мовою.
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
    # файл вдає із себе щось інше
    "RTLO": MASK, "DOUBLE_EXT": MASK, "DISGUISED_EXEC": MASK,
    "TYPE_MISMATCH": MASK, "OFFICE_MACRO_HIDDEN_EXT": MASK,
    # код, який може виконатись
    "EXEC_FILE": CODE, "ARCHIVE_EXEC": CODE,
    "PDF_LAUNCH": CODE, "PDF_JAVASCRIPT": CODE, "PDF_AUTO_RUN": CODE,
    "PDF_OBFUSCATED": CODE, "PDF_EMBEDDED_EXEC": CODE,
    "OFFICE_MACRO": CODE, "OFFICE_MACRO_AUTOEXEC": CODE,
    "OFFICE_MACRO_SUSPICIOUS": CODE, "OFFICE_MACRO_IOC": CODE,
    "OFFICE_DDE": CODE, "OFFICE_EMBEDDED_EXEC": CODE,
    "HTML_SMUGGLING": CODE, "HTML_OBFUSCATED_JS": CODE,
    # крадіжка даних і підозрілі адреси
    "HTML_PASSWORD_FORM": PHISH, "HTML_FORM_EXTERNAL": PHISH,
    "HTML_REDIRECT": PHISH, "HTML_HIDDEN_IFRAME": PHISH,
    "HTML_SUSPICIOUS_LINK": PHISH, "PDF_SUSPICIOUS_LINK": PHISH,
    "OFFICE_SUSPICIOUS_LINK": PHISH, "OFFICE_REMOTE_CONTENT": PHISH,
    # структура контейнера
    "ARCHIVE_ENCRYPTED": CONT, "ARCHIVE_BOMB": CONT,
    "ARCHIVE_PATH_TRAVERSAL": CONT, "ARCHIVE_UNREADABLE": CONT,
    "PDF_EMBEDDED_FILE": CONT, "PDF_RICHMEDIA": CONT, "PDF_FORM_JS": OTHER,
    "PDF_FORM_JS": OTHER,   # JS лише форматує поля форми, інформаційно
    "LINK_PHISH_DB": PHISH, "LINK_TYPOSQUAT": PHISH, "LINK_SAFEBROWSING": PHISH,
    # картинки
    "IMAGE_HIDDEN_FILE": MASK, "IMAGE_TRAILING_DATA": CONT, "IMAGE_QR_LINK": PHISH,
    # виконувані файли Windows (PE)
    "LNK_SHELL": CODE, "LNK_ENCODED_CMD": CODE, "LNK_DOWNLOAD": PHISH, "LNK_LONG_ARGS": CODE,
    "LNK_ICON_SPOOF": MASK, "LNK_HIDDEN_WINDOW": CODE, "LNK_UNREADABLE": OTHER,
    "PE_PACKED": CODE, "PE_WX_SECTION": CODE, "PE_EP_ANOMALY": CODE, "PE_OVERLAY": OTHER,
    "PE_NO_SIGNATURE": OTHER, "PE_MALFORMED": OTHER, "PE_FEW_IMPORTS": CODE,
    "PE_INJECTION_APIS": CODE, "PE_DOWNLOADER_APIS": CODE, "PE_KEYLOG_APIS": CODE,
}


for _id in ("LINK_USERINFO", "LINK_IP", "LINK_SHORTENER", "LINK_PUNYCODE", "LINK_NO_TLS",
            "LINK_RISKY_TLD", "LINK_BRAND", "LINK_LONG_HOST", "LINK_TEXT_MISMATCH",
            "LINK_ODD_PORT"):
    _CATEGORY[_id] = PHISH
for _id in ("LINK_EXEC_DOWNLOAD", "LINK_DANGEROUS_SCHEME"):
    _CATEGORY[_id] = CODE

_CATEGORY.update({
    "RISKY_FILE": CODE, "ARCHIVE_RISKY": CODE, "TEXT_SCRIPT": CODE,
    "SVG_SCRIPT": CODE, "SVG_FOREIGN": OTHER,
    "RTF_EQUATION": CODE, "RTF_EMBEDDED_OBJECT": CODE, "RTF_LINKED_OBJECT": PHISH, "RTF_REMOTE_TEMPLATE": PHISH,
    "PDF_ENCRYPTED": CONT, "PDF_HIDDEN_OBJECTS": CONT, "PDF_XFA_SCRIPT": CODE,
    "PDF_SUBMIT_FORM": PHISH, "PDF_REMOTE_GOTO": PHISH, "PDF_UNC_PATH": PHISH,
    "OFFICE_XLM_MACRO": CODE, "OFFICE_ACTIVEX": CODE, "OFFICE_PPT_PROGRAM": CODE,
    "HTML_DATA_URI": CODE, "HTML_DANGEROUS_SCHEME": CODE, "HTML_PROTOCOL_HANDLER": CODE, "HTML_CLICKFIX": CODE,
})

_STORY = {
    MASK: "маскується під інший тип",
    CODE: "містить код, який може виконатись",
    PHISH: "веде на підозрілі адреси або збирає дані",
    CONT: "має ризиковий вміст чи структуру контейнера",
}


# Повертає категорію правила для групування у звіті.
def category_of(fid: str) -> str:
    if fid in _CATEGORY:
        return _CATEGORY[fid]
    if fid.startswith("CHAIN_"):
        return CHAIN
    if fid.startswith("ARCHIVE_"):          # знахідки назви всередині архіву
        return _CATEGORY.get(fid[len("ARCHIVE_"):], CONT)
    return OTHER


# Комбінації додають бали зверху, два слабкі сигнали разом небезпечніші за суму окремих.
def _chains(findings: list[Finding]) -> list[Finding]:
    ids = {f.id for f in findings}
    cats = {category_of(i) for i in ids}
    out = []
    if MASK in cats and CODE in cats:
        out.append(Finding(
            "CHAIN_MASK_CODE", 15,
            "Файл маскується під інший тип і водночас містить код, що виконується"))
    if "ARCHIVE_ENCRYPTED" in ids and cats & {MASK, CODE}:
        out.append(Finding(
            "CHAIN_LOCKED_PAYLOAD", 15,
            "Архів під паролем разом із підозрілим вмістом"))
    if PHISH in cats and CODE in cats:
        out.append(Finding(
            "CHAIN_PHISH_CODE", 10,
            "Підозрілі адреси разом із кодом "))
    return out


# Підсумок перевірки: загальний бал, вердикт, усі знахідки (разом із бонусами за комбінації),
# бали по категоріях і одне речення-висновок.
@dataclass
class Assessment:
    total: int
    verdict: str
    findings: list[Finding]                       # разом із комбінаціями
    categories: dict[str, int] = field(default_factory=dict)  # бали по категоріях
    story: str = ""


# Рахує підсумок. Додає бали, додає бонуси за небезпечні комбінації, вибирає вердикт.
def assess(findings: list[Finding]) -> Assessment:
    all_f = list(findings) + _chains(findings)
    total, verdict = score(all_f)
    cats: dict[str, int] = {}
    for f in all_f:
        c = category_of(f.id)
        cats[c] = cats.get(c, 0) + f.points
    parts = [_STORY[c] for c in (MASK, CODE, PHISH, CONT) if c in cats]
    story = ("Висновок. Файл " + ", ".join(parts) + ".") if parts else ""
    return Assessment(total, verdict, all_f, cats, story)
