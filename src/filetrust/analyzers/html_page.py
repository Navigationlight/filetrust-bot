"""Перевірка HTML-сторінок на фішинг, приховані перенаправлення та HTML smuggling."""

import re
from html.parser import HTMLParser

from filetrust.analyzers.links import bad_link_reason
from filetrust.models import FileInfo, Finding

MAX_READ = 5 * 1024 * 1024
MAX_TAG_LEN = 4096
MAX_PARSE_CHARS = 400_000   # обмежуємо обсяг для парсера, щоб не гальмувати на великих файлах

BASE64_RE = re.compile(r"[A-Za-z0-9+/=]{2000,}")
JS_REDIRECT_RE = re.compile(r"""location(?:\.href)?\s*=\s*["'](https?://[^"']+)["']""")
JS_REPLACE_RE = re.compile(r"""location\.replace\(\s*["'](https?://[^"']+)["']""")
REFRESH_RE = re.compile(r"""url\s*=\s*["']?([^"']+)""", re.I)
DATA_URI_RE = re.compile(r"""(?:src|href|data)\s*=\s*["']?\s*data:(?:text/html|application/|image/svg)""")
JS_SCHEME_RE = re.compile(r"javascript:[^\"'>\s]{0,200}(?:eval|atob|document\.cookie|fetch|xmlhttp)")
PROTOCOL_RE = re.compile(r"\b(?:ms-msdt|search-ms|ms-officecmd|ms-appinstaller|ms-search):")
CLICKFIX_RE = re.compile(r"powershell|mshta|cmd(?:\.exe)?\s*/c|wscript|rundll32")
CLICKFIX_STRONG_RE = re.compile(
    r"-enc\b|-encodedcommand|-w(?:indowstyle)?\s+hidden|invoke-expression|\biex\b|downloadstring|mshta\s+https?:"
)
OBFUSCATION_MARKERS = ("eval(", "unescape(", "fromcharcode", "atob(")


def _is_external(url: str) -> bool:
    """Перевіряє, чи веде адреса на зовнішній ресурс."""
    return url.strip().lower().startswith(("http://", "https://", "//"))


def _sanitize(text: str) -> str:
    """Екранує надто довгі або невалідні теги за лінійний час перед розбором HTML."""
    parts = text.split("<")
    out = [parts[0]]
    for frag in parts[1:]:
        c, c2 = frag[:1], frag[1:2]
        is_tag = (c.isascii() and c.isalpha()) or (c == "/" and c2.isascii() and c2.isalpha())
        gt = frag.find(">") if is_tag else -1
        out.append(("<" if 0 < gt <= MAX_TAG_LEN else "&lt;") + frag)
    return "".join(out)


class _Scan(HTMLParser):
    """Збирає форми, посилання, приховані фрейми та скрипти без виконання коду."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.password_inputs = 0
        self.form_actions: list[str] = []
        self.links: list[str] = []
        self.hidden_iframes = 0
        self.refresh_urls: list[str] = []
        self.scripts: list[str] = []
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        attrs_map = {k.lower(): (v or "") for k, v in attrs}
        if tag == "input" and attrs_map.get("type", "").lower() == "password":
            self.password_inputs += 1
        elif tag == "form" and attrs_map.get("action"):
            self.form_actions.append(attrs_map["action"])
        elif tag == "a" and attrs_map.get("href"):
            self.links.append(attrs_map["href"])
        elif tag == "iframe":
            style = attrs_map.get("style", "").replace(" ", "").lower()
            w = attrs_map.get("width", "").strip().lower().rstrip("px")
            h = attrs_map.get("height", "").strip().lower().rstrip("px")
            if (
                w in ("0", "1")
                or h in ("0", "1")
                or "display:none" in style
                or "visibility:hidden" in style
            ):
                self.hidden_iframes += 1
        elif tag == "meta" and attrs_map.get("http-equiv", "").lower() == "refresh":
            match = REFRESH_RE.search(attrs_map.get("content", ""))
            if match:
                self.refresh_urls.append(match.group(1).strip())
        elif tag == "script":
            self._in_script = True

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            self.scripts.append(data)


def check_html(info: FileInfo) -> list[Finding]:
    """Аналізує HTML-сторінку на ознаки фішингу, обфускації та прихованого завантаження."""
    try:
        with info.path.open("rb") as f:
            text = f.read(MAX_READ).decode("utf-8", errors="ignore")
    except OSError:
        return []

    scan = _Scan()
    try:
        sanitized = _sanitize(text)
        if sanitized:
            scan.feed(sanitized[:MAX_PARSE_CHARS])
            scan.close()
    except Exception:
        pass

    js = "\n".join(scan.scripts)
    low = js.lower()
    findings: list[Finding] = []

    if scan.password_inputs:
        findings.append(Finding(
            "HTML_PASSWORD_FORM",
            40,
            "На сторінці є поле для пароля, ознака підробної форми входу",
        ))

    external = [a for a in scan.form_actions if _is_external(a)]
    if external:
        findings.append(Finding(
            "HTML_FORM_EXTERNAL",
            40,
            f"Форма надсилає дані на зовнішню адресу {external[0][:80]}",
        ))

    blob = "new blob" in low and any(
        k in low for k in ("createobjecturl", "mssaveblob", "mssaveoropenblob")
    )
    if blob and ("atob(" in low or BASE64_RE.search(js)):
        findings.append(Finding(
            "HTML_SMUGGLING",
            60,
            "Сторінка збирає файл у браузері через JavaScript (HTML smuggling)",
        ))

    if sum(m in low for m in OBFUSCATION_MARKERS) >= 2:
        findings.append(Finding(
            "HTML_OBFUSCATED_JS",
            30,
            "JavaScript схожий на заплутаний (обфускований)",
        ))

    redirects = [u for u in scan.refresh_urls if _is_external(u)]
    for rx in (JS_REDIRECT_RE, JS_REPLACE_RE):
        redirects += [m.group(1) for m in rx.finditer(js)]
    if redirects:
        findings.append(Finding(
            "HTML_REDIRECT",
            30,
            f"Сторінка перенаправляє на зовнішню адресу {redirects[0][:80]}",
        ))

    if scan.hidden_iframes:
        findings.append(Finding(
            "HTML_HIDDEN_IFRAME",
            30,
            "На сторінці є прихований вбудований фрейм",
        ))

    reasons = []
    for url in scan.links + scan.form_actions + redirects:
        why = bad_link_reason(url)
        if why:
            reasons.append(f"{url[:60]} ({why})")
    if reasons:
        findings.append(Finding(
            "HTML_SUSPICIOUS_LINK",
            30,
            "Підозрілі посилання, " + "; ".join(reasons[:3]),
        ))

    # Перевіряємо весь прочитаний текст, щоб код не сховали за межами вікна парсера.
    raw = text.lower()
    if DATA_URI_RE.search(raw):
        findings.append(Finding(
            "HTML_DATA_URI",
            40,
            "Сторінка вбудовує код через data URI, так часто ховають фішингову форму",
        ))
    if "vbscript:" in raw or JS_SCHEME_RE.search(raw):
        findings.append(Finding(
            "HTML_DANGEROUS_SCHEME",
            40,
            "У посиланні схована команда через vbscript або javascript",
        ))
    if PROTOCOL_RE.search(raw):
        findings.append(Finding(
            "HTML_PROTOCOL_HANDLER",
            50,
            "Сторінка викликає системну програму через спеціальний протокол (ms-msdt, search-ms)",
        ))
    if ("clipboard" in raw or "execcommand" in raw) and CLICKFIX_RE.search(raw):
        strong = CLICKFIX_STRONG_RE.search(raw) is not None
        findings.append(Finding(
            "HTML_CLICKFIX",
            60 if strong else 35,
            "Сторінка копіює команду в буфер обміну, так змушують запустити шкідливий код вручну",
        ))

    return findings
