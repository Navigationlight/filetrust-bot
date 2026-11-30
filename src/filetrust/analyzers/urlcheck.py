"""Перевірка посилань у повідомленнях і QR-кодах на фішинг, підміну бренду та шкідливі файли."""

import ipaddress
import re
from urllib.parse import urlsplit

from filetrust import intel
from filetrust.analyzers.common import EXEC_EXTS
from filetrust.analyzers.links import SHORTENERS
from filetrust.models import Finding

MAX_URLS = 10
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'«»]+", re.I)
SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
DOMAIN_TEXT_RE = re.compile(r"^(?:https?://)?((?:[\w\-]+\.)+[a-z]{2,})(?:[/:?#]|$)", re.I)

DANGEROUS_SCHEMES = ("javascript:", "data:", "vbscript:", "file:")
RISKY_TLDS = {
    "zip", "mov", "top", "xyz", "click", "tk", "ml", "ga", "cf", "gq",
    "icu", "cyou", "rest", "cfd", "sbs", "quest",
}

DOWNLOAD_EXTS = (EXEC_EXTS - {".js", ".com"}) | {".apk", ".iso", ".img", ".dmg"}
LOCAL_HOSTS = {"localhost", "example.com", "example.org", "example.net"}
LOCAL_TLDS = {"localhost", "test", "invalid", "example", "local"}
LEET = str.maketrans({"1": "l", "0": "o", "3": "e", "5": "s", "4": "a"})
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac"}

BRANDS = (
    "paypal", "google", "microsoft", "apple", "icloud", "amazon", "facebook",
    "instagram", "telegram", "whatsapp", "netflix", "binance", "monobank",
    "privatbank", "privat24", "novaposhta", "ukrposhta", "diia", "olx",
    "outlook", "office365", "youtube",
)

REAL_DOMAINS = {
    "google.com", "googleusercontent.com", "gstatic.com", "youtube.com", "youtu.be",
    "microsoft.com", "live.com", "office.com", "office365.com", "microsoftonline.com",
    "outlook.com", "apple.com", "icloud.com", "amazon.com", "amazonaws.com",
    "facebook.com", "fb.com", "instagram.com", "telegram.org", "t.me", "telegra.ph",
    "whatsapp.com", "netflix.com", "paypal.com", "binance.com", "olx.ua",
    "privatbank.ua", "privat24.ua", "monobank.ua", "novaposhta.ua", "ukrposhta.ua",
    "diia.gov.ua",
    "googleapis.com", "googleblog.com", "googlesource.com", "googletagmanager.com",
    "google-analytics.com", "gstatic.cn", "youtube-nocookie.com",
}


def _d(host: str) -> str:
    """Екранує крапки в домені, щоб Telegram не робив посилання клікабельним."""
    return host.replace(".", "[.]")


def registered_domain(host: str) -> str:
    """Повертає основний домен другого (або третього для co.uk/gov.ua) рівня."""
    labels = host.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def extract_urls(text: str, entities=None) -> list[tuple[str, str | None]]:
    """Витягує звичайні та приховані (text_link) посилання з тексту повідомлення."""
    found: dict[str, str | None] = {}
    for entity in entities or []:
        try:
            if entity.type == "text_link" and entity.url:
                found.setdefault(entity.url, entity.extract_from(text))
            elif entity.type == "url":
                found.setdefault(entity.extract_from(text), None)
        except Exception:
            continue
    for match in URL_RE.finditer(text or ""):
        found.setdefault(match.group(0).rstrip(".,;:!?)]}"), None)
    return list(found.items())[:MAX_URLS]


def check_url(url: str, shown: str | None = None) -> list[Finding]:
    """Перевіряє URL на ознаки фішингу, підміни домену, небезпечних схем і файлів."""
    url = url.strip()
    low = url.lower()
    if low.startswith(DANGEROUS_SCHEMES):
        return [Finding(
            "LINK_DANGEROUS_SCHEME",
            60,
            "Посилання виконує код або відкриває локальний файл",
        )]

    explicit = bool(SCHEME_RE.match(url))
    try:
        parts = urlsplit(url if explicit else "https://" + url)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return []

    if not host:
        return []

    if host in LOCAL_HOSTS or host.rsplit(".", 1)[-1] in LOCAL_TLDS:
        return []

    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_private or ip.is_unspecified:
            return []
    except ValueError:
        pass

    out: list[Finding] = []
    reg = registered_domain(host)
    tld = host.rsplit(".", 1)[-1]
    intel_db = intel.get()
    out += intel_db.findings(host, url, reg)

    if "@" in parts.netloc:
        out.append(Finding(
            "LINK_USERINFO",
            50,
            f"У адресі є символ @, справжній сайт {_d(host)}, а текст перед ним є маскуванням",
        ))

    try:
        ipaddress.ip_address(host)
        out.append(Finding("LINK_IP", 35, "Адреса IP замість домену"))
    except ValueError:
        has_ascii = any("a" <= c <= "z" for c in host)
        has_non_ascii = any(ord(c) > 127 for c in host)
        if "xn--" in host or (has_ascii and has_non_ascii):
            out.append(Finding(
                "LINK_PUNYCODE",
                35,
                "Домен із незвичними символами, літери можуть бути підмінені на схожі",
            ))
        if host in SHORTENERS:
            out.append(Finding(
                "LINK_SHORTENER",
                30,
                "Скорочене посилання, не видно кінцеву адресу переходу",
            ))
        if tld in RISKY_TLDS:
            out.append(Finding(
                "LINK_RISKY_TLD",
                15,
                f"Зона .{tld} часто використовується у шахрайських сайтах",
            ))

        norm = host.translate(LEET).replace("-", "")
        for brand in BRANDS:
            hit = brand in host or (len(brand) >= 5 and brand in norm)
            if hit and reg not in REAL_DOMAINS and not intel_db.is_popular(reg):
                label = reg.split(".")[0]
                if label == brand and tld not in RISKY_TLDS:
                    continue
                out.append(Finding(
                    "LINK_BRAND",
                    40,
                    f"Схоже на підробку {brand}, але справжній домен {_d(reg)}",
                ))
                break

        if host.count(".") >= 4 or len(host) > 60 or host.count("-") >= 4:
            out.append(Finding(
                "LINK_LONG_HOST",
                15,
                "Дуже довга або заплутана назва сайту",
            ))

    if low.startswith("http://"):
        out.append(Finding("LINK_NO_TLS", 10, "Без шифрування (http), дані видно в мережі"))
    if port not in (None, 80, 443):
        out.append(Finding("LINK_ODD_PORT", 10, f"Нестандартний порт {port}"))

    path = parts.path.lower()
    if any(path.endswith(ext) for ext in DOWNLOAD_EXTS):
        out.append(Finding(
            "LINK_EXEC_DOWNLOAD",
            40,
            "Посилання веде на завантаження виконуваного файлу",
        ))

    if shown:
        match = DOMAIN_TEXT_RE.match(shown.strip())
        if match and registered_domain(match.group(1).lower()) != reg:
            out.append(Finding(
                "LINK_TEXT_MISMATCH",
                50,
                f"Текст показує {_d(match.group(1))}, а посилання веде на {_d(host)}",
            ))

    return out
