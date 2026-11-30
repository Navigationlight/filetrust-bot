"""Швидка перевірка адрес, знайдених усередині документів PDF, Office та HTML."""

import ipaddress
from urllib.parse import urlparse

# Популярні сервіси скорочення посилань, які приховують кінцеву адресу.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly",
    "rebrand.ly", "ow.ly", "tiny.cc", "shorturl.at", "t.ly",
}


def bad_link_reason(url: str) -> str | None:
    """Повертає причину підозрілості посилання або None, якщо ознак підміни немає."""
    raw = url.strip()
    if not raw:
        return None
    try:
        parsed = urlparse(raw if "://" in raw else "//" + raw)
        host = parsed.hostname
    except ValueError:
        return None
    if not host:
        return None
    host = host.lower()

    try:
        ipaddress.ip_address(host)
        return "адреса IP замість домену"
    except ValueError:
        pass

    if host in SHORTENERS:
        return "скорочувач посилань"

    if "xn--" in host:
        return "домен у punycode (можлива підміна символів)"

    return None
