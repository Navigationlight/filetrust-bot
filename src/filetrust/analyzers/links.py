"""Швидка перевірка адрес, знайдених усередині файлів (PDF, Office, HTML)."""

import ipaddress
from urllib.parse import urlparse

# Популярні скорочувачі. Вони ховають справжню адресу, куди веде посилання.
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly",
              "rebrand.ly", "ow.ly", "tiny.cc", "shorturl.at", "t.ly"}


def bad_link_reason(url: str) -> str | None:
    """Повертає причину, чому посилання підозріле, або `None`, якщо все гаразд."""
    try:
        host = urlparse(url.strip()).hostname
    except ValueError:
        return None
    if not host:
        return None
    host = host.lower()

    # Звичайні сайти мають домен, а шкідливі часто використовують голу IP адресу.
    try:
        ipaddress.ip_address(host)
        return "адреса IP замість домену"
    except ValueError:
        pass

    if host in SHORTENERS:
        return "скорочувач посилань"
    # Префікс xn-- означає *punycode*, тобто домен із незвичними символами,
    # які можуть підробляти знайомий бренд.
    if "xn--" in host:
        return "домен у punycode (можлива підміна символів)"
    return None
