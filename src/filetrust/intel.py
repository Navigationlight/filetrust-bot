"""Локальні бази для перевірки посилань: відомі фішингові списки та рейтинг популярних доменів."""

import logging
import os
import string
import time
from pathlib import Path

from filetrust.models import Finding

log = logging.getLogger(__name__)

TOP_POPULAR = 100_000  # домен із цього топу вважаємо легітимним
TOP_TYPO = 10_000      # із цим топом порівнюємо домени на підробку з помилкою в літері
STALE_DAYS = 14
ALPHABET = string.ascii_lowercase + string.digits + "-"

RISKY = {
    "top", "xyz", "click", "cfd", "sbs", "icu", "cyou", "quest",
    "rest", "tk", "ml", "ga", "cf", "gq", "zip", "mov",
}

PLATFORMS = (
    "blogspot.com", "github.io", "gitlab.io", "herokuapp.com", "netlify.app",
    "vercel.app", "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
    "weebly.com", "wixsite.com", "000webhostapp.com", "azurewebsites.net",
    "azureedge.net", "cloudfront.net", "s3.amazonaws.com", "appspot.com",
    "sites.google.com", "forms.gle", "notion.site", "godaddysites.com",
    "glitch.me", "repl.co", "ngrok.io", "ngrok-free.app",
    "trycloudflare.com", "r2.dev", "myshopify.com", "carrd.co",
)


def _lines(path: Path):
    """Читає текстовий файл по рядках, пропускаючи коментарі та порожні рядки."""
    if not path.exists():
        return
    with path.open(encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip().lower()
            if line and not line.startswith("#"):
                yield line


def norm_url(url: str) -> str:
    """Зводить адресу до канонічного вигляду для пошуку в локальних базах."""
    normalized = url.strip().lower().split("#", 1)[0]
    for prefix in ("https://", "http://"):
        if normalized.startswith(prefix):
            normalized = normalized[len(prefix):]
    return normalized.rstrip("/")


def on_platform(host: str) -> bool:
    """Перевіряє, чи належить хост до безкоштовного хостингу або хмарної платформи."""
    return any(host == p or host.endswith("." + p) for p in PLATFORMS)


class Intel:
    """Сховище локальних списків фішингу та рейтингу Tranco без мережевих запитів."""

    def __init__(self, folder: str | Path | None):
        """Завантажує локальні бази з вказаної папки, якщо вона існує."""
        self.folder = Path(folder) if folder else None
        self.phish_domains: set[str] = set()
        self.phish_urls: set[str] = set()
        self.rank: dict[str, int] = {}
        self.typo_pool: set[str] = set()
        self.loaded_at = 0.0
        if self.folder:
            self._load()

    def _load(self) -> None:
        """Зчитує файли фішингових доменів, посилань та популярних сайтів у пам'ять."""
        folder = self.folder
        self.phish_domains = set(_lines(folder / "phishing-domains-ACTIVE.txt"))
        self.phish_urls = {norm_url(x) for x in _lines(folder / "phishing-links-ACTIVE.txt")}

        for line in _lines(folder / "top-1m.csv"):
            rank, _, dom = line.partition(",")
            if rank.isdigit() and dom and int(rank) <= TOP_POPULAR:
                self.rank[dom] = int(rank)

        self.typo_pool = {dom for dom, r in self.rank.items() if r <= TOP_TYPO and len(dom) >= 7}
        self.loaded_at = time.time()
        log.info(
            "intel: фішинг доменів %d, адрес %d, Tranco %d",
            len(self.phish_domains),
            len(self.phish_urls),
            len(self.rank),
        )

    @property
    def active(self) -> bool:
        """Показує, чи завантажено хоча б одну локальну базу."""
        return bool(self.phish_domains or self.phish_urls or self.rank)

    def stale(self) -> bool:
        """Перевіряє, чи не застаріли файли баз понад встановлений ліміт днів."""
        if not self.folder or not self.folder.exists():
            return False
        files = [p for p in self.folder.glob("*") if p.is_file()]
        return bool(files) and time.time() - min(p.stat().st_mtime for p in files) > STALE_DAYS * 86400

    def is_popular(self, reg: str) -> bool:
        """Перевіряє, чи входить домен до топу популярних і не є публічним хостингом."""
        return reg in self.rank and not on_platform(reg)

    def phish(self, host: str, url: str) -> bool:
        """Шукає точну адресу, хост або батьківський домен у базі відомого фішингу."""
        if norm_url(url) in self.phish_urls or host in self.phish_domains:
            return True
        parts = host.split(".")
        for i in range(1, len(parts) - 1):
            parent = ".".join(parts[i:])
            if parent in self.phish_domains and not self.is_popular(parent) and not on_platform(parent):
                return True
        return False

    def typosquat(self, reg: str) -> str | None:
        """Шукає популярний домен, що відрізняється на одну правку або зону."""
        if not self.typo_pool or reg in self.rank or on_platform(reg) or len(reg) < 7:
            return None

        label, _, tld = reg.partition(".")
        for variant in _edits1(label):
            cand = f"{variant}.{tld}"
            if cand in self.typo_pool:
                return cand

        if tld in RISKY and len(label) >= 5:
            for cand in self.typo_pool:
                if cand.partition(".")[0] == label:
                    return cand

        return None

    def findings(self, host: str, url: str, reg: str) -> list[Finding]:
        """Формує перелік знахідок зі списків репутації для вказаної адреси."""
        out: list[Finding] = []
        if self.phish(host, url):
            out.append(Finding("LINK_PHISH_DB", 80, "Ця адреса є у списку відомого фішингу Phishing.Database"))
        elif (hit := self.typosquat(reg)):
            out.append(Finding("LINK_TYPOSQUAT", 40, f"Домен майже збігається з популярним {hit}, схоже на підробку"))
        return out


def _edits1(word: str):
    """Генерує всі рядки на відстані редагування 1 від вихідного слова."""
    n = len(word)
    for i in range(n):
        yield word[:i] + word[i + 1:]
    for i in range(n - 1):
        yield word[:i] + word[i + 1] + word[i] + word[i + 2:]
    for i in range(n):
        for ch in ALPHABET:
            if ch != word[i]:
                yield word[:i] + ch + word[i + 1:]
    for i in range(n + 1):
        for ch in ALPHABET:
            yield word[:i] + ch + word[i:]


_default: Intel | None = None


def get() -> Intel:
    """Повертає спільний екземпляр локальних баз, створюючи його за потреби."""
    global _default
    if _default is None:
        _default = Intel(os.getenv("INTEL_DIR", "data/intel"))
    return _default


def set_default(intel: Intel | None) -> None:
    """Підміняє спільний екземпляр баз (використовується в тестах)."""
    global _default
    _default = intel
