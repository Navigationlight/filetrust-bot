"""Перегляд вмісту архіву без розпакування: список файлів, розміри, дати та оцінка безпеки."""

import html
import re
import time
import zipfile
from collections import OrderedDict
from pathlib import Path, PurePosixPath

from filetrust.analyzers.common import DOC_EXTS, EXEC_EXTS

MAX_ENTRIES = 5000        # скільки записів читаємо з архіву
KEEP = 80                 # скільки записів зберігаємо для показу
SHOW_CHARS = 3300         # межа довжини повідомлення зі списком
CACHE_SEC = 3600
CACHE_MAX = 300

RUN_EXTS = EXEC_EXTS | {".pif", ".dll", ".vhd", ".iso", ".wsf", ".jse", ".vbe", ".reg", ".chm", ".msix", ".appx", ".sh"}
ARCHIVE_EXTS = {".zip", ".7z", ".rar", ".gz", ".tar", ".iso", ".img", ".cab"}
MACRO_EXTS = {".docm", ".xlsm", ".pptm", ".xlam", ".dotm"}
BAD_CHARS = re.compile(r"[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")

ICON = {"bad": "🔴", "warn": "🟠", "note": "🟡", "ok": "✅"}
RANK = {"bad": 0, "warn": 1, "note": 2, "ok": 3}


def judge(name: str, encrypted: bool = False) -> tuple[str, str]:
    """Оцінює окремий запис архіву за назвою та ознакою шифрування."""
    parts = PurePosixPath(name.replace("\\", "/")).parts
    suffixes = [s.lower() for s in PurePosixPath(BAD_CHARS.sub("", name).rstrip(" .")).suffixes]
    ext = suffixes[-1] if suffixes else ""

    if ext in RUN_EXTS and len(suffixes) >= 2 and suffixes[-2] in DOC_EXTS:
        return "bad", "подвійне розширення, файл вдає документ"
    if ext in RUN_EXTS:
        return "bad", "виконуваний файл або скрипт"
    if ".." in parts or name.startswith(("/", "\\")) or (parts and ":" in parts[0]):
        return "warn", "шлях виходить за межі папки"
    if BAD_CHARS.search(name):
        return "warn", "у назві приховані символи"
    if ext in MACRO_EXTS:
        return "warn", "документ з макросами"
    if ext in ARCHIVE_EXTS:
        return "note", "вкладений архів"
    if encrypted:
        return "note", "під паролем, вміст не видно"
    return "ok", ""


def summarize(entries: list[tuple]) -> dict:
    """Формує зведену статистику та відсортований перелік файлів архіву."""
    files = [e for e in entries if not e[5]]
    dirs = {e[0].rstrip("/") for e in entries if e[5]}
    for e in files:
        dirs.update(str(p) for p in PurePosixPath(e[0].replace("\\", "/")).parents if str(p) not in (".", "/"))

    judged = [(e, *judge(e[0], e[4])) for e in files]
    counts = {k: sum(1 for j in judged if j[1] == k) for k in RANK}
    risky = [j for j in judged if RANK[j[1]] < 3][:40]
    calm = [j for j in judged if RANK[j[1]] == 3]
    keep = sorted(risky + calm[:KEEP - len(risky)], key=lambda j: (RANK[j[1]], j[0][0].lower()))

    biggest = max(files, key=lambda e: e[1], default=None)
    depth = max((len(PurePosixPath(e[0].replace("\\", "/")).parts) - 1 for e in files), default=0)
    unpacked = sum(e[1] for e in files)
    packed = sum(e[2] for e in files)

    return {
        "files": len(files),
        "dirs": len(dirs),
        "unpacked": unpacked,
        "packed": packed,
        "ratio": round(unpacked / packed, 1) if packed else 0,
        "depth": depth,
        "bad": counts["bad"],
        "warn": counts["warn"],
        "note": counts["note"],
        "ok": counts["ok"],
        "encrypted": sum(1 for e in files if e[4]),
        "biggest": [biggest[0], biggest[1]] if biggest else None,
        "cut": len(entries) >= MAX_ENTRIES,
        "items": [[e[0], e[1], e[2], e[3], lvl, why] for e, lvl, why in keep],
    }


def _zip_entries(path: Path) -> list[tuple] | None:
    """Читає каталог записів zip без розпакування."""
    try:
        with zipfile.ZipFile(path) as zf:
            out = []
            for item in zf.infolist()[:MAX_ENTRIES]:
                date_str = "%04d-%02d-%02d" % item.date_time[:3] if item.date_time[0] >= 1980 else ""
                out.append((
                    item.filename,
                    item.file_size,
                    item.compress_size,
                    date_str,
                    bool(item.flag_bits & 1),
                    item.is_dir(),
                ))
            return out
    except (zipfile.BadZipFile, NotImplementedError, ValueError, OSError, EOFError, RuntimeError):
        return None


def _7z_entries(path: Path) -> list[tuple] | None:
    """Читає каталог записів 7z. Якщо заголовки зашифровані, повертає None."""
    try:
        import py7zr
    except ImportError:
        return None

    try:
        with py7zr.SevenZipFile(path) as archive:
            if archive.needs_password():
                return None
            out = []
            for item in archive.list()[:MAX_ENTRIES]:
                date_str = ""
                try:
                    when = getattr(item, "creationtime", None)
                    when = when.datetime() if hasattr(when, "datetime") else when
                    date_str = when.strftime("%Y-%m-%d") if when else ""
                except Exception:
                    date_str = ""
                out.append((
                    item.filename,
                    int(item.uncompressed or 0),
                    int(item.compressed or 0),
                    date_str,
                    bool(getattr(item, "encrypted", False)),
                    bool(item.is_directory),
                ))
            return out
    except Exception as exc:
        if "password" in type(exc).__name__.lower():
            return None
        return []


def collect(path: Path, kind: str) -> dict | None:
    """Повертає підсумок і список записів архіву або None, якщо файл не прочитався."""
    if kind == "zip":
        entries = _zip_entries(path)
        return None if entries is None else summarize(entries)
    if kind == "7z":
        entries = _7z_entries(path)
        return {"locked": True, "items": []} if entries is None else summarize(entries)
    return None


def _size(n: int) -> str:
    """Форматує розмір у читабельних одиницях."""
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024 or unit == "ГБ":
            return f"{n} Б" if unit == "Б" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} Б"


def _date(d: str) -> str:
    """Перетворює дату YYYY-MM-DD у компактний формат ДД.ММ.РР."""
    return f"{d[8:10]}.{d[5:7]}.{d[2:4]}" if len(d) == 10 else ""


def _name(name: str, width: int) -> str:
    """Замінює невидимі символи на видимий маркер і скорочує задовгі шляхи."""
    shown = BAD_CHARS.sub("␣", name.replace("\\", "/"))
    if len(shown) > width:
        keep = width - 1
        shown = shown[:keep // 2] + "…" + shown[-(keep - keep // 2):]
    return shown


def render(file_name: str, listing: dict) -> str:
    """Будує HTML-повідомлення зі статистикою та списком вмісту архіву."""
    head = f"📂 <b>Вміст архіву</b>\n<code>{html.escape(_name(file_name, 40))}</code>"
    if listing.get("locked"):
        return head + "\n\n🔒 Архів зашифрований, список файлів недоступний без пароля."

    stats = [
        f"Файлів       {listing['files']}, папок {listing['dirs']}",
        f"Розпаковано  {_size(listing['unpacked'])}",
        f"Стиснуто     {_size(listing['packed'])}" + (f" (у {listing['ratio']} р.)" if listing["ratio"] else ""),
        f"Глибина      {listing['depth']}",
    ]
    if listing.get("biggest"):
        stats.append(f"Найбільший   {_name(listing['biggest'][0], 18)} {_size(listing['biggest'][1])}")

    verdict = []
    for lvl, label in (("bad", "небезпечних"), ("warn", "підозрілих"), ("note", "до уваги")):
        if listing[lvl]:
            verdict.append(f"{ICON[lvl]} {label} {listing[lvl]}")
    verdict.append(f"✅ без ознак {listing['ok']}")

    lines, size = [], 0
    for name, sz, _packed, date, lvl, _why in listing["items"]:
        row = f"{ICON[lvl]} {_name(name, 20):<20} {_size(sz):>8} {_date(date)}"
        if size + len(row) > SHOW_CHARS:
            break
        lines.append(row)
        size += len(row) + 1

    rest = listing["files"] - len(lines)
    out = [
        head,
        "<pre>" + html.escape("\n".join(stats)) + "</pre>",
        "  ".join(verdict),
        "<pre>" + html.escape("\n".join(lines)) + "</pre>",
    ]
    if rest > 0:
        out.append(f"і ще {rest} файлів без ознак або поза списком")

    reasons = sorted({(RANK[i[4]], i[5]) for i in listing["items"] if i[5]})[:4]
    if reasons:
        out.append(
            "Що знайдено\n"
            + "\n".join(
                f"{ICON['bad' if r == 0 else 'warn' if r == 1 else 'note']} {html.escape(t)}"
                for r, t in reasons
            )
        )
    if listing.get("cut"):
        out.append("Архів дуже великий, показано лише початок списку.")
    out.append("<i>Файли не розпаковувались, це лише перегляд імен.</i>")
    return "\n".join(out)


_CACHE: "OrderedDict[str, tuple[float, str]]" = OrderedDict()


def remember(key: str, text: str) -> None:
    """Зберігає сформований звіт вмісту архіву для показу за кнопкою."""
    _CACHE[key] = (time.time(), text)
    _CACHE.move_to_end(key)
    while len(_CACHE) > CACHE_MAX:
        _CACHE.popitem(last=False)


def recall(key: str) -> str | None:
    """Повертає збережений текст списку або None, якщо термін зберігання минув."""
    item = _CACHE.get(key)
    if not item or time.time() - item[0] > CACHE_SEC:
        _CACHE.pop(key, None)
        return None
    return item[1]
