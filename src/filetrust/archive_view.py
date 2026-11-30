"""Перегляд структури архіву без розпакування файлів на диск."""

import html
import tarfile
import time
import zipfile
from pathlib import Path, PurePosixPath

from filetrust.analyzers.common import EXEC_EXTS, RISKY_EXTS, check_name

KEEP = 30
MAX_ENTRIES = 5000
TTL = 3600

_CACHE: dict[str, tuple[float, str]] = {}

_BIDI_CHARS = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0xFEFF],
    None,
)

_WARN_EXTS = {
    ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm",
    ".doc", ".xls", ".ppt", ".rtf", ".lnk", ".html", ".htm", ".svg",
}
_ARCHIVE_EXTS = {".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".iso", ".img"}
_ORDER = {"bad": 0, "warn": 1, "note": 2, "ok": 3}
_ICON = {"bad": "🔴", "warn": "🟡", "note": "🔵", "ok": "⚪"}

_ARCHIVE_EXTS = {
    ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".iso", ".img",
}

_LEVEL_ORDER = {"bad": 0, "warn": 1, "note": 2, "ok": 3}
_LEVEL_ICON = {"bad": "🔴", "warn": "🟡", "note": "🔵", "ok": "⚪"}


def remember(key: str, text: str) -> None:
    """Зберігає сформований перегляд архіву у тимчасовому кеші."""
    now = time.time()
    if len(_CACHE) > 200:
        expired = [k for k, (ts, _) in _CACHE.items() if now - ts > TTL]
        for k in expired:
            _CACHE.pop(k, None)
    _CACHE[key] = (now, text)


def recall(key: str) -> str | None:
    """Повертає збережений перегляд архіву або None, якщо запис застарів."""
    item = _CACHE.get(key)
    if item is None:
        return None
    ts, text = item
    if time.time() - ts > TTL:
        _CACHE.pop(key, None)
        return None
    return text


def _name(raw: str, limit: int = 40) -> str:
    """Очищує ім'я файлу від символів керування та скорочує до limit."""
    cleaned = "".join(ch for ch in raw.translate(_BIDI_CHARS) if ord(ch) >= 32)
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: max(1, limit - 1)] + "…"


def judge(entry_name: str, encrypted: bool = False) -> tuple[str, str]:
    """Оцінює окремий запис в архіві: повертає (рівень, пояснення)."""
    norm = entry_name.replace("\\", "/")
    base = PurePosixPath(norm).name
    is_traversal = (
        norm.startswith("/")
        or ".." in norm.split("/")
        or (len(norm) > 1 and norm[1] == ":")
    )

    findings = check_name(base)
    ids = {f.id for f in findings}
    ext = PurePosixPath(base).suffix.lower()

    if "DOUBLE_EXT" in ids:
        return ("bad", "подвійне розширення")
    if "RTLO" in ids:
        if ext in (EXEC_EXTS | RISKY_EXTS):
            return ("bad", "маскування символом RTLO")
        return ("warn", "символ зміни напрямку тексту")
    if ext in (EXEC_EXTS | RISKY_EXTS):
        return ("bad", f"виконуваний або ризиковий файл ({ext})")
    if is_traversal:
        return ("warn", "вихід за межі папки (../)")
    if ext in _WARN_EXTS:
        return ("warn", f"формат із можливими скриптами або макросами ({ext})")
    if ext in _ARCHIVE_EXTS:
        return ("note", "вкладений архів або образ")
    if encrypted:
        return ("note", "захищено паролем")
    return ("ok", "")


def _build_summary(
    raw_entries: list[tuple[str, int, str, bool, bool]],
    archive_size: int,
    packed_total: int | None = None,
) -> dict:
    """Збирає зведену статистику та відсортований список файлів архіву."""
    dirs: set[str] = set()
    seen_files: set[str] = set()
    counts = {"bad": 0, "warn": 0, "note": 0, "ok": 0}
    items: list[tuple[str, int, str, str, str]] = []
    unpacked = 0
    max_depth = 0
    biggest: tuple[str, int] | None = None

    for raw_name, size, date_str, is_dir, encrypted in raw_entries[:MAX_ENTRIES]:
        norm = raw_name.replace("\\", "/").strip("/")
        if not norm:
            continue
        parts = [p for p in norm.split("/") if p and p != "."]
        if is_dir:
            dirs.add("/".join(parts))
            max_depth = max(max_depth, len(parts))
            continue

        for i in range(1, len(parts)):
            dirs.add("/".join(parts[:i]))
        max_depth = max(max_depth, max(0, len(parts) - 1))

        if norm in seen_files:
            continue
        seen_files.add(norm)

        safe_size = max(int(size), 0)
        unpacked += safe_size
        if biggest is None or safe_size > biggest[1]:
            biggest = (norm, safe_size)

        level, reason = judge(norm, encrypted=encrypted)
        counts[level] += 1
        items.append((norm, safe_size, date_str, reason, level))

    items.sort(key=lambda row: _LEVEL_ORDER[row[4]])
    packed = packed_total if (packed_total and packed_total > 0) else max(archive_size, 1)

    return {
        "files": len(seen_files),
        "dirs": len(dirs),
        "depth": max_depth,
        "bad": counts["bad"],
        "warn": counts["warn"],
        "note": counts["note"],
        "ok": counts["ok"],
        "packed": packed,
        "unpacked": unpacked,
        "ratio": round(unpacked / max(packed, 1), 1),
        "biggest": biggest,
        "items": items[:KEEP],
    }


def collect(path: Path, kind: str) -> dict | None:
    """Читає каталог записів архіву (zip, 7z, tar, gz) без розпакування."""
    try:
        archive_size = path.stat().st_size
    except OSError:
        return None

    if kind == "zip":
        try:
            with zipfile.ZipFile(path) as zf:
                raw_entries = []
                packed_total = 0
                for item in zf.infolist()[:MAX_ENTRIES]:
                    y, m, d = item.date_time[:3]
                    date_str = f"{y:04d}-{m:02d}-{d:02d}" if y >= 1980 else ""
                    is_dir = item.is_dir()
                    if not is_dir:
                        packed_total += max(item.compress_size, 0)
                    raw_entries.append((
                        item.filename,
                        item.file_size,
                        date_str,
                        is_dir,
                        bool(item.flag_bits & 0x1),
                    ))
            return _build_summary(raw_entries, archive_size, packed_total=packed_total)
        except Exception:
            return None

    if kind == "7z":
        try:
            import py7zr
        except ImportError:
            return None
        try:
            with py7zr.SevenZipFile(str(path), mode="r") as archive:
                locked = bool(archive.needs_password())
                raw_entries = []
                for item in archive.list()[:MAX_ENTRIES]:
                    size = getattr(item, "uncompressed", 0)
                    raw_entries.append((
                        item.filename,
                        size if isinstance(size, int) else 0,
                        "",
                        bool(getattr(item, "is_directory", False)),
                        locked or bool(getattr(item, "encrypted", False)),
                    ))
            return _build_summary(raw_entries, archive_size)
        except Exception:
            return None

    if kind in ("tar", "gz"):
        try:
            with tarfile.open(path, mode="r:*") as tf:
                raw_entries = []
                for member in tf:
                    if len(raw_entries) >= MAX_ENTRIES:
                        break
                    raw_entries.append((
                        member.name,
                        member.size,
                        "",
                        member.isdir(),
                        False,
                    ))
            return _build_summary(raw_entries, archive_size)
        except Exception:
            return None

    return None


def _fmt_bytes(num: int) -> str:
    """Форматує розмір у байтах у зручний вигляд."""
    if num < 1024:
        return f"{num} Б"
    if num < 1024 * 1024:
        return f"{num / 1024:.1f} КБ"
    return f"{num / (1024 * 1024):.1f} МБ"


def render(archive_name: str, listing: dict) -> str:
    """Формує HTML-звіт про структуру та вміст архіву для Telegram."""
    safe_title = html.escape(_name(archive_name, 60))
    header = [
        f"📦 <b>Вміст архіву {safe_title}</b>",
        (
            f"Файлів: <b>{listing['files']}</b> · Папок: <b>{listing['dirs']}</b> · "
            f"🔴 {listing['bad']} · 🟡 {listing['warn']} · 🔵 {listing['note']} · "
            f"Без ознак: {listing['ok']}"
        ),
    ]
    if listing.get("biggest"):
        big_name, big_size = listing["biggest"]
        header.append(f"Найбільший: <code>{html.escape(_name(big_name, 45))}</code> ({_fmt_bytes(big_size)})")

    footer = "<i>Файли всередині не розпаковувались і не запускались.</i>"
    lines = ["\n".join(header), ""]

    for name, size, _date_str, reason, level in listing.get("items", []):
        icon = _LEVEL_ICON.get(level, "⚪")
        safe_item = html.escape(_name(name, 45))
        note = f" — {html.escape(reason)}" if reason else ""
        candidate = f"{icon} <code>{safe_item}</code> ({_fmt_bytes(size)}){note}"
        if len("\n".join(lines + [candidate, "", footer])) > 3900:
            lines.append("…")
            break
        lines.append(candidate)

    lines.extend(["", footer])
    return "\n".join(lines)
