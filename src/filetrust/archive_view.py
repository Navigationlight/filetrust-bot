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
_BIDI = dict.fromkeys(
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


def remember(key: str, text: str) -> None:
    now = time.time()
    if len(_CACHE) > 200:
        for k in [k for k, (ts, _) in _CACHE.items() if now - ts > TTL]:
            _CACHE.pop(k, None)
    _CACHE[key] = (now, text)


def recall(key: str) -> str | None:
    item = _CACHE.get(key)
    if item is None:
        return None
    ts, text = item
    if time.time() - ts > TTL:
        _CACHE.pop(key, None)
        return None
    return text


def _name(raw: str, limit: int = 40) -> str:
    cleaned = "".join(ch for ch in raw.translate(_BIDI) if ord(ch) >= 32)
    return cleaned if len(cleaned) <= limit else cleaned[: max(1, limit - 1)] + "…"


def judge(entry_name: str, encrypted: bool = False) -> tuple[str, str]:
    norm = entry_name.replace("\\", "/")
    base = PurePosixPath(norm).name
    traversal = norm.startswith("/") or ".." in norm.split("/") or (len(norm) > 1 and norm[1] == ":")
    ids = {f.id for f in check_name(base)}
    ext = PurePosixPath(base).suffix.lower()

    if "DOUBLE_EXT" in ids:
        return ("bad", "подвійне розширення")
    if "RTLO" in ids:
        return ("bad", "маскування символом RTLO") if ext in (EXEC_EXTS | RISKY_EXTS) else ("warn", "символ зміни напрямку тексту")
    if ext in (EXEC_EXTS | RISKY_EXTS):
        return ("bad", f"виконуваний або ризиковий файл ({ext})")
    if traversal:
        return ("warn", "вихід за межі папки (../)")
    if ext in _WARN_EXTS:
        return ("warn", f"формат із можливими скриптами або макросами ({ext})")
    if ext in _ARCHIVE_EXTS:
        return ("note", "вкладений архів або образ")
    if encrypted:
        return ("note", "захищено паролем")
    return ("ok", "")


def _summarize(entries: list[tuple[str, int, str, bool, bool]], size: int, packed_sum: int | None = None) -> dict:
    dirs: set[str] = set()
    seen: set[str] = set()
    counts = {"bad": 0, "warn": 0, "note": 0, "ok": 0}
    items: list[tuple[str, int, str, str, str]] = []
    unpacked = 0
    depth = 0
    biggest: tuple[str, int] | None = None

    for raw_name, sz, dt, is_dir, enc in entries[:MAX_ENTRIES]:
        norm = raw_name.replace("\\", "/").strip("/")
        if not norm:
            continue
        parts = [p for p in norm.split("/") if p and p != "."]
        if is_dir:
            dirs.add("/".join(parts))
            depth = max(depth, len(parts))
            continue
        for i in range(1, len(parts)):
            dirs.add("/".join(parts[:i]))
        depth = max(depth, max(0, len(parts) - 1))
        if norm in seen:
            continue
        seen.add(norm)
        safe_sz = max(int(sz), 0)
        unpacked += safe_sz
        if biggest is None or safe_sz > biggest[1]:
            biggest = (norm, safe_sz)
        lvl, reason = judge(norm, encrypted=enc)
        counts[lvl] += 1
        items.append((norm, safe_sz, dt, reason, lvl))

    items.sort(key=lambda r: _ORDER[r[4]])
    packed = packed_sum if (packed_sum and packed_sum > 0) else max(size, 1)
    return {
        "files": len(seen), "dirs": len(dirs), "depth": depth,
        "bad": counts["bad"], "warn": counts["warn"], "note": counts["note"], "ok": counts["ok"],
        "packed": packed, "unpacked": unpacked, "ratio": round(unpacked / max(packed, 1), 1),
        "biggest": biggest, "items": items[:KEEP],
    }


def collect(path: Path, kind: str) -> dict | None:
    try:
        size = path.stat().st_size
    except OSError:
        return None
    if kind == "zip":
        try:
            with zipfile.ZipFile(path) as zf:
                rows, packed_sum = [], 0
                for it in zf.infolist()[:MAX_ENTRIES]:
                    y, m, d = it.date_time[:3]
                    dt = f"{y:04d}-{m:02d}-{d:02d}" if y >= 1980 else ""
                    if not it.is_dir():
                        packed_sum += max(it.compress_size, 0)
                    rows.append((it.filename, it.file_size, dt, it.is_dir(), bool(it.flag_bits & 0x1)))
            return _summarize(rows, size, packed_sum=packed_sum)
        except Exception:
            return None
    if kind == "7z":
        try:
            import py7zr
            with py7zr.SevenZipFile(str(path), mode="r") as arc:
                locked = bool(arc.needs_password())
                rows = [
                    (it.filename, it.uncompressed if isinstance(getattr(it, "uncompressed", 0), int) else 0,
                     "", bool(getattr(it, "is_directory", False)), locked or bool(getattr(it, "encrypted", False)))
                    for it in arc.list()[:MAX_ENTRIES]
                ]
            return _summarize(rows, size)
        except Exception:
            return None
    if kind in ("tar", "gz"):
        try:
            with tarfile.open(path, mode="r:*") as tf:
                rows = [(m.name, m.size, "", m.isdir(), False) for _, m in zip(range(MAX_ENTRIES), tf, strict=False)]
            return _summarize(rows, size)
        except Exception:
            return None
    return None


def render(archive_name: str, listing: dict) -> str:
    title = html.escape(_name(archive_name, 60))
    head = (
        f"📦 <b>Вміст архіву {title}</b>\n"
        f"Файлів: <b>{listing['files']}</b> · Папок: <b>{listing['dirs']}</b> · "
        f"🔴 {listing['bad']} · 🟡 {listing['warn']} · 🔵 {listing['note']} · Без ознак: {listing['ok']}"
    )
    footer = "<i>Файли всередині не розпаковувались і не запускались.</i>"
    lines = [head, ""]
    for name, sz, _dt, reason, lvl in listing.get("items", []):
        note = f" — {html.escape(reason)}" if reason else ""
        row = f"{_ICON.get(lvl, '⚪')} <code>{html.escape(_name(name, 45))}</code> ({sz} Б){note}"
        if len("\n".join(lines + [row, "", footer])) > 3900:
            lines.append("…")
            break
        lines.append(row)
    lines.extend(["", footer])
    return "\n".join(lines)
