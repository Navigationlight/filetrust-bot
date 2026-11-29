# Перегляд вмісту архіву без розпакування. Список файлів, розміри, дати і оцінка безпеки кожного.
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
BAD_CHARS = re.compile("[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")

# значки рівнів. bad небезпечно, warn підозріло, note варто знати, ok нічого не знайдено
ICON = {"bad": "🔴", "warn": "🟠", "note": "🟡", "ok": "✅"}
RANK = {"bad": 0, "warn": 1, "note": 2, "ok": 3}


# Оцінює один запис архіву. Повертає рівень і коротку причину.
def judge(name: str, encrypted: bool = False) -> tuple[str, str]:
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


# Збирає підсумок за списком записів. Кожен запис це кортеж назва, розмір, стиснутий, дата, пароль, папка.
def summarize(entries: list[tuple]) -> dict:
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
    unpacked, packed = sum(e[1] for e in files), sum(e[2] for e in files)
    return {
        "files": len(files), "dirs": len(dirs), "unpacked": unpacked, "packed": packed,
        "ratio": round(unpacked / packed, 1) if packed else 0, "depth": depth,
        "bad": counts["bad"], "warn": counts["warn"], "note": counts["note"], "ok": counts["ok"],
        "encrypted": sum(1 for e in files if e[4]),
        "biggest": [biggest[0], biggest[1]] if biggest else None,
        "cut": len(entries) >= MAX_ENTRIES,
        "items": [[e[0], e[1], e[2], e[3], lvl, why] for e, lvl, why in keep],
    }


# Читає список файлів zip. Нічого не розпаковує.
def _zip_entries(path: Path) -> list[tuple]:
    with zipfile.ZipFile(path) as zf:
        out = []
        for i in zf.infolist()[:MAX_ENTRIES]:
            d = "%04d-%02d-%02d" % i.date_time[:3] if i.date_time[0] >= 1980 else ""
            out.append((i.filename, i.file_size, i.compress_size, d, bool(i.flag_bits & 1), i.filename.endswith("/")))
        return out


# Читає список файлів 7z. Якщо заголовок зашифрований, повертає None.
def _7z_entries(path: Path) -> list[tuple] | None:
    import py7zr
    try:
        with py7zr.SevenZipFile(path) as z:
            if z.needs_password():
                return None
            out = []
            for i in z.list()[:MAX_ENTRIES]:
                d = ""
                try:
                    when = getattr(i, "creationtime", None)
                    when = when.datetime() if hasattr(when, "datetime") else when
                    d = when.strftime("%Y-%m-%d") if when else ""
                except Exception:   # дата другорядна, без неї теж добре
                    d = ""
                out.append((i.filename, int(i.uncompressed or 0), int(i.compressed or 0), d, False, bool(i.is_directory)))
            return out
    except py7zr.exceptions.PasswordRequired:
        return None


# Головна точка. Повертає підсумок і список для показу або None, якщо архів не прочитався.
def collect(path: Path, kind: str) -> dict | None:
    if kind == "zip":
        return summarize(_zip_entries(path))
    if kind == "7z":
        entries = _7z_entries(path)
        return {"locked": True, "items": []} if entries is None else summarize(entries)
    return None


# Показує розмір у зрозумілому вигляді.
def _size(n: int) -> str:
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024 or unit == "ГБ":
            return f"{n} Б" if unit == "Б" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} Б"


# Дата у вигляді день.місяць.рік з двома цифрами року, наприклад 29.11.26.
def _date(d: str) -> str:
    return f"{d[8:10]}.{d[5:7]}.{d[2:4]}" if len(d) == 10 else ""


# Робить назву безпечною для показу. Приховані символи стають видимими, довге скорочується.
def _name(name: str, width: int) -> str:
    shown = BAD_CHARS.sub("␣", name.replace("\\", "/"))
    if len(shown) > width:
        keep = width - 1
        shown = shown[: keep // 2] + "…" + shown[-(keep - keep // 2):]
    return shown


# Будує текст повідомлення зі списком вмісту.
def render(file_name: str, L: dict) -> str:
    head = f"📂 <b>Вміст архіву</b>\n<code>{html.escape(_name(file_name, 40))}</code>"
    if L.get("locked"):
        return head + "\n\n🔒 Архів зашифрований, список файлів недоступний без пароля."
    stats = [
        f"Файлів       {L['files']}, папок {L['dirs']}",
        f"Розпаковано  {_size(L['unpacked'])}",
        f"Стиснуто     {_size(L['packed'])}" + (f" (у {L['ratio']} р.)" if L["ratio"] else ""),
        f"Глибина      {L['depth']}",
    ]
    if L.get("biggest"):
        stats.append(f"Найбільший   {_name(L['biggest'][0], 18)} {_size(L['biggest'][1])}")
    verdict = []
    for lvl, label in (("bad", "небезпечних"), ("warn", "підозрілих"), ("note", "до уваги")):
        if L[lvl]:
            verdict.append(f"{ICON[lvl]} {label} {L[lvl]}")
    verdict.append(f"✅ без ознак {L['ok']}")
    lines, size = [], 0
    for name, sz, _packed, date, lvl, why in L["items"]:
        row = f"{ICON[lvl]} {_name(name, 20):<20} {_size(sz):>8} {_date(date)}"
        if size + len(row) > SHOW_CHARS:
            break
        lines.append(row)
        size += len(row) + 1
    rest = L["files"] - len(lines)
    out = [head, "<pre>" + html.escape("\n".join(stats)) + "</pre>", "  ".join(verdict),
           "<pre>" + html.escape("\n".join(lines)) + "</pre>"]
    if rest > 0:
        out.append(f"і ще {rest} файлів без ознак або поза списком")
    reasons = sorted({(RANK[i[4]], i[5]) for i in L["items"] if i[5]})[:4]
    if reasons:
        out.append("Що знайдено\n" + "\n".join(f"{ICON['bad' if r == 0 else 'warn' if r == 1 else 'note']} {html.escape(t)}" for r, t in reasons))
    if L.get("cut"):
        out.append("Архів дуже великий, показано лише початок списку.")
    out.append("<i>Файли не розпаковувались, це лише перегляд імен.</i>")
    return "\n".join(out)


_CACHE: "OrderedDict[str, tuple[float, str]]" = OrderedDict()


# Запамʼятовує готовий текст списку, щоб показати його по кнопці.
def remember(key: str, text: str) -> None:
    _CACHE[key] = (time.time(), text)
    _CACHE.move_to_end(key)
    while len(_CACHE) > CACHE_MAX:
        _CACHE.popitem(last=False)


# Повертає збережений текст або None, якщо він застарів.
def recall(key: str) -> str | None:
    item = _CACHE.get(key)
    if not item or time.time() - item[0] > CACHE_SEC:
        _CACHE.pop(key, None)
        return None
    return item[1]
