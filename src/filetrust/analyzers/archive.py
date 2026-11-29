# Перевірка архівів zip і 7z.
import bz2
import gzip
import io
import lzma
import tarfile
import zipfile
import zlib
from pathlib import PurePosixPath
from typing import NamedTuple

from filetrust.analyzers.common import EXEC_EXTS, RISKY_EXTS, check_name
from filetrust.models import FileInfo, Finding

MAX_ENTRIES = 10_000                 # не обходимо більше записів
BOMB_RATIO = 100                     # у скільки разів стиснуто
BOMB_MIN_SIZE = 100 * 1024 * 1024    # і розпакується мінімум 100 МБ


# Один запис архіву: назва, розмір після розпакування, чи захищений паролем.
# У такому вигляді zip, 7z і rar потрапляють в одну спільну перевірку.
class Entry(NamedTuple):
    name: str         # повний шлях усередині архіву
    size: int         # розмір після розпакування
    encrypted: bool   # захищений паролем


# Скорочує список імен до кількох перших для зручного показу.
def _short(names: list[str], limit: int = 3) -> str:
    shown = ", ".join(f"«{n}»" for n in names[:limit])
    extra = len(names) - limit
    return shown + (f" та ще {extra}" if extra > 0 else "")


# Каже чи шлях в архіві виходить за межі папки розпакування.
def _is_unsafe_path(name: str) -> bool:
    n = name.replace("\\", "/")
    return (n.startswith("/")
            or ".." in n.split("/")
            or (len(n) > 1 and n[1] == ":"))


# Архів ніколи не розпаковується на диск.
# Тому path traversal і бомба виявляються без ризику для системи.
def analyze_entries(entries: list[Entry], archive_size: int) -> list[Finding]:
    """Спільна логіка для zip та 7z. Із списку записів робить знахідки."""
    exec_names: list[str] = []
    risky_names: list[str] = []
    encrypted: list[str] = []
    traversal: list[str] = []
    masked: list[tuple[str, Finding]] = []
    total_unc = 0

    for e in entries:
        base = PurePosixPath(e.name.replace("\\", "/")).name
        total_unc += e.size
        if e.encrypted:
            encrypted.append(base)
        if _is_unsafe_path(e.name):
            traversal.append(e.name)
        if PurePosixPath(base).suffix.lower() in EXEC_EXTS:
            exec_names.append(base)
        elif PurePosixPath(base).suffix.lower() in RISKY_EXTS:
            risky_names.append(base)
        for f in check_name(base):
            masked.append((base, f))

    findings: list[Finding] = []
    if exec_names:
        findings.append(Finding(
            "ARCHIVE_EXEC", 60,
            f"Усередині архіву виконувані файли: {_short(exec_names)}"))
    if risky_names:
        findings.append(Finding(
            "ARCHIVE_RISKY", 40,
            f"Усередині архіву образ диска, ярлик або довідка: {_short(risky_names)}"))
    for base, f in masked[:3]:
        findings.append(Finding(
            "ARCHIVE_" + f.id, f.points, f"В архіві «{base}»: {f.text}"))
    if traversal:
        findings.append(Finding(
            "ARCHIVE_PATH_TRAVERSAL", 50,
            f"Шляхи виходять за межі папки розпакування: {_short(traversal)}"))
    if encrypted:
        findings.append(Finding(
            "ARCHIVE_ENCRYPTED", 40,
            f"Файли в архіві захищені паролем ({len(encrypted)}), "
            f"вміст перевірити неможливо"))
    if (total_unc >= BOMB_MIN_SIZE and archive_size > 0
            and total_unc / archive_size > BOMB_RATIO):
        findings.append(Finding(
            "ARCHIVE_BOMB", 40,
            f"Дуже сильне стиснення: розпакується до "
            f"{total_unc // (1024 * 1024)} МБ"))
    return findings


# Перевіряє zip. Шукає виконувані файли, шифрування, бомби та небезпечні шляхи.
def check_zip(info: FileInfo) -> list[Finding]:
    try:
        zf = zipfile.ZipFile(info.path)
    except (zipfile.BadZipFile, NotImplementedError, ValueError, OSError, EOFError, RuntimeError):
        return [Finding("ARCHIVE_UNREADABLE", 20,
                        "Архів пошкоджений або має нестандартну структуру")]
    with zf:
        entries = [
            Entry(e.filename, e.file_size, bool(e.flag_bits & 0x1))
            for e in zf.infolist()[:MAX_ENTRIES] if not e.is_dir()
        ]
        nested = _nested_findings(zf, 1)
    found = analyze_entries(entries, info.size)
    have = {f.id for f in found}
    return found + [f for f in nested if f.id not in have]


MAX_NESTED_BYTES = 5 * 1024 * 1024   # вкладений архів читаємо не більше 5 МБ
MAX_NESTED_FILES = 10                # і не більше 10 вкладених архівів
MAX_NESTED_DEPTH = 2                 # глибина вкладення


# Заглядає в zip усередині zip. Так ховають exe: спершу архів, у ньому ще один архів.
def _nested_findings(zf: zipfile.ZipFile, depth: int) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()
    count = 0
    for e in zf.infolist()[:MAX_ENTRIES]:
        if e.is_dir() or e.flag_bits & 1 or e.file_size > MAX_NESTED_BYTES:
            continue
        if not e.filename.lower().endswith(".zip"):
            continue
        count += 1
        if count > MAX_NESTED_FILES:
            break
        try:
            with zf.open(e) as f:
                raw = f.read(MAX_NESTED_BYTES + 1)      # читаємо з запасом, брехні в заголовку не віримо
            if len(raw) > MAX_NESTED_BYTES or raw[:2] != b"PK":
                continue
            with zipfile.ZipFile(io.BytesIO(raw)) as inner:
                ents = [Entry(x.filename, x.file_size, bool(x.flag_bits & 1))
                        for x in inner.infolist()[:MAX_ENTRIES] if not x.is_dir()]
                sub = analyze_entries(ents, len(raw))
                if depth < MAX_NESTED_DEPTH:
                    sub += _nested_findings(inner, depth + 1)
        except Exception:
            continue
        base = PurePosixPath(e.filename).name
        for f in sub:
            if f.id not in seen:
                seen.add(f.id)
                out.append(Finding(f.id, f.points, f"У вкладеному архіві «{base}»: {f.text}"))
    return out


# Перевіряє 7z. Ті самі ознаки що й для zip.
def check_7z(info: FileInfo) -> list[Finding]:
    try:
        import py7zr
    except ImportError:
        return []
    try:
        with py7zr.SevenZipFile(str(info.path), mode="r") as z:
            locked = bool(z.needs_password())
            entries = []
            for e in list(z.list())[:MAX_ENTRIES]:
                if getattr(e, "is_directory", False):
                    continue
                size = getattr(e, "uncompressed", 0)
                entries.append(Entry(
                    e.filename, size if isinstance(size, int) else 0, locked))
    except Exception as exc:
        if "password" in type(exc).__name__.lower():
            return [Finding(
                "ARCHIVE_ENCRYPTED", 40,
                "Архів зашифровано паролем, вміст перевірити неможливо")]
        return [Finding("ARCHIVE_UNREADABLE", 20,
                        "Архів пошкоджений або має нестандартну структуру")]
    return analyze_entries(entries, info.size)


MAX_TAR_BYTES = 300 * 1024 * 1024    # скільки дозволяємо розпакувати в пам'яті при перегляді


class _TooBig(Exception):
    """З архіву вже прочитано надто багато даних."""


class _Capped:
    """Обгортка над потоком: рве читання, коли розпаковано більше ліміту. Захист від бомби."""
    def __init__(self, f, cap: int):
        self.f, self.cap, self.total = f, cap, 0

    def read(self, n: int = -1):
        chunk = self.f.read(n if n and n > 0 else 1024 * 1024)
        self.total += len(chunk)
        if self.total > self.cap:
            raise _TooBig()
        return chunk


# Відкриває tar.gz, tar.bz2, tar.xz або звичайний tar. Тип стиснення видно за першими байтами.
def _open_decompressed(path):
    with path.open("rb") as f:
        head = f.read(6)
    if head[:2] == b"\x1f\x8b":
        return gzip.open(path, "rb")
    if head[:3] == b"BZh":
        return bz2.open(path, "rb")
    if head[:6] == b"\xfd7zXZ\x00":
        return lzma.open(path, "rb")
    return path.open("rb")


# Перевіряє tar, tar.gz, tar.bz2, tar.xz і одиночні gz. Список файлів читаємо потоком, нічого не пишемо на диск.
def check_tar(info: FileInfo) -> list[Finding]:
    unreadable = [Finding("ARCHIVE_UNREADABLE", 20, "Архів пошкоджений або має нестандартну структуру")]
    try:
        raw = _open_decompressed(info.path)
    except OSError:
        return unreadable
    entries: list[Entry] = []
    try:
        with raw:
            with tarfile.open(fileobj=_Capped(raw, MAX_TAR_BYTES), mode="r|") as tf:
                for m in tf:
                    if len(entries) >= MAX_ENTRIES:
                        break
                    if m.isdir():
                        continue
                    if m.issym() or m.islnk():          # посилання, що виходить за межі папки, теж обхід
                        if _is_unsafe_path(m.linkname):
                            entries.append(Entry(m.linkname, 0, False))
                        continue
                    entries.append(Entry(m.name, m.size, False))
    except _TooBig:
        return [Finding("ARCHIVE_BOMB", 40, "Архів розпаковується до дуже великого обсягу (понад 300 МБ)")]
    except tarfile.ReadError:
        return _single_compressed(info) or []            # не tar: просто стиснений файл
    except (OSError, EOFError, zlib.error, lzma.LZMAError, tarfile.TarError):
        return unreadable
    return analyze_entries(entries, info.size)


# Одиночний gz, bz2 або xz без tar. Дивимось, чи всередині не виконуваний файл.
def _single_compressed(info: FileInfo) -> list[Finding] | None:
    try:
        with _open_decompressed(info.path) as f:
            head = f.read(4096)
    except (OSError, EOFError, zlib.error, lzma.LZMAError):
        return None
    if head[:2] == b"MZ" or head[:4] == b"\x7fELF":
        return [Finding("ARCHIVE_EXEC", 60, "Усередині стиснутого файлу виконувана програма")]
    return None
