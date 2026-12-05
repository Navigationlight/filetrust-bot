"""Аналіз архівів zip, 7z та tar/gz за списком записів усередині.

Архів ніколи не розпаковується на диск. Читаються лише заголовки записів,
тому небезпечні шляхи та архівні бомби виявляються без ризику для системи.
"""

import gzip
import io
import tarfile
import zipfile
from pathlib import PurePosixPath
from typing import NamedTuple

from filetrust.analyzers.common import EXEC_EXTS, RISKY_EXTS, check_name
from filetrust.models import FileInfo, Finding

MAX_ENTRIES = 10_000                 # скільки записів максимум перевіряємо за назвами
BOMB_RATIO = 100                     # у скільки разів файли стиснуто
BOMB_MIN_SIZE = 100 * 1024 * 1024    # і після розпакування це мінімум 100 МБ
MAX_TAR_BYTES = 256 * 1024 * 1024    # ліміт розпакованого обсягу для потоків tar/gz
MAX_NESTED_ZIP = 10 * 1024 * 1024    # ліміт розміру вкладеного zip для перевірки


class Entry(NamedTuple):
    """Один файл усередині архіву."""

    name: str
    size: int
    encrypted: bool


def _short(names: list[str], limit: int = 3) -> str:
    """Скорочує довгий список назв до перших кількох для читабельного звіту."""
    shown = ", ".join(names[:limit])
    extra = len(names) - limit
    return shown + (f" та ще {extra}" if extra > 0 else "")


def _is_unsafe_path(name: str) -> bool:
    """Перевіряє, чи виходить шлях за межі папки розпакування (path traversal)."""
    normalized = name.replace("\\", "/")
    return (
        normalized.startswith("/")
        or ".." in normalized.split("/")
        or (len(normalized) > 1 and normalized[1] == ":")
    )


def analyze_entries(
    entries: list[Entry],
    archive_size: int,
    total_uncompressed: int | None = None,
) -> list[Finding]:
    """Перетворює список записів архіву на перелік знахідок."""
    exec_names: list[str] = []
    encrypted: list[str] = []
    traversal: list[str] = []
    masked: list[tuple[str, Finding]] = []
    counted_unc = 0
    dangerous_exts = EXEC_EXTS | RISKY_EXTS

    for entry in entries:
        base = PurePosixPath(entry.name.replace("\\", "/")).name
        counted_unc += max(entry.size, 0)

        if entry.encrypted:
            encrypted.append(base)
        if _is_unsafe_path(entry.name):
            traversal.append(entry.name)

        name_findings = check_name(base)
        for finding in name_findings:
            masked.append((base, finding))

        is_double_ext = any(f.id == "DOUBLE_EXT" for f in name_findings)
        if not is_double_ext and PurePosixPath(base).suffix.lower() in dangerous_exts:
            exec_names.append(base)

    total_unc = total_uncompressed if total_uncompressed is not None else counted_unc
    findings: list[Finding] = []

    if exec_names:
        findings.append(Finding(
            "ARCHIVE_EXEC",
            60,
            f"Усередині архіву виконувані або ризикові файли, {_short(exec_names)}",
        ))

    for base, finding in masked[:3]:
        findings.append(Finding(
            "ARCHIVE_" + finding.id,
            finding.points,
            f"В архіві {base}, {finding.text}",
        ))

    if traversal:
        findings.append(Finding(
            "ARCHIVE_PATH_TRAVERSAL",
            50,
            f"Шляхи виходять за межі папки розпакування, {_short(traversal)}",
        ))

    if encrypted:
        findings.append(Finding(
            "ARCHIVE_ENCRYPTED",
            40,
            f"Файли в архіві захищені паролем ({len(encrypted)}), вміст перевірити неможливо",
        ))

    if (
        total_unc >= BOMB_MIN_SIZE
        and archive_size > 0
        and total_unc / archive_size > BOMB_RATIO
    ):
        findings.append(Finding(
            "ARCHIVE_BOMB",
            40,
            f"Дуже сильне стиснення, розпакується до {total_unc // (1024 * 1024)} МБ",
        ))

    return findings


def _collect_zip_entries(zf: zipfile.ZipFile, depth: int = 0) -> tuple[list[Entry], int]:
    """Збирає записи з zip-архіву з переглядом вкладених zip на 1 рівень углиб."""
    all_files = [item for item in zf.infolist() if item.filename and not item.is_dir()]
    total_unc = sum(max(item.file_size, 0) for item in all_files)
    entries: list[Entry] = []

    for item in all_files[:MAX_ENTRIES]:
        is_enc = bool(item.flag_bits & 0x1)
        entries.append(Entry(item.filename, item.file_size, is_enc))
        if (
            depth == 0
            and not is_enc
            and item.filename.lower().endswith(".zip")
            and 0 < item.file_size <= MAX_NESTED_ZIP
        ):
            try:
                raw = zf.read(item.filename)
                with zipfile.ZipFile(io.BytesIO(raw)) as inner_zf:
                    inner_entries, _ = _collect_zip_entries(inner_zf, depth=1)
                    entries.extend(inner_entries[:500])
            except Exception:
                pass

    return entries, total_unc


def check_zip(info: FileInfo) -> list[Finding]:
    """Читає каталог записів zip через стандартну бібліотеку та аналізує їх."""
    try:
        zf = zipfile.ZipFile(info.path)
    except (zipfile.BadZipFile, NotImplementedError, ValueError, OSError, EOFError, RuntimeError):
        return [Finding(
            "ARCHIVE_UNREADABLE",
            20,
            "Архів пошкоджений або має нестандартну структуру",
        )]

    with zf:
        entries, total_unc = _collect_zip_entries(zf)

    return analyze_entries(entries, info.size, total_uncompressed=total_unc)


def check_7z(info: FileInfo) -> list[Finding]:
    """Читає каталог записів 7z через py7zr. Без цієї бібліотеки перевірка пропускається."""
    try:
        import py7zr
    except ImportError:
        return []

    try:
        with py7zr.SevenZipFile(str(info.path), mode="r") as archive:
            locked = bool(archive.needs_password())
            raw_files = [
                item for item in archive.list()
                if not getattr(item, "is_directory", False)
            ]
            total_unc = sum(
                size if isinstance((size := getattr(item, "uncompressed", 0)), int) and size > 0 else 0
                for item in raw_files
            )
            entries = []
            for item in raw_files[:MAX_ENTRIES]:
                size = getattr(item, "uncompressed", 0)
                entries.append(Entry(
                    item.filename,
                    size if isinstance(size, int) else 0,
                    locked or bool(getattr(item, "encrypted", False)),
                ))
    except Exception as exc:
        if "password" in type(exc).__name__.lower():
            return [Finding(
                "ARCHIVE_ENCRYPTED",
                40,
                "Архів зашифровано паролем, вміст перевірити неможливо",
            )]
        return [Finding(
            "ARCHIVE_UNREADABLE",
            20,
            "Архів пошкоджений або має нестандартну структуру",
        )]

    return analyze_entries(entries, info.size, total_uncompressed=total_unc)


def _check_plain_gz(info: FileInfo) -> list[Finding]:
    """Перевіряє одиночний стиснутий файл .gz (не .tar.gz) на виконуваний вміст."""
    try:
        with gzip.open(info.path, "rb") as gz:
            head = gz.read(4096)
    except (OSError, EOFError, gzip.BadGzipFile):
        return [Finding(
            "ARCHIVE_UNREADABLE",
            20,
            "Архів пошкоджений або має нестандартну структуру",
        )]

    inner_name = PurePosixPath(info.name).stem
    findings = check_name(inner_name)
    if head.startswith((b"MZ", b"\x7fELF")) or PurePosixPath(inner_name).suffix.lower() in (EXEC_EXTS | RISKY_EXTS):
        findings.append(Finding(
            "ARCHIVE_EXEC",
            60,
            f"Усередині стиснутого файлу виконуваний вміст ({inner_name})",
        ))
    return findings


def check_tar(info: FileInfo) -> list[Finding]:
    """Читає заголовки записів tar, tar.gz, tar.bz2, tar.xz або одиночного gz."""
    try:
        tf = tarfile.open(info.path, mode="r:*")
    except (tarfile.TarError, EOFError, OSError, ValueError):
        if info.kind == "gz" or info.name.lower().endswith(".gz"):
            return _check_plain_gz(info)
        return [Finding(
            "ARCHIVE_UNREADABLE",
            20,
            "Архів пошкоджений або має нестандартну структуру",
        )]

    with tf:
        entries: list[Entry] = []
        total_unc = 0
        try:
            for member in tf:
                if member.isdir():
                    continue
                size = max(member.size, 0)
                total_unc += size
                if total_unc > MAX_TAR_BYTES:
                    findings = analyze_entries(entries, info.size, total_uncompressed=total_unc)
                    if not any(f.id == "ARCHIVE_BOMB" for f in findings):
                        findings.append(Finding(
                            "ARCHIVE_BOMB",
                            40,
                            f"Розпакований обсяг архіву перевищує ліміт {MAX_TAR_BYTES // (1024 * 1024)} МБ",
                        ))
                    return findings
                if len(entries) < MAX_ENTRIES:
                    entries.append(Entry(member.name, size, False))
        except (tarfile.TarError, EOFError, OSError, ValueError):
            if not entries:
                return [Finding(
                    "ARCHIVE_UNREADABLE",
                    20,
                    "Архів пошкоджений або має нестандартну структуру",
                )]

    return analyze_entries(entries, info.size, total_uncompressed=total_unc)
