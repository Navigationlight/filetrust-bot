# Збирає реальні файли для перевірки у папки data clean і data bad.
# Запуск python eval/fetch_corpus.py, потрібен git. Файли тільки копіюються, не запускаються.
# Антивірус може видаляти частину файлів, тоді додайте папку data у виключення.
import argparse
import shutil
import subprocess
import sys
from pathlib import Path

DATA = Path("data")
EXT_DOC = {".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pptm",
           ".rtf", ".odt", ".html", ".htm", ".zip", ".7z", ".png", ".jpg", ".jpeg", ".exe", ".dll"}
MAX_MB = 20

# назва, адреса, куди класти, підпапка у репозиторії (порожньо означає весь репозиторій)
SOURCES = [
    ("pdfjs", "https://github.com/mozilla/pdf.js", "clean/pdf", "test/pdfs"),
    ("poi", "https://github.com/apache/poi", "clean/office", "test-data"),
    ("oletools", "https://github.com/decalage2/oletools", "bad/office_by_feature", "tests/test-data"),
    ("corkami", "https://github.com/corkami/pocs", "bad/odd_formats", ""),
]


def clone(name: str, url: str) -> Path:
    dest = DATA / "_repos" / name
    if dest.exists():
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "clone", "--depth", "1", url, str(dest)], check=True)
    return dest


def copy_tree(src: Path, target: Path, prefix: str) -> int:
    target.mkdir(parents=True, exist_ok=True)
    n = 0
    for f in src.rglob("*"):
        if not f.is_file() or f.suffix.lower() not in EXT_DOC or ".git" in f.parts:
            continue
        if f.stat().st_size > MAX_MB * 1024 * 1024:
            continue
        out = target / f"{prefix}_{f.parent.name}_{f.name}"
        if not out.exists():
            shutil.copy2(f, out)
            n += 1
    return n


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--from-local", help="папка з вашими власними файлами, їх копіюємо як чисті")
    ap.add_argument("--skip", nargs="*", default=[], help="назви джерел, які пропустити")
    a = ap.parse_args()
    total = {}
    for name, url, where, sub in SOURCES:
        if name in a.skip:
            continue
        try:
            repo = clone(name, url)
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            print("не вдалось завантажити", name, e)
            continue
        src = repo / sub if sub else repo
        total[name] = copy_tree(src, DATA / where, name)
        print(name, "скопійовано", total[name], "файлів у", DATA / where)
    if a.from_local:
        n = copy_tree(Path(a.from_local), DATA / "clean" / "local", "mine")
        print("власні файли", n)
    print("\nДалі запустіть")
    print("python eval/real_eval.py --clean data/clean --bad data/bad --md eval/real_results.md")
    print("Увага. У папці bad частина файлів може бути безпечною, перегляньте список пропущених.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
