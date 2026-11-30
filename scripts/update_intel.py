"""Оновлення локальних списків фішингу Phishing.Database та рейтингу популярних сайтів Tranco."""

import io
import os
import sys
import urllib.request
import zipfile
from pathlib import Path

DEST = Path(os.getenv("INTEL_DIR", "data/intel"))
BASE = "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/"
FEEDS = {"phishing-domains-ACTIVE.txt": BASE + "phishing-domains-ACTIVE.txt"}
TRANCO = "https://tranco-list.eu/top-1m.csv.zip"


def fetch(url: str) -> bytes:
    """Завантажує вміст за вказаною адресою із заголовком клієнта."""
    req = urllib.request.Request(url, headers={"User-Agent": "filetrust-intel-updater"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


def main() -> int:
    """Завантажує бази у тимчасові файли та атомарно замінює робочі списки."""
    DEST.mkdir(parents=True, exist_ok=True)
    bad = 0

    for name, url in FEEDS.items():
        try:
            data = fetch(url)
            tmp = DEST / (name + ".tmp")
            tmp.write_bytes(data)
            tmp.replace(DEST / name)
            print("ok", name, len(data) // 1024, "КБ")
        except Exception as exc:
            bad += 1
            print("помилка", name, exc)

    try:
        archive = zipfile.ZipFile(io.BytesIO(fetch(TRANCO)))
        data = archive.read(archive.namelist()[0])
        tmp = DEST / "top-1m.csv.tmp"
        tmp.write_bytes(data)
        tmp.replace(DEST / "top-1m.csv")
        print("ok top-1m.csv", len(data) // 1024, "КБ")
    except Exception as exc:
        bad += 1
        print("помилка Tranco", exc)

    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
