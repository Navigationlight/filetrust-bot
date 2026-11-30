"""Налаштування бота. Усе читається зі змінних середовища або з файлу .env."""

import os

from dotenv import load_dotenv

load_dotenv()


def _int_env(name: str, default: int) -> int:
    """Читає ціле число зі змінної середовища, а при помилці бере *значення за замовчуванням*."""
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


# Секрети і шляхи
BOT_TOKEN = os.getenv("BOT_TOKEN", "")
VT_API_KEY = os.getenv("VT_API_KEY", "")
SAFE_BROWSING_KEY = os.getenv("SAFE_BROWSING_KEY", "")
DB_PATH = os.getenv("DB_PATH", "filetrust.db")
INTEL_DIR = os.getenv("INTEL_DIR", "data/intel")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

# Ліміти безпеки. Файл більший за MAX_FILE_MB бот не завантажує взагалі,
# а *один аналіз* примусово завершується через TIMEOUT_SEC секунд.
MAX_FILE_MB = _int_env("MAX_FILE_MB", 20)
TIMEOUT_SEC = _int_env("TIMEOUT_SEC", 60)
