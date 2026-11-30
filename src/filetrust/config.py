"""Налаштування бота, що зчитуються зі змінних середовища або файлу .env."""

import os

from dotenv import load_dotenv

load_dotenv()


def _int_env(name: str, default: int, min_value: int = 1) -> int:
    """Читає ціле число зі змінної середовища або повертає значення за замовчуванням."""
    try:
        value = int(os.getenv(name, default))
    except ValueError:
        return default
    return value if value >= min_value else default


# Ключі доступу, локальний сервер Bot API та робочі шляхи
BOT_TOKEN = os.getenv("BOT_TOKEN", "")
BOT_API_URL = os.getenv("BOT_API_URL", "")
VT_API_KEY = os.getenv("VT_API_KEY", "")
SAFE_BROWSING_KEY = os.getenv("SAFE_BROWSING_KEY", "")
DB_PATH = os.getenv("DB_PATH", "filetrust.db")
INTEL_DIR = os.getenv("INTEL_DIR", "data/intel")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

# Обмеження розміру файлу та таймаутів завантаження й аналізу
MAX_FILE_MB = _int_env("MAX_FILE_MB", 20)
DOWNLOAD_TIMEOUT_SEC = _int_env("DOWNLOAD_TIMEOUT_SEC", 60)
TIMEOUT_SEC = _int_env("TIMEOUT_SEC", 60)
