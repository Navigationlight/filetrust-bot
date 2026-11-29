# Налаштування з файлу env.
import os
from dotenv import load_dotenv

load_dotenv()
BOT_TOKEN = os.getenv("BOT_TOKEN", "")
DB_PATH = os.getenv("DB_PATH", "filetrust.db")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
BOT_API_URL = os.getenv("BOT_API_URL", "")  # власний сервер Bot API, потрібен для файлів понад 20 МБ
MAX_FILE_MB = int(os.getenv("MAX_FILE_MB", "300" if BOT_API_URL else "20"))  # більші файли не скачуємо
DOWNLOAD_TIMEOUT_SEC = int(os.getenv("DOWNLOAD_TIMEOUT_SEC", "600" if BOT_API_URL else "60"))  # на скачування одного файлу
TIMEOUT_SEC = 60  # скільки секунд даємо на аналіз одного файлу
VT_API_KEY = os.getenv("VT_API_KEY", "")  # необовязково, перевірка хешу у VirusTotal
SAFE_BROWSING_KEY = os.getenv("SAFE_BROWSING_KEY", "")  # необовязково, Google Safe Browsing для посилань
