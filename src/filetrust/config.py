# Налаштування з файлу env.
import os
from dotenv import load_dotenv

load_dotenv()
BOT_TOKEN = os.getenv("BOT_TOKEN", "")
DB_PATH = os.getenv("DB_PATH", "filetrust.db")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
MAX_FILE_MB = 20  # більші файли не скачуємо
TIMEOUT_SEC = 60  # скільки секунд даємо на аналіз одного файлу
VT_API_KEY = os.getenv("VT_API_KEY", "")  # необовязково, перевірка хешу у VirusTotal
SAFE_BROWSING_KEY = os.getenv("SAFE_BROWSING_KEY", "")  # необовязково, Google Safe Browsing для посилань
