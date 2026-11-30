---

#### `docs/DEPLOYMENT.md`
```markdown
# Розгортання та експлуатація filetrust

## 1. Налаштування конфігурації (`src/filetrust/config.py`)

Бот зчитує налаштування зі змінних середовища або файлу `.env` у корені проєкту:

| Змінна | Значення за замовчуванням | Опис |
|---|---|---|
| `BOT_TOKEN` | *(обов'язково)* | Токен бота, отриманий у `@BotFather` |
| `DB_PATH` | `filetrust.db` | Шлях до локальної бази SQLite (`store.py`) для налаштувань груп |
| `INTEL_DIR` | `data/intel` | Папка з локальними списками Phishing.Database та Tranco |
| `LOG_LEVEL` | `INFO` | Рівень журналювання (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `MAX_FILE_MB` | `20` | Максимальний розмір вхідного файлу в мегабайтах |
| `TIMEOUT_SEC` | `60` | Таймаут аналізу одного файлу в ізольованому процесі (`worker.py`) |
| `BOT_API_URL` | *(порожньо)* | Адреса локального сервера Telegram Bot API для файлів понад 20 МБ |
| `VT_API_KEY` | *(порожньо)* | Ключ VirusTotal API (надсилається лише SHA256 файлу) |
| `SAFE_BROWSING_KEY` | *(порожньо)* | Ключ Google Safe Browsing API (надсилаються лише URL) |

## 2. Продакшен-розгортання на Ubuntu через `systemd`

У репозиторії підготовлено шаблон сервісу `deploy/filetrust-bot.service.example` із механізмами ізоляції Linux (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, `MemoryMax=768M`).

```bash
# 1. Системні залежності та виділений обліковий запис без інтерактивного входу
sudo apt-get update && sudo apt-get install -y python3-venv git libmagic1
sudo useradd --system --create-home --home-dir /opt/filetrust --shell /usr/sbin/nologin filetrust

# 2. Клонування проєкту та встановлення залежностей
sudo -u filetrust git clone [https://github.com/Navigationlight/filetrust-bot.git](https://github.com/Navigationlight/filetrust-bot.git) /opt/filetrust/filetrust-bot
cd /opt/filetrust/filetrust-bot
sudo -u filetrust python3 -m venv .venv
sudo -u filetrust .venv/bin/pip install -r requirements.txt

# 3. Створення робочого .env та завантаження локальних списків
sudo -u filetrust cp .env.example .env
# Впишіть BOT_TOKEN у /opt/filetrust/filetrust-bot/.env
sudo -u filetrust .venv/bin/python scripts/update_intel.py

# 4. Реєстрація та запуск systemd-сервісу
sudo cp deploy/filetrust-bot.service.example /etc/systemd/system/filetrust-bot.service
sudo systemctl daemon-reload
sudo systemctl enable --now filetrust-bot
sudo systemctl status filetrust-bot

sudo cp deploy/filetrust-bot.service.example /etc/systemd/system/filetrust-bot.service
sudo systemctl daemon-reload
sudo systemctl enable --now filetrust-bot
sudo systemctl status filetrust-bot
