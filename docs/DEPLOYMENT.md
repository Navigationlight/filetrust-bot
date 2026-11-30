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

У репозиторії підготовлено шаблон сервісу `deploy/filetrust-bot.service.example` із механізмами ізоляції ядра Linux (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, `MemoryMax=768M`).

```bash
# 1. Системні залежності та виділений обліковий запис без інтерактивного входу
sudo apt-get update && sudo apt-get install -y python3-venv git libmagic1
sudo useradd --system --create-home --home-dir /opt/filetrust --shell /usr/sbin/nologin filetrust

# 2. Клонування проєкту та встановлення залежностей
sudo -u filetrust git clone https://github.com/Navigationlight/filetrust-bot.git /opt/filetrust/filetrust-bot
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
```

Для регулярного оновлення списків Phishing.Database та Tranco рекомендовано додати запуск `/opt/filetrust/filetrust-bot/.venv/bin/python /opt/filetrust/filetrust-bot/scripts/update_intel.py` у `cron` або `systemd timer` раз на добу.

## 3. Робота з файлами понад 20 МБ

Стандартний хмарний Bot API від Telegram віддає файли розміром лише до 20 МБ. Для перевірки файлів до 300 МБ потрібен локальний сервер Bot API:

1. Зберіть або завантажте офіційний `telegram-bot-api` (у репозиторії є workflow `.github/workflows/build-bot-api.yml`, який збирає його як артефакт).
2. Запустіть сервер із вашими `api-id` та `api-hash` із `my.telegram.org` у режимі `--local`.
3. Додайте у `.env`:
   ```env
   BOT_API_URL=http://127.0.0.1:8081
   MAX_FILE_MB=300
   ```
4. Перезапустіть сервіс (`sudo systemctl restart filetrust-bot`). Бот автоматично збільшить таймаут завантаження до 600 секунд, перевірятиме файли понад 20 МБ по одному в черзі та видалятиме локальну копію після завершення аналізу.

## 4. Життєвий цикл обробки файлу

1. Бот отримує файл у Telegram і зберігає його у тимчасову теку під фіксованою назвою `sample.bin` — оригінальна назва від користувача у файлову систему не потрапляє.
2. Аналіз запускається в окремому процесі (`worker.py`) з таймаутом 60 секунд, системними лімітами пам'яті й процесорного часу та без доступу до секретів із `.env`.
3. `detect.py` визначає реальний тип вмісту через `libmagic` і обчислює SHA256.
4. `pipeline.py` виконує загальні перевірки назви та запускає спеціалізовані аналізатори для визначеного типу. Збій одного аналізатора перехоплюється і позначається знахідкою `ANALYSIS_PARTIAL` без втрати решти результатів.
5. `scoring/` підсумовує бали знахідок, додає бонуси за небезпечні комбінації правил та формує вердикт (`0–29` — чисто, `30–59` — підозріло, `60–100` — високий ризик).
6. `report.py` формує звіт у Telegram HTML: звичайний користувач бачить висновок і пораду, технічний фахівець — хеші, карту ентропії, коди правил та мітки MITRE ATT&CK.
