# Точка запуску бота.
import asyncio
import logging

from aiogram import Bot, Dispatcher
from filetrust.config import BOT_TOKEN, LOG_LEVEL
from filetrust import intel
from filetrust.handlers import router


# Запускає бота. Завантажує списки, вмикає опитування Telegram.
async def run():
    if not BOT_TOKEN:
        raise SystemExit("Немає BOT_TOKEN у файлі .env")
    logging.basicConfig(
        level=LOG_LEVEL, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # завантажуємо списки зараз, щоб перше повідомлення не чекало
    db = intel.get()
    if db.stale():
        logging.warning("Списки фішингу давно не оновлювались, запустіть scripts update_intel")
    bot = Bot(BOT_TOKEN)
    dp = Dispatcher()
    dp.include_router(router)
    await dp.start_polling(bot, allowed_updates=["message", "callback_query"])

if __name__ == "__main__":
    asyncio.run(run())
