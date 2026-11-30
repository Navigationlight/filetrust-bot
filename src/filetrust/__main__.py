"""Точка входу. Запуск командою `python -m filetrust`."""

import asyncio
import logging

from aiogram import Bot, Dispatcher

from filetrust.config import BOT_TOKEN, LOG_LEVEL
from filetrust.handlers import router


async def run() -> None:
    if not BOT_TOKEN:
        raise SystemExit("Не задано BOT_TOKEN. Додайте його у файл .env")
    logging.basicConfig(
        level=LOG_LEVEL,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    bot = Bot(BOT_TOKEN)
    dp = Dispatcher()
    dp.include_router(router)
    try:
        await dp.start_polling(bot, allowed_updates=["message", "callback_query"])
    finally:
        await bot.session.close()


if __name__ == "__main__":
    asyncio.run(run())
