"""Точка входу програми. Запуск командою python -m filetrust."""

import asyncio
import logging

from aiogram import Bot, Dispatcher
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.client.telegram import TelegramAPIServer

from filetrust.config import BOT_API_URL, BOT_TOKEN, LOG_LEVEL
from filetrust.handlers import router


async def run() -> None:
    """Ініціалізує бота та запускає опитування оновлень Telegram."""
    if not BOT_TOKEN:
        raise SystemExit("Не задано BOT_TOKEN. Додайте його у файл .env")

    logging.basicConfig(
        level=LOG_LEVEL,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    session = None
    if BOT_API_URL:
        api = TelegramAPIServer.from_base(BOT_API_URL, is_local=True)
        session = AiohttpSession(api=api)

    bot = Bot(BOT_TOKEN, session=session)
    dp = Dispatcher()
    dp.include_router(router)
    try:
        await dp.start_polling(bot, allowed_updates=["message", "callback_query"])
    finally:
        await bot.session.close()


if __name__ == "__main__":
    asyncio.run(run())
