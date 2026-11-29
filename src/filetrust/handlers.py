# Обробники повідомлень Telegram.
import asyncio
import contextlib
import logging
import tempfile
import time
from pathlib import Path

from aiogram import Router, F, Bot
from aiogram.enums import ParseMode
from aiogram.exceptions import TelegramAPIError, TelegramBadRequest
from aiogram.filters import Command, CommandStart
from aiogram.types import (CallbackQuery, InlineKeyboardButton,
                           InlineKeyboardMarkup, Message)

from filetrust.analyzers.urlcheck import check_url, extract_urls
from filetrust.config import BOT_API_URL, DB_PATH, DOWNLOAD_TIMEOUT_SEC, MAX_FILE_MB, SAFE_BROWSING_KEY, VT_API_KEY
from filetrust.vt import lookup as vt_lookup
from filetrust import archive_view, sb
from filetrust.isolated import analyze_isolated
from filetrust.report import format_links, format_report, format_short, strip_tags
from filetrust.scoring.explain import assess
from filetrust.store import SettingsStore

log = logging.getLogger("filetrust")
router = Router()

# Telegram стискає «фото» в JPEG і викидає все, що було дописано в кінці картинки.
# Тому з фото можна прочитати лише QR-код, а повну перевірку дає файл.
PHOTO_NOTE = ("ℹ️ Це «фото»: Telegram його стиснув і видалив усе дописане в кінці, тому перевірено лише QR-код. "
              "Щоб перевірити картинку повністю, надішліть її як файл (скріпка, потім Файл).")
COOLDOWN_SEC = 5               # пауза між файлами одного користувача
_cooldown: dict[tuple[int, int], float] = {}
_slots = asyncio.Semaphore(2)  # не більше 2 аналізів одночасно
BIG_FILE_MB = 20
_big = asyncio.Semaphore(1)    # файли понад 20 МБ лише по одному, щоб не вичерпати пам'ять і диск
_store: SettingsStore | None = None

HELP_PRIVATE = (
    "Надішліть мені файл або посилання, і я перевірю, чи можна їм довіряти.\n"
    "Файл не запускається, посилання не відкривається: аналізується лише вміст і адреса.\n\n"
    "Групи: додайте мене в чат, і я буду мовчки перевіряти файли та посилання, "
    "а писати лише коли знайду ризик. Налаштування: /settings у групі.")
HELP_GROUP = (
    "Я перевіряю файли та посилання і пишу лише коли бачу ризик.\n"
    "/settings: налаштування (для адміністраторів)\n"
    "/check: відповісти цією командою на файл чи посилання, щоб перевірити його вручну")


# Повертає сховище налаштувань груп.
def store() -> SettingsStore:
    global _store
    if _store is None:
        _store = SettingsStore(DB_PATH)
    return _store


# Каже чи повідомлення з групового чату.
def is_group(message: Message) -> bool:
    return message.chat.type in ("group", "supergroup")


# Не дає одному користувачу слати файли надто часто.
def cooldown_ok(chat_id: int, user_id: int) -> tuple[bool, int]:
    now = time.monotonic()
    if len(_cooldown) > 5000:                     # не даємо словнику рости без меж
        for k in [k for k, t in _cooldown.items() if now - t > COOLDOWN_SEC * 10]:
            del _cooldown[k]
    key = (chat_id, user_id)
    last = _cooldown.get(key)       # None, якщо ще не було запитів, не порівнюємо з нулем годинника
    wait = COOLDOWN_SEC - (now - last) if last is not None else 0
    if wait > 0:
        return False, int(wait) + 1
    _cooldown[key] = now
    return True, 0


async def reply(message: Message, text: str, group: bool, markup=None) -> None:
    """У групах без сповіщення, як відповідь на повідомлення. Збій відправки не валить бота."""
    try:
        await message.reply(text, parse_mode=ParseMode.HTML, disable_notification=group, reply_markup=markup)
    except TelegramBadRequest as exc:
        if "parse" not in str(exc).lower():
            log.warning("не вдалося надіслати відповідь: %s", exc)
            return
        try:                          # розмітку не прийнято, надсилаємо простим текстом
            await message.reply(strip_tags(text), parse_mode=None, disable_notification=group, reply_markup=markup)
        except TelegramAPIError as exc2:
            log.warning("не вдалося надіслати відповідь: %s", exc2)
    except TelegramAPIError as exc:
        log.warning("не вдалося надіслати відповідь: %s", exc)


def drop_local_copy(path: str | None) -> None:
    """Власний сервер Bot API лишає копію скачаного файлу на диску, видаляємо її одразу."""
    if not path:
        return
    p = Path(path)
    if p.is_absolute() and p.parent.name == "documents":    # лише файли сервера, не чужі шляхи
        try:
            p.unlink(missing_ok=True)
        except OSError as exc:
            log.warning("не вдалося видалити копію файлу: %s", exc)


async def scan_document(bot: Bot, doc, name: str | None = None):
    """Повертає (info, оцінка) або рядок з причиною, чому не вдалося."""
    if doc.file_size and doc.file_size > MAX_FILE_MB * 1024 * 1024:
        return f"Файл завеликий (максимум {MAX_FILE_MB} МБ)."
    big = bool(doc.file_size and doc.file_size > BIG_FILE_MB * 1024 * 1024)
    async with _slots, (_big if big else contextlib.nullcontext()):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            path = Path(tmp) / "sample.bin"       # фіксована назва, не від користувача
            remote = None
            if BOT_API_URL:                       # власний сервер: запам'ятовуємо місце копії
                try:
                    remote = (await bot.get_file(doc.file_id)).file_path
                except TelegramAPIError:
                    remote = None
            try:
                await bot.download(doc, destination=path, timeout=DOWNLOAD_TIMEOUT_SEC)
                info, findings = await analyze_isolated(path, name or getattr(doc, "file_name", None) or "unnamed")
            except asyncio.TimeoutError:
                log.warning("таймаут аналізу %s", doc.file_unique_id)
                return "Аналіз зайняв забагато часу, файл пропущено."
            except Exception:
                log.exception("помилка аналізу %s", doc.file_unique_id)
                return "Не вдалося проаналізувати файл."
            finally:
                drop_local_copy(remote)
    return info, assess(findings)

# Приймає файл, скачує, перевіряє в окремому процесі і відповідає звітом.
async def handle_document(bot: Bot, message: Message, doc, force: bool = False, photo: bool = False) -> None:
    group = is_group(message)
    s = store().get(message.chat.id) if group else None
    if group and not force and not s.files:
        return
    ok, wait = cooldown_ok(message.chat.id, message.from_user.id)
    if not ok:
        if not group or force:
            await reply(message, f"Занадто часто. Спробуйте через {wait} с.", group)
        return
    result = await (scan_document(bot, doc, "photo.jpg") if photo else scan_document(bot, doc))
    if isinstance(result, str):
        if not group or force:
            await reply(message, result, group)
        return
    info, a = result
    if not group:
        vt = await vt_lookup(info.sha256, VT_API_KEY)
        await reply(message, format_report(info, a.total, a.verdict, a.findings, a.story, vt), False,
                    listing_markup(info))
        if photo:
            await reply(message, PHOTO_NOTE, False)
    elif a.total >= 30 or force or not s.quiet:
        await reply(message, format_short(info.name, a), True)


# Будує кнопку Переглянути вміст для архівів. Текст списку зберігається на годину.
def listing_markup(info):
    L = (info.meta or {}).get("listing")
    if not L or info.kind not in ("zip", "7z"):
        return None
    key = info.sha256[:16]
    archive_view.remember(key, archive_view.render(info.name, L))
    button = InlineKeyboardButton(text="📂 Переглянути вміст", callback_data=f"ls:{key}")
    return InlineKeyboardMarkup(inline_keyboard=[[button]])


# Кнопка «Переглянути вміст»: показує список файлів архіву, який бот зберіг після перевірки.
@router.callback_query(F.data.startswith("ls:"))
async def show_listing(cb: CallbackQuery):
    text = archive_view.recall(cb.data[3:])
    if not text or cb.message is None:
        await cb.answer("Дані застаріли, надішліть архів ще раз.", show_alert=True)
        return
    await cb.answer()
    try:
        await cb.message.reply(text, parse_mode=ParseMode.HTML, disable_notification=True)
    except TelegramAPIError as exc:
        log.warning("не вдалося показати вміст архіву: %s", exc)


# Шукає посилання в тексті повідомлення, перевіряє їх і відповідає.
async def handle_text(message: Message, text: str, entities, force: bool = False) -> None:
    group = is_group(message)
    s = store().get(message.chat.id) if group else None
    if group and not force and not s.links:
        return
    urls = extract_urls(text, entities)
    if not urls:
        if not group or force:
            await reply(message, "Не знайшов посилань. Надішліть посилання або файл.", group)
        return
    threats = await sb.lookup([u for u, _ in urls], SAFE_BROWSING_KEY) or {}
    results = [(u, assess(check_url(u, shown) + sb.findings_for(threats.get(u)))) for u, shown in urls]
    if not group:
        await reply(message, format_links(results), False)
        return
    short = format_links(results, short=True)
    if short:
        await reply(message, short, True)
    elif force or not s.quiet:
        await reply(message, "🟢 Явних ознак підміни в посиланні немає.", True)




# Команди /start і /help: коротка довідка.
@router.message(CommandStart())
@router.message(Command("help"))
async def start(message: Message):
    await reply(message, HELP_GROUP if is_group(message) else HELP_PRIVATE, is_group(message))


# Каже чи користувач є адміністратором чату.
async def is_admin(bot: Bot, chat_id: int, user_id: int) -> bool:
    try:
        member = await bot.get_chat_member(chat_id, user_id)
    except TelegramAPIError:
        return False
    return member.status in ("creator", "administrator")


# Будує текст і кнопки налаштувань групи.
def settings_view(chat_id: int) -> tuple[str, InlineKeyboardMarkup]:
    s = store().get(chat_id)
    mark = lambda v: "✅" if v else "❌"
    text = (
        "⚙️ Налаштування filetrust для цієї групи\n\n"
        f"📄 Файли: {'перевіряю' if s.files else 'вимкнено'}\n"
        f"🔗 Посилання: {'перевіряю' if s.links else 'вимкнено'}\n"
        f"🔕 Тихий режим: {'пишу лише про ризик' if s.quiet else 'відповідаю на все'}\n\n"
        "Змінювати можуть лише адміністратори. Вручну перевірити файл чи посилання "
        "можна командою /check у відповіді на повідомлення.")
    kb = InlineKeyboardMarkup(inline_keyboard=[[
        InlineKeyboardButton(text=f"📄 Файли {mark(s.files)}", callback_data="cfg:files"),
        InlineKeyboardButton(text=f"🔗 Посилання {mark(s.links)}", callback_data="cfg:links"),
    ], [
        InlineKeyboardButton(text=f"🔕 Тихий режим {mark(s.quiet)}", callback_data="cfg:quiet"),
    ]])
    return text, kb


# Команда /settings: показує налаштування групи. Лише для адміністраторів.
@router.message(Command("settings"))
async def settings(message: Message, bot: Bot):
    if not is_group(message):
        await reply(message, "Налаштування є лише в групах. Тут я перевіряю все, що ви надішлете.", False)
        return
    if not await is_admin(bot, message.chat.id, message.from_user.id):
        await reply(message, "Налаштування доступні лише адміністраторам.", True)
        return
    text, kb = settings_view(message.chat.id)
    try:
        await message.reply(text, reply_markup=kb, disable_notification=True)
    except TelegramAPIError as exc:
        log.warning("settings: %s", exc)


# Кнопки в налаштуваннях: перемикають параметр групи. Лише для адміністраторів.
@router.callback_query(F.data.startswith("cfg:"))
async def toggle(cb: CallbackQuery, bot: Bot):
    msg = cb.message
    if msg is None or msg.chat.type not in ("group", "supergroup"):
        await cb.answer()
        return
    if not await is_admin(bot, msg.chat.id, cb.from_user.id):
        await cb.answer("Лише для адміністраторів", show_alert=True)
        return
    try:
        store().toggle(msg.chat.id, cb.data.split(":", 1)[1])
    except ValueError:
        await cb.answer()
        return
    text, kb = settings_view(msg.chat.id)
    try:
        await msg.edit_text(text, reply_markup=kb)
    except TelegramAPIError:
        pass  # повідомлення вже таке саме, нічого міняти
    await cb.answer("Збережено")


# Команда /check у відповідь на повідомлення: перевіряє його файл, фото чи посилання вручну
# (навіть у тихому режимі групи).
@router.message(Command("check"))
async def check(message: Message, bot: Bot):
    if message.from_user is None:
        return
    target = message.reply_to_message
    if target is None:
        await reply(message, "Відповідайте цією командою на повідомлення з файлом чи посиланням.",
                    is_group(message))
    elif target.document:
        await handle_document(bot, message, target.document, force=True)
    elif target.photo:
        await handle_document(bot, message, target.photo[-1], force=True, photo=True)
    else:
        await handle_text(message, target.text or target.caption or "",
                          target.entities or target.caption_entities, force=True)



# Будь-який файл у чаті йде на перевірку. Фото, надіслане як «фото», обробляє on_photo.
@router.message(F.document)
async def on_file(message: Message, bot: Bot):
    if message.from_user and not message.from_user.is_bot:
        await handle_document(bot, message, message.document)


# Фото, надіслане як «фото» (не як файл). Беремо найбільшу копію і перевіряємо QR-код.
@router.message(F.photo)
async def on_photo(message: Message, bot: Bot):
    if message.from_user and not message.from_user.is_bot:
        await handle_document(bot, message, message.photo[-1], photo=True)


# Будь-який текст без команди: шукаємо в ньому посилання і перевіряємо їх.
@router.message(F.text & ~F.text.startswith("/"))
async def on_text(message: Message):
    if message.from_user and not message.from_user.is_bot:
        await handle_text(message, message.text, message.entities)
