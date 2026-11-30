"""Сховище налаштувань групових чатів у базі SQLite."""

import sqlite3
import threading
from dataclasses import dataclass

FIELDS = ("files", "links", "quiet")


@dataclass
class ChatSettings:
    """Три перемикачі поведінки бота у групі. Інших даних про чат не зберігаємо."""

    files: bool = True    # перевіряти файли
    links: bool = True    # перевіряти посилання
    quiet: bool = True    # відповідати лише коли знайдено ризик


class SettingsStore:
    """Потокобезпечна обгортка над SQLite для збереження прапорців груп."""

    def __init__(self, path: str):
        """Відкриває базу даних і створює таблицю налаштувань за потреби."""
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS chat_settings ("
            "chat_id INTEGER PRIMARY KEY, files INTEGER, links INTEGER, quiet INTEGER)"
        )
        self._db.commit()

    def _read_locked(self, chat_id: int) -> ChatSettings:
        row = self._db.execute(
            "SELECT files, links, quiet FROM chat_settings WHERE chat_id=?",
            (chat_id,),
        ).fetchone()
        return ChatSettings(*map(bool, row)) if row else ChatSettings()

    def get(self, chat_id: int) -> ChatSettings:
        """Повертає налаштування групи або значення за замовчуванням."""
        with self._lock:
            return self._read_locked(chat_id)

    def toggle(self, chat_id: int, field: str) -> ChatSettings:
        """Атомарно перемикає один параметр групи та зберігає зміни."""
        if field not in FIELDS:
            raise ValueError(field)
        with self._lock:
            settings = self._read_locked(chat_id)
            setattr(settings, field, not getattr(settings, field))
            self._db.execute(
                "INSERT OR REPLACE INTO chat_settings VALUES (?,?,?,?)",
                (chat_id, settings.files, settings.links, settings.quiet),
            )
            self._db.commit()
        return settings
