# Фото, надіслане як «фото», не має файлового імені. Перевіряємо, що бот його все одно аналізує.
import asyncio
import struct
import zlib
from pathlib import Path
from types import SimpleNamespace

from filetrust import handlers


def _png() -> bytes:
    def ch(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    return (b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + ch(b"IDAT", zlib.compress(b"\x00\xff\x00\x00")) + ch(b"IEND", b""))


class FakeBot:
    """Замість справжнього Telegram: «скачування» просто пише картинку у файл."""
    def __init__(self, payload: bytes):
        self.payload = payload

    async def download(self, obj, destination, timeout=None):
        Path(destination).write_bytes(self.payload)


def _photo():
    # PhotoSize у Telegram має file_id, file_unique_id, file_size, але не має file_name
    return SimpleNamespace(file_id="a", file_unique_id="u", file_size=100)


def test_photo_without_file_name_is_analyzed(monkeypatch):
    monkeypatch.setattr(handlers, "BOT_API_URL", "")   # не залежати від .env на машині
    result = asyncio.run(handlers.scan_document(FakeBot(_png()), _photo(), "photo.jpg"))
    assert not isinstance(result, str)
    info, a = result
    assert info.kind == "image" and info.name == "photo.jpg"
    assert a.total == 0


def test_photo_with_hidden_exe_is_still_flagged_when_sent_as_document(monkeypatch):
    monkeypatch.setattr(handlers, "BOT_API_URL", "")   # не залежати від .env на машині
    evil = _png() + b"MZ" + b"\x90" * 300
    doc = SimpleNamespace(file_id="a", file_unique_id="u", file_size=100, file_name="cat.png")
    info, a = asyncio.run(handlers.scan_document(FakeBot(evil), doc))
    assert any(f.id == "IMAGE_HIDDEN_FILE" for f in a.findings)
