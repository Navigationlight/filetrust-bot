# Прості структури даних. Файл і знахідка.
from dataclasses import dataclass, field
from pathlib import Path

@dataclass
class Finding:
    id: str      # DOUBLE_EXT
    points: int  # внесок у ризик
    text: str    # пояснення людською мовою

@dataclass
class FileInfo:
    name: str    # імʼя від користувача (тільки для аналізу, не для диска)
    path: Path
    size: int
    sha256: str
    mime: str    # тип за вмістом від libmagic
    kind: str    # наш вид файлу, наприклад pdf zip ooxml exe
    meta: dict = field(default_factory=dict)  # додаткові характеристики для звіту
