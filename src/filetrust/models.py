# Прості структури даних. Файл і знахідка.
from dataclasses import dataclass, field
from pathlib import Path

# Одна знахідка: правило спрацювало. id це код правила, points це скільки балів воно додає,
# text це пояснення людською мовою.
@dataclass
class Finding:
    id: str      # DOUBLE_EXT
    points: int  # внесок у ризик
    text: str    # пояснення людською мовою

# Усе, що відомо про файл до перевірки: ім'я (лише для показу), шлях на диску, розмір,
# хеш, тип за вмістом, наш вид файлу і додаткові характеристики для звіту.
@dataclass
class FileInfo:
    name: str    # імʼя від користувача (тільки для аналізу, не для диска)
    path: Path
    size: int
    sha256: str
    mime: str    # тип за вмістом від libmagic
    kind: str    # наш вид файлу, наприклад pdf zip ooxml exe
    meta: dict = field(default_factory=dict)  # додаткові характеристики для звіту
