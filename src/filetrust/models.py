"""Базові структури даних для опису файлу та результатів перевірки."""

from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Finding:
    """Одна спрацьована ознака ризику з кодом правила, балами та поясненням."""

    id: str
    points: int
    text: str


@dataclass
class FileInfo:
    """Метадані досліджуваного файлу, зібрані перед запуском аналізаторів."""

    name: str
    path: Path
    size: int
    sha256: str
    mime: str
    kind: str
    meta: dict = field(default_factory=dict)
