"""Перевірка PDF на скрипти, автозапуск, запуск програм та вбудовані файли."""

import base64
import re
import zlib
from collections import Counter

from filetrust.analyzers.common import EXEC_EXTS
from filetrust.analyzers.links import bad_link_reason
from filetrust.models import FileInfo, Finding

MAX_READ = 20 * 1024 * 1024    # читаємо не більше 20 МБ
MAX_STREAMS = 500              # розпаковуємо не більше 500 потоків
MAX_DECOMP = 5 * 1024 * 1024   # і не більше 5 МБ з одного потоку

NAME_RE = re.compile(rb"/([A-Za-z0-9#_.\-]{1,40})")
HEX_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
URI_RE = re.compile(rb"/URI\s*\(([^)]{1,300})\)")
FILE_RE = re.compile(rb"/(?:UF|F)\s*\(([^)]{1,120})\)")
FURL_RE = re.compile(rb"/F\s*\(\s*(https?://[^)]{1,300})\)")
UNC_RE = re.compile(rb"/(?:UF|F)\s*\(\s*\\{2,4}[\w.\-]{1,60}\\{1,4}")
FILTER_RE = re.compile(rb"/Filter\s*(\[[^\]]{0,200}\]|/[A-Za-z0-9]+)")

WATCHED = {"JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "RichMedia", "URI"}

FORM_JS_RE = re.compile(
    r"\b(?:AF[A-Z][A-Za-z_]*|event\.(?:value|rc|willCommit|target|change)"
    r"|this\.(?:getField|calculateNow|resetForm|dirty|pageNum)"
    r"|util\.(?:printf|printd|scand)|app\.alert)\b"
)

DANGER_JS_RE = re.compile(
    r"(?:launchURL|submitForm|getURL|mailDoc|exportDataObject|importDataObject"
    r"|eval\s*\(|unescape|fromCharCode|util\.stream|Collab\.|media\.|ActiveX"
    r"|SOAP|Net\.|app\.(?:launch|execMenuItem)|this\.(?:saveAs|print\()|OpenDoc|XMLHttp"
    r"|https?://|\\x[0-9a-f]{2}|%u[0-9a-f]{4}"
    r"|%[-+ #0]*\d{3,}[a-z]|Function\s*\(|setTimeOut|setInterval|getAnnots|addScript"
    r"|getPageNthWord|spell\.|String\.|charCodeAt|\[\s*[\"'][A-Za-z_.]{2,}[\"']\s*\])",
    re.I,
)

OBJ_RE = re.compile(rb"(?<![0-9])(\d{1,7})\s+(\d{1,5})\s+obj\b")
JS_LIT_RE = re.compile(rb"/JS\s*\(((?:[^()\\]\vert{}\\.){0,20000})\)", re.S)
JS_HEX_RE = re.compile(rb"/JS\s*<([0-9A-Fa-f\s]{2,40000})>")
JS_REF_RE = re.compile(rb"/JS\s+(\d{1,7})\s+\d{1,5}\s+R")


def _decode_name(raw: bytes) -> str:
    """Розкодовує шістнадцяткові вставки #xx в іменах PDF (/J#61vaScript -> JavaScript)."""
    fixed = HEX_RE.sub(lambda m: bytes([int(m.group(1), 16)]), raw)
    return fixed.decode("latin-1")


def _split_streams(data: bytes) -> tuple[bytes, list[tuple[int, bytes]]]:
    """Відокремлює об'єктні словники PDF від двійкових потоків stream...endstream."""
    outside: list[bytes] = []
    streams: list[tuple[int, bytes]] = []
    last = 0
    pos = 0
    while True:
        s = data.find(b"stream", pos)
        if s == -1:
            break
        pos = s + 6
        if data[max(0, s - 3):s] == b"end":
            continue
        body_start = s + 6
        if data[body_start:body_start + 2] == b"\r\n":
            body_start += 2
        elif data[body_start:body_start + 1] == b"\n":
            body_start += 1
        else:
            continue
        e = data.find(b"endstream", body_start)
        if e == -1:
            break
        body = data[body_start:e]
        if body.endswith(b"\r\n"):
            body = body[:-2]
        elif body.endswith(b"\n"):
            body = body[:-1]
        outside.append(data[last:s])
        streams.append((s, body))
        last = pos = e + 9
    outside.append(data[last:])
    return b"".join(outside), streams


def _read_filters(data: bytes, start: int) -> list[str]:
    """Визначає список фільтрів стиснення зі словника перед початком потоку."""
    last = None
    for last in FILTER_RE.finditer(data[max(0, start - 400):start]):
        pass
    if last is None:
        return []
    return [n.decode("latin-1") for n in re.findall(rb"/([A-Za-z0-9]+)", last.group(1))]


def _run_length(buf: bytes) -> bytes:
    """Декодує потік, стиснений алгоритмом RunLengthDecode."""
    out = bytearray()
