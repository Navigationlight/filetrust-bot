# Перевірка pdf на скрипти, запуск програм та вбудовані файли.
import base64
import re
import zlib
from collections import Counter

from filetrust.analyzers.links import bad_link_reason
from filetrust.analyzers.common import EXEC_EXTS
from filetrust.models import FileInfo, Finding

MAX_READ = 20 * 1024 * 1024    # читаємо не більше 20 МБ
MAX_STREAMS = 500              # розпаковуємо не більше 500 потоків
MAX_DECOMP = 5 * 1024 * 1024   # і не більше 5 МБ з одного потоку

NAME_RE = re.compile(rb"/([A-Za-z0-9#_.\-]{1,40})")
HEX_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
URI_RE = re.compile(rb"/URI\s*\(([^)]{1,300})\)")
FILE_RE = re.compile(rb"/(?:UF|F)\s*\(([^)]{1,120})\)")
FURL_RE = re.compile(rb"/F\s*\(\s*(https?://[^)]{1,300})\)")                 # адреса у /F (...), наприклад SubmitForm
UNC_RE = re.compile(rb"/(?:UF|F)\s*\(\s*\\{2,4}[\w.\-]{1,60}\\{1,4}")      # мережевий шлях \\сервер\папка
FILTER_RE = re.compile(rb"/Filter\s*(\[[^\]]{0,200}\]|/[A-Za-z0-9]+)")

# імена, які варто перевіряти на приховане кодування
WATCHED = {"JavaScript", "JS", "OpenAction", "AA", "Launch",
           "EmbeddedFile", "RichMedia", "URI"}

def _decode_name(raw: bytes) -> str:
    """/J#61vaScript -> JavaScript"""
    fixed = HEX_RE.sub(lambda m: bytes([int(m.group(1), 16)]), raw)
    return fixed.decode("latin-1")


# Розділяє pdf на текст і потоки даних для окремого аналізу.
def _split_streams(data: bytes):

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


# Читає, які фільтри (способи стиснення) вказані у словнику потоку, що стоїть перед ним.
def _read_filters(data: bytes, start: int) -> list[str]:
    last = None
    for last in FILTER_RE.finditer(data[max(0, start - 400):start]):
        pass
    if last is None:
        return []
    return [n.decode("latin-1") for n in re.findall(rb"/([A-Za-z0-9]+)", last.group(1))]


def _run_length(b: bytes) -> bytes:
    """Фільтр RunLengthDecode: байт довжини, потім дані або повтор одного байта."""
    out = bytearray()
    i = 0
    while i < len(b) and len(out) < MAX_DECOMP:
        n = b[i]
        if n == 128:
            break
        if n < 128:
            out += b[i + 1:i + 2 + n]
            i += 2 + n
        else:
            out += b[i + 1:i + 2] * (257 - n)
            i += 2
    return bytes(out)


# Знімає фільтри потоку по черзі (Flate, ASCIIHex, ASCII85, RunLength). Невідомий фільтр або збій дають ValueError.
def _decode_chain(body: bytes, filters: list[str]) -> bytes:
    for f in filters:
        try:
            if f in ("FlateDecode", "Fl"):
                body = zlib.decompressobj().decompress(body, MAX_DECOMP)
            elif f in ("ASCIIHexDecode", "AHx"):
                h = re.sub(rb"[\s>]", b"", body)
                body = bytes.fromhex((h + b"0" if len(h) % 2 else h).decode("ascii"))
            elif f in ("ASCII85Decode", "A85"):
                t = body.strip()
                t = t[2:] if t.startswith(b"<~") else t
                t = t[:-2] if t.endswith(b"~>") else t
                body = base64.a85decode(t)
            elif f in ("RunLengthDecode", "RL"):
                body = _run_length(body)
            else:
                raise ValueError(f)
        except (zlib.error, ValueError, UnicodeDecodeError):
            raise ValueError(f)
    return body


def _object_streams(data: bytes, streams):
    """Розпаковує об'єктні потоки ObjStm: там ховаються словники з діями.
    Повертає (тексти, скільки потоків не вдалося прочитати). Хованого не лишаємо непоміченим."""
    texts: list[bytes] = []
    hidden = 0
    count = 0
    for start, body in streams:
        if b"/ObjStm" not in data[max(0, start - 400):start]:
            continue
        count += 1
        if count > MAX_STREAMS:
            hidden += 1
            break
        filters = _read_filters(data, start)
        try:
            texts.append(_decode_chain(body, filters or ["FlateDecode"]))
        except ValueError:
            if filters:
                hidden += 1
            else:
                texts.append(body)      # фільтра немає: потік не стиснутий
    return texts, hidden


# Чи є в XFA-формі скрипт. XFA це XML усередині потоків, скрипти там не мають слова /JS.
def _xfa_has_script(data: bytes, streams) -> bool:
    for start, body in streams[:MAX_STREAMS]:
        try:
            text = _decode_chain(body, _read_filters(data, start))
        except ValueError:
            text = body
        if b"<script" in text.lower():
            return True
    return False


# Функції, які PDF-форми використовують для форматування полів (Adobe AcroForm)
FORM_JS_RE = re.compile(
    r"\b(?:AF[A-Z][A-Za-z_]*|event\.(?:value|rc|willCommit|target|change)"
    r"|this\.(?:getField|calculateNow|resetForm|dirty|pageNum)"
    r"|util\.(?:printf|printd|scand)|app\.alert)\b")
# Усе, що виходить за межі форматування полів, мережа, запуск, обфускація, файли
DANGER_JS_RE = re.compile(
    r"(?:launchURL|submitForm|getURL|mailDoc|exportDataObject|importDataObject"
    r"|eval\s*\(|unescape|fromCharCode|util\.stream|Collab\.|media\.|ActiveX"
    r"|SOAP|Net\.|app\.(?:launch|execMenuItem)|this\.(?:saveAs|print\()|OpenDoc|XMLHttp"
    r"|https?://|\\x[0-9a-f]{2}|%u[0-9a-f]{4}"
    r"|%[-+ #0]*\d{3,}[a-z]|Function\s*\(|setTimeOut|setInterval|getAnnots|addScript"   # util.printf із великою шириною це експлойт
    r"|getPageNthWord|spell\.|String\.|charCodeAt|\[\s*[\"'][A-Za-z_.]{2,}[\"']\s*\])", re.I)
OBJ_RE = re.compile(rb"(?<![0-9])(\d{1,7})\s+(\d{1,5})\s+obj\b")
JS_LIT_RE = re.compile(rb"/JS\s*\(((?:[^()\\]|\\.){0,20000})\)", re.S)
JS_HEX_RE = re.compile(rb"/JS\s*<([0-9A-Fa-f\s]{2,40000})>")
JS_REF_RE = re.compile(rb"/JS\s+(\d{1,7})\s+\d{1,5}\s+R")


# Розпаковує потік pdf. Якщо не вийшло, повертає як є.
def _stream_text(body: bytes) -> str:
    try:
        raw = zlib.decompressobj().decompress(body, MAX_DECOMP)
    except zlib.error:
        raw = body
    return raw.decode("latin-1")


def _js_sources(data: bytes, streams, texts) -> tuple[list[str], bool]:
    """Витягує текст JavaScript. Повертає (код, чи_все_прочитано)."""
    codes: list[str] = []
    complete = True
    for t in texts:
        for m in JS_LIT_RE.finditer(t):
            codes.append(m.group(1).decode("latin-1"))
        for m in JS_HEX_RE.finditer(t):
            try:
                codes.append(bytes.fromhex(re.sub(rb"\s", b"", m.group(1)).decode()).decode("latin-1"))
            except ValueError:
                complete = False
    refs = {int(m.group(1)) for t in texts for m in JS_REF_RE.finditer(t)}
    if refs:
        objs = {int(m.group(1)): m.end() for m in OBJ_RE.finditer(data)}
        by_pos = sorted(streams)
        for n in refs:
            pos = objs.get(n)
            if pos is None:
                complete = False   # об'єкт у ObjStm або відсутній
                continue
            nxt = next(((s, b) for s, b in by_pos if s >= pos), None)
            end = data.find(b"endobj", pos)
            if nxt and (end == -1 or nxt[0] < end):
                codes.append(_stream_text(nxt[1]))
            else:   # рядковий обєкт, /JS 5 0 R -> 5 0 obj (...)
                m = re.match(rb"\s*\(((?:[^()\\]|\\.)*)\)", data[pos:pos + 20000], re.S)
                if m:
                    codes.append(m.group(1).decode("latin-1"))
                else:
                    complete = False
    return codes, complete


def _is_form_js_only(codes: list[str], complete: bool) -> bool:
    """Скрипт лише форматує поля форми. Відомі функції форм, без мережі і запуску."""
    if not complete or not codes:
        return False
    joined = "\n".join(codes)
    return bool(FORM_JS_RE.search(joined)) and not DANGER_JS_RE.search(joined)



# Шукаємо ключові імена (/JavaScript, /Launch, /OpenAction) і приховане кодування #xx.
def check_pdf(info: FileInfo) -> list[Finding]:
    with info.path.open("rb") as f:
        data = f.read(MAX_READ)

    # звичайні потоки прибираємо
    outside, streams = _split_streams(data)
    obj_texts, hidden = _object_streams(data, streams)
    texts = [outside] + obj_texts

    names: Counter = Counter()
    obfuscated: set[str] = set()
    links: list[str] = []

    for t in texts:
        for m in NAME_RE.finditer(t):
            raw = m.group(1)
            name = _decode_name(raw)
            names[name] += 1
            if b"#" in raw and name in WATCHED:
                obfuscated.add(name)
        links += [u.decode("latin-1") for u in URI_RE.findall(t) + FURL_RE.findall(t)]

    embedded: list[str] = []
    if names["EmbeddedFile"]:
        for t in texts:
            embedded += [n.decode("latin-1") for n in FILE_RE.findall(t)]
    has_js = names["JavaScript"] or names["JS"]
    has_launch = names["Launch"]
    auto = names["OpenAction"] or names["AA"]
    findings: list[Finding] = []
    form_js_only = False
    if has_js and not has_launch:
        codes, complete = _js_sources(data, streams, texts)
        # скрипт лишається «безпечним», лише якщо прочитано всі скрипти, а нічого не сховано
        form_js_only = _is_form_js_only(codes, complete and not hidden and len(codes) >= names["JS"])

    if has_launch:
        findings.append(Finding(
            "PDF_LAUNCH", 70,
            "PDF може запускати зовнішню програму (/Launch)"))
    if form_js_only:
        findings.append(Finding(
            "PDF_FORM_JS", 5,
            "JavaScript лише форматує поля форми (AcroForm), небезпечних викликів немає"))
    elif has_js:
        findings.append(Finding(
            "PDF_JAVASCRIPT", 40, "Усередині PDF є JavaScript"))
    if auto and (has_launch or (has_js and not form_js_only)):
        findings.append(Finding(
            "PDF_AUTO_RUN", 30,
            "Дії виконуються автоматично під час відкриття (/OpenAction, /AA)"))
    if names["EmbeddedFile"]:
        exe = [n for n in embedded
               if n.strip().lower().endswith(tuple(EXEC_EXTS))]
        if exe:
            findings.append(Finding(
                "PDF_EMBEDDED_EXEC", 60,
                f"У PDF вкладено виконуваний файл: «{exe[0]}»"))
        else:
            findings.append(Finding(
                "PDF_EMBEDDED_FILE", 30, "У PDF вкладено інший файл"))
    if names["RichMedia"]:
        findings.append(Finding(
            "PDF_RICHMEDIA", 30,
            "У PDF вбудовані мультимедіа (/RichMedia), застарілий і ризикований механізм"))

    if names["Encrypt"]:
        findings.append(Finding(
            "PDF_ENCRYPTED", 10,
            "PDF зашифровано: частину внутрішнього вмісту перевірити неможливо"))
    elif hidden:
        findings.append(Finding(
            "PDF_HIDDEN_OBJECTS", 35,
            "Частину внутрішніх об'єктів PDF не вдалося прочитати: там можуть ховатися дії"))
    if names["SubmitForm"]:
        findings.append(Finding(
            "PDF_SUBMIT_FORM", 25, "Форма в PDF надсилає введені дані на зовнішню адресу"))
    if names["GoToR"] or names["GoToE"]:
        findings.append(Finding(
            "PDF_REMOTE_GOTO", 25, "PDF відкриває інший файл поза документом (/GoToR)"))
    if any(UNC_RE.search(t) for t in texts):
        findings.append(Finding(
            "PDF_UNC_PATH", 40,
            "PDF посилається на мережевий ресурс (\\\\сервер\\папка): так виманюють дані для входу"))
    if names["XFA"] and _xfa_has_script(data, streams):
        findings.append(Finding(
            "PDF_XFA_SCRIPT", 40, "У формі XFA всередині PDF є скрипт"))

    bad_links = []
    for u in links:
        why = bad_link_reason(u)
        if why:
            bad_links.append(f"{u[:80]} ({why})")
    if bad_links:
        findings.append(Finding(
            "PDF_SUSPICIOUS_LINK", 30,
            "Підозрілі посилання: " + ", ".join(bad_links[:3])))
    if obfuscated:
        findings.append(Finding(
            "PDF_OBFUSCATED", 50,
            "Назви елементів приховані кодуванням #xx: "
            + ", ".join(sorted(obfuscated))))
    return findings
