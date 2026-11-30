"""Форматування HTML-звітів для приватних і групових чатів Telegram."""

import html
import re

from filetrust.analyzers.archive import BOMB_MIN_SIZE, BOMB_RATIO
from filetrust.analyzers.common import COMPATIBLE, EXPECTED_KIND
from filetrust.models import FileInfo, Finding
from filetrust.scoring.explain import _CATEGORY as CATEGORY_MAP
from filetrust.scoring.explain import ORDER, category_of
from filetrust.scoring.mitre import technique, techniques

URL_RE = re.compile(r"https?://[^\s)»]+")

ADVICE = {
    "ВИСОКИЙ": "Що робити. Не відкривайте файл, видаліть його, запитайте відправника іншим каналом.",
    "ПІДОЗРІЛО": "Що робити. Відкривайте лише якщо впевнені у відправнику, бажано у пісочниці.",
    "НИЗЬКИЙ": "Що робити. Явних ознак загрози немає, але обережність не зайва.",
}

ICONS = {
    "Маскування": "🎭",
    "Виконання коду": "⚙️",
    "Фішинг": "🎣",
    "Контейнер": "📦",
    "Інше": "▫️",
    "Комбінація": "🔗",
}

ACTION_BY_CATEGORY = {
    "Маскування": "Не довіряйте назві й іконці файлу, уточніть у відправника іншим каналом.",
    "Виконання коду": "Не запускайте файл і не вмикайте макроси чи скрипти.",
    "Фішинг": "Не вводьте паролі та дані картки на цій сторінці чи за цим посиланням.",
    "Контейнер": "Не розпаковуйте архів і не відкривайте вкладені файли.",
}

ACTION_FIRST = {
    "ВИСОКИЙ": "Видаліть файл, не відкриваючи.",
    "ПІДОЗРІЛО": "Відкривайте лише якщо впевнені у відправнику, краще у пісочниці або на іншому пристрої.",
    "НИЗЬКИЙ": "Явних ознак загрози немає, але обережність не зайва.",
}

TG_LIMIT = 4000
TECH_LINES = 20
SPARK = "▁▂▃▄▅▆▇█"
COMPRESSED = {"zip", "ooxml", "7z", "rar", "gz", "image", "pdf"}


def esc(text: str) -> str:
    """Екранує спеціальні символи HTML для безпечної відправки в Telegram."""
    return html.escape(str(text), quote=False)


def limit(text: str, size: int = TG_LIMIT) -> str:
    """Обрізає рядок до заданої довжини з трикрапкою в кінці."""
    return text if len(text) <= size else text[:size - 1] + "…"


def fit(blocks: list[str], size: int = TG_LIMIT) -> str:
    """Склеює текстові блоки так, щоб не перевищити ліміт повідомлення Telegram."""
    out: list[str] = []
    used = 0
    for idx, block in enumerate(blocks):
        if used + len(block) + 1 > size and idx > 0:
            break
        out.append(block)
        used += len(block) + 1
    return "\n".join(out)


def strip_tags(text: str) -> str:
    """Видаляє HTML-теги для відправки звичайного тексту."""
    return html.unescape(re.sub(r"<[^>]+>", "", text))


def no_ping(text: str) -> str:
    """Розриває символ @ невидимим пробілом, щоб не тегати учасників у групах."""
    return text.replace("@", "@\u200b")


def defang(text: str) -> str:
    """Знешкоджує URL у тексті, щоб посилання не ставали клікабельними."""
    def _fix(match: re.Match) -> str:
        return match.group(0).replace("http", "hxxp", 1).replace(".", "[.]")

    return URL_RE.sub(_fix, text)


def _safe(value: str) -> str:
    """Маскує крапки та @ в індикаторах адрес, IP і пошти."""
    if value.lower().startswith("http"):
        return defang(value)
    return value.replace(".", "[.]").replace("@", "[@]")


def human_size(n: int) -> str:
    """Форматує розмір у байтах у зручні одиниці виміру."""
    val = float(n)
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if val < 1024 or unit == "ГБ":
            return f"{int(val)} Б" if unit == "Б" else f"{val:.1f} {unit}"
        val /= 1024
    return f"{int(val)} Б"


def bar(total: int, width: int = 10) -> str:
    """Будує текстову шкалу ризику від 0 до 100."""
    filled = round(width * max(0, min(100, total)) / 100)
    return "▰" * filled + "▱" * (width - filled)


def plain(text: str) -> str:
    """Прибирає двокрапки та довгі тире з пояснень для легшого читання в чаті."""
    cleaned = re.sub(r"\s*[:]\s+", ", ", str(text))
    cleaned = re.sub(r"\s+[\u2014\u2013-]\s+", ", ", cleaned)
    return cleaned.replace("\u2014", ",").rstrip(":")


def sev(points: int) -> str:
    """Повертає кольоровий індикатор серйозності знахідки за балами."""
    return "🔴" if points >= 50 else "🟠" if points >= 25 else "🟡"


def entropy_label(kind: str, entropy: float) -> tuple[str, str]:
    """Пояснює значення ентропії простими словами залежно від типу файлу."""
    if kind in COMPRESSED:
        return "✅", "висока, формат стиснутий" if entropy >= 7.0 else "звичайна"
    if kind in ("exe", "elf"):
        if entropy >= 7.2:
            return "🔥", "висока, ймовірно упаковано"
        return ("⚠️", "підвищена") if entropy >= 6.6 else ("✅", "звичайна")
    if kind in ("text", "html"):
        if entropy >= 6.0:
            return "🔥", "висока для тексту, можлива обфускація"
        return ("⚠️", "підвищена") if entropy >= 5.2 else ("✅", "звичайна")
    return ("⚠️", "схоже на шифрування") if entropy >= 7.5 else ("✅", "звичайна")


def _rules(n: int) -> str:
    """Узгоджує слово правило з числівником."""
    if n % 10 == 1 and n % 100 != 11:
        return f"{n} правило"
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return f"{n} правила"
    return f"{n} правил"


def _row(label: str, value: str) -> str:
    """Вирівнює підпис і значення в моноширинній картці."""
    return f"{label:<12}" + (" " if len(label) >= 12 else "") + value


def _meaning(findings: list[Finding], total: int) -> str:
    """Формує короткий підсумок за найвагомішою спрацьованою ознакою."""
    top = max(findings, key=lambda f: f.points)
    why = plain(top.text).rstrip(".")
    cats = {category_of(f.id) for f in findings}
    return (
        f"Висновок. {why}. Усього ознак {len(findings)} у {len(cats)} "
        f"категоріях, оцінка {total} із 100."
    )


def _checked(info: FileInfo, findings: list[Finding]) -> str:
    """Формує перелік пройдених перевірок для файлів із низьким ризиком."""
    meta = info.meta or {}
    ids = {f.id for f in findings}
    out: list[str] = []

    if not ids & {"TYPE_MISMATCH", "DOUBLE_EXT", "DISGUISED_EXEC", "RTLO"}:
        out.append("Тип за вмістом збігається з назвою файлу")
    if not any(category_of(i) == "Виконання коду" for i in ids) and info.kind not in ("exe", "elf"):
        out.append("Виконуваного коду і скриптів не знайдено")
    if "entropy" in meta and entropy_label(info.kind, meta["entropy"])[0] == "✅":
        out.append(f"Ентропія {meta['entropy']} з 8, у межах норми для цього формату")
    if info.kind == "ooxml" and not meta.get("macro"):
        out.append("Макросів у документі немає")
    if info.kind == "pdf" and not set(meta.get("pdf_keys", {})) & {"/JS", "/JavaScript", "/Launch", "/OpenAction"}:
        out.append("Скриптів і автозапуску в pdf немає")
    if meta.get("listing") and not meta["listing"].get("bad") and not meta["listing"].get("locked"):
        out.append("Виконуваних файлів в архіві немає")
    if info.kind not in ("zip", "ooxml", "7z", "image") and not meta.get("iocs"):
        out.append("Підозрілих адрес у вмісті не знайдено")

    out = out[:5] + [f"Перевірено {_rules(len(CATEGORY_MAP))}, спрацювало {len(findings)}"]
    return "Що перевірено.\n" + "\n".join(f"✅ {line}" for line in out)


def _actions(verdict: str, findings: list[Finding]) -> str:
    """Формує до трьох рекомендацій щодо дій користувача."""
    steps = [next((t for k, t in ACTION_FIRST.items() if k in verdict), "")]
    present = [category_of(f.id) for f in sorted(findings, key=lambda f: -f.points)]
    for cat in dict.fromkeys(present):
        if cat in ACTION_BY_CATEGORY and len(steps) < 3:
            steps.append(ACTION_BY_CATEGORY[cat])
    return "Що робити.\n" + "\n".join(f"• {s}" for s in steps if s)


def _advice(verdict: str) -> str:
    """Повертає коротку пораду для групового звіту."""
    for key, text in ADVICE.items():
        if key in verdict:
            return text
    return ""


def _vt_line(vt: dict | None) -> str:
    """Форматує рядок статусу перевірки хешу у VirusTotal."""
    if not vt:
        return ""
    if vt.get("unknown"):
        return _row("VirusTotal", "у базі немає")
    mark = "🔴" if vt["bad"] >= 5 else "🟡" if vt["bad"] else "✅"
    return _row("VirusTotal", f"{vt['bad']} із {vt['total']} движків {mark}")


def _card_rows(info: FileInfo) -> list[str]:
    """Збирає основні рядки картки файлу."""
    meta = info.meta or {}
    mime = info.mime if len(info.mime) <= 34 else info.mime.rsplit(".", 1)[-1]
    rows = [
        _row("Тип", f"{info.kind} ({mime})"),
        _row("Розмір", human_size(info.size)),
    ]

    ext = meta.get("ext_chain")
    if ext:
        last = "." + ext.rsplit(".", 1)[-1]
        want = EXPECTED_KIND.get(last)
        allowed = COMPATIBLE.get(want, {want}) if want else set()
        mismatch = bool(want and info.kind != "unknown" and info.kind not in allowed)
        double = ext.count(".") >= 2
        note = ""
        if mismatch:
            note = "  ⚠️ не збігається з вмістом"
        elif double:
            note = "  ⚠️ подвійне"
        rows.append(_row("Розширення", ext + note))

    if "entropy" in meta:
        icon, word = entropy_label(info.kind, meta["entropy"])
        rows.append(_row("Ентропія", f"{meta['entropy']}/8  {icon} {word}"))

    return rows


def _detail_rows(info: FileInfo) -> list[str]:
    """Збирає структурні параметри файлу залежно від його формату."""
    meta, kind = info.meta or {}, info.kind
    rows: list[str] = []

    if kind == "exe" and "arch" in meta:
        rows.append(_row("Архітектура", meta["arch"]))
        if meta.get("compiled"):
            fake = "  ⚠️ дата схожа на підроблену" if meta.get("compiled_fake") else ""
            rows.append(_row("Компіляція", meta["compiled"] + fake))
        top = max(meta.get("sec_ent") or [], key=lambda x: x[1], default=None)
        sec_note = f", макс. ентропія {top[0]} {top[1]}" if top else ""
        rows.append(_row("Секцій", f"{meta.get('sections', 0)}{sec_note}"))
        rows.append(_row("Підпис", "є ✅" if meta.get("signed") else "немає ⚠️"))
        if "imports" in meta:
            rows.append(_row("Імпортів", str(meta["imports"])))
        if meta.get("overlay", 0) > 4096:
            rows.append(_row("Дописано", f"{human_size(meta['overlay'])} після програми ⚠️"))

    elif kind in ("zip", "ooxml", "7z") and ("entries" in meta or meta.get("listing", {}).get("locked")):
        listing = meta.get("listing") or {}
        if listing.get("locked"):
            rows.append(_row("Список", "зашифрований ⚠️"))
            return rows

        rows.append(_row("Файлів", f"{meta['entries']}, розпаковано {human_size(meta.get('unpacked', 0))}"))
        if listing:
            rows.append(_row("Папок", f"{listing['dirs']}, глибина {listing['depth']}"))
            if listing["ratio"]:
                is_bomb = (
                    listing["ratio"] >= BOMB_RATIO
                    and meta.get("unpacked", 0) >= BOMB_MIN_SIZE
                )
                bomb_note = "  ⚠️ схоже на бомбу" if is_bomb else ""
                rows.append(_row("Стиснення", f"у {listing['ratio']} р.{bomb_note}"))
            if listing["note"]:
                rows.append(_row("Вкладених", f"{listing['note']} (архіви, паролі)"))
            rows.append(_row("Без ознак", f"{listing['ok']} із {listing['files']} ✅"))

        if meta.get("execs"):
            rows.append(_row("Виконуваних", f"{meta['execs']} ⚠️"))
        if meta.get("encrypted"):
            rows.append(_row("Під паролем", f"{meta['encrypted']} ⚠️"))

        if kind == "ooxml":
            rows.append(_row("Макроси", "є 🔴" if meta.get("macro") else "немає ✅"))
            if meta.get("embedded") or meta.get("activex"):
                rows.append(_row(
                    "Вкладено",
                    f"об'єктів {meta.get('embedded', 0)}, ActiveX {'є' if meta.get('activex') else 'ні'} ⚠️",
                ))
            if meta.get("external_rels"):
                rows.append(_row("Зовнішні зв'язки", f"{meta['external_rels']} ⚠️"))
            who = meta.get("author")
            if who or meta.get("modified_by"):
                rows.append(_row("Автор", f"{who or '-'}, змінив {meta.get('modified_by', '-')}"))
            if meta.get("created"):
                mod = f", змінено {meta['modified'][:10]}" if meta.get("modified") else ""
                rows.append(_row("Створено", meta["created"][:10] + mod))
            if meta.get("app"):
                rows.append(_row("Програма", meta["app"]))

    elif kind == "pdf" and "pages" in meta:
        rows.append(_row(
            "Сторінок",
            f"{meta['pages']}, об'єктів {meta.get('objects', 0)}, версія {meta.get('version', '?')}",
        ))
        rows.append(_row("Посилань", str(meta.get("pdf_links", 0))))
        if "tail" in meta:
            rows.append(_row("Після %%EOF", "нічого ✅" if not meta["tail"] else f"{human_size(meta['tail'])} ⚠️"))
        if meta.get("pdf_encrypted"):
            rows.append(_row("Шифрування", "є ⚠️"))

    elif kind == "html":
        rows.append(_row("Скриптів", str(meta.get("scripts", 0))))
        rows.append(_row("iframe / форм", f"{meta.get('iframes', 0)} / {meta.get('forms', 0)}"))
        rows.append(_row("Адрес", str(meta.get("urls", 0))))

    elif kind == "image":
        if meta.get("width"):
            rows.append(_row("Розмір", f"{meta['width']}×{meta['height']} px"))
        if "tail" in meta:
            rows.append(_row("Після кінця", "нічого ✅" if not meta["tail"] else f"{human_size(meta['tail'])} даних ⚠️"))

    return rows


def _tech_extras(info: FileInfo) -> list[str]:
    """Збирає розширені технічні показники для прихованого блоку звіту."""
    meta = info.meta or {}
    rows: list[str] = []

    for key, label in (("md5", "MD5"), ("sha1", "SHA1")):
        if meta.get(key):
            rows.append(f"{label:<7}{meta[key]}")

    if "entropy" in meta:
        rows.append(f"Ентропія файлу   {meta['entropy']} з 8")
    if "ent_max" in meta:
        rows.append(f"Найвищий блок    {meta['ent_max']} (близько {meta.get('ent_max_at', 0)}% довжини файлу)")
        rows.append(f"Щільних блоків   {meta.get('hot_pct', 0)}% (ентропія 7.5 і більше)")
    if meta.get("ent_map"):
        sparkline = "".join(SPARK[min(7, int(e / 8 * 8))] for e in meta["ent_map"])
        rows.append(f"Карта ентропії   {sparkline}  початок до кінця")
    if "entropy" in meta:
        rows.append("Як читати        0 однакові байти, 4 звичайний текст, 6 програмний код,")
        rows.append("                 7.5 і вище стиснуті, зашифровані або упаковані дані")
    if meta.get("imphash"):
        rows.append(f"Імпхеш           {meta['imphash']}")
    if meta.get("pdf_keys"):
        rows.append("Слова pdf        " + ", ".join(f"{k} {v}" for k, v in meta["pdf_keys"].items()))
    if meta.get("pdf_hex_names"):
        rows.append(f"Імена кодами     {meta['pdf_hex_names']} (ознака приховування)")

    ioc = meta.get("iocs")
    if ioc:
        rows.append(f"Адреси у вмісті  посилань {ioc['urls']}, публічних ip {ioc['ips']}, пошти {ioc['mails']}")
        rows += [f"                 {_safe(x)}" for x in ioc["sample"]]

    if "printable" in meta:
        rows.append(f"Друковані символи {meta['printable']}%, нулі {meta.get('nulls', 0)}%")
    if meta.get("magic"):
        rows.append(f"Сигнатура {meta['magic']}")
    if meta.get("sec_ent"):
        rows.append("Секції  " + "  ".join(f"{n}:{e}" for n, e in meta["sec_ent"]))
    if meta.get("sampled_mb"):
        rows.append(f"Файл великий, ентропію пораховано за перші {meta['sampled_mb']} МБ")

    return rows


def _tech_block(
    findings: list[Finding],
    total: int,
    vt: dict | None = None,
    info: FileInfo | None = None,
) -> str:
    """Формує розгортаний блок із технічними деталями та кодами ATT&CK."""
    rows = _tech_extras(info) if info else []
    if rows:
        rows.append("")

    for finding in sorted(findings, key=lambda x: -x.points)[:TECH_LINES]:
        tech = technique(finding.id)
        rows.append(f"{finding.id:<26} +{finding.points:<3} {tech[0] if tech else ''}")
    if len(findings) > TECH_LINES:
        rows.append(f"ще {len(findings) - TECH_LINES}")

    if findings:
        raw = sum(f.points for f in findings)
        rows.append(f"Сума {raw}, стеля 100, підсумок {total}")

    tt = techniques(findings)
    if tt:
        rows.append("")
        rows.append("MITRE ATT&CK")
        rows += [f"{tid}  {name}" for tid, name in tt]

    if vt and not vt.get("unknown"):
        rows += [
            "",
            f"VirusTotal шкідливих {vt['malicious']}, підозрілих {vt['suspicious']}, всього {vt['total']}",
        ]

    return "🔬 <b>Технічні деталі</b>\n<blockquote expandable>" + esc("\n".join(rows)) + "</blockquote>"


def fit_keep_tail(blocks: list[str], size: int = TG_LIMIT) -> str:
    """Зберігає перші та останні два блоки звіту, обрізаючи середину при перевищенні ліміту."""
    if sum(len(b) + 1 for b in blocks) <= size:
        return "\n".join(blocks)
    tail, body = blocks[-2:], blocks[:-2]
    note = "<i>… частину знахідок приховано, дивіться технічні деталі</i>"
    room = size - sum(len(b) + 1 for b in tail) - len(note) - 2
    return "\n".join([fit(body, room), note] + tail)


def format_report(
    info: FileInfo,
    total: int,
    verdict: str,
    findings: list[Finding],
    story: str = "",
    vt: dict | None = None,
) -> str:
    """Будує повний HTML-звіт про файл для приватного чату."""
    sha = info.sha256
    card = _card_rows(info)
    if vt_line := _vt_line(vt):
        card.append(vt_line)
    card.append(_row("Спрацювало", f"{len(findings)} із {len(CATEGORY_MAP)} правил"))

    head = [
        f"<b>{esc(verdict)}</b>",
        f"<code>{bar(total)} {total}/100</code>",
        "",
        f"📄 <b>{esc(info.name)}</b>",
        "<pre>" + esc("\n".join(card)) + "</pre>",
    ]

    detail = _detail_rows(info)
    if detail:
        head += ["🧬 <b>Структура</b>", "<pre>" + esc("\n".join(detail)) + "</pre>"]

    head += [
        f"🔑 <b>SHA256</b>\n<code>{sha}</code>",
        f'🔎 <a href="https://www.virustotal.com/gui/file/{sha}">Знайти за хешем у VirusTotal</a>',
    ]

    blocks = ["\n".join(head)]
    if findings:
        blocks.append(f"<blockquote>{esc(_meaning(findings, total))}</blockquote>")
        top = sorted(findings, key=lambda f: -f.points)[:3]
        blocks.append(
            "🎯 <b>Головне</b>\n"
            + "\n".join(f"{sev(f.points)} {esc(defang(plain(f.text)))}" for f in top)
        )
        lines = ["📋 <b>Індикатори</b>"]
        for cat in ORDER:
            group = [f for f in findings if category_of(f.id) == cat]
            if group:
                chips = "  ".join(f"{f.id} +{f.points}" for f in group[:6])
                more = f"  ще {len(group) - 6}" if len(group) > 6 else ""
                lines.append(f"{ICONS.get(cat, '▫️')} {esc(cat)}\n<code>{esc(chips)}{more}</code>")
        blocks.append("\n".join(lines))
    else:
        blocks.append(
            "✅ Підозрілих ознак не знайдено.\n"
            "<i>Це не гарантія безпеки, а результат наших перевірок.</i>"
        )

    blocks.append(_tech_block(findings, total, vt, info))
    if total < 30:
        blocks.append(f"<blockquote>{esc(_checked(info, findings))}</blockquote>")
    else:
        blocks.append(f"<blockquote>{esc(_actions(verdict, findings))}</blockquote>")

    return fit_keep_tail(blocks)


def show_url(url: str, size: int = 70) -> str:
    """Форматує посилання у неклікабельному вигляді для виводу в чат."""
    masked = url.replace("http", "hxxp", 1) if url.lower().startswith("http") else url
    masked = no_ping(masked.replace(".", "[.]"))
    return masked if len(masked) <= size else masked[:size - 1] + "…"


def format_short(name: str, assessment) -> str:
    """Формує стислий звіт про файл для групового чату."""
    top = sorted(assessment.findings, key=lambda f: -f.points)[:3]
    lines = [
        f"<b>{esc(assessment.verdict)}</b> · <code>{assessment.total}/100</code>",
        f"📄 {esc(no_ping(name))}",
    ]
    lines += [f"• {esc(defang(no_ping(f.text)))}" for f in top]
    blocks = ["\n".join(lines)]
    advice = _advice(assessment.verdict)
    if advice:
        blocks.append(f"<blockquote>{esc(advice)}</blockquote>")
    return fit(blocks)


def url_rows(url: str) -> list[str]:
    """Збирає технічні параметри URL для картки перевірки посилань."""
    from ipaddress import ip_address
    from urllib.parse import parse_qsl, urlsplit

    try:
        from filetrust import intel
        from filetrust.analyzers.urlcheck import registered_domain

        parsed = urlsplit(url if "://" in url else "//" + url)
        host = (parsed.hostname or "").lower()
        if not host:
            return []

        db = intel.get()
        rows = [_row("Схема", "https 🔒" if parsed.scheme == "https" else f"{parsed.scheme or 'немає'} 🔓 ⚠️")]
        try:
            ip_address(host)
            return rows + [_row("Хост", "IP-адреса замість домену ⚠️")]
        except ValueError:
            pass

        reg = registered_domain(host)
        rank = db.rank.get(reg)
        top = f"  у топі Tranco #{rank} ✅" if rank else ("  немає в топі Tranco" if db.rank else "")
        rows.append(_row("Домен", reg.replace(".", "[.]") + top))

        subs = max(0, len(host.split(".")) - len(reg.split(".")))
        rows.append(_row("Піддоменів", f"{subs}" + (" ⚠️" if subs >= 3 else "")))

        tld = host.rsplit(".", 1)[-1]
        rows.append(_row("Зона", f".{tld}" + ("  ⚠️ часта у шахраїв" if tld in intel.RISKY else "")))

        if "xn--" in host:
            try:
                decoded = host.encode("ascii").decode("idna").replace(".", "[.]")
                rows.append(_row("Punycode", f"{decoded} ⚠️"))
            except UnicodeError:
                rows.append(_row("Punycode", "є ⚠️"))
        elif not host.isascii():
            rows.append(_row("Юнікод", "в домені ⚠️"))

        rows.append(_row("Довжина", f"{len(url)}" + (" ⚠️" if len(url) > 120 else "")))
        query_count = len(parse_qsl(parsed.query))
        if query_count:
            rows.append(_row("Параметрів", str(query_count)))
        if parsed.port and parsed.port not in (80, 443):
            rows.append(_row("Порт", f"{parsed.port} ⚠️"))
        if db.phish_domains or db.phish_urls:
            rows.append(_row("База фішингу", "є 🔴" if db.phish(host, url) else "немає ✅"))
        return rows
    except Exception:
        return []


def fit_keep_last(blocks: list[str], size: int = TG_LIMIT) -> str:
    """Обрізає середину списку посилань, зберігаючи фінальний підсумок."""
    if sum(len(b) + 1 for b in blocks) <= size:
        return "\n".join(blocks)
    last = blocks[-1]
    kept = fit(blocks[:-1], size - len(last) - 40)
    return "\n".join([kept, "<i>… решту посилань приховано</i>", last])


def format_links(results: list, short: bool = False) -> str:
    """Формує звіт за списком перевірених посилань для приватного або групового чату."""
    blocks = [] if short else [f"🔗 <b>Перевірка посилань: {len(results)}</b>"]
    shown = 0

    for idx, (url, assessment) in enumerate(results, 1):
        if short and assessment.total < 30:
            continue
        shown += 1
        top = sorted(assessment.findings, key=lambda f: -f.points)[:2 if short else 5]
        lines = [
            f"<b>{idx}.</b> <code>{esc(show_url(url))}</code>",
            f"<b>{esc(assessment.verdict)}</b> · <code>{bar(assessment.total)} {assessment.total}/100</code>",
        ]
        if not short and (rows := url_rows(url)):
            lines.append("<pre>" + esc("\n".join(rows)) + "</pre>")
        lines += [f"{sev(f.points)} {esc(defang(plain(f.text)))}" for f in top]
        if not top:
            lines.append("Явних ознак підміни в адресі немає.")
        blocks.append("\n".join(lines))

    if short and not shown:
        return ""

    blocks.append(
        "<blockquote>Не переходьте за такими посиланнями.</blockquote>"
        if short
        else "<i>Сторінка не відкривалась, перевірено лише адресу. Це не гарантія безпеки.</i>"
    )
    return fit_keep_last(blocks)
