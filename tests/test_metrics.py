"""Нові метрики. Ентропія, хеш імпортів, адреси у вмісті, слова pdf і блок що перевірено."""
import os
import re
import time

from filetrust import profile
from filetrust.pipeline import analyze
from filetrust.report import format_report
from filetrust.scoring.explain import assess
from test_pe import build_pe, CODE


def report(path, name):
    info, f = analyze(path, name)
    a = assess(f)
    return info, a, format_report(info, a.total, a.verdict, a.findings, a.story)


def test_entropy_map_and_explanation(tmp_path):
    p = tmp_path / "a.bin"
    p.write_bytes(b"A" * 20000 + os.urandom(20000))
    info, a, text = report(p, "a.bin")
    m = info.meta
    assert len(m["ent_map"]) == 16 and m["ent_map"][0] < 1 and m["ent_map"][-1] > 7
    assert "Карта ентропії" in text and "Як читати" in text and "Найвищий блок" in text


def test_imphash_is_stable_and_differs(tmp_path):
    base = [(".text", bytes(range(64)) * 40, CODE)]
    p1, p2, p3 = tmp_path / "1.exe", tmp_path / "2.exe", tmp_path / "3.exe"
    p1.write_bytes(build_pe(base, imports=["ExitProcess", "WriteFile"]))
    p2.write_bytes(build_pe(base, imports=["ExitProcess", "WriteFile"]))
    p3.write_bytes(build_pe(base, imports=["ExitProcess", "ReadFile"]))
    h = [analyze(p, p.name)[0].meta.get("imphash") for p in (p1, p2, p3)]
    assert h[0] and h[0] == h[1] and h[0] != h[2] and re.fullmatch(r"[0-9a-f]{32}", h[0])


def test_iocs_found_and_defanged(tmp_path):
    p = tmp_path / "n.txt"
    p.write_bytes(b"visit http://evil.example.net/a.exe now, server 8.8.4.4 and 10.0.0.5, mail boss@corp.example.org")
    info, a, text = report(p, "n.txt")
    ioc = info.meta["iocs"]
    assert ioc["urls"] == 1 and ioc["ips"] == 1 and ioc["mails"] == 1   # приватні адреси не рахуються
    assert "hxxp" in text and "http://evil" not in text


def test_pdf_keywords_counted(tmp_path):
    p = tmp_path / "k.pdf"
    p.write_bytes(b"%PDF-1.4\n1 0 obj\n<< /OpenAction << /S /JavaScript /JS (app.alert\\(1\\)) >> /Names#20x >>\nendobj\n%%EOF\n")
    info, _, text = report(p, "k.pdf")
    keys = info.meta["pdf_keys"]
    assert keys["/JS"] == 1 and keys["/JavaScript"] == 1 and keys["/OpenAction"] == 1
    assert "Слова pdf" in text


def test_clean_report_shows_what_was_checked_not_generic_advice(tmp_path):
    p = tmp_path / "ok.txt"
    p.write_text("Звичайний текст про погоду. " * 50, encoding="utf-8")
    _, a, text = report(p, "ok.txt")
    assert a.total < 30 and "Що перевірено." in text and "Перевірено" in text
    assert "обережність не зайва" not in text and "Що робити." not in text


def test_risky_report_keeps_actions(tmp_path):
    p = tmp_path / "invoice.pdf.exe"
    p.write_bytes(build_pe([(".text", bytes(range(64)) * 40, CODE)], imports=["ExitProcess"]))
    _, a, text = report(p, "invoice.pdf.exe")
    assert a.total >= 60 and "Що робити." in text


def test_ioc_scan_is_linear_on_hostile_input():
    for data in (b"a" * 2_000_000, b"a@" * 1_000_000, b"http://" * 300_000, b"1." * 1_000_000):
        t = time.perf_counter()
        profile._iocs(data, {})
        assert time.perf_counter() - t < 2.0
