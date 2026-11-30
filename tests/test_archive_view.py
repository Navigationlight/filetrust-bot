"""Перегляд вмісту архіву. Файли не розпаковуються, лише читаються імена."""
import zipfile

from filetrust import archive_view as av
from filetrust.pipeline import analyze
from filetrust.report import format_report
from filetrust.scoring.explain import assess


def make_zip(path, files):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return path


SAMPLE = {
    "docs/readme.txt": b"hello" * 100,
    "docs/photo.jpg": b"x" * 5000,
    "setup.exe": b"MZ" + b"\0" * 300,
    "invoice.pdf.exe": b"MZ" + b"\0" * 50,
    "old/backup.zip": b"PK",
    "macro.docm": b"zz",
}


def test_judge_levels():
    assert av.judge("a/setup.exe")[0] == "bad"
    assert av.judge("invoice.pdf.exe")[1].startswith("подвійне")
    assert av.judge("../evil.txt")[0] == "warn"
    assert av.judge("report.docm")[0] == "warn"
    assert av.judge("inner.zip")[0] == "note"
    assert av.judge("secret.txt", encrypted=True)[0] == "note"
    assert av.judge("photo.jpg") == ("ok", "")
    assert av.judge("gnp\u202Eexe.txt")[0] in ("warn", "ok") and "\u202e" not in av._name("gnp\u202Eexe.txt", 30)


def test_collect_zip_counts_and_order(tmp_path):
    L = av.collect(make_zip(tmp_path / "a.zip", SAMPLE), "zip")
    assert L["files"] == 6 and L["dirs"] == 2 and L["depth"] == 1
    assert L["bad"] == 2 and L["warn"] == 1 and L["note"] == 1 and L["ok"] == 2
    names = [i[0] for i in L["items"]]
    assert len(names) == len(set(names)) == 6   # без дублів
    assert [i[4] for i in L["items"]][:2] == ["bad", "bad"]
    assert L["unpacked"] > L["packed"] and L["ratio"] > 1
    assert L["biggest"][0] == "docs/photo.jpg"


def test_render_is_safe_html_and_has_numbers(tmp_path):
    files = dict(SAMPLE)
    files["<b>x</b>&.txt"] = b"1"
    text = av.render("a<b>.zip", av.collect(make_zip(tmp_path / "a.zip", files), "zip"))
    assert "<b>x</b>" not in text and "&lt;b&gt;" in text
    assert "Файлів" in text and "🔴" in text and "не розпаковувались" in text
    assert len(text) <= 4000


def test_many_files_are_cut_and_message_fits(tmp_path):
    files = {f"dir{i % 7}/file_with_long_name_{i}.txt": b"a" for i in range(1500)}
    L = av.collect(make_zip(tmp_path / "big.zip", files), "zip")
    assert L["files"] == 1500 and len(L["items"]) <= av.KEEP
    assert len(av.render("big.zip", L)) <= 4000


def test_cache_expires():
    av.remember("k1", "text")
    assert av.recall("k1") == "text"
    av._CACHE["k1"] = (0, "text")
    assert av.recall("k1") is None


def test_report_for_zip_shows_structure_and_new_text(tmp_path):
    p = make_zip(tmp_path / "pack.zip", SAMPLE)
    info, f = analyze(p, "pack.zip")
    a = assess(f)
    text = format_report(info, a.total, a.verdict, a.findings, a.story)
    assert "Папок" in text and "Без ознак" in text and "із" in text
    assert "Висновок." in text and "Що робити." in text and "•" in text
    assert info.meta["listing"]["files"] == 6


def test_garbage_zip_does_not_crash(tmp_path):
    p = tmp_path / "bad.zip"
    p.write_bytes(b"PK\x03\x04" + b"\xff" * 200)
    analyze(p, "bad.zip")


def test_7z_listing_when_py7zr_available(tmp_path):
    try:
        import py7zr

        _ = py7zr.SevenZipFile
    except (ImportError, AttributeError):
        return   # у цьому середовищі py7zr немає, перевірка відбудеться в CI
    p = tmp_path / "a.7z"
    with py7zr.SevenZipFile(p, "w") as z:
        z.writestr(b"MZ" + b"\0" * 100, "setup.exe")
        z.writestr(b"hello", "docs/notes.txt")
    L = av.collect(p, "7z")
    assert L["files"] == 2 and L["bad"] == 1 and L["dirs"] >= 1
