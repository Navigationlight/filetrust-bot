# Регресійні тести на знайдені під час реальної оцінки випадки.
import io
import struct
import zipfile
from pathlib import Path

from filetrust.analyzers.lnk import parse_lnk
from filetrust.detect import MIME_RULES
from filetrust.pipeline import ANALYZERS, NAME_TYPE_ONLY, analyze

RAR4 = bytes.fromhex("526172211a0700cf907300000d000000000000003f1e7400802100000000000000000000000000000763664d0f330100200000006e")
RAR5 = bytes.fromhex("526172211a0701003392b5e50a01050600050101808000edb69e601d02030b80000480002000000000800000016e0a0302625e7fe2ca75d4011d77565103050400")


def run(tmp_path, name, data):
    p = tmp_path / "f.bin"
    p.write_bytes(data)
    info, findings = analyze(p, name)
    return info, {f.id for f in findings}


def make_lnk(target, args, icon="", show=1):
    flags = 0x2 | 0x20 | (0x40 if icon else 0) | 0x80
    clsid = bytes.fromhex("0114020000000000c000000000000046")
    head = (struct.pack("<I", 0x4C) + clsid + struct.pack("<II", flags, 0x20) + b"\0" * 24
            + struct.pack("<III", 0, 0, show) + b"\0" * 12)
    assert len(head) == 76
    path = target.encode() + b"\0"
    li = struct.pack("<IIIIIII", 28 + len(path) + 1, 28, 1, 0, 28, 0, 0) + path + b"\0"
    def s_(t):
        return struct.pack("<H", len(t)) + t.encode("utf-16-le")
    return head + li + s_(args) + (s_(icon) if icon else b"")


def test_lnk_encoded_powershell_is_flagged(tmp_path):
    data = make_lnk("C:\\Windows\\System32\\cmd.exe",
                    "/c powershell -enc " + "QQBBAEEAQQBBAEEAQQBBAEEAQQBBAEEA" * 2, icon="C:\\a\\doc.pdf")
    info, ids = run(tmp_path, "invoice.lnk", data)
    assert info.kind == "lnk"
    assert {"LNK_SHELL", "LNK_ENCODED_CMD", "LNK_ICON_SPOOF"} <= ids


def test_lnk_parser_reads_args():
    parsed = parse_lnk(make_lnk("C:\\x\\cmd.exe", "/c calc"))
    assert parsed["args"] == "/c calc" and parsed["target"].endswith("cmd.exe")


def test_rar_both_versions_are_parsed_without_error(tmp_path):
    for data in (RAR4, RAR5):
        info, ids = run(tmp_path, "a.rar", data)
        assert info.kind == "rar"
        assert "ANALYSIS_PARTIAL" not in ids


def test_headerless_pdf_is_not_type_mismatch(tmp_path):
    data = b" 1 0 obj<</Type/Catalog>>endobj trailer<</Root 1 0 R>>"
    info, ids = run(tmp_path, "t.pdf", data)
    assert info.kind == "pdf" and "TYPE_MISMATCH" not in ids


def test_pdf_header_after_garbage_is_pdf(tmp_path):
    data = b"garbage" * 20 + b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<</Root 1 0 R>>"
    info, ids = run(tmp_path, "t.pdf", data)
    assert info.kind == "pdf" and "TYPE_MISMATCH" not in ids


def test_xlsx_dde_external_link_is_flagged(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("xl/workbook.xml", "<workbook/>")
        z.writestr("xl/externalLinks/externalLink1.xml",
                   '<externalLink><ddeLink ddeService="cmd" ddeTopic="/c calc.exe"/></externalLink>')
    info, ids = run(tmp_path, "book.xlsx", buf.getvalue())
    assert "OFFICE_DDE" in ids


def test_form_pdf_js_is_not_high_risk(tmp_path):
    pdf = (b"%PDF-1.4\n1 0 obj<</S/JavaScript/JS(AFNumber_Format\\(2,0,0,0,\"\",true\\);)>>endobj\n"
           b"2 0 obj<</OpenAction 1 0 R>>endobj\ntrailer<</Root 2 0 R>>")
    info, ids = run(tmp_path, "form.pdf", pdf)
    assert "PDF_LAUNCH" not in ids


def test_every_kind_has_analyzer_or_is_documented():
    kinds = {k for _, k in MIME_RULES}
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8").lower()
    for k in kinds:
        if k in ANALYZERS:
            continue
        assert k in NAME_TYPE_ONLY, f"вид {k} без аналізатора і не в NAME_TYPE_ONLY"
    for k in NAME_TYPE_ONLY:
        assert k in readme, f"вид {k} має бути згаданий у README як лише назва і тип"
