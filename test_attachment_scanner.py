"""Run with:  python test_attachment_scanner.py   (or: pytest)
All fixtures are harmless dummy bytes - fake headers only, no real malware."""
import io
import zipfile
from email.message import EmailMessage

from attachment_scanner import scan_attachment, scan_eml


def titles(info):
    return [f.title for f in info.findings]


def has(info, fragment):
    return any(fragment.lower() in t.lower() for t in titles(info))


FAKE_PE = b"MZ" + b"\x00" * 58 + b"\x80\x00\x00\x00" + b"\x00" * 64 + \
          b"This program cannot be run in DOS mode.\r\n$" + b"\x00" * 100


def make_zip(files, encrypt_flag=False):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in files.items():
            z.writestr(n, d)
    data = buf.getvalue()
    if encrypt_flag:                      # flip the "encrypted" bit in headers
        b = bytearray(data)
        for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            i = 0
            while (i := b.find(sig, i)) != -1:
                b[i + off] |= 1
                i += 4
        data = bytes(b)
    return data


def test_double_extension_exe():
    r = scan_attachment("Invoice_2026.pdf.exe", FAKE_PE)
    assert has(r, "Double extension") and r.score >= 50


def test_exe_disguised_as_jpg():
    r = scan_attachment("holiday.jpg", FAKE_PE)
    assert has(r, "disguised as another file type")


def test_rlo_filename():
    r = scan_attachment("invoice\u202efdp.exe", FAKE_PE)
    assert has(r, "Right-to-left")


def test_hidden_exe_inside_image():
    jpg = b"\xff\xd8\xff\xe0" + b"\x00" * 200 + b"\xff\xd9" + FAKE_PE
    r = scan_attachment("photo.jpg", jpg)
    assert has(r, "Hidden Windows executable") or has(r, "Extra data hidden")


def test_zip_with_exe():
    r = scan_attachment("docs.zip", make_zip({"readme.txt": b"hi", "setup.exe": FAKE_PE}))
    assert has(r, "Executable/script inside archive")


def test_zip_disguised_exe_member():
    r = scan_attachment("docs.zip", make_zip({"report.pdf": FAKE_PE}))
    assert has(r, "Disguised executable inside archive")


def test_encrypted_zip():
    r = scan_attachment("secret.zip", make_zip({"a.txt": b"x" * 50}, encrypt_flag=True))
    assert has(r, "Password-protected")


def test_zip_slip():
    r = scan_attachment("x.zip", make_zip({"../../evil.txt": b"x"}))
    assert has(r, "Path-traversal")


def test_docx_with_macro():
    z = make_zip({"[Content_Types].xml": b"<x/>", "word/document.xml": b"<x/>",
                  "word/vbaProject.bin": b"\x00\x01"})
    r = scan_attachment("letter.docx", z)
    assert has(r, "VBA macro")


def test_macro_extension():
    r = scan_attachment("budget.xlsm", make_zip({"[Content_Types].xml": b"<x/>"}))
    assert has(r, "Macro-enabled")


def test_pdf_javascript_obfuscated():
    pdf = b"%PDF-1.4\n1 0 obj << /OpenAction << /S /J#61vaScript /JS (app.alert(1)) >> >> endobj\n%%EOF"
    r = scan_attachment("offer.pdf", pdf)
    assert has(r, "JavaScript") and has(r, "automatically")


def test_pdf_embedded_file_and_launch():
    pdf = b"%PDF-1.4\n<< /Type /EmbeddedFile >> << /S /Launch >>\n%%EOF"
    r = scan_attachment("a.pdf", pdf)
    assert has(r, "hidden inside the PDF") and has(r, "launch")


def test_html_smuggling():
    html = b"<html><script>var b=new Blob([atob('AAAA')]);createObjectURL(b)</script></html>"
    r = scan_attachment("invoice.html", html)
    assert has(r, "HTML smuggling")


def test_phishing_form():
    html = b"<html><form><input type='password'></form></html>"
    r = scan_attachment("login.html", html)
    assert has(r, "password-harvesting")


def test_powershell_script():
    r = scan_attachment("run.txt", b"powershell -w hidden -enc AAAA ; IEX (New-Object Net.WebClient).DownloadString('x')")
    assert has(r, "Malicious-looking script")


def test_clean_text_is_clean():
    r = scan_attachment("notes.txt", b"Hello, see you at the meeting tomorrow.")
    assert r.score == 0


def test_clean_png_is_clean():
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 50 + b"IEND\xaeB`\x82"
    assert scan_attachment("logo.png", png).score == 0


def test_blocklist():
    import hashlib
    d = b"anything"
    h = hashlib.sha256(d).hexdigest()
    assert has(scan_attachment("a.bin", d, known_bad_hashes={h}), "known-malware")


# ---------- whole-email tests ----------
def test_eml_end_to_end():
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "bank@example.com", "me@example.com", "Invoice"
    m.set_content("Please see attached invoice. Password: 1234")
    m.add_alternative(
        '<p>Hi</p><a href="http://evil.test/login">www.mybank.com</a>'
        '<div style="display:none">cheap pills</div><img src="http://t.test/p.gif" width="1" height="1">',
        subtype="html")
    m.add_attachment(FAKE_PE, maintype="application", subtype="octet-stream",
                     filename="Invoice.pdf.exe")
    m.add_attachment(make_zip({"x.txt": b"hi"}), maintype="application", subtype="zip",
                     filename="ok.zip")
    rep = scan_eml(m.as_bytes())
    assert rep.verdict == "DANGEROUS"
    assert len(rep.attachments) == 2
    t = [f.title for f in rep.all_findings]
    assert any("Link text" in x for x in t)
    assert any("Hidden text" in x for x in t)
    assert any("Tracking pixel" in x for x in t)
    assert "Please see attached" in rep.body_text


def test_eml_nameless_part():
    m = EmailMessage()
    m.set_content("hello")
    m.add_attachment(b"\x00\x01\x02\x03" * 10, maintype="application", subtype="octet-stream")
    rep = scan_eml(m.as_bytes())
    assert any("no file name" in f.title for f in rep.all_findings)


def test_eml_clean():
    m = EmailMessage()
    m["Subject"] = "Lunch"
    m.set_content("Lunch at 1?")
    rep = scan_eml(m.as_bytes())
    assert rep.verdict == "CLEAN" and rep.score == 0


def test_nested_eml():
    inner = EmailMessage()
    inner.set_content("inner")
    inner.add_attachment(FAKE_PE, maintype="application", subtype="octet-stream", filename="a.exe")
    outer = EmailMessage()
    outer.set_content("fwd")
    outer.add_attachment(inner)
    rep = scan_eml(outer.as_bytes())
    assert any(a.filename == "a.exe" for a in rep.attachments)


def test_html_body_text_excludes_css_and_js():
    m = EmailMessage()
    m["Subject"] = "Win now"
    m.set_content("x")
    m.clear_content()
    m.set_content('<html><head><style>.a{color:red}</style></head><body>'
                  '<script>var z=1;</script><p>Claim your FREE prize</p></body></html>',
                  subtype="html")
    rep = scan_eml(m.as_bytes())
    assert "Claim your FREE prize" in rep.body_text
    assert "color:red" not in rep.body_text and "var z" not in rep.body_text


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for fn in fns:
        try:
            fn()
            print("PASS", fn.__name__)
        except Exception as e:  # noqa
            failed += 1
            print("FAIL", fn.__name__, "->", repr(e))
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    raise SystemExit(failed)