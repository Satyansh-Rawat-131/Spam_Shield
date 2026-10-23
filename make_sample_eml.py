"""Generates harmless demo emails (fake headers only) to try the scanner."""
import io, zipfile
from email.message import EmailMessage

FAKE_PE = b"MZ" + b"\x00" * 58 + b"\x80\x00\x00\x00" + b"\x00" * 64 + b"This program cannot be run in DOS mode.\r\n$" + b"\x00" * 100

m = EmailMessage()
m["From"], m["To"], m["Subject"] = "billing@examp1e-bank.test", "you@example.com", "Overdue Invoice #4821"
m.set_content("Dear customer, your invoice is overdue. See the attached file. Archive password: 1234")
m.add_alternative('<p>Pay now: <a href="http://evil.test/pay">www.yourbank.com</a></p>'
                  '<div style="display:none">free pills viagra</div>'
                  '<img src="http://track.test/p.gif" width="1" height="1">', subtype="html")
m.add_attachment(FAKE_PE, maintype="application", subtype="octet-stream", filename="Invoice_4821.pdf.exe")
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    z.writestr("statement.pdf", FAKE_PE)
m.add_attachment(buf.getvalue(), maintype="application", subtype="zip", filename="statement.zip")
open("demo_dangerous.eml", "wb").write(m.as_bytes())

c = EmailMessage()
c["From"], c["To"], c["Subject"] = "john@example.com", "you@example.com", "Meeting notes"
c.set_content("Hi, notes from today's meeting are attached. Thanks!")
c.add_attachment(b"Meeting notes: ship on Friday.", maintype="text", subtype="plain", filename="notes.txt")
open("demo_clean.eml", "wb").write(c.as_bytes())
print("Created demo_dangerous.eml and demo_clean.eml")
