"""
attachment_scanner.py
=====================
Static (non-executing) analysis of e-mail attachments and hidden content.

Nothing in here ever opens, runs or renders an attachment. Every check works
on raw bytes / metadata only, so it is safe to run on hostile files.

Public API
----------
scan_eml(raw_bytes)            -> ScanReport   (parse a .eml and scan everything)
scan_attachment(name, data)    -> list[Finding] (scan one loose file)
build_report(...)              -> ScanReport

Risk model
----------
Each Finding has a severity (critical / high / medium / low / info).
The weights are summed (capped at 100) into a score:
    0        -> CLEAN
    1  - 29  -> SUSPICIOUS
    30+      -> DANGEROUS
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import zipfile
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.message import EmailMessage
from html.parser import HTMLParser
from typing import Iterable, List, Optional, Set

# --------------------------------------------------------------------------
# Tunables
# --------------------------------------------------------------------------
MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024      # skip deep inspection above this
MAX_ZIP_MEMBERS = 500
MAX_ZIP_UNCOMPRESSED = 200 * 1024 * 1024     # zip-bomb guard (200 MB)
MAX_ZIP_RATIO = 200                          # compressed -> uncompressed ratio
MAX_ARCHIVE_DEPTH = 3
MAX_INNER_READ = 5 * 1024 * 1024             # read at most 5 MB per zip member

SEVERITY_WEIGHT = {"critical": 50, "high": 30, "medium": 12, "low": 4, "info": 0}

DANGEROUS_EXT = {
    # native executables / installers
    "exe", "scr", "com", "pif", "msi", "msp", "dll", "sys", "cpl", "gadget",
    "application", "appx", "msix", "jar", "apk", "app", "bin", "run", "elf",
    # script hosts
    "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "ps1", "psm1",
    "ps2", "sh", "py", "pyw", "hta", "reg", "inf", "scf", "url", "lnk",
    "sct", "wsc", "vb", "msc", "xll", "wll",
    # disk images that bypass Mark-of-the-Web
    "iso", "img", "vhd", "vhdx", "dmg",
    # compiled help / misc abuse vectors
    "chm", "hlp", "one", "onetoc2",
}
MACRO_EXT = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam",
             "ppsm", "sldm"}
OLE_OFFICE_EXT = {"doc", "xls", "ppt", "dot", "xlt", "pot", "pps", "xla", "ppa"}
OOXML_EXT = {"docx", "xlsx", "pptx", "dotx", "xltx", "potx"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tgz", "tar", "bz2", "xz", "cab",
               "ace", "arj", "z", "lz", "lzh"}
SCRIPTY_TEXT_EXT = {"html", "htm", "xhtml", "svg", "xml", "shtml", "mht",
                    "mhtml", "hta", "js", "vbs", "ps1", "bat", "cmd", "txt",
                    "wsf", "sh"}
# Extensions people expect to be harmless documents/pictures
DECOY_EXT = {"pdf", "jpg", "jpeg", "png", "gif", "bmp", "txt", "doc", "docx",
             "xls", "xlsx", "ppt", "pptx", "rtf", "csv", "mp3", "mp4", "tif",
             "tiff", "webp", "ico", "odt", "ods"}

# Magic numbers -> logical file type
MAGIC = [
    (b"MZ", "exe"),                          # DOS / PE
    (b"\x7fELF", "elf"),
    (b"\xcf\xfa\xed\xfe", "macho"), (b"\xca\xfe\xba\xbe", "macho"),
    (b"%PDF", "pdf"),
    (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b", "gz"),
    (b"MSCF", "cab"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),   # legacy Office / MSI
    (b"{\\rtf", "rtf"),
    (b"\xff\xd8\xff", "jpg"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"GIF87a", "gif"), (b"GIF89a", "gif"),
    (b"BM", "bmp"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"),
    (b"#!", "script"),
]

PE_STUB = b"This program cannot be run in DOS mode"
PE_STUB_ALT = b"This program must be run under Win32"

SUSPICIOUS_SCRIPT_PATTERNS = [
    (rb"powershell(\.exe)?\s+.*-(enc|encodedcommand|e)\s", "Encoded PowerShell command"),
    (rb"-(w|windowstyle)\s+hidden", "Hidden-window execution"),
    (rb"invoke-expression|\biex\b\s*\(", "PowerShell Invoke-Expression"),
    (rb"downloadstring|downloadfile|invoke-webrequest|net\.webclient", "Download-and-run behaviour"),
    (rb"wscript\.shell|shell\.application|createobject\s*\(", "Windows scripting object creation"),
    (rb"certutil\s+.*-(urlcache|decode)", "certutil abused as downloader/decoder"),
    (rb"bitsadmin\s+/transfer", "bitsadmin downloader"),
    (rb"mshta(\.exe)?\s", "mshta launching remote content"),
    (rb"regsvr32\s+.*(/i:|scrobj)", "regsvr32 'Squiblydoo' technique"),
    (rb"rundll32\s", "rundll32 invocation"),
    (rb"cmd(\.exe)?\s+/c\s", "cmd /c command execution"),
    (rb"eval\s*\(\s*(atob|unescape|String\.fromCharCode)", "Obfuscated JavaScript eval"),
    (rb"fromcharcode\s*\(", "Character-code obfuscation"),
    (rb"frombase64string", "Base64 payload decoding"),
]

MACRO_AUTOEXEC = [b"AutoOpen", b"Auto_Open", b"AutoExec", b"Document_Open",
                  b"Workbook_Open", b"Document_Close", b"AutoClose"]
MACRO_SUSPICIOUS_API = [b"Shell(", b"WScript.Shell", b"CreateObject", b"URLDownloadToFile",
                        b"powershell", b"cmd.exe", b"Environ(", b"XMLHTTP",
                        b"ADODB.Stream", b"Chr("]

# Unicode characters used to disguise file names
BIDI_CONTROLS = {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
                 "\u2066", "\u2067", "\u2068", "\u2069", "\u200e", "\u200f"}
ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"}


# --------------------------------------------------------------------------
# Data classes
# --------------------------------------------------------------------------
@dataclass
class Finding:
    severity: str            # critical | high | medium | low | info
    title: str
    detail: str = ""
    source: str = ""         # attachment name or "email"

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHT.get(self.severity, 0)


@dataclass
class AttachmentInfo:
    filename: str
    content_type: str
    size: int
    sha256: str
    detected_type: str
    disposition: str = "attachment"
    findings: List[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(100, sum(f.weight for f in self.findings))


@dataclass
class ScanReport:
    subject: str = ""
    sender: str = ""
    body_text: str = ""
    attachments: List[AttachmentInfo] = field(default_factory=list)
    email_findings: List[Finding] = field(default_factory=list)

    @property
    def all_findings(self) -> List[Finding]:
        out = list(self.email_findings)
        for a in self.attachments:
            out.extend(a.findings)
        return out

    @property
    def score(self) -> int:
        return min(100, sum(f.weight for f in self.all_findings))

    @property
    def verdict(self) -> str:
        s = self.score
        if s == 0:
            return "CLEAN"
        return "DANGEROUS" if s >= 30 else "SUSPICIOUS"


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------
def _ext_chain(filename: str) -> List[str]:
    """'report.pdf.exe' -> ['pdf', 'exe']"""
    base = os.path.basename(filename).strip().lower()
    parts = base.split(".")
    return [p.strip() for p in parts[1:]] if len(parts) > 1 else []


def _final_ext(filename: str) -> str:
    chain = _ext_chain(filename)
    return chain[-1] if chain else ""


def sniff_type(data: bytes) -> str:
    head = data[:16]
    for magic, name in MAGIC:
        if head.startswith(magic):
            if name == "bmp" and len(data) < 26:
                continue                     # 'BM' alone is too weak
            return name
    # text heuristics
    sample = data[:2048].lower()
    if b"<html" in sample or b"<!doctype html" in sample or b"<script" in sample:
        return "html"
    if b"<svg" in sample:
        return "svg"
    try:
        data[:2048].decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary"


def _is_exe_type(t: str) -> bool:
    return t in {"exe", "elf", "macho"}


def _norm_pdf(data: bytes) -> bytes:
    """Undo PDF name obfuscation such as /J#61vaScript -> /JavaScript."""
    return re.sub(rb"#([0-9A-Fa-f]{2})",
                  lambda m: bytes([int(m.group(1), 16)]), data)


# --------------------------------------------------------------------------
# Individual checks
# --------------------------------------------------------------------------
def _check_filename(name: str, src: str) -> List[Finding]:
    f: List[Finding] = []
    if not name:
        return f

    if any(c in name for c in BIDI_CONTROLS):
        shown = "".join("<RLO>" if c == "\u202e" else c for c in name)
        f.append(Finding("critical", "Right-to-left override in file name",
                         f"The name uses invisible Unicode direction characters to fake "
                         f"its real extension (appears as: {shown!r}).", src))
    if any(c in name for c in ZERO_WIDTH):
        f.append(Finding("high", "Zero-width characters in file name",
                         "Invisible characters are hidden inside the file name.", src))

    stripped = name.rstrip()
    if stripped.endswith(".") or name != name.strip() or re.search(r"\.\s{2,}\w+$", name):
        f.append(Finding("medium", "Padded / trailing-dot file name",
                         "Spaces or dots are used to push the real extension out of view.", src))

    if re.search(r"\s{5,}", name):
        f.append(Finding("high", "Long run of spaces in file name",
                         "Whitespace padding is a classic trick to hide an executable "
                         "extension in narrow file lists.", src))

    chain = _ext_chain(name)
    if len(chain) >= 2:
        last = chain[-1]
        earlier = chain[:-1]
        if last in DANGEROUS_EXT and any(e in DECOY_EXT for e in earlier):
            f.append(Finding("critical", "Double extension disguises an executable",
                             f"'{name}' looks like a .{earlier[-1]} file but really ends in "
                             f".{last}.", src))
        elif last in (DANGEROUS_EXT | MACRO_EXT) and any(e in (DANGEROUS_EXT | MACRO_EXT | ARCHIVE_EXT) for e in earlier):
            pass  # handled by plain-extension rule below
    return f


def _check_extension(name: str, src: str) -> List[Finding]:
    ext = _final_ext(name)
    f: List[Finding] = []
    if ext in DANGEROUS_EXT:
        sev = "critical" if ext in {"exe", "scr", "com", "pif", "msi", "dll", "hta",
                                    "vbs", "vbe", "jse", "wsf", "ps1", "bat", "cmd",
                                    "lnk", "jar", "cpl", "scf", "reg", "xll"} else "high"
        f.append(Finding(sev, f"Dangerous file type (.{ext})",
                         "This type can execute code directly or bypass Windows "
                         "download protections.", src))
    elif ext in MACRO_EXT:
        f.append(Finding("high", f"Macro-enabled Office file (.{ext})",
                         "Macro-enabled documents are one of the most common malware "
                         "delivery methods.", src))
    elif ext in ARCHIVE_EXT:
        f.append(Finding("info", f"Archive attachment (.{ext})",
                         "Archives are often used to hide payloads from mail filters.", src))
    return f


def _check_type_mismatch(name: str, detected: str, src: str) -> List[Finding]:
    ext = _final_ext(name)
    f: List[Finding] = []
    if not ext:
        if _is_exe_type(detected):
            f.append(Finding("critical", "Executable with no extension",
                             "The file content is a program but its name carries no extension.", src))
        return f

    if _is_exe_type(detected) and ext not in {"exe", "dll", "scr", "com", "sys",
                                              "cpl", "ocx", "pif", "xll", "bin",
                                              "elf", "run", "app"}:
        f.append(Finding("critical", "Executable disguised as another file type",
                         f"Named '.{ext}', but the content is a real {detected.upper()} program "
                         f"(magic-byte check).", src))
        return f

    expected = {
        "pdf": {"pdf"}, "jpg": {"jpg"}, "jpeg": {"jpg"}, "png": {"png"},
        "gif": {"gif"}, "zip": {"zip"}, "rar": {"rar"}, "7z": {"7z"},
        "docx": {"zip"}, "xlsx": {"zip"}, "pptx": {"zip"},
        "docm": {"zip"}, "xlsm": {"zip"}, "pptm": {"zip"},
        "doc": {"ole", "rtf", "zip"}, "xls": {"ole", "text", "html"}, "ppt": {"ole"},
        "rtf": {"rtf"},
    }
    if ext in expected and detected not in expected[ext]:
        sev = "high" if detected in {"zip", "ole", "script", "html", "svg", "rar", "7z",
                                     "gz", "cab", "lnk"} else "medium"
        f.append(Finding(sev, "File content does not match its extension",
                         f"Named '.{ext}' but the bytes look like '{detected}'. "
                         f"Mismatched files are frequently used to slip past filters.", src))
    return f


def _check_embedded_executables(data: bytes, detected: str, src: str) -> List[Finding]:
    """Look for PE / ELF payloads hidden *inside* otherwise harmless files."""
    f: List[Finding] = []
    if _is_exe_type(detected) or detected in {"zip", "rar", "7z", "gz", "cab"}:
        return f     # archives are compressed; executables appear as members instead

    for stub in (PE_STUB, PE_STUB_ALT):
        idx = data.find(stub)
        if idx > 0:
            mz = data.rfind(b"MZ", 0, idx)
            if mz != -1 and idx - mz < 200:
                f.append(Finding("critical", "Hidden Windows executable embedded in file",
                                 f"A PE (.exe/.dll) header was found at byte offset {mz}. "
                                 f"The file is carrying a concealed program.", src))
                return f
    if detected not in {"elf", "macho"}:
        idx = data.find(b"\x7fELF", 16)
        if idx > 0 and data[idx + 4:idx + 5] in (b"\x01", b"\x02"):
            f.append(Finding("high", "Embedded ELF binary", f"ELF header at offset {idx}.", src))
    return f


def _check_polyglot_trailer(data: bytes, detected: str, src: str) -> List[Finding]:
    """Data appended after an image's logical end (steganography / polyglots)."""
    f: List[Finding] = []
    trailer = b""
    kind = ""
    if detected == "png":
        end = data.rfind(b"IEND")
        if end != -1:
            trailer = data[end + 8:]      # IEND + 4-byte CRC
            kind = "PNG"
    elif detected == "jpg":
        end = data.rfind(b"\xff\xd9")
        if end != -1:
            trailer = data[end + 2:]
            kind = "JPEG"
    elif detected == "gif":
        end = data.rfind(b"\x3b")
        if end != -1:
            trailer = data[end + 1:]
            kind = "GIF"
    elif detected == "pdf":
        end = data.rfind(b"%%EOF")
        if end != -1:
            trailer = data[end + 5:]
            kind = "PDF"
    if kind and len(trailer.strip(b"\r\n\x00 ")) > 64:
        hidden_sig = sniff_type(trailer.lstrip(b"\r\n\x00 "))
        sev = "high" if hidden_sig in {"exe", "zip", "rar", "7z", "script", "elf", "ole"} else "medium"
        f.append(Finding(sev, f"Extra data hidden after the end of the {kind}",
                         f"{len(trailer):,} bytes follow the legitimate end of the file "
                         f"(looks like '{hidden_sig}').", src))
    return f


def _check_zip(data: bytes, name: str, depth: int, src: str,
               seen: Optional[Set[str]] = None) -> List[Finding]:
    f: List[Finding] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        f.append(Finding("medium", "Corrupt or malformed ZIP",
                         "The archive structure is broken; may be crafted to evade scanners.", src))
        return f

    infos = zf.infolist()
    if len(infos) > MAX_ZIP_MEMBERS:
        f.append(Finding("medium", "Archive contains an unusually large number of files",
                         f"{len(infos)} entries.", src))
        infos = infos[:MAX_ZIP_MEMBERS]

    total_unc = sum(i.file_size for i in infos)
    total_cmp = max(1, sum(i.compress_size for i in infos))
    if total_unc > MAX_ZIP_UNCOMPRESSED or (total_unc / total_cmp > MAX_ZIP_RATIO and total_unc > 10 * 1024 * 1024):
        f.append(Finding("high", "Possible zip bomb",
                         f"Expands to {total_unc / 1_048_576:,.0f} MB (ratio {total_unc / total_cmp:,.0f}:1).", src))
        return f

    encrypted = [i.filename for i in infos if i.flag_bits & 0x1]
    if encrypted:
        f.append(Finding("high", "Password-protected archive",
                         "Contents are encrypted so mail filters cannot inspect them "
                         f"({len(encrypted)} encrypted file(s)). Attackers usually put the "
                         "password in the e-mail body.", src))

    ooxml_names = {i.filename for i in infos}
    is_ooxml = "[Content_Types].xml" in ooxml_names

    for info in infos:
        member = info.filename
        base = os.path.basename(member)
        if member.startswith(("/", "\\")) or ".." in member.replace("\\", "/").split("/"):
            f.append(Finding("high", "Path-traversal entry in archive",
                             f"'{member}' tries to write outside the extraction folder (Zip-Slip).", src))
        if not base:
            continue

        mext = _final_ext(base)
        if not is_ooxml:
            if mext in DANGEROUS_EXT:
                f.append(Finding("critical", f"Executable/script inside archive: {base}",
                                 f"Archive member '{member}' is a .{mext} file.", src))
            elif mext in MACRO_EXT:
                f.append(Finding("high", f"Macro document inside archive: {base}", member, src))
            f.extend(_check_filename(base, f"{src} » {base}")[:2] if mext else [])

        # Open Office XML specifics
        low = member.lower()
        if low.endswith("vbaproject.bin"):
            f.append(Finding("high", "VBA macro project embedded in Office file",
                             "Document contains macro code (vbaProject.bin).", src))
        if "/embeddings/" in low or low.startswith(("word/embeddings", "xl/embeddings", "ppt/embeddings")):
            f.append(Finding("high", f"Embedded object inside Office file: {base}",
                             "OLE/package objects can hide executables or scripts.", src))
        if low.endswith(".rels") and info.file_size < MAX_INNER_READ:
            try:
                rels = zf.read(info).lower()
                if b'targetmode="external"' in rels and (
                        b"attachedtemplate" in rels or b"oleobject" in rels or b"frame" in rels):
                    f.append(Finding("high", "Remote template / remote object link",
                                     "The document pulls content from an external URL when opened "
                                     "(template-injection technique).", src))
            except Exception:
                pass
        if low.startswith("xl/externallinks") or "activex" in low:
            f.append(Finding("medium", "External link / ActiveX control in Office file", member, src))

        # Nested content (non-OOXML only, to keep it fast)
        if (not is_ooxml and not (info.flag_bits & 0x1)
                and 0 < info.file_size <= MAX_INNER_READ and depth < MAX_ARCHIVE_DEPTH):
            try:
                inner = zf.read(info)
            except Exception:
                continue
            itype = sniff_type(inner)
            if _is_exe_type(itype) and mext not in DANGEROUS_EXT:
                f.append(Finding("critical", f"Disguised executable inside archive: {base}",
                                 f"'{member}' is really a {itype.upper()} program.", src))
            if itype == "zip" or mext in ARCHIVE_EXT:
                f.append(Finding("medium", f"Nested archive: {base}",
                                 "Archives inside archives are used to dodge shallow scanning.", src))
                if itype == "zip":
                    for nf in _check_zip(inner, base, depth + 1, f"{src} » {base}"):
                        f.append(nf)
            else:
                f.extend(_content_checks(inner, itype, base, f"{src} » {base}", depth + 1, light=True))
    return f


def _check_ole_macros(data: bytes, src: str) -> List[Finding]:
    f: List[Finding] = []
    has_vba = (b"VBA" in data and b"_VBA_PROJECT" in data) or \
              ("VBA".encode("utf-16le") in data and "_VBA_PROJECT".encode("utf-16le") in data) or \
              ("Macros".encode("utf-16le") in data)
    if has_vba:
        f.append(Finding("high", "VBA macros in legacy Office file",
                         "The document contains macro streams.", src))
        auto = [a.decode() for a in MACRO_AUTOEXEC if a in data or a.decode().encode("utf-16le") in data]
        if auto:
            f.append(Finding("high", "Macro runs automatically on open",
                             "Auto-execute procedure(s): " + ", ".join(auto), src))
        api = [a.decode() for a in MACRO_SUSPICIOUS_API if a.lower() in data.lower()]
        if len(api) >= 2:
            f.append(Finding("high", "Macro uses suspicious system calls",
                             ", ".join(api[:6]), src))
    if b"\x01Ole10Native" in data or "Ole10Native".encode("utf-16le") in data:
        f.append(Finding("high", "Packaged object (Ole10Native) inside Office file",
                         "Used to smuggle executables inside documents.", src))
    return f


def _check_pdf(data: bytes, src: str) -> List[Finding]:
    f: List[Finding] = []
    d = _norm_pdf(data)
    flags = {
        b"/JavaScript": ("high", "PDF contains JavaScript"),
        b"/JS": ("high", "PDF contains JavaScript"),
        b"/OpenAction": ("medium", "PDF runs an action automatically on open"),
        b"/AA": ("low", "PDF has additional automatic actions"),
        b"/Launch": ("critical", "PDF can launch an external program"),
        b"/EmbeddedFile": ("high", "File hidden inside the PDF"),
        b"/RichMedia": ("medium", "PDF has embedded Flash/rich media"),
        b"/XFA": ("medium", "PDF uses XFA forms (frequent exploit target)"),
        b"/SubmitForm": ("medium", "PDF form submits data to a remote server"),
        b"/GoToR": ("medium", "PDF links to a remote document"),
    }
    reported: Set[str] = set()
    for key, (sev, title) in flags.items():
        if re.search(re.escape(key) + rb"(?![A-Za-z])", d) and title not in reported:
            reported.add(title)
            f.append(Finding(sev, title, f"Found PDF keyword {key.decode()}.", src))
    if b"/Encrypt" in d:
        f.append(Finding("low", "Encrypted PDF", "Content cannot be fully inspected.", src))
    if len(d.split(b"%%EOF")) > 3:
        f.append(Finding("low", "PDF has multiple revision trailers",
                         "Incremental updates can hide edited or injected objects.", src))
    return f


def _check_text_payload(data: bytes, name: str, src: str) -> List[Finding]:
    f: List[Finding] = []
    sample = data[:2_000_000]
    lowered = sample.lower()
    hits = []
    for pat, label in SUSPICIOUS_SCRIPT_PATTERNS:
        if re.search(pat, lowered):
            hits.append(label)
    if hits:
        sev = "critical" if len(hits) >= 2 else "high"
        f.append(Finding(sev, "Malicious-looking script content",
                         "; ".join(hits[:6]), src))
    # very long base64 blob
    if re.search(rb"[A-Za-z0-9+/]{800,}={0,2}", sample):
        f.append(Finding("medium", "Large Base64 blob",
                         "A long encoded block is often an obfuscated payload.", src))

    ext = _final_ext(name)
    if ext in {"html", "htm", "xhtml", "shtml", "mht", "mhtml", "svg"} or b"<html" in lowered[:4096] or b"<svg" in lowered[:4096]:
        if re.search(rb"<script", lowered):
            f.append(Finding("high", "HTML/SVG attachment contains script",
                             "Scripted HTML attachments are used for phishing and for "
                             "HTML-smuggling of malware.", src))
        if re.search(rb'type\s*=\s*["\']?password', lowered):
            f.append(Finding("high", "Embedded password-harvesting form",
                             "The attachment is a fake login page.", src))
        if re.search(rb"atob\s*\(|blob\s*\(|createobjecturl|msSaveOrOpenBlob", lowered):
            f.append(Finding("critical", "HTML smuggling pattern",
                             "Script builds and drops a file on the victim's machine.", src))
        if re.search(rb'http-equiv\s*=\s*["\']?refresh', lowered):
            f.append(Finding("medium", "Auto-redirect in attachment", "meta-refresh found.", src))
    return f


def _content_checks(data: bytes, detected: str, name: str, src: str,
                    depth: int = 0, light: bool = False) -> List[Finding]:
    """Dispatch to the right content inspectors."""
    f: List[Finding] = []
    if detected == "zip":
        f.extend(_check_zip(data, name, depth, src))
    elif detected == "ole":
        f.extend(_check_ole_macros(data, src))
    elif detected == "pdf":
        f.extend(_check_pdf(data, src))
    elif detected == "rtf":
        low = data.lower()
        if b"\\objdata" in low or b"\\objemb" in low:
            f.append(Finding("high", "Embedded object in RTF",
                             "RTF objects are a classic exploit and payload vector.", src))
    elif detected == "lnk":
        f.append(Finding("critical", "Windows shortcut (.lnk) file",
                         "Shortcuts can run commands; heavily abused in phishing.", src))
    elif detected in {"rar", "7z", "gz", "cab"}:
        f.append(Finding("medium", f"{detected.upper()} archive cannot be opened for inspection",
                         "Contents are unknown; treat as untrusted.", src))

    if detected in {"text", "html", "svg", "script"} or _final_ext(name) in SCRIPTY_TEXT_EXT:
        f.extend(_check_text_payload(data, name, src))
    if detected == "script":
        f.append(Finding("high", "Shell script attachment", "Starts with a shebang line.", src))

    if not light:
        f.extend(_check_embedded_executables(data, detected, src))
        f.extend(_check_polyglot_trailer(data, detected, src))
    return f


# --------------------------------------------------------------------------
# Public: scan a single attachment
# --------------------------------------------------------------------------
def scan_attachment(filename: str, data: bytes, content_type: str = "",
                    known_bad_hashes: Optional[Set[str]] = None) -> AttachmentInfo:
    filename = filename or "(unnamed)"
    detected = sniff_type(data)
    info = AttachmentInfo(
        filename=filename,
        content_type=content_type or "unknown",
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        detected_type=detected,
    )
    src = filename

    if known_bad_hashes and info.sha256 in known_bad_hashes:
        info.findings.append(Finding("critical", "Matches known-malware hash",
                                     f"SHA-256 {info.sha256} is on the local blocklist.", src))
    if len(data) == 0:
        info.findings.append(Finding("low", "Empty attachment", "Zero-byte file.", src))
        return info

    info.findings += _check_filename(filename, src)
    info.findings += _check_extension(filename, src)
    info.findings += _check_type_mismatch(filename, detected, src)

    if len(data) > MAX_ATTACHMENT_BYTES:
        info.findings.append(Finding("low", "File too large for deep inspection",
                                     f"{len(data) / 1_048_576:.1f} MB; only surface checks were run.", src))
    else:
        info.findings += _content_checks(data, detected, filename, src)

    # De-duplicate identical findings
    seen, unique = set(), []
    for fnd in info.findings:
        key = (fnd.severity, fnd.title, fnd.detail)
        if key not in seen:
            seen.add(key)
            unique.append(fnd)
    info.findings = unique
    return info


# --------------------------------------------------------------------------
# E-mail level checks (hidden parts, hidden HTML, mismatched links)
# --------------------------------------------------------------------------
class _HTMLInspector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text: List[str] = []
        self.hidden_blocks = 0
        self.tracking_pixels = 0
        self.mismatched_links: List[tuple] = []
        self.forms_password = False
        self.has_script = False
        self.cid_refs: Set[str] = set()
        self._a_href: Optional[str] = None
        self._a_text: List[str] = []
        self._skip = 0          # depth inside <style>/<script>/<head>/<title>

    _SKIP_TAGS = {"style", "script", "head", "title"}

    def handle_starttag(self, tag, attrs):
        if tag in self._SKIP_TAGS:
            self._skip += 1
        a = {k.lower(): (v or "") for k, v in attrs}
        style = a.get("style", "").lower().replace(" ", "")
        if any(s in style for s in ("display:none", "visibility:hidden", "font-size:0",
                                    "opacity:0", "height:0", "width:0", "color:#fff;",
                                    "color:white", "max-height:0")):
            if tag not in {"html", "body", "head", "meta", "style", "title"}:
                self.hidden_blocks += 1
        if tag == "img":
            w, h = a.get("width", ""), a.get("height", "")
            if w in {"0", "1"} or h in {"0", "1"} or "width:1px" in style or "height:1px" in style:
                self.tracking_pixels += 1
            src = a.get("src", "")
            if src.lower().startswith("cid:"):
                self.cid_refs.add(src[4:].strip("<>"))
        if tag == "input" and a.get("type", "").lower() == "password":
            self.forms_password = True
        if tag == "script":
            self.has_script = True
        if tag == "a":
            self._a_href = a.get("href", "")
            self._a_text = []

    def handle_endtag(self, tag):
        if tag in self._SKIP_TAGS and self._skip > 0:
            self._skip -= 1
        if tag == "a" and self._a_href is not None:
            shown = "".join(self._a_text).strip()
            m_shown = re.search(r"(?:https?://)?([a-z0-9.-]+\.[a-z]{2,})", shown.lower())
            m_real = re.search(r"https?://([^/:?#]+)", self._a_href.lower())
            if m_shown and m_real:
                s, r = m_shown.group(1), m_real.group(1)
                if s.split(".")[-2:] != r.split(".")[-2:]:
                    self.mismatched_links.append((shown, self._a_href))
            self._a_href = None

    def handle_data(self, data):
        if self._skip:
            return              # never feed CSS/JS to the spam model
        self.text.append(data)
        if self._a_href is not None:
            self._a_text.append(data)


def _part_filename(part: EmailMessage) -> str:
    try:
        return part.get_filename() or ""
    except Exception:
        return ""


def scan_eml(raw: bytes, known_bad_hashes: Optional[Set[str]] = None,
             _depth: int = 0) -> ScanReport:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)
    report = ScanReport(subject=str(msg.get("subject", "") or ""),
                        sender=str(msg.get("from", "") or ""))

    plain_parts, html_parts = [], []
    html_cids: Set[str] = set()

    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = (part.get_content_disposition() or "").lower()
        fname = _part_filename(part)
        cid = (part.get("Content-ID") or "").strip("<> ")

        # ---- body text
        if ctype == "text/plain" and not fname and disp != "attachment":
            try:
                plain_parts.append(part.get_content())
            except Exception:
                pass
            continue
        if ctype == "text/html" and not fname and disp != "attachment":
            try:
                html_parts.append(part.get_content())
            except Exception:
                pass
            continue

        # ---- everything else is a payload to scan
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:
            payload = b""

        # Embedded .eml / message/rfc822 -> recurse
        if ctype == "message/rfc822":
            if _depth < 3:
                inner_raw = b""
                try:
                    inner = part.get_payload(0)
                    inner_raw = inner.as_bytes()
                except Exception:
                    inner_raw = payload
                sub = scan_eml(inner_raw, known_bad_hashes, _depth + 1)
                report.email_findings.append(Finding(
                    "low", "E-mail attached inside this e-mail",
                    f"Nested message '{sub.subject or '(no subject)'}' was scanned too.", "email"))
                report.attachments.extend(sub.attachments)
                report.email_findings.extend(sub.email_findings)
            continue

        name = fname or (f"(unnamed {ctype} part)")
        att = scan_attachment(name, payload, ctype, known_bad_hashes)
        att.disposition = disp or "none"

        # Hidden-part heuristics
        if not fname and ctype not in {"text/plain", "text/html", "text/calendar"}:
            att.findings.append(Finding(
                "high", "Hidden attachment with no file name",
                f"A {ctype} part carries data but declares no file name, so mail clients "
                f"may not display it.", name))
        if disp == "inline" and fname and not cid and _final_ext(fname) not in {"png", "jpg", "jpeg", "gif"}:
            att.findings.append(Finding(
                "medium", "File marked 'inline' so it may not appear as an attachment",
                "Inline disposition can hide a file from the attachment list.", name))
        ct_name = part.get_param("name", header="content-type")
        if ct_name and fname and str(ct_name).strip().lower() != fname.strip().lower():
            e1, e2 = _final_ext(str(ct_name)), _final_ext(fname)
            sev = "high" if e1 != e2 else "low"
            att.findings.append(Finding(
                sev, "Conflicting file names in headers",
                f"Content-Type says '{ct_name}', Content-Disposition says '{fname}'. "
                f"Different clients may show different names.", name))
        if cid:
            html_cids.add(cid)
        report.attachments.append(att)

    report.body_text = "\n".join(plain_parts).strip()

    # ---- HTML body inspection
    if html_parts:
        insp = _HTMLInspector()
        try:
            insp.feed("\n".join(html_parts))
        except Exception:
            pass
        if not report.body_text:
            report.body_text = re.sub(r"\s+", " ", " ".join(insp.text)).strip()
        if insp.hidden_blocks >= 1:
            report.email_findings.append(Finding(
                "medium", "Hidden text/elements in HTML body",
                f"{insp.hidden_blocks} element(s) styled invisible (display:none, 0-size font, etc.). "
                f"Used to fool spam filters or hide content.", "email"))
        if insp.tracking_pixels:
            report.email_findings.append(Finding(
                "low", "Tracking pixel(s) detected",
                f"{insp.tracking_pixels} 1x1 image(s) report to the sender when you open the mail.", "email"))
        if insp.mismatched_links:
            shown, real = insp.mismatched_links[0]
            report.email_findings.append(Finding(
                "high", "Link text does not match its real destination",
                f"{len(insp.mismatched_links)} deceptive link(s), e.g. shows '{shown[:60]}' "
                f"but goes to '{real[:80]}'.", "email"))
        if insp.forms_password:
            report.email_findings.append(Finding(
                "high", "Password field inside the e-mail body",
                "Legitimate senders never ask you to type a password into an e-mail.", "email"))
        if insp.has_script:
            report.email_findings.append(Finding(
                "medium", "Script tag in HTML body", "Most mail clients block it, some do not.", "email"))

        # attachments with Content-ID never referenced by the body
        for a in report.attachments:
            pass  # cid bookkeeping kept simple on purpose

    return report


def format_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def load_blocklist(path: str = "known_bad_hashes.txt") -> Set[str]:
    """Optional local list of SHA-256 hashes, one per line (# comments allowed)."""
    out: Set[str] = set()
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.split("#")[0].strip().lower()
                if re.fullmatch(r"[0-9a-f]{64}", line):
                    out.add(line)
    return out