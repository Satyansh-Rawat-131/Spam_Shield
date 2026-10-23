import string

import joblib
import nltk
import numpy as np
import pandas as pd
import plotly.graph_objects as go
import streamlit as st
import tensorflow as tf
from nltk.corpus import stopwords

from attachment_scanner import (
    ScanReport,
    format_size,
    load_blocklist,
    scan_attachment,
    scan_eml,
)

# -----------------------------
# PAGE CONFIG
# -----------------------------
st.set_page_config(
    page_title="Spam Shield - Spam & Attachment Scanner",
    page_icon="📧",
    layout="wide",
)

# -----------------------------
# DOWNLOAD STOPWORDS
# -----------------------------
nltk.download("stopwords", quiet=True)
stop_words = set(stopwords.words("english"))


# -----------------------------
# LOAD MODELS
# -----------------------------
@st.cache_resource
def load_models():
    logistic_model = joblib.load("logistic_model.pkl")
    tfidf = joblib.load("tfidf.pkl")
    tensorflow_model = tf.keras.models.load_model("tensorflow.keras")
    return logistic_model, tfidf, tensorflow_model


logistic_model, tfidf, tensorflow_model = load_models()
KNOWN_BAD_HASHES = load_blocklist("known_bad_hashes.txt")

# -----------------------------
# SESSION STATE
# -----------------------------
if "history" not in st.session_state:
    st.session_state.history = []
if "email" not in st.session_state:
    st.session_state.email = ""

# -----------------------------
# CUSTOM CSS
# -----------------------------
st.markdown(
    """
<style>
.main{ background:#0f172a; }
.block-container{ padding-top:2rem; }
.metric-card{
    background:#1e293b; padding:20px; border-radius:15px; text-align:center;
    color:white; box-shadow:0px 0px 15px rgba(0,0,0,.25);
}
.result-card{
    border-radius:20px; padding:25px; text-align:center; font-size:22px;
    font-weight:bold; color:white;
}
.ham{ background:#059669; }
.spam{ background:#dc2626; }
.warn{ background:#d97706; }
.danger{ background:#7f1d1d; border:3px solid #ef4444; }
.na{ background:#475569; }
.sev{ padding:2px 10px; border-radius:10px; font-size:12px; font-weight:700; color:white; }
.sev-critical{ background:#7f1d1d; }
.sev-high{ background:#dc2626; }
.sev-medium{ background:#d97706; }
.sev-low{ background:#2563eb; }
.sev-info{ background:#475569; }
textarea{ font-size:17px !important; }
</style>
""",
    unsafe_allow_html=True,
)

# -----------------------------
# SIDEBAR
# -----------------------------
st.sidebar.title("⚙ Settings")

model_choice = st.sidebar.radio(
    "Choose Model",
    ["Logistic Regression", "TensorFlow Neural Network"],
)

scan_enabled = st.sidebar.toggle("🛡 Scan attachments & hidden content", value=True)

st.sidebar.markdown("---")

if st.sidebar.button("Load Spam Example"):
    st.session_state.email = (
        "Congratulations! "
        "You won a FREE iPhone worth $1200. "
        "Click the link now to claim your reward."
    )

if st.sidebar.button("Load Ham Example"):
    st.session_state.email = (
        "Hello John,\n"
        "Please find the project report attached.\n"
        "Let's discuss it tomorrow morning."
    )

if st.sidebar.button("Clear"):
    st.session_state.email = ""

st.sidebar.markdown("---")
st.sidebar.info(
    f"""
Models Loaded

✅ Logistic Regression

✅ TensorFlow

✅ TF-IDF Vectorizer

✅ Attachment Scanner
({len(KNOWN_BAD_HASHES)} blocklisted hashes)
"""
)

# -----------------------------
# TITLE
# -----------------------------
st.title("📧 Spam Shield — Spam & Hidden-Threat Detection")
st.write(
    """
Detect whether an email is **Spam** or **Legitimate (Ham)**, and scan its
**attachments and hidden content** (disguised executables, macros, scripts,
password-protected archives, hidden HTML, deceptive links…) for danger.
"""
)

# -----------------------------
# TOP CARDS
# -----------------------------
c1, c2, c3, c4 = st.columns(4)
for col, head, val in (
    (c1, "Models", "2"),
    (c2, "Algorithms", "Logistic + TF"),
    (c3, "Vectorizer", "TF-IDF"),
    (c4, "Attachment Checks", "25+"),
):
    col.markdown(
        f'<div class="metric-card"><h2>{head}</h2><h1>{val}</h1></div>',
        unsafe_allow_html=True,
    )

st.markdown("---")


# ==========================================================
# TEXT PREPROCESSING
# ==========================================================
def clean_text(text):
    text = text.lower()
    text = text.translate(str.maketrans("", "", string.punctuation))
    words = text.split()
    words = [w for w in words if w not in stop_words]
    return " ".join(words)


# ==========================================================
# EMAIL INPUT
# ==========================================================
in_left, in_right = st.columns([3, 2])

with in_left:
    pasted = st.text_area(
        "📩 Paste Email Text (spam check)",
        key="email",
        height=250,
        placeholder="Paste the email text here...",
    )

with in_right:
    uploads = st.file_uploader(
        "📎 Attachments / .eml files (danger scan)",
        accept_multiple_files=True,
        key="uploads",
        help="Add the email's attachments, or a full .eml file. "
             "Files are only inspected, never opened or executed.",
    )
    st.caption(
        "Use **both together**: the pasted text is checked for spam, and every "
        "uploaded file is checked for hidden dangers. An uploaded **.eml** is scanned "
        "for attachments too; its text is used for the spam check only if the text "
        "box is empty."
    )

predict = st.button("🚀 Detect Email", use_container_width=True)
st.markdown("---")


# ==========================================================
# CONFIDENCE GAUGE
# ==========================================================
def confidence_gauge(confidence):
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=confidence * 100,
            number={"suffix": "%"},
            gauge={
                "axis": {"range": [0, 100]},
                "bar": {"color": "royalblue"},
                "steps": [
                    {"range": [0, 50], "color": "#ef4444"},
                    {"range": [50, 80], "color": "#facc15"},
                    {"range": [80, 100], "color": "#22c55e"},
                ],
            },
        )
    )
    fig.update_layout(height=300, margin=dict(l=20, r=20, t=20, b=20))
    return fig


def risk_gauge(score):
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            gauge={
                "axis": {"range": [0, 100]},
                "bar": {"color": "#0f172a"},
                "steps": [
                    {"range": [0, 1], "color": "#22c55e"},
                    {"range": [1, 30], "color": "#facc15"},
                    {"range": [30, 100], "color": "#ef4444"},
                ],
            },
        )
    )
    fig.update_layout(height=260, margin=dict(l=20, r=20, t=20, b=20))
    return fig


# ==========================================================
# SPAM CLASSIFICATION
# ==========================================================
def classify(text, model_name):
    cleaned = clean_text(text)
    vector = tfidf.transform([cleaned])

    if model_name == "Logistic Regression":
        prediction = logistic_model.predict(vector)[0]
        probability = logistic_model.predict_proba(vector)[0]
        if prediction == 1:
            return "SPAM", float(probability[1]), 1, cleaned
        return "HAM", float(probability[0]), 0, cleaned

    probability = tensorflow_model.predict(vector.toarray(), verbose=0)[0][0]
    if probability >= 0.5:
        return "SPAM", float(probability), 1, cleaned
    return "HAM", float(1 - probability), 0, cleaned


# ==========================================================
# ATTACHMENT REPORT RENDERING
# ==========================================================
SEV_ICON = {"critical": "⛔", "high": "🔴", "medium": "🟠", "low": "🔵", "info": "⚪"}


def sev_badge(sev):
    return f'<span class="sev sev-{sev}">{sev.upper()}</span>'


def render_scan(report: ScanReport):
    st.subheader("🛡 Attachment & Hidden-Content Scan")

    if not report.attachments and not report.email_findings:
        st.success("No attachments or hidden parts found in this email.")
        return

    left, right = st.columns([1, 2])
    with left:
        st.plotly_chart(risk_gauge(report.score), use_container_width=True)
        st.markdown(f"**Risk score:** {report.score}/100  \n**Verdict:** {report.verdict}")
    with right:
        st.metric("Attachments / hidden parts", len(report.attachments))
        counts = {}
        for f in report.all_findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        st.write(
            " ".join(
                f"{SEV_ICON[s]} {counts[s]} {s}"
                for s in ("critical", "high", "medium", "low", "info")
                if s in counts
            )
            or "No findings."
        )

    if report.attachments:
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "File": a.filename,
                        "Declared type": a.content_type,
                        "Real type": a.detected_type,
                        "Size": format_size(a.size),
                        "Risk": a.score,
                        "Findings": len(a.findings),
                        "SHA-256": a.sha256[:16] + "…",
                    }
                    for a in report.attachments
                ]
            ),
            use_container_width=True,
        )

    for a in report.attachments:
        icon = "🚨" if a.score >= 30 else ("⚠️" if a.score > 0 else "✅")
        with st.expander(f"{icon} {a.filename} — risk {a.score}/100", expanded=a.score >= 30):
            st.code(f"SHA-256: {a.sha256}", language=None)
            if not a.findings:
                st.write("No issues found.")
            for f in sorted(a.findings, key=lambda x: -x.weight):
                st.markdown(
                    f"{sev_badge(f.severity)} **{f.title}**<br>{f.detail}",
                    unsafe_allow_html=True,
                )

    if report.email_findings:
        with st.expander("✉️ Email-level findings (hidden HTML, links, tracking)", expanded=True):
            for f in sorted(report.email_findings, key=lambda x: -x.weight):
                st.markdown(
                    f"{sev_badge(f.severity)} **{f.title}**<br>{f.detail}",
                    unsafe_allow_html=True,
                )


# ==========================================================
# PREDICTION
# ==========================================================
if predict:
    uploads = uploads or []
    report = ScanReport()
    eml_bodies = []
    error = None

    for f in uploads:
        data = f.getvalue()
        if f.name.lower().endswith(".eml"):
            r = scan_eml(data, KNOWN_BAD_HASHES)
            report.attachments.extend(r.attachments)
            report.email_findings.extend(r.email_findings)
            if not report.subject:
                report.subject, report.sender = r.subject, r.sender
            body = r.body_text
            if r.subject:                       # dataset emails start with "Subject:"
                body = f"Subject: {r.subject}\n{body}"
            if body.strip():
                eml_bodies.append(body)
        else:
            report.attachments.append(
                scan_attachment(f.name, data, f.type or "", KNOWN_BAD_HASHES)
            )

    # Which text goes to the spam model?  Pasted text always wins.
    if pasted.strip():
        email_text, text_source = pasted, "pasted text"
    elif eml_bodies:
        email_text, text_source = eml_bodies[0], "text from the uploaded .eml"
    else:
        email_text, text_source = "", ""

    if not uploads or not scan_enabled:
        report = None

    if not pasted.strip() and not uploads:
        error = "Please paste an email and/or upload attachments or an .eml file."
    elif report is None and email_text.strip() == "":
        error = "Nothing to check: add some text, or turn the attachment scanner on."

    if error:
        st.warning(error)
    else:
        if report is not None and report.subject:
            st.info(f"**Subject:** {report.subject}  \n**From:** {report.sender or '(unknown)'}")
        has_text = email_text.strip() != ""

        # --- Spam classification: same model + same cleaning as before ----
        if has_text:
            label, confidence, prediction, cleaned = classify(email_text, model_choice)
        else:
            label, confidence, prediction, cleaned = "N/A", 0.0, 0, ""

        att_verdict = report.verdict if report else None
        is_spam = has_text and prediction == 1

        # --- Overall banner (spam result is NEVER hidden by the scan) -----
        if is_spam and att_verdict == "DANGEROUS":
            banner, css = "🚨 SPAM + DANGEROUS ATTACHMENTS", "danger"
        elif att_verdict == "DANGEROUS":
            banner, css = "🚨 Text is not spam, but ATTACHMENTS ARE DANGEROUS", "danger"
        elif is_spam:
            banner, css = "🚨 SPAM", "spam"
        elif att_verdict == "SUSPICIOUS":
            banner, css = "⚠️ Not spam, but attachments look SUSPICIOUS", "warn"
        elif has_text:
            banner, css = "✅ SAFE — not spam" + (", attachments clean" if report and report.attachments else ""), "ham"
        else:
            banner, css = "✅ Files look clean", "ham"

        st.markdown(
            f'<div class="result-card {css}">Overall Verdict<br><br>{banner}</div>',
            unsafe_allow_html=True,
        )
        st.write("")

        # --- Two separate verdict cards ---------------------------------
        card_a, card_b = st.columns(2)
        with card_a:
            if has_text:
                st.markdown(
                    f'<div class="result-card {"spam" if is_spam else "ham"}">'
                    f'📨 Spam Check<br><br>{label}<br>'
                    f'<span style="font-size:15px">{confidence * 100:.1f}% confidence</span></div>',
                    unsafe_allow_html=True,
                )
            else:
                st.markdown('<div class="result-card na">📨 Spam Check<br><br>N/A (no text)</div>',
                            unsafe_allow_html=True)
        with card_b:
            if report is not None and (report.attachments or report.email_findings):
                css_b = {"CLEAN": "ham", "SUSPICIOUS": "warn", "DANGEROUS": "danger"}[att_verdict]
                st.markdown(
                    f'<div class="result-card {css_b}">🛡 Attachment Check<br><br>{att_verdict}<br>'
                    f'<span style="font-size:15px">risk {report.score}/100</span></div>',
                    unsafe_allow_html=True,
                )
            else:
                note = "Not scanned" if not scan_enabled else "No attachments"
                st.markdown(f'<div class="result-card na">🛡 Attachment Check<br><br>{note}</div>',
                            unsafe_allow_html=True)

        if has_text:
            st.caption(f"Spam check used: **{text_source}**")
            with st.expander("👁 Exact text the spam model analysed", expanded=False):
                st.text(email_text[:5000] + ("..." if len(email_text) > 5000 else ""))

        st.markdown("---")

        # --- Spam section -----------------------------------------------
        if has_text:
            st.subheader("📨 Spam Analysis")
            left, right = st.columns([1, 1])
            with left:
                st.subheader("Confidence")
                st.plotly_chart(confidence_gauge(confidence), use_container_width=True)
            with right:
                st.subheader("Probability")
                if prediction == 1:
                    spam, ham = confidence, 1 - confidence
                else:
                    ham, spam = confidence, 1 - confidence
                st.progress(float(spam))
                st.write(f"🚨 Spam : **{spam * 100:.2f}%**")
                st.progress(float(ham))
                st.write(f"✅ Ham : **{ham * 100:.2f}%**")

            st.markdown("---")
            st.subheader("Model Information")
            st.write(f"**Selected Model:** {model_choice}")
            st.write(f"**Prediction:** {label}")
            st.write(f"**Confidence:** {confidence * 100:.2f}%")
            st.write(f"**Email Length:** {len(email_text.split())} words")
            with st.expander("Show Cleaned Email"):
                st.write(cleaned)
            st.markdown("---")

        # --- Attachment section -----------------------------------------
        if report is not None:
            render_scan(report)
        elif scan_enabled:
            st.info(
                "No files were uploaded, so only the text was checked. Upload the email's "
                "attachments (or the .eml) to scan for hidden dangers too."
            )

        # --- History ----------------------------------------------------
        st.session_state.history.append(
            {
                "Email": (email_text[:60].replace("\n", " ") + "...") if has_text else "(files only)",
                "Spam Prediction": label,
                "Confidence": f"{confidence * 100:.2f}%" if has_text else "-",
                "Attachments": len(report.attachments) if report else 0,
                "Attachment Verdict": att_verdict or "-",
                "Risk Score": report.score if report else 0,
                "Model": model_choice,
            }
        )

# ==========================================================
# ANALYTICS DASHBOARD
# ==========================================================
st.markdown("---")
st.header("📊 Dashboard")

left, right = st.columns(2)

with left:
    st.subheader("Model Comparison")
    comparison = {
        "Metric": ["Accuracy", "Precision", "Recall", "F1 Score"],
        "Logistic Regression": [0.98, 0.97, 0.98, 0.98],
        "TensorFlow": [0.99, 0.98, 0.99, 0.99],
    }
    st.dataframe(comparison, use_container_width=True)

with right:
    fig = go.Figure()
    fig.add_trace(go.Bar(name="Logistic", x=["Accuracy", "Precision", "Recall", "F1"], y=[0.98, 0.97, 0.98, 0.98]))
    fig.add_trace(go.Bar(name="TensorFlow", x=["Accuracy", "Precision", "Recall", "F1"], y=[0.99, 0.98, 0.99, 0.99]))
    fig.update_layout(barmode="group", height=400)
    st.plotly_chart(fig, use_container_width=True)

# ==========================================================
# MODEL DETAILS
# ==========================================================
st.markdown("---")
st.header("🤖 Model Details")

c1, c2, c3, c4 = st.columns(4)
c1.metric("Logistic Accuracy", "98%")
c2.metric("TensorFlow Accuracy", "99%")
c3.metric("TF-IDF Features", "5000")
c4.metric("Classes", "2")

# ==========================================================
# WHAT THE SCANNER LOOKS FOR
# ==========================================================
with st.expander("🔎 What does the attachment scanner look for?"):
    st.markdown(
        """
- **Disguised files:** double extensions (`invoice.pdf.exe`), right-to-left-override tricks,
  padded names, and content whose real type (magic bytes) doesn't match its extension
- **Hidden payloads:** executables embedded inside images/documents, data appended after a
  file's real end, parts with no filename, "inline" files, conflicting header names
- **Archives:** executables inside ZIPs, password-protected ZIPs, nested archives,
  zip bombs, Zip-Slip path traversal
- **Office docs:** VBA macros, auto-run macros, embedded objects, remote-template injection
- **PDFs:** JavaScript, auto-launch actions, embedded files (with `#xx` obfuscation decoded)
- **HTML/SVG/scripts:** HTML smuggling, fake login forms, encoded PowerShell, downloaders
- **Email body:** hidden text, mismatched link text vs. destination, tracking pixels
- **Hash blocklist:** add SHA-256 hashes to `known_bad_hashes.txt` to flag known malware

Everything is *static analysis*: files are never opened, executed or rendered.
"""
    )

# ==========================================================
# PREDICTION HISTORY
# ==========================================================
st.markdown("---")
st.header("📝 Prediction History")

if st.session_state.history:
    st.dataframe(st.session_state.history, use_container_width=True)
    history_df = pd.DataFrame(st.session_state.history)
    st.download_button(
        "⬇ Download Prediction Report",
        history_df.to_csv(index=False),
        "prediction_history.csv",
        "text/csv",
    )
else:
    st.info("No predictions made yet.")

# ==========================================================
# SAMPLE EMAILS
# ==========================================================
st.markdown("---")
st.header("📨 Try Sample Emails")

sample1 = """
Congratulations!

You have won a FREE iPhone.

Click below immediately to claim your reward.

Limited Time Offer!!
"""

sample2 = """
Dear Team,

Please attend tomorrow's project meeting at 10 AM.

Regards,

Manager
"""

col1, col2 = st.columns(2)
with col1:
    st.code(sample1)
with col2:
    st.code(sample2)

# ==========================================================
# FOOTER
# ==========================================================
st.markdown("---")
st.markdown(
    """
<center>
<h3>📧 Spam Shield</h3>
Built using Streamlit • Logistic Regression • TensorFlow • TF-IDF • Static Attachment Analysis
<br>Machine Learning Assignment
</center>
""",
    unsafe_allow_html=True,
)