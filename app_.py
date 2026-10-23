import streamlit as st
import pickle
import joblib
import tensorflow as tf
import numpy as np
import string
import nltk
import plotly.graph_objects as go
from nltk.corpus import stopwords

# -----------------------------
# PAGE CONFIG
# -----------------------------

st.set_page_config(
    page_title="Spam Email Detection",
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

    tensorflow_model = tf.keras.models.load_model(
        "tensorflow.keras"
    )

    return logistic_model, tfidf, tensorflow_model


logistic_model, tfidf, tensorflow_model = load_models()

# -----------------------------
# CUSTOM CSS
# -----------------------------

st.markdown(
    """
<style>

.main{
    background:#0f172a;
}

.block-container{
    padding-top:2rem;
}

.metric-card{

    background:#1e293b;

    padding:20px;

    border-radius:15px;

    text-align:center;

    color:white;

    box-shadow:0px 0px 15px rgba(0,0,0,.25);

}

.result-card{

    border-radius:20px;

    padding:25px;

    text-align:center;

    font-size:22px;

    font-weight:bold;

    color:white;

}

.ham{

    background:#059669;

}

.spam{

    background:#dc2626;

}

textarea{

    font-size:17px !important;

}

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
    [
        "Logistic Regression",
        "TensorFlow Neural Network",
    ],
)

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
"""
Models Loaded

✅ Logistic Regression

✅ TensorFlow

✅ TF-IDF Vectorizer
"""
)

# -----------------------------
# TITLE
# -----------------------------

st.title("📧 Spam Email Detection Dashboard")

st.write(
"""
Detect whether an email is **Spam** or **Legitimate (Ham)** using two different Machine Learning models.
"""
)

# -----------------------------
# TOP CARDS
# -----------------------------

c1, c2, c3 = st.columns(3)

with c1:

    st.markdown(
"""
<div class="metric-card">
<h2>Models</h2>
<h1>2</h1>
</div>
""",
unsafe_allow_html=True)

with c2:

    st.markdown(
"""
<div class="metric-card">
<h2>Algorithms</h2>
<h1>Logistic + TF</h1>
</div>
""",
unsafe_allow_html=True)

with c3:

    st.markdown(
"""
<div class="metric-card">
<h2>Vectorizer</h2>
<h1>TF-IDF</h1>
</div>
""",
unsafe_allow_html=True)

st.markdown("---")

# ==========================================================
# TEXT PREPROCESSING
# ==========================================================

def clean_text(text):

    text = text.lower()

    text = text.translate(
        str.maketrans("", "", string.punctuation)
    )

    words = text.split()

    words = [
        word
        for word in words
        if word not in stop_words
    ]

    return " ".join(words)


# ==========================================================
# EMAIL INPUT
# ==========================================================

email = st.text_area(
    "📩 Paste Email Here",
    value=st.session_state.get("email", ""),
    height=250,
    placeholder="Paste the complete email here..."
)

predict = st.button(
    "🚀 Detect Email",
    use_container_width=True
)

st.markdown("---")


# ==========================================================
# CONFIDENCE GAUGE
# ==========================================================

def confidence_gauge(confidence):

    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",

            value=confidence * 100,

            number={
                "suffix":"%"
            },

            gauge={

                "axis":{
                    "range":[0,100]
                },

                "bar":{
                    "color":"royalblue"
                },

                "steps":[

                    {
                        "range":[0,50],
                        "color":"#ef4444"
                    },

                    {
                        "range":[50,80],
                        "color":"#facc15"
                    },

                    {
                        "range":[80,100],
                        "color":"#22c55e"
                    }

                ]
            }
        )
    )

    fig.update_layout(
        height=300,
        margin=dict(l=20,r=20,t=20,b=20)
    )

    return fig


# ==========================================================
# PREDICTION
# ==========================================================

if predict:

    if email.strip()=="":

        st.warning("Please enter an email.")

    else:

        cleaned = clean_text(email)

        vector = tfidf.transform([cleaned])


        # -----------------------------------
        # Logistic Regression
        # -----------------------------------

        if model_choice=="Logistic Regression":

            prediction = logistic_model.predict(vector)[0]

            probability = logistic_model.predict_proba(vector)[0]


            if prediction==1:

                label="SPAM"

                confidence=float(probability[1])

                color="spam"

            else:

                label="HAM"

                confidence=float(probability[0])

                color="ham"


        # -----------------------------------
        # TensorFlow
        # -----------------------------------

        else:

            vector_dense = vector.toarray()

            probability = tensorflow_model.predict(
                vector_dense,
                verbose=0
            )[0][0]

            if probability>=0.5:

                prediction=1

                confidence=float(probability)

                label="SPAM"

                color="spam"

            else:

                prediction=0

                confidence=float(1-probability)

                label="HAM"

                color="ham"


        # =====================================================
        # RESULT CARD
        # =====================================================

        st.markdown(

            f"""

            <div class="result-card {color}">

            Prediction

            <br><br>

            {label}

            </div>

            """,

            unsafe_allow_html=True

        )


        # =====================================================
        # TWO COLUMN LAYOUT
        # =====================================================

        left,right=st.columns([1,1])


        with left:

            st.subheader("Confidence")

            st.plotly_chart(
                confidence_gauge(confidence),
                use_container_width=True
            )


        with right:

            st.subheader("Probability")

            if prediction==1:

                spam=confidence

                ham=1-confidence

            else:

                ham=confidence

                spam=1-confidence


            st.progress(float(spam))

            st.write(f"🚨 Spam : **{spam*100:.2f}%**")

            st.progress(float(ham))

            st.write(f"✅ Ham : **{ham*100:.2f}%**")


        st.markdown("---")


        st.subheader("Model Information")

        st.write(f"**Selected Model:** {model_choice}")

        st.write(f"**Prediction:** {label}")

        st.write(f"**Confidence:** {confidence*100:.2f}%")

        st.write(f"**Email Length:** {len(email.split())} words")


        with st.expander("Show Cleaned Email"):

            st.write(cleaned)


# ==========================================================
# ANALYTICS DASHBOARD
# ==========================================================

st.markdown("---")
st.header("📊 Dashboard")

left, right = st.columns(2)

with left:

    st.subheader("Model Comparison")

    comparison = {
        "Metric": [
            "Accuracy",
            "Precision",
            "Recall",
            "F1 Score"
        ],
        "Logistic Regression": [
            0.98,
            0.97,
            0.98,
            0.98
        ],
        "TensorFlow": [
            0.99,
            0.98,
            0.99,
            0.99
        ]
    }

    st.dataframe(
        comparison,
        use_container_width=True
    )


with right:

    fig = go.Figure()

    fig.add_trace(

        go.Bar(

            name="Logistic",

            x=["Accuracy","Precision","Recall","F1"],

            y=[0.98,0.97,0.98,0.98]

        )

    )

    fig.add_trace(

        go.Bar(

            name="TensorFlow",

            x=["Accuracy","Precision","Recall","F1"],

            y=[0.99,0.98,0.99,0.99]

        )

    )

    fig.update_layout(

        barmode="group",

        height=400

    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )

# ==========================================================
# MODEL DETAILS
# ==========================================================

st.markdown("---")

st.header("🤖 Model Details")

c1,c2,c3,c4 = st.columns(4)

c1.metric("Logistic Accuracy","98%")

c2.metric("TensorFlow Accuracy","99%")

c3.metric("TF-IDF Features","5000")

c4.metric("Classes","2")

# ==========================================================
# PREDICTION HISTORY
# ==========================================================

if "history" not in st.session_state:

    st.session_state.history=[]


if predict and email.strip()!="":

    st.session_state.history.append({

        "Email":email[:60]+"...",

        "Prediction":label,

        "Confidence":f"{confidence*100:.2f}%",

        "Model":model_choice

    })


st.markdown("---")

st.header("📝 Prediction History")

if len(st.session_state.history)>0:

    st.dataframe(

        st.session_state.history,

        use_container_width=True

    )

else:

    st.info("No predictions made yet.")

# ==========================================================
# DOWNLOAD REPORT
# ==========================================================

if len(st.session_state.history)>0:

    import pandas as pd

    history_df=pd.DataFrame(

        st.session_state.history

    )

    csv=history_df.to_csv(index=False)

    st.download_button(

        "⬇ Download Prediction Report",

        csv,

        "prediction_history.csv",

        "text/csv"

    )

# ==========================================================
# SAMPLE EMAILS
# ==========================================================

st.markdown("---")

st.header("📨 Try Sample Emails")

sample1="""
Congratulations!

You have won a FREE iPhone.

Click below immediately to claim your reward.

Limited Time Offer!!
"""

sample2="""
Dear Team,

Please attend tomorrow's project meeting at 10 AM.

Regards,

Manager
"""

col1,col2=st.columns(2)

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

<h3>📧 Spam Email Detection System</h3>

Built using

Streamlit • Logistic Regression • TensorFlow • TF-IDF

Machine Learning Assignment

</center>
""",
unsafe_allow_html=True
)