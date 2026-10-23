Here's a complete, professional `README.md` for your project.

# 📧 Spam Email Detection System

An end-to-end Machine Learning and Deep Learning project that classifies emails as **Spam** or **Ham (Legitimate)** using **Logistic Regression** and a **TensorFlow Neural Network**. The project includes complete data preprocessing, exploratory data analysis (EDA), model evaluation, and an interactive **Streamlit dashboard** for real-time email classification.

---

## 📌 Project Overview

Spam emails are one of the most common cybersecurity threats, ranging from phishing attacks to fraudulent advertisements. This project builds an intelligent email classification system capable of automatically detecting spam emails using Natural Language Processing (NLP).

Two different machine learning approaches were implemented:

* Logistic Regression
* TensorFlow Neural Network

Both models were evaluated and compared using multiple performance metrics before being integrated into a Streamlit web application.

---

## 🎯 Objectives

* Perform Exploratory Data Analysis (EDA)
* Clean and preprocess email text
* Remove stop words and punctuation
* Convert text into numerical vectors using TF-IDF
* Train a Logistic Regression classifier
* Train a TensorFlow Neural Network
* Compare both models
* Predict unseen emails
* Build an interactive Streamlit dashboard

---

# 🛠 Tech Stack

| Category           | Technologies                           |
| ------------------ | -------------------------------------- |
| Language           | Python                                 |
| IDE                | Jupyter Notebook, VS Code              |
| Data Processing    | Pandas, NumPy                          |
| NLP                | NLTK                                   |
| Feature Extraction | TF-IDF Vectorizer                      |
| Machine Learning   | Scikit-learn                           |
| Deep Learning      | TensorFlow / Keras                     |
| Visualization      | Matplotlib, Seaborn, Plotly, WordCloud |
| Web Application    | Streamlit                              |

---

# 📂 Project Structure

```text
Spam_Email_Classifier/
│
├── app.py
├── Spam_detect.ipynb
├── spam_ham_dataset.csv
├── logistic_model.pkl
├── tensorflow.keras
├── tfidf.pkl
├── requirements.txt
├── assets/
└── README.md
```

---

# 📊 Dataset

The dataset contains labeled email messages categorized as:

* **Spam**
* **Ham (Legitimate)**

Each record consists of:

* Email text
* Email label

---

# 🔄 Machine Learning Pipeline

```
Dataset
      │
      ▼
Exploratory Data Analysis
      │
      ▼
Text Cleaning
      │
      ▼
Lowercase Conversion
      │
      ▼
Punctuation Removal
      │
      ▼
Stopword Removal
      │
      ▼
TF-IDF Vectorization
      │
      ▼
Train-Test Split
      │
      ▼
 ┌─────────────────────┐
 │ Logistic Regression │
 └─────────────────────┘
            │
            ▼
 ┌─────────────────────┐
 │ TensorFlow Network  │
 └─────────────────────┘
            │
            ▼
Evaluation & Comparison
            │
            ▼
Streamlit Web Application
```

---

# 🔍 Exploratory Data Analysis

The following analyses were performed:

* Missing Value Analysis
* Duplicate Record Detection
* Class Distribution
* Email Length Distribution
* Spam Word Cloud
* Ham Word Cloud

---

# 🧹 Data Preprocessing

The preprocessing pipeline includes:

* Lowercase conversion
* Punctuation removal
* Stopword removal
* Text normalization
* TF-IDF feature extraction

---

# 🤖 Models Implemented

## 1. Logistic Regression

A linear machine learning model widely used for binary classification.

### Advantages

* Fast training
* Easy to interpret
* Excellent baseline model
* High accuracy for sparse TF-IDF features

---

## 2. TensorFlow Neural Network

A feed-forward neural network built using TensorFlow/Keras.

Architecture:

* Input Layer
* Dense Layer (ReLU)
* Dropout Layer
* Dense Layer
* Output Layer (Sigmoid)

---

# 📈 Model Evaluation

The following metrics were used:

* Accuracy
* Precision
* Recall
* F1 Score
* Confusion Matrix
* ROC Curve
* AUC Score

A comparison table was created to evaluate both models.

---

# 💻 Streamlit Dashboard

The project includes an interactive web application with the following features:

* Select prediction model

  * Logistic Regression
  * TensorFlow Neural Network

* Paste custom email

* Predict Spam/Ham

* Confidence score

* Interactive confidence gauge

* Probability visualization

* Prediction history

* Model comparison dashboard

* Sample email testing

---

# 📷 Dashboard Features

* Professional UI
* Dark Theme
* Sidebar Navigation
* Confidence Gauge
* Prediction Cards
* Analytics Dashboard
* Model Statistics
* Download Prediction History

---

# 🚀 Installation

Clone the repository

```bash
git clone https://github.com/your-username/Spam_Email_Classifier.git
```

Move into the project directory

```bash
cd Spam_Email_Classifier
```

Create a virtual environment

```bash
python -m venv .venv
```

Activate it

Windows

```bash
.venv\Scripts\activate
```

Install dependencies

```bash
pip install -r requirements.txt
```

Run the Streamlit application

```bash
python -m streamlit run app.py
```

---

# 📦 Required Libraries

* streamlit
* pandas
* numpy
* scikit-learn
* tensorflow
* nltk
* matplotlib
* seaborn
* plotly
* wordcloud
* joblib

---

# 📌 Results

The project successfully:

* Classified spam and legitimate emails
* Compared Logistic Regression and TensorFlow models
* Evaluated performance using multiple metrics
* Predicted unseen emails
* Delivered a user-friendly web application

---

# 📚 Learning Outcomes

Through this project, the following concepts were explored:

* Natural Language Processing
* Text Cleaning
* TF-IDF Vectorization
* Logistic Regression
* Neural Networks
* Binary Classification
* Model Evaluation
* Streamlit Deployment
* Data Visualization

---

# 🔮 Future Improvements

* Multi-language spam detection
* Email attachment analysis
* Transformer-based models (BERT)
* Real-time email inbox integration
* Explainable AI (SHAP/LIME)
* Model deployment on cloud platforms
* API support with FastAPI

---

# 👨‍💻 Author

**Satyansh Rawat**

Computer Science Engineering Student

Machine Learning | Artificial Intelligence | Python | Data Science

---

# ⭐ If you found this project useful, consider giving it a star.
