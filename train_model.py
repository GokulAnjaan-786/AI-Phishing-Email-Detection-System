import pandas as pd

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB

import joblib

# Load dataset

data = pd.read_csv("dataset.csv")

X = data["email"]
y = data["label"]

# Convert text into numbers

vectorizer = TfidfVectorizer()

X_vectorized = vectorizer.fit_transform(X)

# Train model

model = MultinomialNB()

model.fit(X_vectorized, y)

# Save model

joblib.dump(model, "models/phishing_model.pkl")

joblib.dump(vectorizer, "models/vectorizer.pkl")

print("\nModel trained successfully!")

print("Model saved inside models folder.")