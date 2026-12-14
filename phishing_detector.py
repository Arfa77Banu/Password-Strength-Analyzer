
import json
import re
import pandas as pd
import matplotlib.pyplot as plt

from datasets import load_dataset
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    ConfusionMatrixDisplay
)


print("=" * 45)
print("       PHISHING EMAIL DETECTION")
print("       MACHINE LEARNING PROJECT")
print("=" * 45)


# Step 1: Load dataset
print("\nLoading email dataset...")

try:
    dataset = load_dataset(
        "AreLit/PhishNChips",
        "emails",
        split="core"
    )

    df = dataset.to_pandas()

    print("Dataset loaded successfully!")

except Exception as e:
    print("\nDataset loading failed.")
    print("Reason:", e)
    raise SystemExit


# Step 2: Check required columns
required_columns = ["email_content", "url_raw", "phish_label"]

for column in required_columns:
    if column not in df.columns:
        print("Missing dataset column:", column)
        raise SystemExit


print("\nDataset columns:", list(df.columns))
print("Total emails:", len(df))


# Step 3: Convert email JSON into readable text
def extract_email_text(row):

    email_content = row["email_content"]

    try:
        email_data = json.loads(str(email_content))

        if isinstance(email_data, dict):
            email_text = " ".join(
                str(value)
                for value in email_data.values()
                if value is not None
            )
        else:
            email_text = str(email_data)

    except (json.JSONDecodeError, TypeError):
        email_text = str(email_content)

    url = str(row["url_raw"])

    return email_text + " " + url


df = df.dropna(subset=required_columns).copy()

df["email_text"] = df.apply(extract_email_text, axis=1)

df["phish_label"] = pd.to_numeric(
    df["phish_label"],
    errors="coerce"
)

df = df.dropna(subset=["phish_label"])

df["phish_label"] = df["phish_label"].astype(int)

# Keep only the two documented classes
df = df[df["phish_label"].isin([0, 1])]

if df["phish_label"].nunique() != 2:
    print("Error: Dataset must contain both classes.")
    raise SystemExit


# Step 4: Display class distribution
print("\nEmail Class Distribution:")
print("Legitimate emails:", (df["phish_label"] == 0).sum())
print("Phishing emails:", (df["phish_label"] == 1).sum())


# Step 5: Prepare input and output
X = df["email_text"]
y = df["phish_label"]


# Step 6: Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)


print("\nTraining emails:", len(X_train))
print("Testing emails:", len(X_test))


# Step 7: Create machine learning model
model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            lowercase=True,
            stop_words="english",
            max_features=10000,
            ngram_range=(1, 2),
            sublinear_tf=True
        )
    ),
    (
        "classifier",
        LogisticRegression(
            max_iter=1000,
            class_weight="balanced",
            random_state=42
        )
    )
])


# Step 8: Train model
print("\nTraining machine learning model...")

model.fit(X_train, y_train)

print("Model training completed!")


# Step 9: Test model
print("\nEvaluating model...")

y_pred = model.predict(X_test)

accuracy = accuracy_score(y_test, y_pred)

print("\n" + "=" * 45)
print("           MODEL RESULTS")
print("=" * 45)

print(f"\nAccuracy: {accuracy * 100:.2f}%")

print("\nClassification Report:")

print(
    classification_report(
        y_test,
        y_pred,
        labels=[0, 1],
        target_names=["Legitimate", "Phishing"],
        zero_division=0
    )
)


# Step 10: Confusion matrix
cm = confusion_matrix(
    y_test,
    y_pred,
    labels=[0, 1]
)

display = ConfusionMatrixDisplay(
    confusion_matrix=cm,
    display_labels=["Legitimate", "Phishing"]
)

display.plot(cmap="Blues", values_format="d")

plt.title("Phishing Email Detection - Confusion Matrix")
plt.tight_layout()

plt.savefig("confusion_matrix.png")

print("\nConfusion matrix saved as confusion_matrix.png")

plt.show()


# Step 11: Test a new email
print("\n" + "=" * 45)
print("       TEST YOUR OWN EMAIL")
print("=" * 45)

while True:

    email = input(
        "\nEnter email text (or type 'exit' to stop): "
    ).strip()

    if email.lower() == "exit":
        print("\nThank you for using Phishing Email Detector!")
        break

    if not email:
        print("Please enter some email text.")
        continue

    prediction = model.predict([email])[0]

    probabilities = model.predict_proba([email])[0]

    phishing_probability = probabilities[
        list(model.classes_).index(1)
    ]

    print("\nPrediction Result:")

    if prediction == 1:
        print("Result: POSSIBLE PHISHING EMAIL")
    else:
        print("Result: LIKELY LEGITIMATE EMAIL")

    print(
        f"Model phishing score: "
        f"{phishing_probability * 100:.2f}%"
    )

    print(
        "\nNote: This is a machine learning prediction, "
        "not a guarantee that an email is safe."
    )
