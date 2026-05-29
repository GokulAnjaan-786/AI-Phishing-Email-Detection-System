import re
import joblib

# ==========================================
# LOAD MODEL AND VECTORIZER
# ==========================================

model = joblib.load("models/phishing_model.pkl")
vectorizer = joblib.load("models/vectorizer.pkl")

# ==========================================
# PHISHING KEYWORDS
# ==========================================

phishing_keywords = [
    "verify",
    "password",
    "bank",
    "urgent",
    "click",
    "winner",
    "claim",
    "account",
    "suspended",
    "login",
    "limited",
    "security",
    "free",
    "reward",
    "confirm",
    "payment",
    "update"
]

# ==========================================
# URL EXTRACTION
# ==========================================

def extract_urls(text):

    urls = re.findall(
        r'https?://\S+|www\.\S+',
        text
    )

    return urls

# ==========================================
# KEYWORD DETECTION
# ==========================================

def detect_keywords(text):

    found = []

    text = text.lower()

    for keyword in phishing_keywords:

        if keyword in text:
            found.append(keyword)

    return found

# ==========================================
# URL SAFETY CHECK
# ==========================================

def check_url_safety(urls):

    safe_domains = [
        "google.com",
        "github.com",
        "linkedin.com",
        "microsoft.com",
        "amazon.com"
    ]

    results = []

    for url in urls:

        safe = False

        for domain in safe_domains:

            if domain in url:
                safe = True
                break

        if safe:
            results.append((url, "SAFE"))

        else:
            results.append((url, "SUSPICIOUS"))

    return results

# ==========================================
# THREAT SCORE
# ==========================================

def calculate_threat_score(
        prediction,
        confidence,
        keyword_count,
        url_count):

    score = 0

    if prediction == "phishing":
        score += 50

    score += keyword_count * 5

    score += url_count * 10

    score += confidence * 0.2

    if score > 100:
        score = 100

    return round(score, 2)

# ==========================================
# RISK LEVEL
# ==========================================

def calculate_risk_level(score):

    if score >= 70:
        return "HIGH"

    elif score >= 40:
        return "MEDIUM"

    else:
        return "LOW"

# ==========================================
# MULTI-LINE EMAIL INPUT
# ==========================================

print("""
============================================================
        AI PHISHING EMAIL DETECTION SYSTEM
============================================================
      Python | Machine Learning | Cybersecurity
============================================================
""")
print("\nPaste Complete Email Below")
print("Type END on a new line when finished\n")

lines = []

while True:

    line = input()

    if line.strip().upper() == "END":
        break

    lines.append(line)

email_text = "\n".join(lines)

# ==========================================
# ML PREDICTION
# ==========================================

email_vector = vectorizer.transform([email_text])

prediction = model.predict(email_vector)[0]

probabilities = model.predict_proba(email_vector)

confidence = round(max(probabilities[0]) * 100, 2)

# ==========================================
# ANALYSIS
# ==========================================

urls = extract_urls(email_text)

keywords_found = detect_keywords(email_text)

url_results = check_url_safety(urls)

threat_score = calculate_threat_score(
    prediction,
    confidence,
    len(keywords_found),
    len(urls)
)

risk_level = calculate_risk_level(
    threat_score
)

# ==========================================
# REPORT
# ==========================================

print("\n")
print("=" * 60)
print("        PHISHING EMAIL ANALYSIS REPORT")
print("=" * 60)

print(f"\nPrediction         : {prediction.upper()}")

print(f"Confidence Score   : {confidence}%")

print(f"Threat Score       : {threat_score}/100")

print(f"Risk Level         : {risk_level}")

print("\n" + "-" * 60)

print(f"URL Found          : {'YES' if len(urls) > 0 else 'NO'}")

print(f"URL Count          : {len(urls)}")

if len(urls) > 0:

    print("\nDetected URLs:")

    for url, status in url_results:

        print(f"- {url} --> {status}")

print("\n" + "-" * 60)

print("Phishing Keywords Found:")

if len(keywords_found) == 0:

    print("None")

else:

    for keyword in keywords_found:

        print(f"- {keyword}")

print("\n" + "-" * 60)

print("Recommendation:")

if prediction == "phishing":

    print("⚠ Potential phishing email detected.")
    print("⚠ Avoid clicking suspicious links.")
    print("⚠ Verify through official websites.")

else:

    print("✓ Email appears safe.")
    print("✓ Continue normal verification practices.")

print("=" * 60)