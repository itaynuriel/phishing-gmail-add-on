import re
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "urgent","ASAP", "NOW", "verify", "immediately", "locked",
    "password", "account", "security alert"
]

URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co"}

def extract_urls(text):
    return re.findall(r"https?://[^\s]+", text.lower())

def analyze_email(email_data):
    score = 0.0
    reasons = []

    subject = (email_data.get("subject") or "").lower()
    body = (email_data.get("body") or "").lower()
    sender = (email_data.get("from") or "").lower()

    text = subject + " " + body

    # 1. Urgent language
    hits = [kw for kw in SUSPICIOUS_KEYWORDS if kw in text]
    if hits:
        score += 0.3
        reasons.append(f"Urgent language detected: {', '.join(hits)}")

    # 2. Suspicious sender domain
    if "@" in sender:
        domain = sender.split("@")[-1].replace(">", "").strip()
        if "-" in domain or domain.count("i") > 1:
            score += 0.2
            reasons.append(f"Suspicious sender domain: {domain}")

    # 3. Suspicious URLs
    urls = extract_urls(body)
    for url in urls:
        netloc = urlparse(url).netloc
        if netloc in URL_SHORTENERS:
            score += 0.3
            reasons.append(f"URL shortener detected: {netloc}")

    # Normalize score
    score = min(score, 1.0)

    if score >= 0.7:
        label = "Phishing"
    elif score >= 0.4:
        label = "Suspicious"
    else:
        label = "Safe"

    return {
        "label": label,
        "score": round(score, 2),
        "reasons": reasons
    }
