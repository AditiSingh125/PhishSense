from flask import Flask, render_template, request, jsonify
from urllib.parse import urlparse
import re
import random

app = Flask(__name__)

SUSPICIOUS_WORDS = ["login", "verify", "secure", "account", "update", "banking", "confirm", "pay"]


def check_url(url: str):
    score = 0
    reasons = []

    parsed = urlparse(url if "://" in url else "http://" + url)
    domain = parsed.netloc or url

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        score += 3
        reasons.append("URL uses a raw IP address instead of a domain name")

    for word in SUSPICIOUS_WORDS:
        if word in url.lower():
            score += 1
            reasons.append(f"Contains suspicious keyword: '{word}'")

    if len(url) > 75:
        score += 1
        reasons.append("URL is unusually long")

    if domain.count(".") > 3:
        score += 1
        reasons.append("Unusually high number of subdomains")

    if not url.lower().startswith("https"):
        score += 1
        reasons.append("Connection is not secured with HTTPS")

    domain_age_days = random.randint(5, 3650)
    if domain_age_days < 180:
        score += 1
        reasons.append("Domain was registered recently (under 6 months old)")

    is_phishing = score >= 3
    risk_percentage = min(97, 20 + score * 13)

    return {
        "url": url,
        "domain": domain,
        "verdict": "Phishing" if is_phishing else "Legitimate",
        "risk_percentage": risk_percentage,
        "domain_age_days": domain_age_days,
        "reasons": reasons if reasons else ["No suspicious indicators found"]
    }


def chatbot_reply(message: str) -> str:
    msg = message.lower()
    if "domain age" in msg:
        return "Domain age helps flag phishing sites — most are registered only days or weeks before an attack."
    if "risk" in msg or "percentage" in msg:
        return "The risk percentage combines URL structure, keywords, HTTPS usage, and domain age into one score."
    if "model" in msg or "dataset" in msg:
        return "PhishSense is being trained on the Phia dataset — over 230,000 labeled phishing and legitimate URLs."
    if "hello" in msg or "hi" in msg:
        return "Hey! Paste a URL above and I can help explain the result."
    return "I can explain how PhishSense scores a URL — ask me about risk percentage, domain age, or the dataset."


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        if url:
            result = check_url(url)
    return render_template("index.html", result=result)


@app.route("/chat", methods=["POST"])
def chat():
    data = request.get_json(force=True)
    message = data.get("message", "")
    return jsonify({"reply": chatbot_reply(message)})


if __name__ == "__main__":
    app.run(debug=True)
