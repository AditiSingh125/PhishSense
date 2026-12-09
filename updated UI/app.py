import csv
import os
import re
from datetime import datetime
from urllib.parse import urlsplit

import pandas as pd
import xgboost as xgb
from flask import Flask, render_template, request, jsonify

from features import extract_features, get_host


# --------------------------------------------------
# APP CONFIGURATION
# --------------------------------------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)

app.secret_key = os.environ.get(
    "FLASK_SECRET_KEY",
    "change-this-to-a-long-random-secret"
)

MODEL_PATH = os.path.join(
    BASE_DIR,
    "model",
    "phishsense_xgb.json"
)

model = xgb.XGBClassifier()
model.load_model(MODEL_PATH)


# --------------------------------------------------
# FEATURE DESCRIPTIONS
# --------------------------------------------------

DESCRIPTIONS = {
    "length": "Domain name length",
    "dots": "Number of dots or subdomains",
    "hyphens": "Hyphens in the domain",
    "digits": "Digits in the domain",
    "digit_ratio": "Proportion of digits",
    "vowel_ratio": "Proportion of vowels",
    "entropy": "Randomness of characters",
    "longest_part": "Length of the longest domain part",
    "is_ip": "Uses a raw IP address",
    "punycode": "Look-alike punycode characters",
    "suspicious_words": "Words such as login, verify or secure",
    "free_hosting": "Free hosting platform",
    "trusted_suffix": "Education or government domain ending",
    "tld": "Domain ending"
}

YES_NO_FEATURES = ("is_ip", "punycode", "free_hosting", "trusted_suffix")


# --------------------------------------------------
# EXPLAINABLE AI
# --------------------------------------------------

def explain(X, host):

    best_iteration = getattr(model, "best_iteration", None)

    iteration_range = (
        (0, best_iteration + 1)
        if best_iteration is not None
        else (0, 0)
    )

    contributions = model.get_booster().predict(
        xgb.DMatrix(X),
        pred_contribs=True,
        iteration_range=iteration_range
    )[0][:-1]

    totals = {}

    for name, value in zip(X.columns, contributions):

        key = "tld" if name.startswith("tld") else name

        totals[key] = totals.get(key, 0) + float(value)

    explanations = []

    sorted_features = sorted(
        totals.items(),
        key=lambda item: abs(item[1]),
        reverse=True
    )[:5]

    for key, effect in sorted_features:

        if key not in DESCRIPTIONS:
            continue

        if key == "tld":
            value = "." + host.split(".")[-1]

        elif key in YES_NO_FEATURES:
            value = "yes" if X[key].iloc[0] else "no"

        elif key.endswith("ratio"):
            value = f"{X[key].iloc[0]:.0%}"

        else:
            value = f"{round(float(X[key].iloc[0]), 2):g}"

        strength = (
            "strongly" if abs(effect) >= 1
            else "moderately" if abs(effect) >= 0.3
            else "slightly"
        )

        direction = "raised" if effect > 0 else "lowered"

        explanations.append(
            f"{DESCRIPTIONS[key]} ({value}) "
            f"{strength} {direction} the risk"
        )

    return explanations


# --------------------------------------------------
# URL ANALYSIS
# --------------------------------------------------

def check_url(url):

    try:

        host = get_host(url)

        if not host or "." not in host:
            return None

        # Column order must match the order used during training.
        X = pd.DataFrame([
            extract_features(url)
        ]).astype(float)

        # Model label: 1 = Phishing, 0 = Legitimate
        risk_probability = float(
            model.predict_proba(X)[0][1]
        )

        risk = round(risk_probability * 100, 1)

        is_phishing = risk_probability >= 0.5

        if risk >= 70:
            level = "High"

        elif risk >= 30:
            level = "Medium"

        else:
            level = "Low"

        verdict = (
            "Phishing"
            if is_phishing
            else "Legitimate"
        )

        side = (
            "at or above"
            if is_phishing
            else "below"
        )

        reasons = [
            f"The risk score is {risk}%, which is {side} the 50% classification cut-off."
        ]

        reasons.extend(
            explain(X, host)
        )

        reasons.append(
            "Only the domain name was checked, not the page content or website reputation."
        )

        if url.lower().startswith("http://"):
            reasons.append(
                "This website uses HTTP instead of HTTPS."
            )

        return {
            "url": url,
            "host": host,
            "domain": host,
            "risk": risk,
            "risk_percentage": risk,
            "verdict": verdict,
            "level": level,
            "reasons": reasons
        }

    except Exception:

        app.logger.exception("URL analysis failed")

        return {
            "error": "Something went wrong while checking this website."
        }


# --------------------------------------------------
# CHATBOT
# --------------------------------------------------

def chatbot_reply(message):

    msg = str(message).lower()

    if "risk" in msg or "percentage" in msg:

        return (
            "The risk percentage represents the model's estimated "
            "phishing score for the website domain. It is an estimate, "
            "not absolute proof."
        )

    if "model" in msg or "dataset" in msg:

        return (
            "PhishSense uses an XGBoost machine learning model "
            "trained using the PhiUSIIL phishing dataset."
        )

    if "phishing" in msg:

        return (
            "Phishing is an online scam where attackers imitate "
            "trusted websites or services to steal personal information."
        )

    if re.search(r"\b(hi|hello|hey)\b", msg):

        return (
            "Hi! Welcome to PhishSense. Enter a website URL "
            "or scan a QR code to check for potential phishing risks."
        )

    return (
        "You can ask me about phishing, the risk percentage, "
        "the XGBoost model or the dataset."
    )


# --------------------------------------------------
# NORMALIZE WEBSITE URL
# --------------------------------------------------

def normalize_url(value):

    value = value.strip()

    if not value:
        return None

    # Add HTTPS when the user enters only a domain name.
    if not re.match(r"^https?://", value, re.IGNORECASE):

        # Reject other explicit protocols.
        if "://" in value:
            return None

        value = "https://" + value

    try:

        parsed = urlsplit(value)

        if parsed.scheme.lower() not in ("http", "https"):
            return None

        if not parsed.hostname:
            return None

        if parsed.username or parsed.password:
            return None

        return value

    except ValueError:

        return None


# --------------------------------------------------
# HOME PAGE
# --------------------------------------------------

@app.route("/", methods=["GET", "POST"])
def index():

    result = None
    scan_error = None

    if request.method == "POST":

        raw_url = request.form.get("url", "")

        url = normalize_url(raw_url)

        if not url:

            scan_error = "Please enter a valid website address."

        else:

            result = check_url(url)

            if result is None:
                scan_error = "Please enter a valid website address."

    return render_template(
        "index.html",
        result=result,
        scan_error=scan_error
    )


# --------------------------------------------------
# URL SCANNER
# --------------------------------------------------

@app.route("/scan", methods=["POST"])
def scan():

    raw_url = request.form.get("url", "")

    url = normalize_url(raw_url)

    if not url:

        return render_template(
            "index.html",
            result=None,
            scan_error="Please enter a valid website address."
        )

    result = check_url(url)

    return render_template(
        "index.html",
        result=result,
        scan_error=None
    )


# --------------------------------------------------
# QR CODE SCANNER
# --------------------------------------------------

@app.route("/scan-qr", methods=["POST"])
def scan_qr():

    data = request.get_json(silent=True) or {}

    content = data.get("content", "")

    if not isinstance(content, str) or not content.strip():

        return jsonify({
            "error": "The QR code did not contain readable text."
        }), 400

    content = content.strip()

    # Accept domains without HTTP or HTTPS.
    url = normalize_url(content)

    if not url:

        return jsonify({
            "error": "This QR code does not contain a valid website URL. PhishSense currently checks website links only."
        }), 400

    try:

        result = check_url(url)

        if result is None or "error" in result:

            return jsonify({
                "error": "PhishSense could not analyse this website."
            }), 422

        return jsonify({
            "result": result
        })

    except Exception:

        app.logger.exception("QR scanning failed")

        return jsonify({
            "error": "Unable to analyse this QR code. Please try again."
        }), 500


# --------------------------------------------------
# REPORT A WEBSITE
# --------------------------------------------------

@app.route("/report", methods=["POST"])
def report():

    url = request.form.get("url", "").strip()

    email = request.form.get("email", "").strip()

    description = request.form.get("description", "").strip()

    if not url or not email:

        return render_template(
            "index.html",
            result=None,
            scan_error=None,
            report_error="Please provide both a website URL and email address."
        )

    # Strip leading characters that spreadsheets treat as formulas.
    safe_url = url.lstrip("=+-@")
    safe_email = email.lstrip("=+-@")
    safe_description = description.lstrip("=+-@")

    report_path = os.path.join(
        BASE_DIR,
        "reports.csv"
    )

    with open(
        report_path,
        "a",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.writer(file)

        writer.writerow([
            datetime.now().isoformat(timespec="seconds"),
            safe_url,
            safe_email,
            safe_description
        ])

    return render_template(
        "index.html",
        result=None,
        scan_error=None,
        report_success="Thank you! Your website report has been submitted successfully."
    )


# --------------------------------------------------
# CHATBOT ROUTE
# --------------------------------------------------

@app.route("/chat", methods=["POST"])
def chat():

    data = request.get_json(silent=True) or {}

    message = data.get("message", "")

    reply = chatbot_reply(message)

    return jsonify({
        "reply": reply
    })


# --------------------------------------------------
# RUN APPLICATION
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        debug=os.environ.get("FLASK_DEBUG", "0") == "1"
    )
