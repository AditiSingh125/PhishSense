import joblib
from pathlib import Path
from urllib.parse import urlparse
import pandas as pd
import shap
from features import url_features, extract_all_parallel

ROOT = Path(__file__).resolve().parent.parent
_bundle = joblib.load(ROOT / "models" / "url_model.joblib")
MODEL, COLS = _bundle["model"], _bundle["columns"]
EXPLAINER = shap.TreeExplainer(MODEL)

SHARED_HOSTS = (
    "netlify.app", "vercel.app", "github.io", "pages.dev",
    "onrender.com", "herokuapp.com", "firebaseapp.com", "web.app",
    "blogspot.com", "wordpress.com", "wixsite.com"
)

TEMPLATES = {
    "url_length": "Unusually long URL structure ({v:.0f} characters).",
    "hostname_length": "Suspiciously long domain name ({v:.0f} characters).",
    "num_dots": "Multiple dots in address ({v:.0f}), often used to mimic trusted domains.",
    "num_hyphens": "Multiple hyphens ({v:.0f}) in the domain address.",
    "has_at_symbol": "Contains '@' symbol used to hide the real destination.",
    "is_ip_host": "Uses a raw IP address instead of a proper domain name.",
    "num_subdomains": "Excessive nested subdomains ({v:.0f} levels).",
    "keyword_count": "Contains sensitive credential keywords (login, verify, bank, etc.).",
    "uses_https": "Website does not use HTTPS encryption.",
}

RISKY_THRESHOLDS = {
    "url_length": lambda v: v > 95,
    "hostname_length": lambda v: v > 32,
    "num_dots": lambda v: v >= 4,
    "num_hyphens": lambda v: v >= 3,
    "has_at_symbol": lambda v: v == 1,
    "is_ip_host": lambda v: v == 1,
    "num_subdomains": lambda v: v >= 3,
    "keyword_count": lambda v: v >= 2,
    "uses_https": lambda v: v == 0,
}


def format_domain_age(days):
    if days is None or days < 0:
        return "Registry Private"
    if days < 30:
        return f"{days} day{'s' if days != 1 else ''}"
    years = days // 365
    months = (days % 365) // 30
    if years > 0:
        return f"{years} yr{'s' if years != 1 else ''}, {months} mo"
    return f"{months} mo, {days % 30} days"


def check(url, deep_scan=True):
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    is_shared_host = any(host.endswith("." + sh) for sh in SHARED_HOSTS)

    if deep_scan:
        uf, df, sf, hf = extract_all_parallel(url)
    else:
        uf = url_features(url)
        df = {"domain_age_days": -1, "days_to_expiry": -1, "whois_available": 0}
        sf = {"cert_valid": 0, "cert_age_days": -1}
        hf = {"fetch_ok": 0, "num_redirects": 0, "has_password_field": 0, "num_forms": 0, "form_external": 0}

    clean_base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    uf_base = url_features(clean_base)
    x = pd.DataFrame([uf_base])[COLS]
    ml_risk = float(MODEL.predict_proba(x)[0, 1] * 100)
    has_host_red_flag = any(fn(uf_base[col]) for col, fn in RISKY_THRESHOLDS.items() if col in uf_base)

    age = df.get("domain_age_days", -1)
    ssl_ok = sf.get("cert_valid", 0) == 1
    fetch_ok = hf.get("fetch_ok", 0) == 1
    ext_form = hf.get("form_external", 0) == 1

    age_text = "Shared Cloud Host" if is_shared_host else format_domain_age(age)
    risk_reasons = []
    safe_reasons = []

    # Case 1: Domain unreachable / dead / non-existent website (e.g., parked or inactive domain)
    if deep_scan and not fetch_ok and not ssl_ok:
        final_risk = 58.0
        level = "MEDIUM"
        reasons = [
            "Website is unreachable or has no active web server responding.",
            "Missing valid HTTPS/SSL certificate on this domain.",
            "Do not trust links pointing to inactive or unverified domains."
        ]
        return {
            "risk": final_risk,
            "trust_score": round(100.0 - final_risk, 1),
            "level": level,
            "domain_age_text": age_text,
            "reasons": reasons,
            "ssl_valid": False,
            "page_clean": False,
        }

    risk = ml_risk if has_host_red_flag else min(ml_risk, 32.0)

    if deep_scan:
        if ssl_ok:
            risk -= 12.0
            safe_reasons.append(f"Valid HTTPS/SSL security certificate verified (active for {sf['cert_age_days']} days).")
        else:
            risk += 26.0
            risk_reasons.append("Missing or invalid SSL/TLS security certificate.")

        if is_shared_host:
            safe_reasons.append("Hosted on a shared cloud platform (subdomain age is not individually tracked).")
        elif df.get("whois_available") == 1:
            if age >= 365 and ssl_ok:
                if not ext_form and not has_host_red_flag:
                    risk = min(risk, 12.0)
                else:
                    risk -= 18.0
                safe_reasons.append(f"Trusted, established domain registered {age_text} ago.")
            elif 60 <= age < 365:
                risk -= 8.0
                safe_reasons.append(f"Active domain registered {age_text} ago with valid SSL.")
            elif 0 <= age < 60:
                # Newly registered domains (< 60 days) MUST be at least MODERATE (Orange)
                if ext_form or hf.get("has_password_field") == 1 or has_host_red_flag:
                    risk = max(risk + 35.0, 74.0)
                    risk_reasons.append(f"Newly registered domain ({age_text} old) with login/form or suspicious URL patterns.")
                else:
                    risk = max(min(risk, 52.0), 42.0)
                    risk_reasons.append(f"Newly registered domain ({age_text} old) — new sites carry moderate risk until established.")

        if fetch_ok:
            if ext_form:
                risk = max(risk + 38.0, 76.0)
                risk_reasons.append("Webpage form sends user credentials to an external third-party server.")
            elif hf.get("has_password_field") == 0:
                risk -= 6.0
                safe_reasons.append("Clean webpage DOM with no external credential-harvesting forms.")
    else:
        if uf_base["uses_https"] == 1:
            safe_reasons.append("Uses encrypted HTTPS connection.")
        if not has_host_red_flag:
            safe_reasons.append("Clean domain and URL path structure.")

    final_risk = round(max(4.0, min(98.0, risk)), 1)
    level = "HIGH" if final_risk >= 65 else "MEDIUM" if final_risk >= 35 else "LOW"

    shap_vals = EXPLAINER.shap_values(x)
    if isinstance(shap_vals, list):
        shap_vals = shap_vals[1]
    sv = pd.Series(shap_vals[0], index=COLS).sort_values(ascending=False)

    if level != "LOW":
        for c in sv.index:
            if sv[c] <= 0 or len(risk_reasons) >= 3:
                break
            if c in RISKY_THRESHOLDS and not RISKY_THRESHOLDS[c](uf_base[c]):
                continue
            if c in TEMPLATES:
                risk_reasons.append(TEMPLATES[c].format(v=uf_base[c]))

    reasons = risk_reasons[:3] if level != "LOW" else safe_reasons[:3]
    if not reasons:
        reasons = ["No malicious domain or webpage behaviour detected."]

    return {
        "risk": final_risk,
        "trust_score": round(100.0 - final_risk, 1),
        "level": level,
        "domain_age_text": age_text,
        "reasons": reasons,
        "ssl_valid": ssl_ok,
        "page_clean": fetch_ok and not ext_form,
    }