import sys
from urllib.parse import urlparse, quote
from pathlib import Path
import requests

sys.path.append(str(Path(__file__).resolve().parent.parent / "src"))

import streamlit as st
from detector import check

st.set_page_config(
    page_title="AegisX • Explainable Phishing Guard",
    page_icon="🛡️",
    layout="wide",
)

@st.cache_data(ttl=600, show_spinner=False)
def cached_check(url, deep_scan):
    return check(url, deep_scan=deep_scan)

@st.cache_data(ttl=600, show_spinner=False)
def fetch_website_screenshot(target_url):
    try:
        api_url = f"https://api.microlink.io/?url={quote(target_url, safe='')}&screenshot=true&meta=false"
        resp = requests.get(api_url, timeout=8)
        if resp.status_code == 200:
            data = resp.json()
            shot_url = data.get("data", {}).get("screenshot", {}).get("url")
            if shot_url:
                img_resp = requests.get(shot_url, timeout=8)
                if img_resp.status_code == 200:
                    return img_resp.content
    except Exception:
        pass
    return None

st.markdown("""
<style>
    header[data-testid="stHeader"] {
        display: none !important;
    }
    .block-container {
        padding-top: 1.8rem !important;
        padding-bottom: 2.5rem !important;
        max-width: 1120px !important;
    }
    .stApp {
        background: #0b1120;
        color: #f8fafc;
    }
    .hero-title {
        font-size: 2.2rem;
        font-weight: 800;
        color: #ffffff;
        margin-bottom: 4px;
    }
    .hero-title span {
        color: #38bdf8;
    }
    .hero-sub {
        color: #cbd5e1;
        font-size: 0.98rem;
        margin-bottom: 24px;
        padding-bottom: 14px;
        border-bottom: 1px solid #1e293b;
    }
    label, .stCheckbox label p {
        color: #ffffff !important;
        font-weight: 500 !important;
    }
    .verdict-card {
        padding: 22px 26px;
        border-radius: 14px;
        background: #111827;
        border: 1px solid #1e293b;
        margin: 18px 0;
        width: 100%;
        box-sizing: border-box;
    }
    .metric-pill {
        padding: 16px 18px;
        border-radius: 12px;
        background: #111827;
        border: 1px solid #1e293b;
        text-align: center;
        margin-bottom: 14px;
    }
    .metric-label {
        font-size: 0.78rem;
        color: #94a3b8;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    .metric-val {
        font-size: 1.22rem;
        font-weight: 700;
        color: #ffffff;
        margin-top: 4px;
    }
    .section-heading {
        font-size: 1.2rem;
        font-weight: 700;
        color: #ffffff;
        margin-top: 16px;
        margin-bottom: 10px;
    }
    .reason-item {
        padding: 12px 16px;
        border-radius: 10px;
        background: #111827;
        border-left: 4px solid #38bdf8;
        color: #f8fafc;
        margin-bottom: 10px;
        font-size: 0.96rem;
        width: 100%;
        box-sizing: border-box;
    }
    .preview-box {
        padding: 14px;
        border-radius: 12px;
        background: #111827;
        border: 1px solid #1e293b;
        text-align: center;
        color: #94a3b8;
        font-size: 0.9rem;
    }
    div.stButton > button {
        background-color: #0284c7 !important;
        color: #ffffff !important;
        font-weight: 600 !important;
        border: none !important;
        border-radius: 10px !important;
        padding: 0.55rem 1.2rem !important;
        transition: background-color 0.2s ease !important;
    }
    div.stButton > button:hover {
        background-color: #0ea5e9 !important;
        color: #ffffff !important;
    }
</style>
""", unsafe_allow_html=True)

st.markdown('<div class="hero-title">🛡️ AegisX <span>Explainable Phishing Guard</span></div>', unsafe_allow_html=True)
st.markdown('<div class="hero-sub">Real-Time Phishing Website Detection Using URL Lexical Features, Live Telemetry & SHAP</div>', unsafe_allow_html=True)

col_in, col_btn, _ = st.columns([4.8, 1.4, 2.8])
with col_in:
    url = st.text_input(
        "Enter Website URL",
        placeholder="https://example.com",
        label_visibility="collapsed",
    )
with col_btn:
    scan_clicked = st.button("Verify Link", use_container_width=True)

deep_scan = st.checkbox("Verify live Domain Age, SSL & Webpage safety", value=True)

if scan_clicked and url.strip():
    full_url = url.strip() if url.strip().startswith(("http://", "https://")) else "https://" + url.strip()
    with st.spinner("Verifying website & capturing safe preview..."):
        res = cached_check(full_url, deep_scan=deep_scan)
        screenshot_bytes = fetch_website_screenshot(full_url) if deep_scan else None

    level = res["level"]
    risk = res["risk"]
    trust = res["trust_score"]
    host = urlparse(full_url).hostname or full_url

    if level == "LOW":
        verdict_title = "SAFE • TRUSTED WEBSITE"
        verdict_desc = "This link appears legitimate and safe to visit."
        accent = "#22c55e"
        icon = "✅"
    elif level == "MEDIUM":
        verdict_title = "MODERATE • CAUTION ADVISED"
        verdict_desc = "New or unverified site — double-check before entering sensitive details."
        accent = "#f59e0b"
        icon = "⚠️"
    else:
        verdict_title = "HIGH RISK • PHISHING ALERT"
        verdict_desc = "Suspicious domain or deceptive webpage behaviour detected."
        accent = "#ef4444"
        icon = "🚨"

    st.markdown(
        f'<div class="verdict-card" style="border-left: 6px solid {accent};">'
        f'<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap;">'
        f'<div>'
        f'<div style="font-size:0.82rem; color:#94a3b8;">DOMAIN: <b style="color:#ffffff;">{host}</b></div>'
        f'<div style="font-size:1.65rem; font-weight:800; color:{accent}; margin:4px 0;">{icon} {verdict_title}</div>'
        f'<div style="color:#e2e8f0; font-size:0.95rem;">{verdict_desc}</div>'
        f'</div>'
        f'<div style="text-align:right; min-width:130px;">'
        f'<div style="font-size:0.75rem; color:#94a3b8;">TRUST SCORE</div>'
        f'<div style="font-size:2.3rem; font-weight:800; color:{accent};">{trust:.0f}<span style="font-size:1rem; color:#94a3b8;">/100</span></div>'
        f'<div style="font-size:0.8rem; color:#cbd5e1;">Risk: {risk:.0f}%</div>'
        f'</div></div></div>',
        unsafe_allow_html=True,
    )

    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown(f'<div class="metric-pill"><div class="metric-label">Domain Age</div><div class="metric-val">{res["domain_age_text"]}</div></div>', unsafe_allow_html=True)
    with c2:
        st.markdown(f'<div class="metric-pill"><div class="metric-label">SSL Certificate</div><div class="metric-val">{"Valid HTTPS" if res["ssl_valid"] else "Missing / Invalid"}</div></div>', unsafe_allow_html=True)
    with c3:
        st.markdown(f'<div class="metric-pill"><div class="metric-label">Webpage Status</div><div class="metric-val">{"Active & Safe" if res["page_clean"] else "Unverified / Risky"}</div></div>', unsafe_allow_html=True)

    col_why, col_prev = st.columns([1.45, 1.0])
    with col_why:
        st.markdown('<div class="section-heading">Why?</div>', unsafe_allow_html=True)
        for r_text in res["reasons"]:
            st.markdown(f'<div class="reason-item" style="border-left-color:{accent};">{r_text}</div>', unsafe_allow_html=True)

    with col_prev:
        st.markdown('<div class="section-heading">Safe Webpage Preview</div>', unsafe_allow_html=True)
        if screenshot_bytes:
            st.image(screenshot_bytes, caption=f"Sandboxed preview of {host}", use_container_width=True)
        else:
            st.markdown('<div class="preview-box">Live visual preview unavailable (site offline, blocked, or unreachable).</div>', unsafe_allow_html=True)