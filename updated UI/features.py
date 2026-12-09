"""Feature extraction shared by train_model.py and app.py (must be identical in both)."""

import math
import re
from collections import Counter
from urllib.parse import urlparse

# "pay" and "support" removed: as substrings they match many normal domains.
SUSPICIOUS_WORDS = [
    "login", "verify", "secure", "account", "update", "bank",
    "confirm", "signin", "wallet"
]

FREE_HOSTS = [
    "web.app", "firebaseapp.com", "github.io", "weebly.com",
    "000webhostapp.com", "blogspot.com", "wixsite.com",
    "netlify.app", "vercel.app", "pages.dev", "workers.dev",
    "glitch.me", "repl.co", "r2.dev"
]

TLDS = [
    "com", "org", "net", "edu", "gov", "in", "uk", "de",
    "io", "co", "app", "dev", "info", "xyz", "top", "tk",
    "ml", "ga", "cf", "gq", "ru", "cn"
]

# Education / government domain endings
TRUSTED_SUFFIXES = (
    ".edu", ".ac.in", ".edu.in", ".gov.in", ".nic.in", ".gov",
    ".ac.uk", ".edu.au", ".ac.jp"
)


def get_host(url: str) -> str:
    """Extract hostname without scheme, port, path or leading www."""

    url = str(url).strip().lower()

    if "://" not in url:
        url = "http://" + url

    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        return ""

    host = host.rstrip(".")

    return host[4:] if host.startswith("www.") else host


def extract_features(url: str) -> dict:

    host = get_host(url)

    labels = host.split(".") if host else [""]
    n = max(len(host), 1)
    tld = labels[-1]

    free = any(host.endswith("." + h) for h in FREE_HOSTS)

    digit_count = sum(c.isdigit() for c in host)

    features = {
        "length": len(host),

        "dots": host.count("."),

        "hyphens": host.count("-"),

        "digits": digit_count,

        "digit_ratio": digit_count / n,

        "vowel_ratio": sum(c in "aeiou" for c in host) / n,

        "entropy": -sum(
            (v / n) * math.log2(v / n)
            for v in Counter(host).values()
        ) if host else 0.0,

        "longest_part": max(len(p) for p in labels),

        "is_ip": int(bool(
            re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host)
        )),

        "punycode": int("xn--" in host),

        "suspicious_words": sum(
            w in host for w in SUSPICIOUS_WORDS
        ),

        "free_hosting": int(free),

        "trusted_suffix": int(host.endswith(TRUSTED_SUFFIXES)),
    }

    for t in TLDS:
        features[f"tld_{t}"] = int(tld == t)

    return features
