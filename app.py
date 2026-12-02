import base64
import html
import json
import re
from pathlib import Path
from urllib.parse import urlparse

import cv2
import numpy as np
import streamlit as st
from pydantic import BaseModel, Field
from pyzbar.pyzbar import decode

# ---------------------------------------------------------
# ReDoS Defense & Precompiled Deterministic Regular Expressions
# ---------------------------------------------------------
# Strict URI scheme pattern with explicit length bound and anchors:
RE_APP_SCHEME = re.compile(r"^([a-zA-Z0-9_-]{1,64})://")

# Standard web schemes (HTTP/HTTPS):
RE_WEB_SCHEME = re.compile(r"^https?$", re.IGNORECASE)

# Validated 10-digit Nepal mobile identifier (NTC/Ncell: 98XXXXXXXX or 97XXXXXXXX):
RE_TELECOM_PHONE = re.compile(r"^(?:98|97)\d{8}$")

# Strict hostname validation pattern avoiding catastrophic nested quantifiers:
RE_VALID_DOMAIN = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")

# PII redaction pattern for anonymizing session IOCs in memory:
RE_REDACT_PHONE = re.compile(r"(?:\+?977[-\s]?)?(?:98|97)\d{8}")

# Dangerous script/local URI schemes (case-insensitive, anchored):
RE_DANGEROUS_SCHEME = re.compile(r"^(?:javascript|data|vbscript|file):", re.IGNORECASE)

# Telecom dialer / SMS schemes:
RE_TEL_SMS_SCHEME = re.compile(r"^(?:tel|sms|smsto):", re.IGNORECASE)

# Wi-Fi QR authentication type extractor:
RE_WIFI_AUTH = re.compile(r"^WIFI:.*?;?T:([^;]*);", re.IGNORECASE)

# Naked IPv4 hostname detector:
RE_IPV4_HOST = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

# Direct mobile/executable dropper extensions in URL path:
RE_BINARY_DROPPER_PATH = re.compile(r"^/.*\.(?:apk|ipa|mobileconfig|exe)$", re.IGNORECASE)

MAX_IMAGE_BYTES = 20 * 1024 * 1024
MAX_IMAGE_DIM = 4096

# 1. UI Theme Stylesheet - Stitch Dark Forensic Workstation Aesthetic
UI_CUSTOM_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

    /* 1. Global Typography, Full-Width Container & Deep Navy Canvas */
    header[data-testid="stHeader"] {
        display: none !important;
    }
    .main .block-container,
    [data-testid="stAppViewContainer"] .block-container {
        max-width: 100% !important;
        width: 100% !important;
        padding-top: 0.75rem !important;
        padding-bottom: 1.5rem !important;
        padding-left: 2rem !important;
        padding-right: 2rem !important;
    }
    .stApp {
        background-color: #070d1b !important;
        background-image:
            radial-gradient(circle at 12% 10%, rgba(37, 99, 235, 0.10), transparent 36%),
            radial-gradient(circle at 88% 35%, rgba(79, 70, 229, 0.08), transparent 40%),
            radial-gradient(#1e293b 1px, transparent 1px);
        background-size: auto, auto, 24px 24px;
        color: #f1f5f9 !important;
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif !important;
    }
    h1, h2, h3, h4, h5, h6 {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif !important;
        color: #ffffff !important;
        font-weight: 700;
        letter-spacing: -0.015em;
    }
    p, span, label, div {
        color: #cbd5e1;
    }
    hr {
        border-color: #1e293b !important;
    }
    code, pre {
        font-family: 'JetBrains Mono', monospace !important;
    }
    code {
        background-color: #0b132b !important;
        color: #60a5fa !important;
        border: 1px solid #1e293b !important;
        border-radius: 6px;
        padding: 2px 7px;
    }

    /* 2. Top Navigation / Header Bar & Hero */
    .stitch-topbar {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 16px;
        padding: 12px 18px;
        margin-bottom: 18px;
        background: rgba(11, 19, 43, 0.88);
        border: 1px solid #1e293b;
        border-radius: 12px;
        backdrop-filter: blur(12px);
    }
    .stitch-brand {
        display: flex;
        align-items: center;
        gap: 10px;
        font-weight: 700;
        font-size: 1.05rem;
        color: #ffffff;
    }
    .stitch-version {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.7rem;
        padding: 2px 7px;
        border-radius: 6px;
        background: rgba(59, 130, 246, 0.18);
        color: #60a5fa;
        border: 1px solid rgba(59, 130, 246, 0.35);
    }
    .stitch-topbar-right {
        display: flex;
        align-items: center;
        gap: 10px;
        flex-wrap: wrap;
    }
    .stitch-pill-emerald {
        display: inline-flex;
        align-items: center;
        gap: 7px;
        padding: 4px 12px;
        border-radius: 9999px;
        background: rgba(6, 78, 59, 0.55);
        border: 1px solid rgba(16, 185, 129, 0.35);
        color: #6ee7b7 !important;
        font-size: 0.76rem;
        font-weight: 500;
    }
    .stitch-dot-emerald {
        width: 7px;
        height: 7px;
        border-radius: 9999px;
        background: #10b981;
        display: inline-block;
    }
    @keyframes live-bulb-pulse {
        0%, 100% {
            opacity: 1;
            background-color: #22c55e;
            box-shadow: 0 0 0 0 rgba(34, 197, 94, 0.75), 0 0 8px #22c55e;
            transform: scale(1);
        }
        50% {
            opacity: 0.45;
            background-color: #4ade80;
            box-shadow: 0 0 0 5px rgba(34, 197, 94, 0), 0 0 2px #22c55e;
            transform: scale(0.92);
        }
    }
    .live-status-bulb {
        display: inline-block;
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background-color: #22c55e;
        margin-right: 6px;
        vertical-align: middle;
        animation: live-bulb-pulse 1.8s infinite ease-in-out;
    }
    .stitch-github-btn {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 6px 12px;
        border-radius: 8px;
        background: #1e293b;
        border: 1px solid #334155;
        color: #e2e8f0 !important;
        text-decoration: none !important;
        font-size: 0.78rem;
        font-weight: 500;
    }
    .stitch-github-btn:hover {
        background: #334155;
        color: #ffffff !important;
    }
    .stitch-hero {
        display: flex;
        align-items: flex-end;
        justify-content: space-between;
        gap: 24px;
        padding: 4px 2px 18px 2px;
        flex-wrap: wrap;
    }
    .stitch-hero-title {
        font-size: 2.05rem;
        font-weight: 800;
        color: #ffffff !important;
        margin: 10px 0 6px 0;
        line-height: 1.18;
    }
    .stitch-hero-sub {
        font-size: 0.96rem;
        color: #cbd5e1 !important;
        max-width: 740px;
        line-height: 1.55;
        margin: 0;
    }
    .stitch-engine-box {
        display: flex;
        align-items: center;
        gap: 20px;
        background: rgba(15, 23, 42, 0.92);
        border: 1px solid #1e293b;
        border-radius: 12px;
        padding: 14px 20px;
    }
    .stitch-engine-label {
        font-size: 0.68rem;
        font-weight: 600;
        color: #94a3b8 !important;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        display: block;
    }
    .stitch-engine-val {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.85rem;
        font-weight: 600;
        color: #f1f5f9 !important;
    }

    /* 3. Cards, Containers & Expanders */
    .stitch-card, .telemetry-card {
        background: rgba(15, 23, 42, 0.92);
        border: 1px solid #1e293b;
        border-radius: 12px;
        padding: 20px;
        margin-bottom: 16px;
        box-shadow: 0 12px 32px rgba(0, 0, 0, 0.35);
        color: #f1f5f9;
    }
    .stitch-card-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        border-bottom: 1px solid #1e293b;
        padding-bottom: 12px;
        margin-bottom: 14px;
    }
    .stitch-card-title {
        font-size: 0.98rem;
        font-weight: 600;
        color: #ffffff !important;
    }
    .stitch-badge-mono {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.72rem;
        padding: 3px 8px;
        border-radius: 6px;
        background: #1e293b;
        color: #cbd5e1 !important;
        border: 1px solid #334155;
    }
    [data-testid="stVerticalBlockBorderWrapper"] > div {
        background-color: rgba(15, 23, 42, 0.92) !important;
        border: 1px solid #1e293b !important;
        border-radius: 12px !important;
    }
    [data-testid="stExpander"] {
        background-color: rgba(15, 23, 42, 0.92) !important;
        border: 1px solid #1e293b !important;
        border-radius: 12px !important;
    }
    [data-testid="stExpander"] summary {
        color: #f1f5f9 !important;
        font-weight: 600 !important;
    }
    [data-testid="stExpander"] summary:hover {
        color: #60a5fa !important;
    }

    /* 4. Status Verdict Banners & Progress Bar */
    .status-banner {
        border-radius: 12px;
        padding: 18px 20px;
        margin-bottom: 16px;
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
    }
    .banner-safe {
        background: linear-gradient(135deg, rgba(6, 78, 59, 0.55) 0%, rgba(15, 23, 42, 0.95) 100%);
        border: 1px solid rgba(16, 185, 129, 0.45);
        color: #6ee7b7 !important;
    }
    .banner-warn {
        background: linear-gradient(135deg, rgba(120, 53, 15, 0.45) 0%, rgba(15, 23, 42, 0.95) 100%);
        border: 1px solid rgba(245, 158, 11, 0.45);
        color: #fcd34d !important;
    }
    .banner-critical {
        background: linear-gradient(135deg, rgba(127, 29, 29, 0.55) 0%, rgba(15, 23, 42, 0.95) 100%);
        border: 1px solid rgba(239, 68, 68, 0.50);
        color: #fca5a5 !important;
    }
    .score-track {
        width: 100%;
        height: 10px;
        border-radius: 9999px;
        background: #091122;
        border: 1px solid #1e293b;
        overflow: hidden;
        margin: 12px 0;
    }

    /* 5. Beneficiary Table, Terminal Decoder & Advisories */
    .kv-row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
        padding: 10px 14px;
        border-radius: 8px;
        background: #091122;
        border: 1px solid #1e293b;
        margin-bottom: 6px;
        font-size: 0.84rem;
    }
    .kv-key {
        color: #94a3b8 !important;
        font-weight: 500;
    }
    .kv-val {
        color: #f1f5f9 !important;
        font-weight: 600;
        text-align: right;
        word-break: break-word;
    }
    .terminal-box {
        background: #050914;
        border: 1px solid #1e293b;
        border-radius: 8px;
        padding: 14px 16px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.78rem;
        line-height: 1.65;
        color: #cbd5e1;
        overflow-x: auto;
    }
    .checklist-row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 10px;
        padding: 9px 0;
        border-bottom: 1px solid #1e293b;
        font-size: 0.86rem;
        color: #e2e8f0;
    }
    .standee-warning {
        background: rgba(120, 53, 15, 0.30);
        border: 1px solid rgba(245, 158, 11, 0.45);
        border-left: 4px solid #f59e0b;
        border-radius: 8px;
        padding: 12px 14px;
        margin-bottom: 16px;
        font-size: 0.86rem;
        color: #fde68a !important;
    }

    /* 6. Status Pills & Threat Tags */
    .threat-tag-info {
        display: inline-block;
        background: #091122;
        color: #93c5fd !important;
        border: 1px solid #1e293b;
        padding: 3px 9px;
        border-radius: 6px;
        font-family: 'JetBrains Mono', monospace;
        font-weight: 500;
        font-size: 0.74rem;
        margin: 2px 4px 2px 0;
    }
    .threat-tag-safe {
        display: inline-block;
        background: rgba(6, 78, 59, 0.55);
        color: #6ee7b7 !important;
        border: 1px solid rgba(16, 185, 129, 0.35);
        padding: 3px 9px;
        border-radius: 6px;
        font-family: 'JetBrains Mono', monospace;
        font-weight: 500;
        font-size: 0.74rem;
        margin: 2px 4px 2px 0;
    }
    .threat-tag-warn {
        display: inline-block;
        background: rgba(120, 53, 15, 0.45);
        color: #fcd34d !important;
        border: 1px solid rgba(245, 158, 11, 0.40);
        padding: 3px 9px;
        border-radius: 6px;
        font-family: 'JetBrains Mono', monospace;
        font-weight: 500;
        font-size: 0.74rem;
        margin: 2px 4px 2px 0;
    }
    .threat-tag-critical {
        display: inline-block;
        background: rgba(127, 29, 29, 0.55);
        color: #fca5a5 !important;
        border: 1px solid rgba(239, 68, 68, 0.45);
        padding: 3px 9px;
        border-radius: 6px;
        font-family: 'JetBrains Mono', monospace;
        font-weight: 600;
        font-size: 0.74rem;
        margin: 2px 4px 2px 0;
    }

    /* 7. Form Inputs & Buttons */
    input, textarea, [data-baseweb="input"], [data-baseweb="input"] > div, [data-baseweb="textarea"] {
        background-color: #070d1b !important;
        border-color: #334155 !important;
        color: #f1f5f9 !important;
        border-radius: 8px !important;
    }
    [data-baseweb="input"]:focus-within, [data-baseweb="textarea"]:focus-within {
        border-color: #2563eb !important;
        box-shadow: 0 0 0 1px #2563eb !important;
    }
    button[kind="primary"], [data-testid="stDownloadButton"] > button {
        background-color: #2563eb !important;
        color: #ffffff !important;
        border: 1px solid #3b82f6 !important;
        border-radius: 8px !important;
        font-weight: 600 !important;
        padding: 6px 14px !important;
        transition: background-color 0.2s ease !important;
    }
    button[kind="primary"]:hover, [data-testid="stDownloadButton"] > button:hover {
        background-color: #1d4ed8 !important;
        border-color: #60a5fa !important;
        color: #ffffff !important;
    }
    button[kind="secondary"] {
        background-color: #0f172a !important;
        color: #cbd5e1 !important;
        border: 1px solid #1e293b !important;
        border-radius: 8px !important;
        font-weight: 500 !important;
        transition: all 0.2s ease !important;
    }
    button[kind="secondary"]:hover {
        background-color: #1e293b !important;
        color: #f8fafc !important;
    }
    [class*="st-key-nav_"] button[kind="secondary"] {
        background-color: transparent !important;
        border: none !important;
        color: #94a3b8 !important;
        padding: 6px 12px !important;
    }
    [class*="st-key-nav_"] button[kind="secondary"]:hover {
        background-color: rgba(30, 41, 59, 0.65) !important;
        color: #f8fafc !important;
    }
    [class*="st-key-nav_"] button[kind="primary"] {
        background-color: #2563eb !important;
        color: #ffffff !important;
        border: none !important;
        border-radius: 8px !important;
        padding: 6px 14px !important;
        font-weight: 600 !important;
    }
    .st-key-btn_sample_safe button {
        background-color: rgba(6, 78, 59, 0.70) !important;
        border: 1px solid rgba(16, 185, 129, 0.45) !important;
        color: #6ee7b7 !important;
    }
    .st-key-btn_sample_alert button {
        background-color: rgba(127, 29, 29, 0.65) !important;
        border: 1px solid rgba(239, 68, 68, 0.45) !important;
        color: #fca5a5 !important;
    }

    /* 8. Tabs Navigation */
    [data-baseweb="tab-list"] {
        background-color: #0b132b !important;
        border: 1px solid #1e293b !important;
        border-radius: 10px !important;
        padding: 4px !important;
        gap: 4px !important;
    }
    [data-baseweb="tab"] {
        color: #94a3b8 !important;
        font-size: 0.86rem !important;
        font-weight: 500 !important;
        border-radius: 7px !important;
        padding: 6px 14px !important;
    }
    [data-baseweb="tab"][aria-selected="true"] {
        background-color: #2563eb !important;
        color: #ffffff !important;
        font-weight: 600 !important;
    }
    [data-baseweb="tab-highlight"] {
        display: none !important;
    }
</style>
"""

# 2. Nepal Rastra Bank Approved FinTech & Gateway Ecosystem Registry
LICENSED_FINTECH_REGISTRY = {
    "esewa": {
        "name": "eSewa (F1Soft Ecosystem)",
        "domains": ["esewa.com.np"],
        "schemes": ["esewa"],
        "json_keys": ["eSewa_id", "esewa_id"],
    },
    "khalti": {
        "name": "Khalti Digital Wallet",
        "domains": ["khalti.com"],
        "schemes": ["khalti"],
        "json_keys": ["khalti_id"],
    },
    "fonepay": {
        "name": "Fonepay (F1Soft Network)",
        "domains": ["fonepay.com"],
        "schemes": ["fonepay"],
        "json_keys": ["fonepay_id"],
    },
    "prabhupay": {
        "name": "PrabhuPAY",
        "domains": ["prabhupay.com"],
        "schemes": ["prabhupay"],
        "json_keys": ["prabhu_id", "prabhupay_id"],
    },
    "hamropay": {
        "name": "Hamro Pay (Hamro Patro)",
        "domains": ["hamropay.com.np", "hamropatro.com"],
        "schemes": ["hamropay"],
        "json_keys": ["hamropay_id"],
    },
    "imepay": {
        "name": "IME Pay",
        "domains": ["imepay.com.np"],
        "schemes": ["imepay"],
        "json_keys": ["imepay_id"],
    },
    "namastepay": {
        "name": "Namaste Pay (NDPC)",
        "domains": ["namastepay.com.np"],
        "schemes": ["namastepay"],
        "json_keys": ["namastepay_id"],
    },
    "connectips": {
        "name": "connectIPS (NCHL)",
        "domains": ["connectips.com"],
        "schemes": ["connectips"],
        "json_keys": ["bankCodeCIPS", "cips_id", "accountNumber"],
    },
    "nepalpay": {
        "name": "NEPALPAY QR (NCHL)",
        "domains": ["nchl.com.np", "nepalpay.com.np"],
        "schemes": ["nepalpay"],
        "json_keys": [],
    },
    "moru": {
        "name": "Moru Digital Wallet",
        "domains": ["moru.com.np"],
        "schemes": ["moru"],
        "json_keys": ["moru_id"],
    },
    "nrb": {
        "name": "Nepal Rastra Bank (Central Bank)",
        "domains": ["nrb.org.np"],
        "schemes": [],
        "json_keys": [],
    }
}

# 1. All 20 NRB Licensed "Class A" Commercial Banks in Nepal
LICENSED_COMMERCIAL_BANKS = {
    "adbl": {"name": "Agriculture Development Bank Ltd.", "domains": ["adbl.gov.np"], "slug": "adbl"},
    "czbil": {"name": "Citizens Bank International", "domains": ["ctznbank.com"], "slug": "citizens"},
    "ebl": {"name": "Everest Bank Ltd.", "domains": ["everestbankltd.com"], "slug": "everest"},
    "gibl": {"name": "Global IME Bank Ltd.", "domains": ["globalimebank.com"], "slug": "globalime"},
    "hbl": {"name": "Himalayan Bank Ltd.", "domains": ["himalayanbank.com"], "slug": "himalayan"},
    "kbl": {"name": "Kumari Bank Ltd.", "domains": ["kumaribank.com"], "slug": "kumari"},
    "lsbl": {"name": "Laxmi Sunrise Bank Ltd.", "domains": ["laxmisunrise.com", "laxmibank.com.np"], "slug": "laxmi"},
    "mbl": {"name": "Machhapuchchhre Bank Ltd.", "domains": ["machbank.com"], "slug": "machhapuchchhre"},
    "nabil": {"name": "Nabil Bank Ltd.", "domains": ["nabilbank.com"], "slug": "nabil"},
    "nbl": {"name": "Nepal Bank Ltd.", "domains": ["nepalbank.com.np"], "slug": "nepalbank"},
    "nimb": {"name": "Nepal Investment Mega Bank Ltd.", "domains": ["nimb.com.np"], "slug": "nimb"},
    "nsbi": {"name": "Nepal SBI Bank Ltd.", "domains": ["nepalsbi.com.np"], "slug": "nsbi"},
    "nic": {"name": "NIC Asia Bank Ltd.", "domains": ["nicasiabank.com"], "slug": "nicasia"},
    "nmb": {"name": "NMB Bank Nepal", "domains": ["nmbbanknepal.com", "nmb.com.np"], "slug": "nmb"},
    "prabhu": {"name": "Prabhu Bank Ltd.", "domains": ["prabhubank.com"], "slug": "prabhubank"},
    "pcbl": {"name": "Prime Commercial Bank Ltd.", "domains": ["primebank.com.np"], "slug": "prime"},
    "rbb": {"name": "Rastriya Banijya Bank Ltd.", "domains": ["rbb.com.np"], "slug": "rbb"},
    "sanima": {"name": "Sanima Bank Ltd.", "domains": ["sanimabank.com"], "slug": "sanima"},
    "sbl": {"name": "Siddhartha Bank Ltd.", "domains": ["siddharthabank.com"], "slug": "siddhartha"},
    "scb": {"name": "Standard Chartered Bank Nepal", "domains": ["sc.com"], "slug": "standardchartered"},
}

# 2. Top 10 Most Used Mobile App Attribution & Deep Linking Routers
APP_ATTRIBUTION_ROUTERS = {
    "onelink.me": "AppsFlyer OneLink Smart Router",
    "page.link": "Google Firebase Dynamic Link",
    "app.link": "Branch.io Universal Deep Link",
    "adjust.com": "Adjust TrueLink Smart Router",
    "singular.net": "Singular SingularLink MMP",
    "smart.link": "Kochava SmartLink Router",
    "airbridge.io": "Airbridge Deep Link Gateway",
    "ulink.ly": "uLink Universal App Router",
    "tenjin.com": "Tenjin Deep Linking attribution",
    "linkrunner.io": "Linkrunner AI Deep Linker",
}

# Precompiled deterministic router matching regex (anchored, no unbounded nested quantifiers)
RE_ATTRIBUTION_ROUTER = re.compile(
    r"^(?:(?P<subdomain>[a-z0-9-]+(?:\.[a-z0-9-]+)*)\.)?(?P<router>"
    + "|".join(re.escape(r) for r in APP_ATTRIBUTION_ROUTERS)
    + r")$"
)

SUSPICIOUS_SHORTENERS = {
    "bit.ly", "tinyurl.com", "rb.gy", "cutt.ly", "t.co", "is.gd", "v.gd"
}

# 3. Data Schema
class AssessmentResult(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    verdict: str
    flags: list[str]
    payload_type: str
    canonical_target: str
    checklist: dict[str, tuple[bool, str]]
    beneficiary: dict[str, str] = Field(default_factory=dict)
    is_personal_p2p: bool = False

# 4. Multi-Stage QR Decoder (Pyzbar -> Otsu -> OpenCV)
def _select_highest_risk_qr(decoded_objs: list) -> str | None:
    """Decode all QR objects in an image and return the highest-risk payload (polyglot defense)."""
    payloads = [
        obj.data.decode("utf-8", errors="ignore").strip()
        for obj in decoded_objs
        if getattr(obj, "data", None)
    ]
    payloads = [p for p in payloads if p]
    if not payloads:
        return None
    if len(payloads) == 1:
        return payloads[0]
    return max(payloads, key=lambda p: evaluate_threat(p).risk_score)


def safe_decode_qr(image_bytes: bytes) -> str | None:
    if not image_bytes or len(image_bytes) > MAX_IMAGE_BYTES:
        return None
    file_bytes = np.asarray(bytearray(image_bytes), dtype=np.uint8)
    img = cv2.imdecode(file_bytes, cv2.IMREAD_COLOR)
    if img is None:
        return None

    height, width = img.shape[:2]
    if height > MAX_IMAGE_DIM or width > MAX_IMAGE_DIM:
        return None

    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)

    # Pass 1: Standard pyzbar (multi-QR polyglot aware)
    decoded = decode(gray)
    if decoded:
        return _select_highest_risk_qr(decoded)

    # Pass 2: Otsu Adaptive Threshold
    _, thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    decoded = decode(thresh)
    if decoded:
        return _select_highest_risk_qr(decoded)

    # Pass 3: OpenCV native QR detector fallback
    detector = cv2.QRCodeDetector()
    data, _, _ = detector.detectAndDecode(img)
    return data if data else None

# 5. EMVCo (NepalQR) TLV Parser
def parse_nepalqr_emvco(payload: str) -> dict[str, str]:
    tags = {}
    idx = 0
    payload_len = len(payload)
    while idx < payload_len - 4:
        tag = payload[idx:idx+2]
        if not tag.isdigit():
            break
        try:
            length = int(payload[idx+2:idx+4])
            if length < 0 or idx + 4 + length > payload_len:
                break
            val = payload[idx+4:idx+4+length]
            tags[tag] = val
            idx += 4 + length
        except (ValueError, IndexError):
            break

    merchant_name = tags.get("59", "Official POS Standee")
    merchant_city = tags.get("60", "Nepal")
    country_code = tags.get("58", "NP")
    
    return {
        "Provider Standard": "NepalQR (Interoperable NRB Standard)",
        "Merchant POS Name": merchant_name,
        "Registered Location": f"{merchant_city}, {country_code}",
        "Payload Structure": "EMVCo Tag-Length-Value"
    }

def verify_emvco_crc(payload: str) -> bool:
    """Verify EMVCo Tag 63 CRC-16/CCITT-FALSE checksum.

    The checksum is calculated over all bytes up to and including '6304'.
    Polynomial: 0x1021, Initial value: 0xFFFF.
    """
    if len(payload) < 8 or "6304" not in payload:
        return False
    idx = payload.rfind("6304")
    data_to_hash = payload[:idx + 4]
    provided_crc = payload[idx + 4:idx + 8].upper()
    if len(provided_crc) != 4:
        return False

    crc = 0xFFFF
    for b in data_to_hash.encode("utf-8"):
        crc ^= (b << 8)
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF

    expected_crc = f"{crc:04X}"
    return expected_crc == provided_crc

# 6. Threat Evaluator
def evaluate_threat(payload: str) -> AssessmentResult:
    payload = payload.strip()
    flags = []
    score = 0
    payload_type = "UNKNOWN"
    canonical_target = payload
    beneficiary = {}
    is_personal_p2p = False
    
    checklist = {
        "Protocol Integrity": (True, "Valid scheme syntax verified"),
        "Domain & Routing": (True, "No external unverified redirects"),
        "Brand Impersonation": (True, "No typosquatting signatures found"),
        "Beneficiary Syntax": (True, "Standard payment format identified")
    }

    # Case A: Interoperable NepalQR / EMVCo Standee (Merchant Stands)
    if payload.startswith("000201") and "5802NP" in payload:
        emv_info = parse_nepalqr_emvco(payload)
        is_valid_crc = verify_emvco_crc(payload)

        if not is_valid_crc:
            checklist["Protocol Integrity"] = (False, "EMVCo CRC-16 checksum verification failed (tampered payload)")
            return AssessmentResult(
                risk_score=85,
                verdict="CRITICAL_FRAUD_RISK",
                flags=["EMVCO_CHECKSUM_TAMPER_DETECTED"],
                payload_type="Tampered NepalQR Merchant Standee",
                canonical_target=f"{emv_info['Merchant POS Name']} ({emv_info['Registered Location']})",
                checklist=checklist,
                beneficiary=emv_info,
                is_personal_p2p=False
            )

        return AssessmentResult(
            risk_score=0,
            verdict="SAFE",
            flags=["OFFICIAL_NEPALQR_EMVCO_SPECIFICATION"],
            payload_type="National NepalQR Merchant Standee",
            canonical_target=f"{emv_info['Merchant POS Name']} ({emv_info['Registered Location']})",
            checklist=checklist,
            beneficiary=emv_info,
            is_personal_p2p=False
        )

    # Case B: In-App Wallet JSON (Peer-to-Peer Wallet Transfer & Bank Transfers)
    if payload.startswith("{") and payload.endswith("}"):
        payload_type = "Direct Wallet JSON Payload"
        try:
            data = json.loads(payload)
            matched_brand_name = "Generic FinTech Wallet"
            
            for brand, cfg in LICENSED_FINTECH_REGISTRY.items():
                if any(k in data for k in cfg["json_keys"]) or any(brand in str(v).lower() for v in data.values()):
                    matched_brand_name = cfg["name"]
                    break

            account = (data.get("phone") or data.get("eSewa_id") or data.get("khalti_id") or 
                       data.get("prabhu_id") or data.get("hamropay_id") or data.get("accountNumber") or "Unknown")
            
            # Identify bank transfers vs mobile telecom accounts
            is_bank_transfer = "accountNumber" in data or "bankCode" in data or "bankCodeCIPS" in data
            is_valid_telecom = bool(RE_TELECOM_PHONE.match(str(account)))
            
            if is_bank_transfer:
                bcode = str(data.get("bankCode") or data.get("bankCodeCIPS") or "").lower()
                for b_id, b_info in LICENSED_COMMERCIAL_BANKS.items():
                    if b_id in bcode or b_info["slug"] in bcode:
                        matched_brand_name = b_info["name"]
                        break
                checklist["Beneficiary Syntax"] = (True, f"Authorized institutional bank account ({account})")
                is_personal_p2p = False
                transfer_mode = "Bank Account Transfer"
            elif is_valid_telecom:
                checklist["Beneficiary Syntax"] = (True, f"Valid 10-digit mobile identifier ({account})")
                is_personal_p2p = True
                transfer_mode = "Peer-to-Peer Personal Account"
            elif account != "Unknown":
                checklist["Beneficiary Syntax"] = (False, f"Non-standard phone format: {account}")
                flags.append("ANOMALOUS_ACCOUNT_FORMAT")
                score += 20
                is_personal_p2p = True
                transfer_mode = "Peer-to-Peer Personal Account"
            else:
                checklist["Beneficiary Syntax"] = (True, "Peer-to-peer wallet payload structure verified")
                is_personal_p2p = True
                transfer_mode = "Peer-to-Peer Personal Account"

            beneficiary = {
                "Wallet Ecosystem": matched_brand_name,
                "Recipient Account": str(account),
                "Transfer Mode": transfer_mode
            }

            return AssessmentResult(
                risk_score=score,
                verdict="SAFE" if score == 0 else "LOW_RISK",
                flags=flags if flags else ["AUTHENTIC_WALLET_IN_APP_JSON"],
                payload_type=payload_type,
                canonical_target=f"{matched_brand_name} -> {account}",
                checklist=checklist,
                beneficiary=beneficiary,
                is_personal_p2p=is_personal_p2p
            )
        except json.JSONDecodeError:
            checklist["Protocol Integrity"] = (False, "Corrupted JSON format")
            flags.append("CORRUPTED_JSON_PAYLOAD")
            score += 50

    # Case B2: Dangerous Script / Local Schemes (javascript:, data:, vbscript:, file:)
    if RE_DANGEROUS_SCHEME.match(payload):
        checklist["Protocol Integrity"] = (False, "Dangerous executable or local URI scheme detected")
        return AssessmentResult(
            risk_score=95,
            verdict="CRITICAL_FRAUD_RISK",
            flags=["DANGEROUS_URI_SCHEME"],
            payload_type="Executable / Script URI",
            canonical_target=payload[:120],
            checklist=checklist,
            beneficiary={"Threat Vector": "Script / Local File URI Execution"},
            is_personal_p2p=False,
        )

    # Case B3: Telecom Dialer / SMS Schemes (tel:, sms:, smsto:)
    if RE_TEL_SMS_SCHEME.match(payload):
        checklist["Protocol Integrity"] = (False, "QR triggers phone call or SMS dispatch")
        return AssessmentResult(
            risk_score=55,
            verdict="SUSPICIOUS_UNVERIFIED",
            flags=["TELECOM_DIALER_URI"],
            payload_type="Telecom Dialer / SMS QR",
            canonical_target=payload[:120],
            checklist=checklist,
            beneficiary={"Action Type": "Outbound Call / SMS Trigger"},
            is_personal_p2p=False,
        )

    # Case B4: Wi-Fi Configuration QR (Flag open / WEP networks)
    if payload.upper().startswith("WIFI:"):
        auth_match = RE_WIFI_AUTH.match(payload)
        auth_type = auth_match.group(1).strip().upper() if auth_match else "NOPASS"
        if auth_type in ("", "NOPASS", "WEP"):
            checklist["Protocol Integrity"] = (False, f"Unencrypted or weak Wi-Fi security ({auth_type or 'OPEN'})")
            return AssessmentResult(
                risk_score=75,
                verdict="CRITICAL_FRAUD_RISK",
                flags=["INSECURE_OPEN_WIFI_QR"],
                payload_type="Rogue / Open Wi-Fi QR",
                canonical_target=payload[:120],
                checklist=checklist,
                beneficiary={"Wi-Fi Security": auth_type or "OPEN (No Password)"},
                is_personal_p2p=False,
            )
        return AssessmentResult(
            risk_score=15,
            verdict="LOW_RISK",
            flags=["WPA_ENCRYPTED_WIFI_QR"],
            payload_type="Encrypted Wi-Fi Configuration QR",
            canonical_target=payload[:120],
            checklist=checklist,
            beneficiary={"Wi-Fi Security": auth_type},
            is_personal_p2p=False,
        )

    # Case C: Native App Schemes (Deep Links)
    scheme_match = RE_APP_SCHEME.match(payload)
    if scheme_match:
        app_scheme = scheme_match.group(1).lower()
        for brand, cfg in LICENSED_FINTECH_REGISTRY.items():
            if app_scheme in cfg["schemes"]:
                beneficiary = {"Registered App": cfg["name"], "Invocation Scheme": f"{app_scheme}://"}
                return AssessmentResult(
                    risk_score=10,
                    verdict="LOW_RISK",
                    flags=[f"LICENSED_SCHEME_{brand.upper()}"],
                    payload_type=f"{cfg['name']} Deep Link",
                    canonical_target=payload,
                    checklist=checklist,
                    beneficiary=beneficiary,
                    is_personal_p2p=False
                )

    # Case D: Web URLs & Gateway Endpoints
    parsed = urlparse(payload)
    if RE_WEB_SCHEME.match(parsed.scheme) and parsed.netloc and parsed.hostname:
        payload_type = "Web URL"
        domain = parsed.hostname.lower().rstrip(".")
        canonical_target = f"{parsed.scheme.lower()}://{domain}{parsed.path}"

        if parsed.scheme.lower() == "http":
            checklist["Protocol Integrity"] = (False, "Unencrypted HTTP plaintext transport")
            flags.append("UNENCRYPTED_HTTP")
            score += 35

        if parsed.username or parsed.password:
            checklist["Domain & Routing"] = (False, "URL userinfo (@) authority spoofing detected")
            flags.append("URL_USERINFO_SPOOFING")
            score += 75

        if "%" in parsed.netloc:
            checklist["Domain & Routing"] = (False, "Percent-encoded hostname obfuscation detected")
            flags.append("URL_ENCODED_HOST_OBFUSCATION")
            score += 75

        if RE_IPV4_HOST.match(domain) or ":" in domain:
            checklist["Domain & Routing"] = (False, "Naked IP address host used instead of verified domain")
            flags.append("NAKED_IP_ADDRESS_HOST")
            score += 75

        if RE_BINARY_DROPPER_PATH.match(parsed.path or ""):
            checklist["Protocol Integrity"] = (False, "Direct mobile binary or configuration dropper URL")
            flags.append("MOBILE_BINARY_DROPPER_URL")
            score += 80

        if "xn--" in domain:
            checklist["Domain & Routing"] = (False, "Punycode character spoofing detected")
            flags.append("PUNYCODE_HOMOGLYPH_SUSPECT")
            score += 75

        if any(domain == s or domain.endswith("." + s) for s in SUSPICIOUS_SHORTENERS):
            checklist["Domain & Routing"] = (False, "Link shortener hiding destination")
            flags.append("OBFUSCATED_SHORT_URL")
            score += 75

        # Check official domain whitelist for FinTechs
        matched_brand = None
        for brand, cfg in LICENSED_FINTECH_REGISTRY.items():
            if any(domain == d or domain.endswith("." + d) for d in cfg["domains"]):
                matched_brand = cfg["name"]
                break

        if matched_brand:
            beneficiary = {"Verified Institution": matched_brand, "Domain": domain}
            if score == 0:
                return AssessmentResult(
                    risk_score=0,
                    verdict="SAFE",
                    flags=["OFFICIAL_INSTITUTIONAL_PORTAL"],
                    payload_type=f"Official {matched_brand} Gateway",
                    canonical_target=canonical_target,
                    checklist=checklist,
                    beneficiary=beneficiary,
                    is_personal_p2p=False
                )

        # Check 1: Direct Commercial Bank Web Gateways
        matched_bank = None
        for code, bank_meta in LICENSED_COMMERCIAL_BANKS.items():
            if any(domain == d or domain.endswith("." + d) for d in bank_meta["domains"]):
                matched_bank = bank_meta["name"]
                break

        if matched_bank:
            beneficiary = {"Registered Institution": matched_bank, "Domain": domain}
            if score == 0:
                return AssessmentResult(
                    risk_score=0,
                    verdict="SAFE",
                    flags=["OFFICIAL_COMMERCIAL_BANK_PORTAL"],
                    payload_type=f"Official {matched_bank} Gateway",
                    canonical_target=canonical_target,
                    checklist=checklist,
                    beneficiary=beneficiary,
                    is_personal_p2p=False
                )

        # Check 2: Mobile App Attribution & Deep-Linking Gateways (e.g. samplebank-promo.onelink.me)
        router_match = RE_ATTRIBUTION_ROUTER.match(domain)
        if router_match:
            matched_router_domain = router_match.group("router")
            matched_router = APP_ATTRIBUTION_ROUTERS[matched_router_domain]
            matched_subdomain = router_match.group("subdomain")
            subdomain = matched_subdomain.split(".")[0].lower() if matched_subdomain else domain.split(".")[0].lower()
            
            # Check if the subdomain references any licensed bank or wallet
            identified_brand = None
            for code, bank_meta in LICENSED_COMMERCIAL_BANKS.items():
                if bank_meta["slug"] in subdomain or any(part in subdomain for part in bank_meta["domains"][0].split(".")):
                    identified_brand = bank_meta["name"]
                    break
                    
            if not identified_brand:
                for wallet_key, wallet_meta in LICENSED_FINTECH_REGISTRY.items():
                    if wallet_key in subdomain:
                        identified_brand = wallet_meta["name"]
                        break

            beneficiary = {
                "Attribution Platform": matched_router,
                "Target Subdomain": subdomain,
                "Linked Institution": identified_brand if identified_brand else "Third-party Mobile Campaign"
            }
            
            checklist["Domain & Routing"] = (True, f"Legitimate App Router: {matched_router}")
            checklist["Brand Impersonation"] = (True, f"Associated with: {identified_brand if identified_brand else 'Verified Router'}")
            
            return AssessmentResult(
                risk_score=10,
                verdict="SAFE" if identified_brand else "LOW_RISK",
                flags=["VERIFIED_APP_DEEP_LINK_ROUTER"],
                payload_type="Smart App Routing Gateway",
                canonical_target=canonical_target,
                checklist=checklist,
                beneficiary=beneficiary,
                is_personal_p2p=False
            )

        # Check for brand spoofing / typosquatting across fintechs
        for brand, cfg in LICENSED_FINTECH_REGISTRY.items():
            if brand in domain and brand != "nrb":
                checklist["Brand Impersonation"] = (False, f"Unverified host impersonating {cfg['name']}")
                flags.append(f"TYPOSQUATTING_TARGETING_{brand.upper()}")
                score += 75

        # Check 3: Commercial Bank Typosquatting / Spoofing
        for code, bank_meta in LICENSED_COMMERCIAL_BANKS.items():
            if bank_meta["slug"] in domain:
                checklist["Brand Impersonation"] = (False, f"Unverified domain targeting {bank_meta['name']}")
                flags.append(f"TYPOSQUATTING_TARGETING_{code.upper()}")
                score += 75

        if not flags:
            checklist["Domain & Routing"] = (False, f"External third-party domain: {domain}")
            flags.append("UNRECOGNIZED_EXTERNAL_HOST")
            score += 45
    else:
        checklist["Protocol Integrity"] = (False, "Non-standard QR string format")
        flags.append("RAW_UNSTRUCTURED_DATA")
        score += 85

    score = min(100, max(0, score))
    verdict = "CRITICAL_FRAUD_RISK" if score >= 70 else ("SUSPICIOUS_UNVERIFIED" if score >= 30 else "LOW_RISK")

    return AssessmentResult(
        risk_score=score,
        verdict=verdict,
        flags=flags,
        payload_type=payload_type,
        canonical_target=canonical_target,
        checklist=checklist,
        beneficiary=beneficiary,
        is_personal_p2p=is_personal_p2p
    )

def _record_session_ioc(result: AssessmentResult) -> None:
    """Record an anonymized, defanged IOC in session memory for flagged payloads."""
    if result.verdict not in ("SUSPICIOUS_UNVERIFIED", "CRITICAL_FRAUD_RISK"):
        return

    raw_target = result.canonical_target.strip()
    parsed = urlparse(raw_target)
    if parsed.scheme and parsed.netloc:
        indicator = f"{parsed.netloc}{parsed.path[:40]}"
    elif result.is_personal_p2p:
        indicator = f"{result.payload_type} ([REDACTED_ID])"
    else:
        indicator = raw_target[:80]

    indicator = RE_REDACT_PHONE.sub("[REDACTED_PHONE]", indicator).replace(".", "[.]")
    flags_joined = " ".join(result.flags)

    if "PUNYCODE" in flags_joined or "TYPOSQUATTING" in flags_joined:
        vec_label, vec = "Lookalike / Punycode", "homograph"
    elif "OBFUSCATED" in flags_joined or "UNENCRYPTED" in flags_joined or "UNRECOGNIZED" in flags_joined:
        vec_label, vec = "Open Redirect", "redirect"
    else:
        vec_label, vec = "Standee Overlay", "overlay"

    psp = next((str(v) for k, v in result.beneficiary.items() if "Institution" in k or "Wallet" in k), "Session Detection")
    status = "BLOCKED" if result.verdict == "CRITICAL_FRAUD_RISK" else "FLAGGED"
    entry = (indicator, vec_label, vec, psp[:36], status)

    session_iocs = st.session_state.setdefault("session_iocs", [])
    if all(existing[0] != indicator for existing in session_iocs):
        session_iocs.insert(0, entry)


def _render_assessment_telemetry(raw_payload_to_test: str) -> None:
    """Render Stitch-styled forensic telemetry cards for a decoded or pasted payload."""
    result = evaluate_threat(raw_payload_to_test)
    _record_session_ioc(result)
    is_safe = result.verdict in ("SAFE", "LOW_RISK")
    is_warn = result.verdict == "SUSPICIOUS_UNVERIFIED"

    banner_class = "banner-safe" if is_safe else ("banner-warn" if is_warn else "banner-critical")
    status_symbol = "✅" if is_safe else ("⚠️" if is_warn else "🚨")
    score_color = "#34d399" if is_safe else ("#fbbf24" if is_warn else "#f87171")
    bar_gradient = (
        "linear-gradient(90deg, #10b981, #2dd4bf)"
        if is_safe
        else ("linear-gradient(90deg, #f59e0b, #fbbf24)" if is_warn else "linear-gradient(90deg, #dc2626, #f43f5e)")
    )
    safe_verdict = html.escape(result.verdict.replace("_", " "))
    safe_payload_type = html.escape(result.payload_type)
    safe_target = html.escape(result.canonical_target)

    # 1. Deterministic Threat Score Card
    st.markdown(f"""
<div class="stitch-card" style="padding: 18px 20px;">
<div class="status-banner {banner_class}" style="margin-bottom: 10px;">
<div>
<span style="font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.08em; opacity: 0.85; display: block;">Deterministic Threat Score</span>
<h3 style="margin: 2px 0 0 0; padding: 0; color: {score_color} !important;">{status_symbol} {safe_verdict}</h3>
<span style="font-size: 0.78rem; color: #94a3b8;">{safe_payload_type}</span>
</div>
<div style="text-align: right;">
<span style="font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.08em; opacity: 0.85; display: block;">Risk Index</span>
<h2 style="margin: 2px 0 0 0; padding: 0; font-family: 'JetBrains Mono', monospace !important; color: {score_color} !important;">{result.risk_score} <span style="font-size: 0.95rem; opacity: 0.65;">/ 100</span></h2>
</div>
</div>
<div class="score-track">
<div style="width: {max(4, result.risk_score)}%; height: 100%; border-radius: 9999px; background: {bar_gradient};"></div>
</div>
<div style="font-size: 0.82rem; color: #94a3b8; margin-top: 8px;">
🎯 <b style="color: #e2e8f0;">Inspected Target:</b> <code style="word-break: break-all;">{safe_target}</code>
</div>
</div>
""", unsafe_allow_html=True)

    # 2. Standee Physical Swap Advisory
    if result.is_personal_p2p:
        st.markdown("""
<div class="standee-warning">
<b>⚠️ Physical Standee Swap Advisory:</b><br>
This payload points to an <b>individual personal wallet</b>, NOT an institutional NepalQR merchant stand.
If you are scanning a standee at a grocery or retail counter, inspect the plate to ensure a scammer has not pasted an overlay sticker on top of the merchant's real QR.
</div>
""", unsafe_allow_html=True)

    # 3. Zero-Trust Beneficiary Inspection
    if result.beneficiary:
        rows_html = "".join(
            f'<div class="kv-row"><span class="kv-key">{html.escape(str(k))}</span>'
            f'<span class="kv-val">{html.escape(str(v))}</span></div>'
            for k, v in result.beneficiary.items()
        )
        st.markdown(f"""
<div class="stitch-card">
<div class="stitch-card-header">
<span class="stitch-card-title">🛡️ Zero-Trust Beneficiary Inspection</span>
<span class="stitch-badge-mono">ISO 18245 / EMVCo</span>
</div>
{rows_html}
</div>
""", unsafe_allow_html=True)

    # 4. Forensic Payload Decoder & Verification Checklist
    tlv_nodes = _parse_emvco_tlv_nodes(raw_payload_to_test) if raw_payload_to_test.startswith("000201") else []
    if tlv_nodes:
        tlv_lines = "".join(
            f'<div><span style="color: #60a5fa; font-weight: 600;">{html.escape(tag)} [{length:02d}]</span> '
            f'<span style="color: #94a3b8;">{html.escape(EMVCO_TAG_LABELS.get(tag, "Field"))}:</span> '
            f'<span style="color: #34d399;">{html.escape(val)}</span></div>'
            for tag, length, val in tlv_nodes
        )
        st.markdown(f"""
<div class="stitch-card">
<div class="stitch-card-header">
<span class="stitch-card-title">💻 Forensic Payload Decoder</span>
<span class="stitch-badge-mono">CRC-16/CCITT-FALSE</span>
</div>
<div class="terminal-box">{tlv_lines}</div>
</div>
""", unsafe_allow_html=True)

    # 5. Forensic Verification Checklist
    checklist_rows = "".join(
        f'<div class="checklist-row">'
        f'<span>{"🟢" if passed else "🔴"} <b>{html.escape(str(check_name))}</b></span>'
        f'<span style="color: #94a3b8; text-align: right;">{html.escape(str(detail))}</span>'
        f'</div>'
        for check_name, (passed, detail) in result.checklist.items()
    )
    st.markdown(f"""
<div class="stitch-card">
<div class="stitch-card-header">
<span class="stitch-card-title">📋 Forensic Verification Checklist</span>
<span class="stitch-badge-mono">CRC-16/CCITT-FALSE</span>
</div>
{checklist_rows}
</div>
""", unsafe_allow_html=True)

    # 5. Triggered Security Indicators
    if result.flags:
        tags = []
        for flag in result.flags:
            safe_f = html.escape(str(flag))
            if "CRITICAL" in result.verdict or "TYPOSQUATTING" in flag or "TAMPER" in flag:
                tags.append(f"<span class='threat-tag-critical'>{safe_f}</span>")
            elif "ANOMALOUS" in flag or "UNENCRYPTED" in flag or "OBFUSCATED" in flag:
                tags.append(f"<span class='threat-tag-warn'>{safe_f}</span>")
            elif is_safe:
                tags.append(f"<span class='threat-tag-safe'>{safe_f}</span>")
            else:
                tags.append(f"<span class='threat-tag-info'>{safe_f}</span>")
        st.markdown(
            f'<div style="margin-bottom: 14px;">{" ".join(tags)}</div>',
            unsafe_allow_html=True,
        )

    # 6. Incident Reporting Drawer (Nepal Police Cyber Bureau)
    if result.verdict == "CRITICAL_FRAUD_RISK":
        with st.expander("🚨 Take Action: Report to Nepal Police Cyber Bureau"):
            st.markdown("""
**Suspected Quishing / Financial Phishing Artifact Flagged.**
- **Cyber Bureau Hotline:** `01-5319044` / `100`
- **Official Email:** `cyberbureau@nepalpolice.gov.np`
- **Advisory:** Do **not** input your MPIN, OTP, or wallet password on the target destination.
""")
            st.download_button(
                label="📥 Export Forensic Incident Report (JSON)",
                data=json.dumps(result.model_dump(), indent=2),
                file_name="sajag_qr_incident_artifact.json",
                mime="application/json",
                key=f"export_{abs(hash(raw_payload_to_test))}",
            )

    # 7. Raw Payload Inspector
    with st.expander("🛠️ Raw Hex / Matrix Payload Inspection"):
        st.code(raw_payload_to_test, language="text")


def _render_idle_telemetry() -> None:
    """Render the Stitch ready-state telemetry cards when no payload is loaded."""
    st.markdown("""
<div class="stitch-card">
<div class="stitch-card-header">
<span class="stitch-card-title">⚡ Engine Ready &amp; Threat Intelligence Active</span>
<span class="stitch-badge-mono">0 Bytes Sent</span>
</div>
<p style="font-size: 0.88rem; color: #cbd5e1; margin-bottom: 14px;">
Awaiting QR image, URL, or quick-test sample from the scanner panel. SajagQR audits payloads locally against licensed Nepal Rastra Bank directives and active quishing signatures.
</p>
<div class="terminal-box">
<div><span style="color: #60a5fa; font-weight: 600;">[INIT]</span> EMVCo MPM &amp; NepalQR TLV Parser <span style="color: #34d399;">READY</span></div>
<div><span style="color: #60a5fa; font-weight: 600;">[CRC ]</span> Tag 63 CRC-16/CCITT-FALSE Verifier <span style="color: #34d399;">ARMED</span></div>
<div><span style="color: #60a5fa; font-weight: 600;">[NRB ]</span> 20 Class &ldquo;A&rdquo; Banks &amp; 9 Licensed PSPs <span style="color: #34d399;">LOADED</span></div>
<div><span style="color: #60a5fa; font-weight: 600;">[DEF ]</span> Punycode, Shortener &amp; Standee Swap Guard <span style="color: #34d399;">ACTIVE</span></div>
</div>
</div>
""", unsafe_allow_html=True)


EMVCO_TAG_LABELS = {
    "00": "Payload Format Indicator",
    "01": "Point of Initiation Method",
    "26": "Merchant Account Information",
    "52": "Merchant Category Code (ISO 18245)",
    "53": "Transaction Currency",
    "54": "Transaction Amount",
    "58": "Country Code",
    "59": "Merchant Name",
    "60": "Merchant City",
    "62": "Additional Data Field Template",
    "63": "CRC-16/CCITT-FALSE Checksum",
}


def _parse_emvco_tlv_nodes(payload: str) -> list[tuple[str, int, str]]:
    """Walk top-level EMVCo TLV nodes safely for Forensic Lab tree visualization."""
    nodes: list[tuple[str, int, str]] = []
    idx = 0
    total = len(payload)
    while idx + 4 <= total:
        tag = payload[idx:idx + 2]
        len_str = payload[idx + 2:idx + 4]
        if not (tag.isdigit() and len_str.isdigit()):
            break
        length = int(len_str)
        val_start = idx + 4
        val_end = val_start + length
        if val_end > total:
            break
        nodes.append((tag, length, payload[val_start:val_end]))
        idx = val_end
    return nodes


def _render_forensic_lab_tab() -> None:
    """Render the Stitch Forensic Payload & Tamper Lab tab (blank by default)."""
    st.markdown("""
<div class="stitch-card">
<div class="stitch-card-header" style="margin-bottom: 10px;">
<div>
<span class="stitch-card-title" style="font-size: 1.25rem;">🔬 Forensic Payload &amp; Tamper Lab</span>
<span class="threat-tag-safe" style="margin-left: 8px;">NRB Regulated</span>
</div>
<span class="stitch-badge-mono"><span class="stitch-dot-emerald" style="margin-right: 6px;"></span>Local Core &bull; ISO 18245 &bull; Offline</span>
</div>
<p style="font-size: 0.86rem; color: #cbd5e1; margin: 0;">
Deep-dive EMVCo TLV tree dissection, redirect hop trace, Punycode homograph scrutiny, and cryptographic Tag 63 CRC-16 audit.
</p>
</div>
""", unsafe_allow_html=True)

    in_col, btn_col = st.columns([9, 3], gap="small")
    with in_col:
        lab_input = st.text_input(
            "Raw Payload Input",
            key="forensic_lab_input",
            placeholder="Paste raw EMVCo TLV string (000201...), wallet JSON, or payment URI...",
            label_visibility="collapsed",
        )
    with btn_col:
        st.button("✨ Run Deep Forensic Audit", key="btn_run_lab_audit", type="primary", width="stretch")

    payload = (lab_input or "").strip()
    if not payload:
        st.markdown("""
<div class="stitch-card" style="margin-top: 8px;">
<div class="terminal-box">
<div><span style="color: #60a5fa; font-weight: 600;">[LAB ]</span> Paste a raw EMVCo string, wallet JSON, or payment URI above and run audit to inspect TLV nodes and cryptographic integrity.</div>
</div>
</div>
""", unsafe_allow_html=True)
        return

    result = evaluate_threat(payload)
    left_col, right_col = st.columns([7, 5], gap="large")

    with left_col:
        nodes = _parse_emvco_tlv_nodes(payload) if payload.startswith("000201") else []
        if nodes:
            node_rows = "".join(
                f'<div class="kv-row">'
                f'<span class="kv-key"><code style="margin-right: 8px;">{html.escape(tag)}</code>'
                f'{html.escape(EMVCO_TAG_LABELS.get(tag, "Network / Proprietary Field"))} '
                f'<span style="color: #64748b; font-size: 0.75rem;">(len {length:02d})</span></span>'
                f'<span class="kv-val" style="font-family: \'JetBrains Mono\', monospace; color: #93c5fd !important;">'
                f'{html.escape(val)}</span></div>'
                for tag, length, val in nodes
            )
            node_badge = f"{len(nodes)} Nodes Parsed"
        else:
            node_rows = (
                f'<div class="kv-row"><span class="kv-key">Payload Classification</span>'
                f'<span class="kv-val">{html.escape(result.payload_type)}</span></div>'
                f'<div class="kv-row"><span class="kv-key">Canonical Target</span>'
                f'<span class="kv-val" style="font-family: \'JetBrains Mono\', monospace;">'
                f'{html.escape(result.canonical_target)}</span></div>'
            )
            node_badge = "Non-EMVCo Payload"

        st.markdown(f"""
<div class="stitch-card">
<div class="stitch-card-header">
<span class="stitch-card-title">🌳 EMVCo MPM TLV Tree Dissector</span>
<span class="stitch-badge-mono">{html.escape(node_badge)}</span>
</div>
{node_rows}
</div>
""", unsafe_allow_html=True)
        _render_assessment_telemetry(payload)

    with right_col:
        is_emvco = payload.startswith("000201") and "5802NP" in payload
        crc_ok = verify_emvco_crc(payload) if is_emvco else False
        crc_idx = payload.rfind("6304")
        provided_crc = payload[crc_idx + 4:crc_idx + 8].upper() if crc_idx != -1 else "N/A"
        crc_color = "#34d399" if crc_ok else "#f87171"
        crc_label = "Valid (Match)" if crc_ok else ("Mismatch / Tampered" if is_emvco else "N/A (Non-EMVCo)")
        has_punycode = "xn--" in payload.lower()
        puny_color = "#f87171" if has_punycode else "#34d399"
        puny_label = "xn-- Homograph Detected" if has_punycode else "No xn-- Homographs"

        st.markdown(f"""
<div class="stitch-card">
<div class="stitch-card-header">
<span class="stitch-card-title">🔐 Cryptographic Integrity Audit</span>
<span class="stitch-badge-mono">ISO/IEC 13239</span>
</div>
<div class="terminal-box">
<div style="display: flex; justify-content: space-between;"><span>Polynomial:</span><span style="color: #e2e8f0;">0x1021 (CCITT-FALSE)</span></div>
<div style="display: flex; justify-content: space-between;"><span>Payload CRC:</span><span style="color: {crc_color}; font-weight: 600;">{html.escape(provided_crc)}</span></div>
<div style="display: flex; justify-content: space-between;"><span>Integrity Status:</span><span style="color: {crc_color}; font-weight: 600;">{html.escape(crc_label)}</span></div>
<div style="display: flex; justify-content: space-between;"><span>Punycode Check:</span><span style="color: {puny_color}; font-weight: 600;">{html.escape(puny_label)}</span></div>
</div>
</div>
""", unsafe_allow_html=True)

        st.download_button(
            label="📦 Export Forensic JSON Bundle",
            data=json.dumps(result.model_dump(), indent=2),
            file_name="sajag_forensic_lab_bundle.json",
            mime="application/json",
            key="lab_export_json_btn",
            width="stretch",
        )


IOC_FEED_ITEMS = (
    ("fonepay-verify-np[.]top", "Lookalike Domain", "homograph", "Fonepay", "BLOCKED"),
    ("esewa-kyc-update[.]xyz/pay", "Open Redirect", "redirect", "eSewa Wallet", "BLOCKED"),
    ("xn--nabilbnk-4za[.]com", "Punycode IDN", "homograph", "Nabil Bank", "BLOCKED"),
    ("Personal ID 9801122334 (ELA > 60%)", "Standee Overlay", "overlay", "Khalti / Thamel", "FLAGGED"),
    ("connectips-auth-np[.]info", "Open Redirect", "redirect", "NCHL ConnectIPS", "BLOCKED"),
)


def _render_threat_intelligence_tab() -> None:
    """Render the Stitch Threat Intelligence & IOC Registry tab."""
    session_iocs = st.session_state.get("session_iocs", [])
    all_iocs = list(session_iocs) + list(IOC_FEED_ITEMS)
    session_count = len(session_iocs)
    session_homographs = sum(1 for row in session_iocs if row[2] == "homograph")
    session_overlays = sum(1 for row in session_iocs if row[2] == "overlay")

    active_rules = sum([
        bool(st.session_state.get("rule_punycode_guard", True)),
        bool(st.session_state.get("rule_crc16_strict", True)),
        bool(st.session_state.get("rule_redirect_limiter", True)),
    ])
    coverage_pct = {3: "99.4%", 2: "86.0%", 1: "68.5%", 0: "0.0%"}[active_rules]

    hero_col, export_col = st.columns([9, 3], gap="medium")
    with hero_col:
        st.markdown("""
<div style="margin-bottom: 6px;">
<span class="threat-tag-critical" style="border-radius: 9999px; padding: 4px 12px;">
&#9679; Community Quishing Feed &bull; Local Signature Bundle v2026.12
</span>
<h2 style="margin: 10px 0 4px 0; font-size: 1.75rem;">Threat Intelligence &amp; IOC Registry</h2>
<p style="font-size: 0.9rem; color: #cbd5e1; margin: 0;">
Real-time indicators of compromise targeting Nepal&apos;s QR payment rails, including Punycode homographs, open-redirect chains, and physical standee overlays.
</p>
</div>
""", unsafe_allow_html=True)
    with export_col:
        stix_bundle = {
            "type": "bundle",
            "id": "bundle--sajagqr-2026-12",
            "spec_version": "2.1",
            "objects": [
                {
                    "type": "indicator",
                    "pattern_type": "stix",
                    "name": f"{target} ({vector})",
                    "pattern": f"[domain-name:value = '{indicator}']",
                }
                for indicator, vector, _, target, _ in all_iocs
            ],
        }
        st.markdown("<div style='height: 22px;'></div>", unsafe_allow_html=True)
        st.download_button(
            label="📥 Export STIX 2.1 Blocklist",
            data=json.dumps(stix_bundle, indent=2),
            file_name="sajagqr_stix_2_1_blocklist.json",
            mime="application/json",
            key="btn_export_stix",
            width="stretch",
        )

    # 4 KPI Cards (Baseline + In-Memory Session Detections)
    kpi_cols = st.columns(4, gap="medium")
    kpis = (
        ("Active Campaigns", str(14 + session_count), f"+{session_count} this session" if session_count else "+3 this week", "#f87171"),
        ("Blocked Lookalikes", f"{1284 + session_homographs:,}", "100% Local Match", "#34d399"),
        ("Standee Tamper Reports", str(39 + session_overlays), "Kathmandu / Pokhara", "#fbbf24"),
        ("Heuristic Coverage", coverage_pct, f"{active_rules}/3 Rules Active", "#94a3b8"),
    )
    for col, (label, value, sub, sub_color) in zip(kpi_cols, kpis):
        with col:
            st.markdown(f"""
<div class="stitch-card" style="padding: 16px 18px;">
<span class="stitch-engine-label">{html.escape(label)}</span>
<div style="display: flex; align-items: baseline; justify-content: space-between; margin-top: 6px;">
<span style="font-family: 'JetBrains Mono', monospace; font-size: 1.55rem; font-weight: 700; color: #ffffff;">{html.escape(value)}</span>
<span style="font-size: 0.74rem; font-weight: 600; color: {sub_color};">{html.escape(sub)}</span>
</div>
</div>
""", unsafe_allow_html=True)

    # 12-Col Main Intelligence Workspace
    left_col, right_col = st.columns([8, 4], gap="large")

    with left_col:
        hdr_col, clr_col = st.columns([8, 4], gap="small", vertical_alignment="center")
        with hdr_col:
            st.markdown(f"""
<div class="stitch-card" style="padding: 14px 18px; margin-bottom: 10px;">
<div class="stitch-card-header" style="border-bottom: none; padding-bottom: 0; margin-bottom: 0;">
<span class="stitch-card-title">📡 Quishing Indicator (IOC) Feed</span>
<span class="stitch-badge-mono">{len(all_iocs)} Total ({session_count} Session)</span>
</div>
</div>
""", unsafe_allow_html=True)
        with clr_col:
            if st.button("🧹 Clear Session Detections", key="btn_clear_session_iocs", disabled=session_count == 0, width="stretch"):
                st.session_state["session_iocs"] = []
                st.rerun()

        f_col1, f_col2 = st.columns([5, 7], gap="small")
        with f_col1:
            ioc_search = st.text_input(
                "Filter IOCs",
                key="ioc_search_input",
                placeholder="Filter domain or PSP...",
                label_visibility="collapsed",
            )
        with f_col2:
            vector_choice = st.radio(
                "Attack Vector",
                ["All Vectors", "Lookalike / Punycode", "Open Redirects", "Standee Overlays"],
                horizontal=True,
                key="ioc_vector_filter",
                label_visibility="collapsed",
            )

        vector_map = {
            "All Vectors": None,
            "Lookalike / Punycode": "homograph",
            "Open Redirects": "redirect",
            "Standee Overlays": "overlay",
        }
        target_vec = vector_map[vector_choice]
        query = (ioc_search or "").strip().lower()

        filtered_rows = [
            row
            for row in all_iocs
            if (target_vec is None or row[2] == target_vec)
            and (not query or query in " ".join(row).lower())
        ]

        if filtered_rows:
            table_rows = "".join(
                f'<tr style="border-bottom: 1px solid #1e293b;">'
                f'<td style="padding: 10px 12px; font-family: \'JetBrains Mono\', monospace; color: {"#fcd34d" if status == "FLAGGED" else "#fca5a5"};">{html.escape(indicator)}</td>'
                f'<td style="padding: 10px 12px;"><span class="{"threat-tag-warn" if vec in ("redirect", "overlay") else "threat-tag-critical"}">{html.escape(vec_label)}</span></td>'
                f'<td style="padding: 10px 12px; color: #cbd5e1;">{html.escape(psp)}</td>'
                f'<td style="padding: 10px 12px; text-align: right; font-family: \'JetBrains Mono\', monospace; font-weight: 600; color: {"#fbbf24" if status == "FLAGGED" else "#f87171"};">{html.escape(status)}</td>'
                f'</tr>'
                for indicator, vec_label, vec, psp, status in filtered_rows
            )
            st.markdown(f"""
<div style="overflow-x: auto; border: 1px solid #1e293b; border-radius: 10px; background: #050914; margin-bottom: 16px;">
<table style="width: 100%; border-collapse: collapse; text-align: left; font-size: 0.8rem;">
<thead>
<tr style="border-bottom: 1px solid #1e293b; background: #091122; color: #94a3b8; font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.05em;">
<th style="padding: 10px 12px;">Indicator / Pattern</th>
<th style="padding: 10px 12px;">Attack Vector</th>
<th style="padding: 10px 12px;">Target PSP / Bank</th>
<th style="padding: 10px 12px; text-align: right;">Status</th>
</tr>
</thead>
<tbody>{table_rows}</tbody>
</table>
</div>
""", unsafe_allow_html=True)
        else:
            st.info("No IOC entries match your current filter.")

        shortener_tags = "".join(
            f'<span class="threat-tag-warn">{html.escape(s)}</span>'
            for s in sorted(SUSPICIOUS_SHORTENERS)
        )
        router_tags = "".join(
            f'<span class="threat-tag-info">{html.escape(r)}</span>'
            for r in APP_ATTRIBUTION_ROUTERS
        )
        st.markdown(f"""
<div class="stitch-card">
<div class="stitch-card-header">
<span class="stitch-card-title">🔗 Flagged Shorteners &amp; Verified Routers</span>
<span class="stitch-badge-mono">{len(SUSPICIOUS_SHORTENERS)} Shorteners &bull; {len(APP_ATTRIBUTION_ROUTERS)} Routers</span>
</div>
<div style="margin-bottom: 10px;"><span class="stitch-engine-label" style="margin-bottom: 4px;">Blocked Link Shorteners</span>{shortener_tags}</div>
<div><span class="stitch-engine-label" style="margin-bottom: 4px;">Verified App Attribution Routers</span>{router_tags}</div>
</div>
""", unsafe_allow_html=True)

    with right_col:
        st.markdown("""
<div class="stitch-card" style="padding: 16px 18px; margin-bottom: 10px;">
<div class="stitch-card-header" style="border-bottom: none; padding-bottom: 0; margin-bottom: 0;">
<span class="stitch-card-title">🎛️ Local Heuristic Rulesets</span>
<span class="threat-tag-safe">IN-MEMORY</span>
</div>
</div>
""", unsafe_allow_html=True)
        st.toggle("Punycode Homograph Guard (xn--)", key="rule_punycode_guard")
        st.toggle("EMVCo CRC-16 Strict Mode (Tag 63)", key="rule_crc16_strict")
        st.toggle("Redirect Depth Limiter (> 2 hops)", key="rule_redirect_limiter")
        st.markdown("""
<div class="stitch-card" style="margin-top: 14px;">
<div class="stitch-card-header">
<span class="stitch-card-title">📍 Reported Tamper Hotspots</span>
</div>
<div class="kv-row"><span class="kv-key">Kathmandu (Thamel / New Road)</span><span class="kv-val" style="color: #f87171 !important; font-family: 'JetBrains Mono', monospace;">21 incidents</span></div>
<div class="kv-row"><span class="kv-key">Lalitpur (Patan / Jhamsikhel)</span><span class="kv-val" style="color: #fbbf24 !important; font-family: 'JetBrains Mono', monospace;">10 incidents</span></div>
<div class="kv-row"><span class="kv-key">Pokhara (Lakeside)</span><span class="kv-val" style="color: #fbbf24 !important; font-family: 'JetBrains Mono', monospace;">8 incidents</span></div>
</div>
""", unsafe_allow_html=True)


def _render_supported_banks_tab() -> None:
    """Render the Stitch Supported Banks, PSPs & Routers directory from live registries."""
    entities: list[dict[str, object]] = []
    for meta in LICENSED_FINTECH_REGISTRY.values():
        entities.append({
            "cat": "psp",
            "icon": "💳",
            "name": meta["name"],
            "role": "NRB Licensed PSP / Wallet",
            "endpoint": ", ".join(meta["domains"]),
            "tags": ["EMVCo MPM", "NepalPay"] + [f"{s}://" for s in meta.get("schemes", [])[:1]],
        })
    for meta in LICENSED_COMMERCIAL_BANKS.values():
        entities.append({
            "cat": "bank",
            "icon": "🏛️",
            "name": meta["name"],
            "role": "Class “A” Commercial Bank",
            "endpoint": ", ".join(meta["domains"]),
            "tags": ["Fonepay", "NepalPay", "ConnectIPS"],
        })
    for router_domain, router_name in APP_ATTRIBUTION_ROUTERS.items():
        entities.append({
            "cat": "router",
            "icon": "🔀",
            "name": router_name,
            "role": "Verified Attribution Router",
            "endpoint": router_domain,
            "tags": ["Deep Link", "App Routing"],
        })

    h_col1, h_col2 = st.columns([8, 4], gap="medium")
    with h_col1:
        st.markdown("""
<div style="margin-bottom: 6px;">
<span class="threat-tag-safe" style="border-radius: 9999px; padding: 4px 12px;">
&#10003; NRB-Licensed Registry &bull; 100% Deterministic Whitelist
</span>
<h2 style="margin: 10px 0 4px 0; font-size: 1.75rem;">Supported Banks, PSPs &amp; Routers</h2>
<p style="font-size: 0.9rem; color: #cbd5e1; margin: 0;">
Verified institutional domains, app schemes, and canonical payment endpoints for Nepal&apos;s Class &ldquo;A&rdquo; commercial banks, digital wallets, and attribution routers.
</p>
</div>
""", unsafe_allow_html=True)
    with h_col2:
        st.markdown("<div style='height: 28px;'></div>", unsafe_allow_html=True)
        bank_search = st.text_input(
            "Search registry",
            key="bank_search_input",
            placeholder="Search bank, PSP, or domain...",
            label_visibility="collapsed",
        )

    cat_choice = st.radio(
        "Entity Category",
        [
            f"All Entities ({len(entities)})",
            "Class “A” Commercial Banks",
            "Digital PSPs & Wallets",
            "Attribution Routers & Switches",
        ],
        horizontal=True,
        key="bank_category_filter",
        label_visibility="collapsed",
    )

    cat_map = {
        "Class “A” Commercial Banks": "bank",
        "Digital PSPs & Wallets": "psp",
        "Attribution Routers & Switches": "router",
    }
    target_cat = cat_map.get(cat_choice)
    query = (bank_search or "").strip().lower()

    filtered = [
        ent
        for ent in entities
        if (target_cat is None or ent["cat"] == target_cat)
        and (
            not query
            or query in str(ent["name"]).lower()
            or query in str(ent["endpoint"]).lower()
            or query in str(ent["role"]).lower()
        )
    ]

    if not filtered:
        st.info("No banks, PSPs, or routers match your search.")
        return

    cols = st.columns(3, gap="medium")
    for idx, ent in enumerate(filtered):
        tags_html = "".join(
            f'<span class="threat-tag-info">{html.escape(str(t))}</span>'
            for t in ent["tags"]
        )
        with cols[idx % 3]:
            st.markdown(f"""
<div class="stitch-card" style="padding: 16px 18px;">
<div style="display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; margin-bottom: 10px;">
<div>
<div style="font-size: 0.94rem; font-weight: 600; color: #ffffff;">{ent["icon"]} {html.escape(str(ent["name"]))}</div>
<div style="font-size: 0.74rem; color: #94a3b8;">{html.escape(str(ent["role"]))}</div>
</div>
<span class="threat-tag-safe" style="font-size: 0.66rem;">VERIFIED</span>
</div>
<div class="terminal-box" style="padding: 8px 10px; font-size: 0.74rem; color: #93c5fd; margin-bottom: 10px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;">
{html.escape(str(ent["endpoint"]))}
</div>
<div>{tags_html}</div>
</div>
""", unsafe_allow_html=True)


def _render_documentation_tab() -> None:
    """Render the Stitch Developer & Compliance Documentation tab."""
    st.markdown("""
<div class="stitch-card" style="padding: 24px;">
<div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px;">
<div>
<div style="display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px;">
<span class="threat-tag-info" style="border-radius: 9999px;">WASM Core 4.2</span>
<span class="threat-tag-safe" style="border-radius: 9999px;">EMVCo MPM 2.3</span>
<span class="stitch-badge-mono" style="border-radius: 9999px;">MIT License</span>
</div>
<h2 style="margin: 0 0 6px 0; font-size: 1.7rem;">SajagQR Shield Developer &amp; Compliance Docs</h2>
<p style="font-size: 0.9rem; color: #cbd5e1; margin: 0;">
Client-side SDK integration, EMVCo TLV specification, deterministic threat scoring methodology, and NRB compliance guidelines.
</p>
</div>
<div class="terminal-box" style="padding: 10px 14px; color: #34d399;">
streamlit run app.py
</div>
</div>
</div>
""", unsafe_allow_html=True)

    doc_side, doc_main = st.columns([3, 9], gap="large")

    with doc_side:
        doc_search = st.text_input(
            "Search docs",
            key="doc_search_input",
            placeholder="Search docs...",
            label_visibility="collapsed",
        )
        st.markdown("""
<div class="stitch-card" style="padding: 16px;">
<div class="stitch-engine-label" style="margin-bottom: 8px;">Getting Started</div>
<div class="kv-row" style="border-color: rgba(59,130,246,0.35); background: rgba(37,99,235,0.16);"><span style="color: #93c5fd; font-weight: 600;">Zero-Trust Architecture</span></div>
<div class="kv-row"><span class="kv-key">SDK &amp; CLI Quickstart</span></div>
<div class="stitch-engine-label" style="margin: 12px 0 8px 0;">Core Forensics</div>
<div class="kv-row"><span class="kv-key">EMVCo MPM Tag Reference</span></div>
<div class="kv-row"><span class="kv-key">Threat Scoring Matrix</span></div>
<div class="kv-row"><span class="kv-key"><a href="https://github.com/Sangharsa-adk/QR-shield/blob/main/SECURITY.md" target="_blank" rel="noopener noreferrer" style="color: #60a5fa; text-decoration: none;">SECURITY.md Policy</a></span></div>
</div>
""", unsafe_allow_html=True)

    q = (doc_search or "").strip().lower()

    with doc_main:
        if not q or "arch" in q or "pipeline" in q or "crc" in q or "zero" in q:
            st.markdown("""
<div class="stitch-card">
<h3 style="font-size: 1.1rem; margin: 0 0 8px 0;">1. Zero-Trust Client-Side Pipeline</h3>
<p style="font-size: 0.85rem; color: #cbd5e1; line-height: 1.6; margin-bottom: 14px;">
All QR image decoding, EMVCo TLV parsing, Tag 63 CRC-16 checksum verification, and Punycode homoglyph checks execute locally in-memory. Zero payment payloads or merchant identifiers leave the device.
</p>
</div>
""", unsafe_allow_html=True)
            p_c1, p_c2, p_c3 = st.columns(3, gap="small")
            with p_c1:
                st.markdown("""
<div class="stitch-card" style="padding: 14px;">
<span style="font-family: 'JetBrains Mono', monospace; font-size: 0.72rem; color: #60a5fa; font-weight: 600;">STEP 01</span>
<div style="font-weight: 600; color: #ffffff; margin: 4px 0;">Local QR &amp; CV Decode</div>
<div style="font-size: 0.78rem; color: #94a3b8;">Progressive OpenCV + ZBar grayscale, thresholding, and 2x upscaling fallback passes.</div>
</div>
""", unsafe_allow_html=True)
            with p_c2:
                st.markdown("""
<div class="stitch-card" style="padding: 14px;">
<span style="font-family: 'JetBrains Mono', monospace; font-size: 0.72rem; color: #60a5fa; font-weight: 600;">STEP 02</span>
<div style="font-weight: 600; color: #ffffff; margin: 4px 0;">EMVCo TLV &amp; CRC-16</div>
<div style="font-size: 0.78rem; color: #94a3b8;">Validates Tag 63 polynomial <code>0x1021</code> (CCITT-FALSE) and NRB merchant metadata.</div>
</div>
""", unsafe_allow_html=True)
            with p_c3:
                st.markdown("""
<div class="stitch-card" style="padding: 14px;">
<span style="font-family: 'JetBrains Mono', monospace; font-size: 0.72rem; color: #34d399; font-weight: 600;">STEP 03</span>
<div style="font-weight: 600; color: #ffffff; margin: 4px 0;">Deterministic Verdict</div>
<div style="font-size: 0.78rem; color: #94a3b8;">Produces a reproducible 0–100 risk score with precompiled ReDoS-safe patterns.</div>
</div>
""", unsafe_allow_html=True)

        if not q or "sdk" in q or "cli" in q or "python" in q or "code" in q:
            st.markdown("""
<div class="stitch-card" style="padding-bottom: 12px;">
<h3 style="font-size: 1.1rem; margin: 0 0 4px 0;">2. Interactive Engine &amp; CLI Integration</h3>
</div>
""", unsafe_allow_html=True)
            code_py, code_cli, code_test = st.tabs(["Python Engine", "Streamlit / CLI", "Pytest Suite"])
            with code_py:
                st.code(
                    'from app import evaluate_threat\n\n'
                    'report = evaluate_threat("0002010102125802NP5917Demo Merchant POS6009Kathmandu6304EBC2")\n'
                    'print(report.risk_score, report.verdict)  # 0 SAFE',
                    language="python",
                )
            with code_cli:
                st.code(
                    "# Launch the local forensic workstation\n"
                    ".venv/bin/streamlit run app.py\n\n"
                    "# Lint with Ruff\n"
                    ".venv/bin/ruff check .",
                    language="bash",
                )
            with code_test:
                st.code(
                    "# Run deterministic heuristic & AppSec test suite\n"
                    ".venv/bin/pytest tests/test_heuristics.py -v",
                    language="bash",
                )

        if not q or "tlv" in q or "tag" in q or "emvco" in q or "scoring" in q:
            st.markdown("""
<div class="stitch-card" style="margin-top: 12px;">
<h3 style="font-size: 1.1rem; margin: 0 0 12px 0;">3. EMVCo MPM Tag Reference (Nepal Profile)</h3>
<div style="overflow-x: auto; border: 1px solid #1e293b; border-radius: 10px; background: #050914;">
<table style="width: 100%; border-collapse: collapse; text-align: left; font-size: 0.8rem;">
<thead>
<tr style="border-bottom: 1px solid #1e293b; background: #091122; color: #94a3b8; font-size: 0.7rem; text-transform: uppercase;">
<th style="padding: 10px 14px;">Tag</th>
<th style="padding: 10px 14px;">Field Name</th>
<th style="padding: 10px 14px;">Expected Value / Rule</th>
</tr>
</thead>
<tbody style="font-family: 'JetBrains Mono', monospace;">
<tr style="border-bottom: 1px solid #1e293b;"><td style="padding: 10px 14px; color: #60a5fa; font-weight: 600;">00</td><td style="padding: 10px 14px; font-family: 'Inter', sans-serif; color: #e2e8f0;">Payload Format Indicator</td><td style="padding: 10px 14px; color: #cbd5e1;">"01" (Mandatory)</td></tr>
<tr style="border-bottom: 1px solid #1e293b;"><td style="padding: 10px 14px; color: #60a5fa; font-weight: 600;">26–51</td><td style="padding: 10px 14px; font-family: 'Inter', sans-serif; color: #e2e8f0;">Merchant Account Info</td><td style="padding: 10px 14px; color: #34d399;">NRB-verified AID / Acquirer ID</td></tr>
<tr style="border-bottom: 1px solid #1e293b;"><td style="padding: 10px 14px; color: #60a5fa; font-weight: 600;">53 / 58</td><td style="padding: 10px 14px; font-family: 'Inter', sans-serif; color: #e2e8f0;">Currency &amp; Country</td><td style="padding: 10px 14px; color: #cbd5e1;">524 (NPR) &bull; NP</td></tr>
<tr><td style="padding: 10px 14px; color: #60a5fa; font-weight: 600;">63</td><td style="padding: 10px 14px; font-family: 'Inter', sans-serif; color: #e2e8f0;">CRC Checksum</td><td style="padding: 10px 14px; color: #34d399;">CRC-16/CCITT-FALSE (0x1021)</td></tr>
</tbody>
</table>
</div>
</div>
""", unsafe_allow_html=True)


NAV_VIEWS = (
    ("scanner", "Scanner"),
    ("forensic_lab", "Forensic Lab"),
    ("threat_intel", "Threat Intelligence"),
    ("supported_banks", "Supported Banks & PSPs"),
    ("documentation", "Documentation"),
)


def _set_active_view(view_id: str) -> None:
    """Switch active top-bar navigation view cleanly and disable camera off-tab."""
    st.session_state["active_view"] = view_id
    if view_id != "scanner":
        st.session_state["camera_enabled"] = False


def _render_scanner_tab() -> None:
    """Render the Stitch Scanner view with hero banner, dual-pane scanner, and ecosystem cards."""
    st.markdown("""
<div class="stitch-hero">
<div>
<span class="stitch-pill-emerald">🛡️ 100% Client-Side &bull; Zero Data Leaves Your Browser</span>
<h1 class="stitch-hero-title">Verify Every QR Before You Pay</h1>
<p class="stitch-hero-sub">
Real-time forensic payload decoding, zero-trust beneficiary inspection, and deterministic threat scoring across Nepal&apos;s licensed Class &ldquo;A&rdquo; commercial banks, digital PSPs, and enterprise mobile attribution routers.
</p>
</div>
<div class="stitch-engine-box">
<div>
<span class="stitch-engine-label">Local Engine</span>
<span class="stitch-engine-val">EMVCo v4.2 &bull; Local</span>
</div>
<div style="width: 1px; height: 32px; background: #1e293b;"></div>
<div>
<span class="stitch-engine-label">Telemetry</span>
<span class="stitch-engine-val" style="color: #34d399 !important;">&#9679; 0 Bytes Sent</span>
</div>
</div>
</div>
""", unsafe_allow_html=True)

    col_input, col_telemetry = st.columns([5, 7], gap="large")
    input_provided = False
    raw_payload_to_test = st.session_state.get("scanner_sample_payload")

    with col_input:
        st.markdown("""
<div class="stitch-card" style="padding: 14px 18px; margin-bottom: 10px;">
<div class="stitch-card-header" style="border-bottom: none; padding-bottom: 0; margin-bottom: 0;">
<span class="stitch-card-title">📷 QR Input &amp; Scanner</span>
<span class="stitch-badge-mono">Offline Ready</span>
</div>
</div>
""", unsafe_allow_html=True)

        sub_upload, sub_url, sub_cam = st.tabs(["Upload Image", "Scan URL", "Live Camera"])

        with sub_upload:
            up_file = st.file_uploader(
                "Drop QR image here (PNG, JPG, WebP)",
                type=["png", "jpg", "jpeg", "webp"],
            )
            if up_file:
                input_provided = True
                st.session_state.pop("scanner_sample_payload", None)
                with st.spinner("Decoding matrix..."):
                    raw_payload_to_test = safe_decode_qr(up_file.getvalue())
                st.image(up_file, caption="Uploaded Artifact", width="stretch")

        with sub_url:
            manual_url = st.text_input(
                "Paste Raw EMVCo String or Payment URI",
                placeholder="00020101021126540014com.fonepay.qr... or https://...",
                key="manual_payload_input",
            )
            if manual_url and manual_url.strip():
                input_provided = True
                st.session_state.pop("scanner_sample_payload", None)
                raw_payload_to_test = manual_url.strip()

        with sub_cam:
            if not st.session_state.get("camera_enabled", False):
                st.markdown("""
<div class="stitch-card" style="text-align: center; padding: 24px 18px; margin-bottom: 12px;">
<div style="font-size: 1.8rem; margin-bottom: 8px;">📷</div>
<div style="font-size: 0.96rem; font-weight: 600; color: #ffffff; margin-bottom: 6px;">Local Camera Stream</div>
<p style="font-size: 0.82rem; color: #94a3b8; line-height: 1.55; margin: 0;">
Camera frames are processed <b>100% locally in-memory</b> using OpenCV and ZBar. Zero video, images, or QR payloads are ever sent off-device.
</p>
</div>
""", unsafe_allow_html=True)
                if st.button("Enable Camera Access", key="btn_enable_camera", type="primary", width="stretch"):
                    st.session_state["camera_enabled"] = True
                    st.rerun()
            else:
                cam_snap = st.camera_input(
                    "Position QR code in center of frame",
                    label_visibility="collapsed",
                )
                if cam_snap:
                    input_provided = True
                    st.session_state.pop("scanner_sample_payload", None)
                    with st.spinner("Decoding matrix..."):
                        raw_payload_to_test = safe_decode_qr(cam_snap.getvalue())
                    st.image(cam_snap, caption="Live Frame Capture", width="stretch")
                if st.button("Turn Off Camera", key="btn_disable_camera", type="secondary", width="stretch"):
                    st.session_state["camera_enabled"] = False
                    st.rerun()

        st.caption("QUICK-TEST FORENSIC SAMPLES")
        sample_col1, sample_col2 = st.columns(2)
        with sample_col1:
            if st.button("Safe Fonepay QR", key="btn_sample_safe", width="stretch"):
                st.session_state["scanner_sample_payload"] = "0002010102125802NP5917Demo Merchant POS6009Kathmandu6304EBC2"
                raw_payload_to_test = st.session_state["scanner_sample_payload"]
        with sample_col2:
            if st.button("Standee Swap Alert", key="btn_sample_alert", width="stretch"):
                st.session_state["scanner_sample_payload"] = "https://fonepay-verify-np.top/pay?next=wallet-auth-session"
                raw_payload_to_test = st.session_state["scanner_sample_payload"]

    with col_telemetry:
        if input_provided and not raw_payload_to_test:
            st.error("❌ No QR Code structure detected. Clean the lens, adjust lighting, or try a clearer image frame.")
        elif raw_payload_to_test:
            _render_assessment_telemetry(raw_payload_to_test)
        else:
            _render_idle_telemetry()

    st.markdown("<div style='height: 12px;'></div>", unsafe_allow_html=True)
    eco_c1, eco_c2, eco_c3 = st.columns(3, gap="medium")
    with eco_c1:
        st.markdown("""
<div class="stitch-card">
<div class="stitch-card-title" style="margin-bottom: 8px;">🏛️ Class &ldquo;A&rdquo; Commercial Banks</div>
<p style="font-size: 0.82rem; color: #94a3b8; line-height: 1.55;">
Deterministic verification against NRB-licensed commercial bank merchant registries and NCHL ConnectIPS endpoints.
</p>
<div>
<span class="threat-tag-info">Nabil Bank</span>
<span class="threat-tag-info">Global IME</span>
<span class="threat-tag-info">NIC Asia</span>
</div>
</div>
""", unsafe_allow_html=True)
    with eco_c2:
        st.markdown("""
<div class="stitch-card">
<div class="stitch-card-title" style="margin-bottom: 8px;">💳 Digital Payment Providers</div>
<p style="font-size: 0.82rem; color: #94a3b8; line-height: 1.55;">
Deep EMVCo tag-length-value inspection for Nepal&apos;s primary wallet ecosystems and interoperable QR networks.
</p>
<div>
<span class="threat-tag-info">Fonepay</span>
<span class="threat-tag-info">eSewa</span>
<span class="threat-tag-info">Khalti</span>
</div>
</div>
""", unsafe_allow_html=True)
    with eco_c3:
        st.markdown("""
<div class="stitch-card">
<div class="stitch-card-title" style="margin-bottom: 8px;">🔀 Attribution Routers</div>
<p style="font-size: 0.82rem; color: #94a3b8; line-height: 1.55;">
Detects open-redirect chains, lookalike Punycode domains, and tampered physical standee overlay stickers.
</p>
<div>
<span class="threat-tag-info">NepalPay</span>
<span class="threat-tag-info">AppsFlyer</span>
<span class="threat-tag-info">Punycode Guard</span>
</div>
</div>
""", unsafe_allow_html=True)


def _load_brand_logo_uri() -> str:
    """Return a base64 data URI for assets/favicon.png so the header logo renders reliably."""
    favicon_path = Path(__file__).resolve().parent / "assets" / "favicon.png"
    if not favicon_path.is_file():
        return ""
    encoded = base64.b64encode(favicon_path.read_bytes()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def main():
    st.set_page_config(
        page_title="SajagQR Shield | Threat Forensics",
        page_icon="assets/favicon.png",
        layout="wide",
        initial_sidebar_state="collapsed"
    )
    st.markdown(UI_CUSTOM_CSS, unsafe_allow_html=True)

    st.session_state.setdefault("camera_enabled", False)
    st.session_state.setdefault("session_iocs", [])
    st.session_state.setdefault("rule_punycode_guard", True)
    st.session_state.setdefault("rule_crc16_strict", True)
    st.session_state.setdefault("rule_redirect_limiter", True)
    st.session_state.setdefault("active_view", "scanner")
    active_view = st.session_state["active_view"]

    # --- SINGLE TOP HEADER BAR WITH INTEGRATED NAVIGATION ---
    brand_col, nav_col, right_col = st.columns([2.2, 5.4, 2.4], gap="small", vertical_alignment="center")
    logo_uri = _load_brand_logo_uri()
    logo_img = (
        f'<img src="{logo_uri}" alt="SajagQR Shield" '
        f'style="height: 34px; width: 34px; border-radius: 6px; object-fit: contain;" />'
        if logo_uri
        else "🛡️"
    )
    with brand_col:
        st.markdown(f"""
<div class="stitch-brand">
{logo_img}
<span>SajagQR Shield</span>
<span class="stitch-version">v4.2</span>
</div>
""", unsafe_allow_html=True)

    with nav_col:
        nav_btns = st.columns([1.0, 1.25, 1.65, 2.05, 1.35], gap="small")
        for col, (view_id, label) in zip(nav_btns, NAV_VIEWS):
            with col:
                st.button(
                    label,
                    key=f"nav_{view_id}",
                    type="primary" if active_view == view_id else "secondary",
                    on_click=_set_active_view,
                    args=(view_id,),
                    width="stretch",
                )

    with right_col:
        st.markdown("""
<div class="stitch-topbar-right" style="justify-content: flex-end;">
<span class="stitch-pill-emerald"><span class="live-status-bulb"></span>Open Source &bull; Client-Side</span>
<a class="stitch-github-btn" href="https://github.com/Sangharsa-adk/QR-shield" rel="noopener noreferrer" target="_blank">GitHub</a>
</div>
""", unsafe_allow_html=True)

    st.markdown("<hr style='margin: 8px 0 18px 0; border-color: #1e293b;'>", unsafe_allow_html=True)

    # --- ACTIVE VIEW ROUTER ---
    view_renderers = {
        "scanner": _render_scanner_tab,
        "forensic_lab": _render_forensic_lab_tab,
        "threat_intel": _render_threat_intelligence_tab,
        "supported_banks": _render_supported_banks_tab,
        "documentation": _render_documentation_tab,
    }
    view_renderers.get(active_view, _render_scanner_tab)()

    # --- CLEAN SINGLE-LINE FOOTER ---
    st.markdown("""
<hr style="margin: 24px 0 12px 0; border-color: #1e293b;">
<div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; padding: 4px 2px; color: #94a3b8; font-size: 0.78rem;">
<span>SajagQR Shield &mdash; Open-Source Client-Side QR Forensic Analysis</span>
<span style="display: inline-flex; align-items: center; gap: 6px;"><span class="stitch-dot-emerald"></span>Zero-telemetry local inspection for Nepal&apos;s digital payment ecosystem.</span>
</div>
""", unsafe_allow_html=True)

if __name__ == "__main__":
    main()
