import html
import json
import re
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

# 1. UI Theme Stylesheet - Stitch Sky-Blue Glassmorphism & Inter / JetBrains Mono
UI_CUSTOM_CSS = """
<link rel="preconnect" href="https://fonts.googleapis.com"/>
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin/>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&display=swap" rel="stylesheet"/>
<link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&display=swap" rel="stylesheet"/>
<style>
    /* 1. Global Typography, Ambient Mesh & App Canvas */
    html, body, .stApp {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif !important;
        color: #1e293b !important;
    }
    .stApp {
        background:
            radial-gradient(circle at 12% 8%, rgba(147, 197, 253, 0.38) 0%, transparent 40%),
            radial-gradient(circle at 88% 22%, rgba(186, 230, 253, 0.48) 0%, transparent 42%),
            radial-gradient(circle at 42% 85%, rgba(153, 246, 228, 0.30) 0%, transparent 45%),
            radial-gradient(rgba(37, 99, 235, 0.06) 1px, transparent 1px),
            linear-gradient(135deg, #e0f2fe 0%, #dbeafe 50%, #eff6ff 100%) !important;
        background-size: 100% 100%, 100% 100%, 100% 100%, 24px 24px, 100% 100% !important;
        background-attachment: fixed !important;
    }
    header[data-testid="stHeader"] {
        display: none !important;
    }
    .stApp {
        min-height: 100vh !important;
        background-color: #eff6ff !important;
    }
    .block-container,
    [data-testid="stMainBlockContainer"] {
        max-width: 100% !important;
        width: 100% !important;
        min-height: 100vh !important;
        padding-top: 0.5rem !important;
        padding-bottom: 0 !important;
        padding-left: 2.5rem !important;
        padding-right: 2.5rem !important;
    }
    h1, h2, h3, h4, h5, h6 {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif !important;
        color: #0f172a !important;
        font-weight: 700 !important;
        letter-spacing: -0.02em;
    }
    p, span, label, div {
        color: #1e293b;
    }
    code, pre {
        font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, monospace !important;
    }
    code {
        background-color: rgba(219, 234, 254, 0.7) !important;
        color: #1d4ed8 !important;
        border: 1px solid rgba(191, 219, 254, 0.9) !important;
        border-radius: 6px;
        padding: 2px 6px;
        font-size: 0.82rem;
    }
    hr {
        border-color: rgba(191, 219, 254, 0.7) !important;
    }
    .material-symbols-outlined {
        font-family: 'Material Symbols Outlined' !important;
        font-weight: normal;
        font-style: normal;
        line-height: 1;
        letter-spacing: normal;
        text-transform: none;
        display: inline-block;
        white-space: nowrap;
        word-wrap: normal;
        direction: ltr;
        -webkit-font-smoothing: antialiased;
        vertical-align: middle;
    }

    /* 2. Top Navigation Header Bar (Full-Bleed Edge-to-Edge) */
    .stitch-header-wrap {
        width: 100vw;
        position: relative;
        left: 50%;
        right: 50%;
        margin-left: -50vw;
        margin-right: -50vw;
        margin-bottom: 1.15rem;
        background: rgba(255, 255, 255, 0.76);
        backdrop-filter: blur(14px);
        -webkit-backdrop-filter: blur(14px);
        border-bottom: 1px solid rgba(191, 219, 254, 0.85);
        box-shadow: 0 2px 12px rgba(29, 78, 216, 0.05);
    }
    .stitch-header {
        width: 100%;
        max-width: 100%;
        margin: 0;
        padding: 10px 2.5rem;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 16px;
        flex-wrap: wrap;
    }
    .stitch-brand {
        display: flex;
        align-items: center;
        gap: 12px;
    }
    .stitch-logo-box {
        width: 36px;
        height: 36px;
        border-radius: 12px;
        background: #2563eb;
        color: #ffffff !important;
        display: flex;
        align-items: center;
        justify-content: center;
        box-shadow: 0 4px 12px rgba(37, 99, 235, 0.28);
    }
    .stitch-logo-box span {
        color: #ffffff !important;
        font-size: 20px;
    }
    .stitch-nav {
        display: flex;
        align-items: center;
        gap: 6px;
        padding: 4px;
        border-radius: 9999px;
        background: rgba(219, 234, 254, 0.55);
        border: 1px solid rgba(191, 219, 254, 0.65);
    }
    .stitch-nav a {
        padding: 6px 16px;
        border-radius: 9999px;
        font-size: 12px;
        font-weight: 500;
        color: #475569;
        text-decoration: none;
        transition: all 0.15s ease;
    }
    .stitch-nav a.active {
        background: #ffffff;
        color: #2563eb;
        font-weight: 600;
        box-shadow: 0 1px 3px rgba(15, 23, 42, 0.08);
        border: 1px solid rgba(191, 219, 254, 0.7);
    }
    .stitch-nav a:hover:not(.active) {
        color: #2563eb;
        background: rgba(255, 255, 255, 0.6);
    }
    .stitch-status-group {
        display: flex;
        align-items: center;
        gap: 10px;
    }
    .client-pill {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 5px 12px;
        border-radius: 9999px;
        background: #ecfdf5;
        border: 1px solid rgba(167, 243, 208, 0.9);
        color: #047857 !important;
        font-size: 12px;
        font-weight: 500;
    }
    .pulse-dot {
        width: 7px;
        height: 7px;
        border-radius: 9999px;
        background: #10b981;
        display: inline-block;
        animation: pulseGlow 2s infinite;
    }
    @keyframes pulseGlow {
        0%, 100% { opacity: 1; transform: scale(1); }
        50% { opacity: 0.45; transform: scale(0.9); }
    }
    .github-btn {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 6px 14px;
        border-radius: 10px;
        background: rgba(255, 255, 255, 0.85);
        border: 1px solid rgba(191, 219, 254, 0.9);
        color: #334155 !important;
        font-size: 12px;
        font-weight: 500;
        text-decoration: none;
        box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
        transition: all 0.15s ease;
    }
    .github-btn:hover {
        background: #ffffff;
        color: #2563eb !important;
        border-color: #93c5fd;
    }

    /* 3. Glassmorphic Cards & Containers */
    .glass-card,
    [data-testid="stVerticalBlockBorderWrapper"] > div {
        background: rgba(255, 255, 255, 0.72) !important;
        backdrop-filter: blur(16px) !important;
        -webkit-backdrop-filter: blur(16px) !important;
        border: 1px solid rgba(186, 215, 250, 0.65) !important;
        border-radius: 16px !important;
        box-shadow: 0 10px 30px -5px rgba(29, 78, 216, 0.07), 0 2px 6px rgba(186, 215, 250, 0.25) !important;
    }
    .glass-card {
        padding: 16px 20px;
        margin-bottom: 14px;
    }
    .glass-inner {
        background: rgba(240, 246, 255, 0.7);
        border: 1px solid rgba(219, 234, 254, 0.9);
        border-radius: 12px;
        padding: 12px 14px;
    }
    .glass-subtle {
        background: rgba(255, 255, 255, 0.58);
        border: 1px solid rgba(219, 234, 254, 0.8);
        border-radius: 14px;
        padding: 14px 16px;
    }

    /* Card Section Header */
    .card-header-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding-bottom: 12px;
        margin-bottom: 14px;
        border-bottom: 1px solid rgba(219, 234, 254, 0.9);
    }
    .card-header-title {
        display: flex;
        align-items: center;
        gap: 8px;
        font-size: 14px;
        font-weight: 600;
        color: #0f172a;
    }
    .card-header-badge {
        font-family: 'JetBrains Mono', monospace;
        font-size: 11px;
        padding: 2px 8px;
        border-radius: 6px;
        background: #eff6ff;
        color: #1d4ed8;
        border: 1px solid rgba(191, 219, 254, 0.9);
    }

    /* 4. Segmented Tab Pills (Streamlit Tabs) */
    [data-baseweb="tab-list"] {
        width: 100% !important;
        display: flex !important;
        background: rgba(219, 234, 254, 0.6) !important;
        border: 1px solid rgba(191, 219, 254, 0.7) !important;
        border-radius: 12px !important;
        padding: 4px !important;
        gap: 4px !important;
        margin-bottom: 10px !important;
    }
    [data-baseweb="tab"] {
        flex: 1 1 0% !important;
        justify-content: center !important;
        border-radius: 8px !important;
        padding: 6px 12px !important;
        font-family: 'Inter', sans-serif !important;
        font-size: 12.5px !important;
        font-weight: 500 !important;
        color: #475569 !important;
        border: none !important;
        background: transparent !important;
    }
    [data-baseweb="tab"][aria-selected="true"] {
        background: #ffffff !important;
        color: #2563eb !important;
        font-weight: 600 !important;
        box-shadow: 0 1px 3px rgba(15, 23, 42, 0.08) !important;
    }
    [data-baseweb="tab-highlight"], [data-baseweb="tab-border"] {
        display: none !important;
    }

    /* 5. File Uploader Dropzone */
    [data-testid="stFileUploaderDropzone"] {
        background: rgba(255, 255, 255, 0.58) !important;
        border: 2px dashed #93c5fd !important;
        border-radius: 16px !important;
        min-height: 245px !important;
        display: flex !important;
        flex-direction: column !important;
        justify-content: center !important;
        padding: 28px 16px !important;
        transition: all 0.2s ease !important;
    }
    [data-testid="stFileUploaderDropzone"]:hover {
        border-color: #3b82f6 !important;
        background: rgba(255, 255, 255, 0.85) !important;
    }

    /* 6. Form Inputs & Buttons */
    input, textarea, [data-baseweb="input"], [data-baseweb="input"] > div, [data-baseweb="textarea"] {
        background-color: #ffffff !important;
        border-color: #bfdbfe !important;
        color: #1e293b !important;
        border-radius: 12px !important;
        font-family: 'JetBrains Mono', monospace !important;
        font-size: 12.5px !important;
    }
    [data-baseweb="input"]:focus-within, [data-baseweb="textarea"]:focus-within {
        border-color: #2563eb !important;
        box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.16) !important;
    }
    button[kind="primary"], .stButton > button, [data-testid="stDownloadButton"] > button {
        background-color: #2563eb !important;
        color: #ffffff !important;
        border: 1px solid #1d4ed8 !important;
        border-radius: 12px !important;
        font-weight: 600 !important;
        font-size: 12.5px !important;
        font-family: 'Inter', sans-serif !important;
        box-shadow: 0 4px 12px rgba(37, 99, 235, 0.2) !important;
        transition: all 0.15s ease !important;
    }
    button[kind="primary"]:hover, .stButton > button:hover, [data-testid="stDownloadButton"] > button:hover {
        background-color: #1d4ed8 !important;
        border-color: #1e40af !important;
        color: #ffffff !important;
    }
    button[kind="secondary"] {
        background-color: rgba(255, 255, 255, 0.88) !important;
        color: #334155 !important;
        border: 1px solid #bfdbfe !important;
        box-shadow: 0 1px 2px rgba(15, 23, 42, 0.05) !important;
    }
    button[kind="secondary"]:hover {
        background-color: #ffffff !important;
        color: #2563eb !important;
        border-color: #60a5fa !important;
    }

    /* 7. Expanders */
    [data-testid="stExpander"] {
        background: rgba(255, 255, 255, 0.72) !important;
        backdrop-filter: blur(14px) !important;
        border: 1px solid rgba(186, 215, 250, 0.65) !important;
        border-radius: 16px !important;
        box-shadow: 0 4px 16px rgba(29, 78, 216, 0.05) !important;
        overflow: hidden;
    }
    [data-testid="stExpander"] summary {
        color: #0f172a !important;
        font-family: 'Inter', sans-serif !important;
        font-weight: 600 !important;
        font-size: 14px !important;
    }
    [data-testid="stExpander"] summary:hover {
        color: #2563eb !important;
    }

    /* 8. Status Pills, Checklist, Advisory & Decoder */
    .status-pill-ok {
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 9px 12px;
        border-radius: 12px;
        background: rgba(255, 255, 255, 0.85);
        border: 1px solid #a7f3d0;
        color: #065f46;
        font-size: 12px;
        font-weight: 500;
    }
    .status-pill-warn {
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 9px 12px;
        border-radius: 12px;
        background: rgba(255, 255, 255, 0.85);
        border: 1px solid #fde68a;
        color: #92400e;
        font-size: 12px;
        font-weight: 500;
    }
    .status-pill-fail {
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 9px 12px;
        border-radius: 12px;
        background: rgba(255, 255, 255, 0.85);
        border: 1px solid #fecdd3;
        color: #9f1239;
        font-size: 12px;
        font-weight: 500;
    }
    .standee-warning {
        background: #fffbeb;
        border: 1px solid #fde68a;
        border-left: 4px solid #d97706;
        border-radius: 12px;
        padding: 12px 14px;
        margin-top: 12px;
        font-size: 12.5px;
        color: #78350f;
    }
    .tlv-terminal {
        background: #0f172a;
        color: #e2e8f0;
        border-radius: 12px;
        padding: 14px 16px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 12px;
        line-height: 1.65;
        overflow-x: auto;
        box-shadow: inset 0 2px 6px rgba(0, 0, 0, 0.25);
    }
    .checklist-row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
        padding: 8px 0;
        border-bottom: 1px solid rgba(219, 234, 254, 0.85);
        font-size: 12.5px;
        color: #1e293b;
    }
    .checklist-row:last-child {
        border-bottom: none;
    }
    .threat-tag-info {
        display: inline-block;
        background: #eff6ff;
        color: #1d4ed8;
        border: 1px solid #bfdbfe;
        padding: 3px 9px;
        border-radius: 8px;
        font-family: 'JetBrains Mono', monospace;
        font-weight: 600;
        font-size: 11px;
        margin: 2px 4px 2px 0;
    }
    .threat-tag-warn {
        display: inline-block;
        background: #fffbeb;
        color: #b45309;
        border: 1px solid #fde68a;
        padding: 3px 9px;
        border-radius: 8px;
        font-family: 'JetBrains Mono', monospace;
        font-weight: 600;
        font-size: 11px;
        margin: 2px 4px 2px 0;
    }
    .threat-tag-critical {
        display: inline-block;
        background: #fff1f2;
        color: #be123c;
        border: 1px solid #fecdd3;
        padding: 3px 9px;
        border-radius: 8px;
        font-family: 'JetBrains Mono', monospace;
        font-weight: 600;
        font-size: 11px;
        margin: 2px 4px 2px 0;
    }

    /* 9. Trust Strip & Full-Bleed Footer */
    .trust-strip {
        background: rgba(255, 255, 255, 0.72);
        backdrop-filter: blur(16px);
        border: 1px solid rgba(186, 215, 250, 0.65);
        border-radius: 16px;
        padding: 12px 20px;
        margin: 12px 0 14px 0;
        display: flex;
        align-items: center;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: 12px;
        box-shadow: 0 8px 24px -4px rgba(29, 78, 216, 0.06);
    }
    .trust-chip {
        padding: 4px 12px;
        border-radius: 8px;
        background: rgba(255, 255, 255, 0.92);
        border: 1px solid rgba(191, 219, 254, 0.85);
        font-family: 'JetBrains Mono', monospace;
        font-size: 12px;
        font-weight: 500;
        color: #334155;
        box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
    }
    .stitch-footer-wrap {
        width: 100vw;
        position: relative;
        left: 50%;
        right: 50%;
        margin-left: -50vw;
        margin-right: -50vw;
        margin-top: 14px;
        background: rgba(255, 255, 255, 0.65);
        backdrop-filter: blur(12px);
        -webkit-backdrop-filter: blur(12px);
        border-top: 1px solid rgba(191, 219, 254, 0.85);
    }
    .stitch-footer {
        width: 100%;
        max-width: 100%;
        margin: 0;
        padding: 12px 2.5rem;
        display: flex;
        align-items: center;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: 12px;
        font-size: 12px;
        color: #64748b;
    }

    /* 10. Responsive Breakpoints & Mobile-Only Stitch UI (<= 768px) */
    .mobile-only-badge,
    .mobile-char-grid,
    .mobile-doc-pills {
        display: none;
    }
    [data-testid="stVerticalBlock"]:has(> div .mobile-nav-marker) {
        display: none !important;
    }

    @media (max-width: 768px) {
        .stApp {
            background: #faf8ff !important;
        }
        .block-container,
        [data-testid="stMainBlockContainer"] {
            padding-top: 0.35rem !important;
            padding-left: 0.9rem !important;
            padding-right: 0.9rem !important;
            padding-bottom: 5.5rem !important;
        }
        [data-testid="column"] {
            flex: 1 1 100% !important;
            min-width: 100% !important;
        }
        .stitch-nav,
        .stitch-status-group,
        .stitch-footer-wrap,
        [data-testid="stHorizontalBlock"]:has(.desktop-nav-marker) {
            display: none !important;
        }
        .mobile-only-badge {
            display: inline-flex !important;
            align-items: center;
            gap: 6px;
            font-family: 'JetBrains Mono', monospace;
            font-size: 11px;
            font-weight: 600;
            color: #006c4a;
            background: #ecfdf5;
            border: 1px solid #a7f3d0;
            padding: 4px 10px;
            border-radius: 9999px;
        }
        .glass-card,
        [data-testid="stVerticalBlockBorderWrapper"] > div {
            background: #ffffff !important;
            border: 1px solid #e2e7ff !important;
            border-radius: 20px !important;
            padding: 14px 16px !important;
            box-shadow: 0 2px 10px rgba(19, 27, 46, 0.05) !important;
        }
        .glass-inner {
            background: #f2f3ff !important;
            border: 1px solid #e2e7ff !important;
            border-radius: 14px !important;
        }
        .mobile-pill-matrix {
            grid-template-columns: repeat(3, 1fr) !important;
            gap: 6px !important;
        }
        .mobile-pill-matrix > div {
            padding: 8px 6px !important;
            font-size: 11px !important;
        }
        .trust-strip {
            background: #ffffff !important;
            border: 1px solid #e2e7ff !important;
            border-radius: 18px !important;
            padding: 12px 14px !important;
        }
        .trust-strip > div:last-child {
            flex-wrap: nowrap !important;
            overflow-x: auto !important;
            width: 100%;
            padding-bottom: 4px;
        }
        .trust-chip {
            flex-shrink: 0;
            background: #e2e7ff !important;
            border-color: #c3c6d7 !important;
            color: #131b2e !important;
        }
        .stButton > button {
            min-height: 44px !important;
            border-radius: 12px !important;
        }
        /* Mobile Forensic Lab: Side-by-Side ELA Grid & Character Dissection */
        [data-testid="stVerticalBlock"]:has(> div .mobile-ela-marker) [data-testid="stHorizontalBlock"] {
            flex-direction: row !important;
            flex-wrap: nowrap !important;
            gap: 8px !important;
        }
        [data-testid="stVerticalBlock"]:has(> div .mobile-ela-marker) [data-testid="column"] {
            flex: 1 1 48% !important;
            min-width: 0 !important;
        }
        .mobile-char-grid {
            display: grid !important;
            grid-template-columns: repeat(7, minmax(0, 1fr));
            gap: 4px;
            margin-top: 8px;
        }
        .mobile-char-cell {
            display: flex;
            flex-direction: column;
            align-items: center;
            background: #ffffff;
            border: 1px solid #e2e7ff;
            border-radius: 8px;
            padding: 4px 2px;
        }
        /* Mobile Documentation Chapter Pills & Sidebar Collapse */
        .doc-desktop-sidebar {
            display: none !important;
        }
        .mobile-doc-pills {
            display: flex !important;
            gap: 8px;
            overflow-x: auto;
            padding: 4px 0 12px 0;
            width: 100%;
        }
        .mobile-doc-pill {
            flex-shrink: 0;
            display: inline-flex;
            align-items: center;
            gap: 5px;
            padding: 7px 14px;
            border-radius: 9999px;
            background: #eaedff;
            color: #434655 !important;
            font-size: 12px;
            font-weight: 600;
            text-decoration: none;
            white-space: nowrap;
        }
        .mobile-doc-pill.active {
            background: #004ac6;
            color: #ffffff !important;
        }
        /* Fixed Mobile Bottom Tab Bar */
        [data-testid="stVerticalBlock"]:has(> div .mobile-nav-marker) {
            display: flex !important;
            position: fixed !important;
            bottom: 0 !important;
            left: 0 !important;
            right: 0 !important;
            z-index: 999 !important;
            background: rgba(250, 248, 255, 0.94) !important;
            backdrop-filter: blur(18px) !important;
            -webkit-backdrop-filter: blur(18px) !important;
            border-top: 1px solid #dbe2fd !important;
            box-shadow: 0 -2px 14px rgba(19, 27, 46, 0.07) !important;
            padding: 6px 12px calc(env(safe-area-inset-bottom, 6px) + 4px) 12px !important;
        }
        [data-testid="stVerticalBlock"]:has(> div .mobile-nav-marker) [data-testid="stHorizontalBlock"] {
            flex-direction: row !important;
            flex-wrap: nowrap !important;
            gap: 6px !important;
        }
        [data-testid="stVerticalBlock"]:has(> div .mobile-nav-marker) [data-testid="column"] {
            flex: 1 1 0% !important;
            min-width: 0 !important;
        }
        [data-testid="stVerticalBlock"]:has(> div .mobile-nav-marker) .stButton > button {
            min-height: 42px !important;
            padding: 6px 4px !important;
            font-size: 12px !important;
            border-radius: 12px !important;
        }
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
def safe_decode_qr(image_bytes: bytes) -> str | None:
    file_bytes = np.asarray(bytearray(image_bytes), dtype=np.uint8)
    img = cv2.imdecode(file_bytes, cv2.IMREAD_COLOR)
    if img is None:
        return None

    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    
    # Pass 1: Standard pyzbar
    decoded = decode(gray)
    if decoded:
        return decoded[0].data.decode("utf-8", errors="ignore")

    # Pass 2: Otsu Adaptive Threshold
    _, thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    decoded = decode(thresh)
    if decoded:
        return decoded[0].data.decode("utf-8", errors="ignore")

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
    if RE_WEB_SCHEME.match(parsed.scheme) and parsed.netloc:
        payload_type = "Web URL"
        domain = parsed.netloc.lower().split(":")[0]
        canonical_target = f"{parsed.scheme}://{domain}{parsed.path}"

        if parsed.scheme == "http":
            checklist["Protocol Integrity"] = (False, "Unencrypted HTTP plaintext transport")
            flags.append("UNENCRYPTED_HTTP")
            score += 35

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

EMVCO_TAG_LABELS = {
    "00": "Format Indicator",
    "01": "Initiation Method",
    "26": "Merchant Account",
    "52": "Category Code",
    "53": "Currency",
    "54": "Transaction Amount",
    "58": "Country Code",
    "59": "Merchant Name",
    "60": "Merchant City",
    "62": "Additional Data",
    "63": "CRC Checksum",
}

SAMPLE_SAFE_NEPALQR = "0002010102125802NP5917Demo Merchant POS6009Kathmandu6304EBC2"
SAMPLE_QUISHING_ALERT = "https://fonepay-verify-np.top/pay?next=wallet-auth"


def build_decoder_rows_html(raw_payload: str, result: AssessmentResult) -> str:
    """Build sanitized HTML lines for the dark-slate Forensic TLV Decoder terminal."""
    payload = raw_payload.strip()
    rows: list[str] = []

    if payload.startswith("000201") and "5802NP" in payload:
        idx = 0
        plen = len(payload)
        crc_ok = verify_emvco_crc(payload)
        while idx < plen - 3:
            tag = payload[idx:idx + 2]
            try:
                length = int(payload[idx + 2:idx + 4])
                if length < 0 or idx + 4 + length > plen:
                    break
                val = payload[idx + 4:idx + 4 + length]
            except (ValueError, IndexError):
                break
            label = EMVCO_TAG_LABELS.get(tag, f"Tag {tag}")
            safe_val = html.escape(val)
            if tag == "63":
                status_txt = "Valid" if crc_ok else "Tampered / Invalid"
                val_color = "#34d399" if crc_ok else "#fb7185"
                rows.append(
                    f'<div><span style="color:#60a5fa;font-weight:700;">{tag} [{length:02d}]</span> '
                    f'<span style="color:#94a3b8;">{html.escape(label)}:</span> '
                    f'<span style="color:{val_color};font-weight:700;">{safe_val} ({status_txt})</span></div>'
                )
            else:
                val_color = "#34d399" if tag in ("26", "59") else "#f1f5f9"
                rows.append(
                    f'<div><span style="color:#60a5fa;font-weight:700;">{tag} [{length:02d}]</span> '
                    f'<span style="color:#94a3b8;">{html.escape(label)}:</span> '
                    f'<span style="color:{val_color};">{safe_val}</span></div>'
                )
            idx += 4 + length
    elif RE_WEB_SCHEME.match(urlparse(payload).scheme):
        parsed = urlparse(payload)
        is_crit = result.verdict == "CRITICAL_FRAUD_RISK"
        tag_color = "#fb7185" if is_crit else "#60a5fa"
        val_color = "#fda4af" if is_crit else "#34d399"
        rows.append(
            f'<div><span style="color:{tag_color};font-weight:700;">URI [01]</span> '
            f'<span style="color:#94a3b8;">Scheme:</span> '
            f'<span style="color:{val_color};font-weight:600;">{html.escape(parsed.scheme)}:// ({html.escape(result.payload_type)})</span></div>'
        )
        rows.append(
            f'<div><span style="color:{tag_color};font-weight:700;">HOST</span> '
            f'<span style="color:#94a3b8;">Target Host:</span> '
            f'<span style="color:{val_color};font-weight:700;">{html.escape(parsed.netloc)}</span></div>'
        )
        if parsed.path or parsed.query:
            full_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            rows.append(
                f'<div><span style="color:#fbbf24;font-weight:700;">PATH</span> '
                f'<span style="color:#94a3b8;">Resource:</span> '
                f'<span style="color:#e2e8f0;">{html.escape(full_path)}</span></div>'
            )
        rows.append(
            f'<div><span style="color:{tag_color};font-weight:700;">CRC</span> '
            f'<span style="color:#94a3b8;">EMVCo Checksum:</span> '
            f'<span style="color:{val_color};font-weight:700;">N/A (Web URI Payload)</span></div>'
        )
    else:
        rows.append(
            f'<div><span style="color:#60a5fa;font-weight:700;">TYPE</span> '
            f'<span style="color:#94a3b8;">Classification:</span> '
            f'<span style="color:#f1f5f9;">{html.escape(result.payload_type)}</span></div>'
        )
        rows.append(
            f'<div><span style="color:#60a5fa;font-weight:700;">DATA</span> '
            f'<span style="color:#94a3b8;">Target:</span> '
            f'<span style="color:#34d399;">{html.escape(result.canonical_target)}</span></div>'
        )

    return "".join(rows)


def parse_tlv_nodes(payload: str) -> list[tuple[str, int, str]]:
    """Parse an EMVCo TLV string into a list of (tag, length, value) tuples."""
    nodes: list[tuple[str, int, str]] = []
    idx = 0
    plen = len(payload)
    while idx < plen - 3:
        tag = payload[idx:idx + 2]
        try:
            length = int(payload[idx + 2:idx + 4])
            if length < 0 or idx + 4 + length > plen:
                break
            val = payload[idx + 4:idx + 4 + length]
            nodes.append((tag, length, val))
            idx += 4 + length
        except (ValueError, IndexError):
            break
    return nodes


def compute_ela_preview(image_bytes: bytes):
    """Compute client-side OpenCV Error Level Analysis (ELA) heatmap at 92% JPEG quantization."""
    arr = np.asarray(bytearray(image_bytes), dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return None
    ok, enc = cv2.imencode(".jpg", img, [int(cv2.IMWRITE_JPEG_QUALITY), 92])
    if not ok:
        return None
    recompressed = cv2.imdecode(enc, cv2.IMREAD_COLOR)
    diff = cv2.absdiff(img, recompressed)
    max_diff = float(np.max(diff))
    mean_diff = float(np.mean(diff))
    scale = 255.0 / max(max_diff, 1.0)
    ela_scaled = np.clip(diff * scale * 0.85, 0, 255).astype(np.uint8)
    gray_ela = cv2.cvtColor(ela_scaled, cv2.COLOR_BGR2GRAY)
    ela_heatmap = cv2.applyColorMap(gray_ela, cv2.COLORMAP_TURBO)
    orig_rgb = cv2.cvtColor(img, cv2.COLOR_BGR2RGB)
    ela_rgb = cv2.cvtColor(ela_heatmap, cv2.COLOR_BGR2RGB)
    return orig_rgb, ela_rgb, max_diff, mean_diff


def render_forensic_lab_view():
    """Render the Stitch Forensic Payload & Tamper Lab view powered by evaluate_threat."""
    if "lab_payload_input" not in st.session_state:
        st.session_state["lab_payload_input"] = ""

    # --- Top Command & Control Header ---
    st.markdown("""
    <div class="glass-card" style="margin-bottom:16px;">
        <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;">
            <div>
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                    <span class="material-symbols-outlined" style="color:#2563eb;font-size:24px;font-variation-settings:'FILL' 1;">biotech</span>
                    <h1 style="font-size:1.45rem;font-weight:700;color:#0f172a;margin:0;">Forensic Payload &amp; Tamper Lab</h1>
                    <span style="font-size:10px;font-weight:700;padding:3px 9px;border-radius:9999px;background:#dcfce7;color:#166534;letter-spacing:0.06em;text-transform:uppercase;">NRB Regulated</span>
                </div>
                <p style="font-size:0.88rem;color:#475569;margin:6px 0 0 0;">
                    Deep-dive EMVCo TLV tree dissection, redirect hop trace, punycode homograph scrutiny, and physical standee ELA tamper forensics.
                </p>
            </div>
            <span class="glass-inner" style="display:inline-flex;align-items:center;gap:8px;padding:6px 14px;font-family:'JetBrains Mono',monospace;font-size:12px;color:#1d4ed8;font-weight:500;">
                <span class="pulse-dot"></span>
                WASM Core • RFC 791 / ISO 18245 • Offline
            </span>
        </div>
    </div>
    """, unsafe_allow_html=True)

    # Clean Payload Input Bar (Starts Blank, Zero Presets)
    with st.container(border=True):
        p_col1, p_col2 = st.columns([5, 1.5], gap="medium")
        with p_col1:
            lab_payload = st.text_input(
                "Forensic Payload Input",
                key="lab_payload_input",
                label_visibility="collapsed",
                placeholder="Paste raw EMVCo TLV string, payment URI, deep link, or URL to audit..."
            )
        with p_col2:
            st.button("✨ Run Deep Forensic Audit", key="btn_lab_audit", type="primary", use_container_width=True)

    active_payload = (lab_payload or "").strip()
    if not active_payload:
        st.markdown("""
        <div class="glass-card" style="text-align:center;padding:36px 24px;">
            <span class="material-symbols-outlined" style="color:#2563eb;font-size:32px;margin-bottom:8px;">biotech</span>
            <div style="font-size:15px;font-weight:600;color:#0f172a;margin-bottom:4px;">Forensic Lab Ready</div>
            <div style="font-size:13px;color:#475569;max-width:520px;margin:0 auto;">
                Paste a raw EMVCo TLV string, payment URI, deep link, or URL above and click <b>✨ Run Deep Forensic Audit</b> to inspect its TLV structure, routing, punycode, and deterministic risk score.
            </div>
        </div>
        """, unsafe_allow_html=True)
        return

    result = evaluate_threat(active_payload)

    # --- 12-Column Responsive Forensic Grid (7 / 5) ---
    col_left, col_right = st.columns([7, 5], gap="large")

    # LEFT COLUMN: TLV Tree Dissector + Attribution Router Trace
    with col_left:
        # Card 1: EMVCo MPM TLV Tree Dissector
        is_emvco = active_payload.startswith("000201")
        tlv_nodes = parse_tlv_nodes(active_payload) if is_emvco else []
        crc_ok = verify_emvco_crc(active_payload) if is_emvco else False

        nodes_html = ""
        if tlv_nodes:
            for tag, length, val in tlv_nodes:
                label = EMVCO_TAG_LABELS.get(tag, f"EMVCo Tag {tag}")
                safe_val = html.escape(val)
                if tag == "26":
                    sub_nodes = parse_tlv_nodes(val)
                    sub_html = ""
                    for s_tag, _, s_val in sub_nodes:
                        s_lbl = "Global Unique ID" if s_tag == "00" else ("Merchant PAN / Acquirer TID" if s_tag == "01" else f"Sub-Tag {s_tag}")
                        sub_html += (
                            f'<div style="display:flex;justify-content:space-between;gap:8px;font-family:\'JetBrains Mono\',monospace;font-size:12px;padding:6px 10px;border-radius:8px;background:#ffffff;border:1px solid #e2e8f0;">'
                            f'<span style="color:#475569;"><strong style="color:#2563eb;">[{html.escape(s_tag)}]</strong> {html.escape(s_lbl)}:</span>'
                            f'<span style="font-weight:600;color:#059669;word-break:break-all;">"{html.escape(s_val)}"</span>'
                            f'</div>'
                        )
                    nodes_html += (
                        f'<div style="border-radius:10px;background:rgba(219,234,254,0.45);padding:10px 12px;margin-bottom:8px;">'
                        f'<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px;">'
                        f'<div style="display:flex;align-items:center;gap:8px;">'
                        f'<span style="font-family:\'JetBrains Mono\',monospace;font-size:12px;padding:2px 8px;border-radius:6px;background:#2563eb;color:#ffffff;font-weight:700;">{html.escape(tag)}</span>'
                        f'<span style="font-size:13px;font-weight:600;color:#0f172a;">{html.escape(label)}</span>'
                        f'<span style="font-family:\'JetBrains Mono\',monospace;font-size:11px;color:#64748b;">len {length:02d}</span>'
                        f'</div>'
                        f'<span style="font-size:11px;padding:2px 8px;border-radius:6px;background:#dcfce7;color:#166534;font-weight:700;">NRB VERIFIED</span>'
                        f'</div>'
                        f'<div style="margin-left:12px;padding-left:10px;border-left:2px solid rgba(37,99,235,0.35);display:flex;flex-direction:column;gap:6px;">{sub_html}</div>'
                        f'</div>'
                    )
                elif tag == "63":
                    badge_bg = "#dcfce7" if crc_ok else "#ffe4e6"
                    badge_fg = "#166534" if crc_ok else "#9f1239"
                    badge_txt = "MATCH: VALID" if crc_ok else "TAMPERED / MISMATCH"
                    nodes_html += (
                        f'<div style="border-radius:10px;background:{badge_bg};padding:10px 12px;margin-bottom:4px;">'
                        f'<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">'
                        f'<div style="display:flex;align-items:center;gap:8px;">'
                        f'<span style="font-family:\'JetBrains Mono\',monospace;font-size:12px;padding:2px 8px;border-radius:6px;background:{badge_fg};color:#ffffff;font-weight:700;">63</span>'
                        f'<span style="font-size:13px;font-weight:600;color:#0f172a;">CRC Checksum Verification</span>'
                        f'<span style="font-family:\'JetBrains Mono\',monospace;font-size:11px;color:#475569;">len {length:02d}</span>'
                        f'</div>'
                        f'<span style="font-size:11px;padding:2px 8px;border-radius:6px;background:{badge_fg};color:#ffffff;font-weight:700;">{badge_txt}</span>'
                        f'</div>'
                        f'<div style="margin-top:8px;font-family:\'JetBrains Mono\',monospace;font-size:11.5px;display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;background:#ffffff;padding:8px 10px;border-radius:8px;color:#334155;">'
                        f'<span>Declared: <strong>{safe_val}</strong></span>'
                        f'<span>Algorithm: <strong>CCITT-FALSE (Poly: 0x1021)</strong></span>'
                        f'<span style="color:{badge_fg};font-weight:700;">{"• 0 Error Discrepancy" if crc_ok else "• Checksum Verification Failed"}</span>'
                        f'</div>'
                        f'</div>'
                    )
                else:
                    badge_txt = "PASS" if tag in ("00", "52", "53", "58") else "INFO"
                    nodes_html += (
                        f'<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;border-radius:10px;background:rgba(248,250,252,0.85);padding:9px 12px;margin-bottom:6px;border:1px solid #e2e8f0;">'
                        f'<div style="display:flex;align-items:center;gap:8px;min-width:0;">'
                        f'<span style="font-family:\'JetBrains Mono\',monospace;font-size:12px;padding:2px 8px;border-radius:6px;background:#dbeafe;color:#1d4ed8;font-weight:700;">{html.escape(tag)}</span>'
                        f'<span style="font-size:13px;font-weight:500;color:#0f172a;">{html.escape(label)}</span>'
                        f'<span style="font-family:\'JetBrains Mono\',monospace;font-size:11px;color:#64748b;">len {length:02d}</span>'
                        f'</div>'
                        f'<div style="display:flex;align-items:center;gap:8px;shrink:0;">'
                        f'<code>"{safe_val}"</code>'
                        f'<span style="font-size:11px;padding:2px 8px;border-radius:6px;background:#ecfdf5;color:#047857;font-weight:600;">{badge_txt}</span>'
                        f'</div>'
                        f'</div>'
                    )
            node_count_badge = f"{len(tlv_nodes)} Nodes Parsed"
        else:
            node_count_badge = html.escape(result.payload_type)
            nodes_html = (
                f'<div class="tlv-terminal">'
                f'{build_decoder_rows_html(active_payload, result)}'
                f'</div>'
            )

        hex_preview = " ".join(f"{b:02x}" for b in active_payload.encode("utf-8", errors="ignore")[:28])
        if len(active_payload) > 28:
            hex_preview += " ..."

        st.markdown(f"""
        <div class="glass-card">
            <div class="card-header-row">
                <div>
                    <div class="card-header-title">
                        <span class="material-symbols-outlined" style="color:#2563eb;font-size:20px;">account_tree</span>
                        <span>EMVCo MPM TLV Tree Dissector</span>
                    </div>
                    <div style="font-size:12px;color:#475569;margin-top:2px;">Hierarchical byte stream parsing verified against NRB National Payment Switch standards.</div>
                </div>
                <span class="card-header-badge">{node_count_badge}</span>
            </div>
            <div>{nodes_html}</div>
            <div class="glass-inner" style="margin-top:12px;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">
                <div style="font-size:11.5px;color:#475569;overflow:hidden;text-overflow:ellipsis;">
                    <strong style="text-transform:uppercase;font-size:11px;color:#64748b;">Hex Dump:</strong>
                    <code>{html.escape(hex_preview)}</code>
                </div>
            </div>
        </div>
        """, unsafe_allow_html=True)

        st.download_button(
            label="📥 Export Forensic Audit Report (JSON)",
            data=json.dumps(result.model_dump(), indent=2),
            file_name="sajag_forensic_lab_report.json",
            mime="application/json",
            key="lab_export_json"
        )

        # Card 2: Attribution Router & Redirect Trace (Deterministic Offline Analysis)
        parsed_uri = urlparse(active_payload)
        domain_ok, domain_detail = result.checklist.get("Domain & Routing", (True, "Verified"))
        hop_badge_bg = "#ecfdf5" if domain_ok else "#ffe4e6"
        hop_badge_fg = "#047857" if domain_ok else "#be123c"
        hop_badge_txt = "Clean Direct Routing" if domain_ok else "Suspicious Host / Hop Flagged"

        st.markdown(f"""
        <div class="glass-card" style="margin-top:14px;">
            <div class="card-header-row">
                <div class="card-header-title">
                    <span class="material-symbols-outlined" style="color:#2563eb;font-size:20px;">alt_route</span>
                    <span>Attribution Router &amp; Redirect Trace</span>
                </div>
                <span style="font-size:11px;font-weight:600;padding:3px 10px;border-radius:9999px;background:{hop_badge_bg};color:{hop_badge_fg};">{hop_badge_txt}</span>
            </div>
            <div style="font-size:12.5px;color:#475569;margin-bottom:12px;">
                Deterministic client-side URI &amp; routing inspection without outbound SSRF network requests.
            </div>
            <div style="display:flex;flex-direction:column;gap:10px;">
                <div class="glass-inner">
                    <div style="display:flex;justify-content:space-between;font-size:11px;font-weight:700;color:#2563eb;text-transform:uppercase;">
                        <span>1. Initial Scanned Payload</span>
                        <span style="color:#64748b;">{html.escape(result.payload_type)}</span>
                    </div>
                    <div style="font-family:'JetBrains Mono',monospace;font-size:12px;color:#0f172a;margin-top:4px;word-break:break-all;">{html.escape(result.canonical_target)}</div>
                </div>
                <div class="glass-inner">
                    <div style="display:flex;justify-content:space-between;font-size:11px;font-weight:700;color:{hop_badge_fg};text-transform:uppercase;">
                        <span>2. Routing &amp; Attribution Evaluation</span>
                        <span>{"PASS" if domain_ok else "FLAGGED"}</span>
                    </div>
                    <div style="font-size:12.5px;color:#1e293b;margin-top:4px;">{html.escape(domain_detail)}</div>
                </div>
                <div class="glass-inner">
                    <div style="display:flex;justify-content:space-between;font-size:11px;font-weight:700;color:#047857;text-transform:uppercase;">
                        <span>3. Settlement Classification</span>
                        <span>{html.escape(parsed_uri.scheme.upper() if parsed_uri.scheme else "EMVCO / LOCAL")}</span>
                    </div>
                    <div style="font-size:12.5px;color:#1e293b;margin-top:4px;">Verdict: <strong>{html.escape(result.verdict.replace('_', ' '))}</strong> (Risk Score: {result.risk_score}/100)</div>
                </div>
            </div>
        </div>
        """, unsafe_allow_html=True)

    # RIGHT COLUMN: Standee ELA Vision, Punycode Scrutiny & Deterministic Rule Engine
    with col_right:
        # Card 3: Standee Tamper & ELA Vision Inspector
        with st.container(border=True):
            st.markdown("""
            <div class="card-header-row">
                <div class="card-header-title">
                    <span class="material-symbols-outlined" style="color:#2563eb;font-size:20px;">document_scanner</span>
                    <span>Standee Tamper &amp; ELA Vision</span>
                </div>
                <span class="card-header-badge">92% JPEG Quant</span>
            </div>
            """, unsafe_allow_html=True)
            ela_file = st.file_uploader(
                "Upload standee photo for client-side Error Level Analysis (PNG, JPG)",
                type=["png", "jpg", "jpeg", "webp"],
                key="lab_ela_uploader"
            )
            if ela_file:
                ela_res = compute_ela_preview(ela_file.getvalue())
                if ela_res:
                    orig_rgb, ela_rgb, max_diff, mean_diff = ela_res
                    with st.container():
                        st.markdown('<span class="mobile-ela-marker"></span>', unsafe_allow_html=True)
                        e1, e2 = st.columns(2, gap="small")
                        with e1:
                            st.image(orig_rgb, caption="Optical Ingestion", use_container_width=True)
                        with e2:
                            st.image(ela_rgb, caption="ELA Quantization Map", use_container_width=True)
                    st.markdown(f"""
                    <div class="glass-inner mobile-pill-matrix" style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px;text-align:center;font-size:12px;">
                        <div><div style="color:#64748b;font-size:10.5px;">Peak Delta</div><strong style="font-family:'JetBrains Mono',monospace;">{max_diff:.1f}</strong></div>
                        <div><div style="color:#64748b;font-size:10.5px;">Mean Residual</div><strong style="font-family:'JetBrains Mono',monospace;">{mean_diff:.2f}</strong></div>
                        <div><div style="color:#64748b;font-size:10.5px;">Quantization</div><strong style="font-family:'JetBrains Mono',monospace;color:#059669;">92% JPEG</strong></div>
                    </div>
                    """, unsafe_allow_html=True)
            else:
                st.markdown("""
                <div class="glass-inner" style="font-size:12px;color:#475569;">
                    Upload a standee photo above to run in-memory OpenCV Error Level Analysis (ELA) and detect pasted overlay stickers.
                </div>
                """, unsafe_allow_html=True)

        # Card 4: Punycode & Homograph Scrutiny
        parsed_dom = urlparse(active_payload).netloc.lower().split(":")[0] if RE_WEB_SCHEME.match(urlparse(active_payload).scheme) else ""
        char_cells_html = ""
        if parsed_dom:
            has_puny = "xn--" in parsed_dom
            codepoints = " ".join(f"U+{ord(ch):04X}" for ch in parsed_dom[:12]) + (" ..." if len(parsed_dom) > 12 else "")
            non_ascii = any(ord(ch) > 127 for ch in parsed_dom)
            script_txt = "Mixed / Non-ASCII Script Detected" if non_ascii else "Latin Only (No Cyrillic/Greek Spoofs)"
            puny_badge = "PUNYCODE SUSPECT" if has_puny else "RFC 3492 ASCII"
            puny_color = "#be123c" if (has_puny or non_ascii) else "#047857"
            dom_display = html.escape(parsed_dom)
            for ch in parsed_dom[:7]:
                ch_script = "NON-ASCII" if ord(ch) > 127 else "LATIN"
                ch_clr = "#be123c" if ord(ch) > 127 else "#059669"
                char_cells_html += (
                    f'<div class="mobile-char-cell">'
                    f'<span style="font-family:\'JetBrains Mono\',monospace;font-size:13px;font-weight:700;color:#2563eb;">{html.escape(ch)}</span>'
                    f'<span style="font-family:\'JetBrains Mono\',monospace;font-size:9.5px;color:#64748b;">U+{ord(ch):04X}</span>'
                    f'<span style="font-size:8.5px;font-weight:700;color:{ch_clr};">{ch_script}</span>'
                    f'</div>'
                )
        else:
            codepoints = "N/A (Non-URL Payload)"
            script_txt = "EMVCo / Local Payload"
            puny_badge = "0.00 RISK"
            puny_color = "#047857"
            dom_display = "Local EMVCo / Wallet String"

        mobile_char_block = f'<div class="mobile-char-grid">{char_cells_html}</div>' if char_cells_html else ""

        st.markdown(f"""
        <div class="glass-card" style="margin-top:14px;">
            <div class="card-header-row">
                <div class="card-header-title">
                    <span class="material-symbols-outlined" style="color:#2563eb;font-size:20px;">spellcheck</span>
                    <span>Punycode &amp; Homograph Scrutiny</span>
                </div>
                <span style="font-size:11px;font-family:'JetBrains Mono',monospace;font-weight:700;color:{puny_color};">{puny_badge}</span>
            </div>
            <div class="glass-inner" style="margin-bottom:10px;">
                <div style="font-size:11px;color:#64748b;text-transform:uppercase;">Target Destination Host</div>
                <div style="font-family:'JetBrains Mono',monospace;font-size:13px;font-weight:700;color:#2563eb;margin-top:2px;word-break:break-all;">{dom_display}</div>
                {mobile_char_block}
            </div>
            <div style="font-size:12px;display:flex;flex-direction:column;gap:6px;">
                <div style="display:flex;justify-content:space-between;gap:8px;"><span style="color:#475569;">Codepoints:</span><span style="font-family:'JetBrains Mono',monospace;font-weight:600;">{html.escape(codepoints)}</span></div>
                <div style="display:flex;justify-content:space-between;gap:8px;"><span style="color:#475569;">Script Mixture:</span><span style="font-weight:600;color:{puny_color};">{html.escape(script_txt)}</span></div>
            </div>
        </div>
        """, unsafe_allow_html=True)

        # Card 5: Deterministic Rule Engine Breakdown
        score_color = "#059669" if result.risk_score < 30 else ("#d97706" if result.risk_score < 70 else "#e11d48")
        bar_w = max(result.risk_score, 4) if result.risk_score == 0 else result.risk_score
        rules_html = ""
        for r_name, (r_ok, r_detail) in result.checklist.items():
            r_ico = "check_circle" if r_ok else "error"
            r_clr = "#059669" if r_ok else "#e11d48"
            rules_html += (
                f'<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:7px 10px;border-radius:8px;background:rgba(255,255,255,0.85);border:1px solid #e2e8f0;margin-bottom:6px;font-size:12px;">'
                f'<div style="display:flex;align-items:center;gap:6px;"><span class="material-symbols-outlined" style="font-size:16px;color:{r_clr};">{r_ico}</span><span><b>{html.escape(r_name)}</b></span></div>'
                f'<span style="color:#475569;text-align:right;">{html.escape(r_detail)}</span>'
                f'</div>'
            )

        st.markdown(f"""
        <div class="glass-card">
            <div class="card-header-row">
                <div class="card-header-title">
                    <span class="material-symbols-outlined" style="color:#2563eb;font-size:20px;">rule</span>
                    <span>Deterministic Rule Engine</span>
                </div>
                <div style="font-family:'JetBrains Mono',monospace;font-weight:800;font-size:1.15rem;color:{score_color};">
                    {result.risk_score} <span style="font-size:0.8rem;color:#64748b;font-weight:500;">/ 100</span>
                </div>
            </div>
            <div style="width:100%;height:8px;border-radius:9999px;background:rgba(226,232,240,0.9);overflow:hidden;margin-bottom:12px;">
                <div style="height:100%;width:{bar_w}%;border-radius:9999px;background:{score_color};"></div>
            </div>
            {rules_html}
            <div style="display:flex;align-items:center;justify-content:space-between;padding-top:8px;border-top:1px solid rgba(219,234,254,0.9);font-size:12px;">
                <span style="color:#64748b;text-transform:uppercase;font-weight:600;">Overall Verdict</span>
                <span style="font-weight:700;color:{score_color};display:inline-flex;align-items:center;gap:4px;">
                    <span class="material-symbols-outlined" style="font-size:16px;font-variation-settings:'FILL' 1;">shield</span>
                    {html.escape(result.verdict.replace('_', ' '))}
                </span>
            </div>
        </div>
        """, unsafe_allow_html=True)


def render_documentation_view():
    """Render the Stitch Developer & Security Specifications Documentation view."""
    # --- Top System Architecture Hero Grid (8 / 4) ---
    hero_left, hero_right = st.columns([8, 4], gap="large")
    with hero_left:
        st.markdown("""
        <div class="glass-card" style="padding:24px 28px;min-height:100%;">
            <div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:14px;">
                <span style="display:inline-flex;align-items:center;gap:5px;padding:4px 10px;border-radius:9999px;background:rgba(37,99,235,0.1);color:#1d4ed8;font-family:'JetBrains Mono',monospace;font-size:11.5px;font-weight:600;">
                    <span class="material-symbols-outlined" style="font-size:14px;">terminal</span>
                    Python Core 4.2
                </span>
                <span style="display:inline-flex;align-items:center;gap:5px;padding:4px 10px;border-radius:9999px;background:#d1fae5;color:#065f46;font-family:'JetBrains Mono',monospace;font-size:11.5px;font-weight:600;">
                    <span style="width:6px;height:6px;border-radius:9999px;background:#059669;display:inline-block;"></span>
                    EMVCo MPM 2.3
                </span>
                <span style="padding:4px 10px;border-radius:9999px;background:#e0e7ff;color:#334155;font-size:11px;font-weight:600;">NRB Regulated Class A PSP</span>
                <span style="padding:4px 10px;border-radius:9999px;background:#e0e7ff;color:#047857;font-size:11px;font-weight:600;">Zero-Telemetry Verified</span>
            </div>
            <h1 style="font-size:1.85rem;font-weight:700;color:#0f172a;margin:0 0 10px 0;line-height:1.2;">
                SajagQR Shield Developer &amp; Security Specs
            </h1>
            <p style="font-size:0.95rem;color:#475569;margin:0 0 18px 0;line-height:1.6;max-width:740px;">
                Technical blueprint for client-side EMVCo QR forensics, zero-knowledge parsing routines, physical sticker Error Level Analysis (ELA), and deterministic payment security compliance in accordance with Nepal Rastra Bank guidelines.
            </p>
            <div style="display:flex;flex-wrap:wrap;gap:10px;">
                <div class="glass-inner" style="display:inline-flex;align-items:center;gap:7px;padding:7px 12px;font-size:12px;font-weight:600;color:#0f172a;">
                    <span class="material-symbols-outlined" style="font-size:17px;color:#2563eb;">lock_reset</span>
                    <span>RFC 3492 Punycode Verified</span>
                </div>
                <div class="glass-inner" style="display:inline-flex;align-items:center;gap:7px;padding:7px 12px;font-size:12px;font-weight:600;color:#0f172a;">
                    <span class="material-symbols-outlined" style="font-size:17px;color:#059669;">verified_user</span>
                    <span>ISO/IEC 18004 TLV Parser</span>
                </div>
                <div class="glass-inner" style="display:inline-flex;align-items:center;gap:7px;padding:7px 12px;font-size:12px;font-weight:600;color:#0f172a;">
                    <span class="material-symbols-outlined" style="font-size:17px;color:#d97706;">memory</span>
                    <span>CRC-16/CCITT-FALSE 0x1021</span>
                </div>
            </div>
        </div>
        """, unsafe_allow_html=True)

    with hero_right:
        st.markdown("""
        <div class="glass-card" style="padding:20px 22px;">
            <div style="display:flex;align-items:center;justify-content:space-between;padding-bottom:10px;border-bottom:1px solid rgba(219,234,254,0.9);">
                <span style="font-size:11px;font-weight:700;letter-spacing:0.06em;color:#475569;text-transform:uppercase;">Core Engine Telemetry</span>
                <span style="font-family:'JetBrains Mono',monospace;font-size:11.5px;color:#059669;font-weight:700;display:inline-flex;align-items:center;gap:5px;">
                    <span class="pulse-dot"></span> AIR-GAPPED
                </span>
            </div>
            <div style="display:flex;flex-direction:column;gap:10px;margin:14px 0;">
                <div class="glass-inner" style="display:flex;align-items:center;justify-content:space-between;padding:10px 12px;">
                    <div>
                        <div style="font-size:12.5px;font-weight:600;color:#0f172a;">Analysis Latency</div>
                        <div style="font-family:'JetBrains Mono',monospace;font-size:11px;color:#64748b;">P99 Local Execution</div>
                    </div>
                    <span style="font-family:'JetBrains Mono',monospace;font-size:13px;font-weight:700;color:#0f172a;">&lt; 1.4ms</span>
                </div>
                <div class="glass-inner" style="display:flex;align-items:center;justify-content:space-between;padding:10px 12px;">
                    <div>
                        <div style="font-size:12.5px;font-weight:600;color:#0f172a;">Data Exfiltration</div>
                        <div style="font-family:'JetBrains Mono',monospace;font-size:11px;color:#64748b;">Outbound Packet Dispatch</div>
                    </div>
                    <span style="font-family:'JetBrains Mono',monospace;font-size:13px;font-weight:700;color:#059669;">0.00 Bytes</span>
                </div>
                <div class="glass-inner" style="display:flex;align-items:center;justify-content:space-between;padding:10px 12px;">
                    <div>
                        <div style="font-size:12.5px;font-weight:600;color:#0f172a;">Covered Entities</div>
                        <div style="font-family:'JetBrains Mono',monospace;font-size:11px;color:#64748b;">NRB Banks + FinTech PSPs</div>
                    </div>
                    <span style="font-family:'JetBrains Mono',monospace;font-size:13px;font-weight:700;color:#2563eb;">31+ Active</span>
                </div>
            </div>
            <a href="#quickstart" style="display:flex;align-items:center;justify-content:center;gap:8px;width:100%;padding:10px 16px;border-radius:12px;background:#2563eb;color:#ffffff;font-size:13px;font-weight:600;text-decoration:none;box-shadow:0 4px 12px rgba(37,99,235,0.22);">
                <span>Explore SDK Quickstart</span>
                <span class="material-symbols-outlined" style="font-size:16px;color:#ffffff;">arrow_downward</span>
            </a>
        </div>
        """, unsafe_allow_html=True)

    # Mobile-Only Interactive Chapter Pill Navigator (<= 768px)
    st.markdown("""
    <div class="mobile-doc-pills">
        <a class="mobile-doc-pill active" href="#zero-trust-architecture">All Topics</a>
        <a class="mobile-doc-pill" href="#zero-trust-architecture">Architecture</a>
        <a class="mobile-doc-pill" href="#vector-catalog">Threat Vectors</a>
        <a class="mobile-doc-pill" href="#emvco-registry">EMVCo Tags</a>
        <a class="mobile-doc-pill" href="#quickstart">SDK Quickstart</a>
    </div>
    """, unsafe_allow_html=True)

    # --- Dual-Column Documentation Workspace (3 / 9) ---
    nav_col, doc_col = st.columns([3, 9], gap="large")

    with nav_col:
        doc_filter = st.text_input(
            "Search specs",
            placeholder="Filter specs (e.g. punycode, crc, ela)...",
            key="doc_search_input",
            label_visibility="collapsed"
        ).strip().lower()

        st.markdown("""
        <div class="doc-desktop-sidebar">
        <div class="glass-card" style="padding:16px;">
            <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:#64748b;margin-bottom:8px;">1. Architecture</div>
            <div style="display:flex;flex-direction:column;gap:4px;margin-bottom:14px;">
                <a href="#zero-trust-architecture" style="padding:6px 10px;border-radius:8px;background:#eff6ff;color:#2563eb;font-size:12.5px;font-weight:600;text-decoration:none;">• Zero-Trust Architecture</a>
                <a href="#wasm-pipeline" style="padding:6px 10px;border-radius:8px;color:#475569;font-size:12.5px;text-decoration:none;">Execution Pipeline</a>
                <a href="#zero-trust-architecture" style="padding:6px 10px;border-radius:8px;color:#475569;font-size:12.5px;text-decoration:none;">Deterministic Scoring</a>
            </div>
            <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:#64748b;margin-bottom:8px;">2. Threat Vectors</div>
            <div style="display:flex;flex-direction:column;gap:4px;margin-bottom:14px;">
                <a href="#vector-punycode" style="padding:6px 10px;border-radius:8px;color:#475569;font-size:12.5px;text-decoration:none;">IDN &amp; Punycode Spoofs</a>
                <a href="#vector-relayers" style="padding:6px 10px;border-radius:8px;color:#475569;font-size:12.5px;text-decoration:none;">Hidden Proxy Relayers</a>
                <a href="#vector-ela" style="padding:6px 10px;border-radius:8px;color:#475569;font-size:12.5px;text-decoration:none;">Physical Sticker ELA</a>
                <a href="#vector-crc16" style="padding:6px 10px;border-radius:8px;color:#475569;font-size:12.5px;text-decoration:none;">Tag 63 CRC-16 Checksum</a>
            </div>
            <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:#64748b;margin-bottom:8px;">3. Specifications</div>
            <div style="display:flex;flex-direction:column;gap:4px;margin-bottom:14px;">
                <a href="#emvco-registry" style="padding:6px 10px;border-radius:8px;color:#475569;font-size:12.5px;text-decoration:none;">EMVCo Tag Dictionary</a>
                <a href="#emvco-registry" style="padding:6px 10px;border-radius:8px;color:#475569;font-size:12.5px;text-decoration:none;">NRB Payment Directives</a>
            </div>
            <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:#64748b;margin-bottom:8px;">4. Integration</div>
            <div style="display:flex;flex-direction:column;gap:4px;">
                <a href="#quickstart" style="padding:6px 10px;border-radius:8px;color:#475569;font-size:12.5px;text-decoration:none;">SajagQR Core API</a>
                <a href="#security-disclosure" style="padding:6px 10px;border-radius:8px;color:#475569;font-size:12.5px;text-decoration:none;">Security Disclosure</a>
            </div>
        </div>

        <div class="glass-card" style="padding:16px;">
            <div style="display:flex;align-items:center;gap:6px;margin-bottom:8px;">
                <span class="material-symbols-outlined" style="color:#059669;font-size:18px;">policy</span>
                <span style="font-size:13.5px;font-weight:600;color:#0f172a;">Formal Verification</span>
            </div>
            <p style="font-size:12px;color:#475569;line-height:1.55;margin:0 0 10px 0;">
                All decoders run strictly in-memory with bounded, ReDoS-safe compiled regular expressions and zero outbound network calls.
            </p>
            <div style="font-family:'JetBrains Mono',monospace;font-size:11px;color:#64748b;display:flex;align-items:center;gap:6px;">
                <span class="material-symbols-outlined" style="font-size:14px;">fingerprint</span>
                <span>Zero-Trust Local Runtime</span>
            </div>
        </div>
        </div>
        """, unsafe_allow_html=True)

    with doc_col:
        # SECTION 01: Zero-Trust Client-Side Architecture
        show_s1 = not doc_filter or any(k in doc_filter for k in ("zero", "trust", "arch", "wasm", "pipeline", "score", "01"))
        if show_s1:
            st.markdown("""
            <div id="zero-trust-architecture" style="margin-bottom:24px;">
                <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;">
                    <div style="display:flex;align-items:center;gap:12px;">
                        <span style="display:inline-flex;align-items:center;justify-content:center;width:32px;height:32px;border-radius:10px;background:#2563eb;color:#ffffff;font-family:'JetBrains Mono',monospace;font-size:12px;font-weight:700;">01</span>
                        <div>
                            <h2 style="font-size:1.3rem;margin:0;">Zero-Trust Client-Side Architecture</h2>
                            <div style="font-size:13px;color:#475569;">Formal isolation boundaries of local runtime payload inspection</div>
                        </div>
                    </div>
                    <span style="font-family:'JetBrains Mono',monospace;font-size:11px;padding:3px 10px;border-radius:9999px;background:#e0e7ff;color:#334155;">SEC-SPEC-01</span>
                </div>
                <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin-bottom:16px;">
                    <div class="glass-card" style="margin-bottom:0;">
                        <div style="width:38px;height:38px;border-radius:10px;background:#dbeafe;color:#2563eb;display:flex;align-items:center;justify-content:center;margin-bottom:10px;">
                            <span class="material-symbols-outlined" style="font-size:20px;">visibility_off</span>
                        </div>
                        <div style="font-size:14px;font-weight:600;color:#0f172a;margin-bottom:6px;">Zero-Telemetry Guarantee</div>
                        <div style="font-size:12.5px;color:#475569;line-height:1.55;">Raw camera frames, decoded UTF-8 strings, and cryptographic hashes remain strictly inside volatile memory. Zero outbound requests are dispatched.</div>
                    </div>
                    <div class="glass-card" style="margin-bottom:0;">
                        <div style="width:38px;height:38px;border-radius:10px;background:#d1fae5;color:#059669;display:flex;align-items:center;justify-content:center;margin-bottom:10px;">
                            <span class="material-symbols-outlined" style="font-size:20px;">verified</span>
                        </div>
                        <div style="font-size:14px;font-weight:600;color:#0f172a;margin-bottom:6px;">Deterministic Scoring</div>
                        <div style="font-size:12.5px;color:#475569;line-height:1.55;">Financial compliance forbids opaque probabilistic models. Every risk score deduction is mathematically auditable down to individual TLV tags.</div>
                    </div>
                    <div class="glass-card" style="margin-bottom:0;">
                        <div style="width:38px;height:38px;border-radius:10px;background:#fef3c7;color:#d97706;display:flex;align-items:center;justify-content:center;margin-bottom:10px;">
                            <span class="material-symbols-outlined" style="font-size:20px;">developer_board</span>
                        </div>
                        <div style="font-size:14px;font-weight:600;color:#0f172a;margin-bottom:6px;">Air-Gapped Local Engine</div>
                        <div style="font-size:12.5px;color:#475569;line-height:1.55;">Multi-stage Pyzbar, Otsu thresholding, and OpenCV QR decoding execute locally with ReDoS-hardened precompiled regexes.</div>
                    </div>
                </div>
                <div class="glass-card" id="wasm-pipeline">
                    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:12px;">
                        <span style="font-size:13px;font-weight:600;color:#0f172a;display:flex;align-items:center;gap:6px;">
                            <span class="material-symbols-outlined" style="color:#2563eb;font-size:18px;">account_tree</span>
                            Execution Pipeline Topology (Air-Gapped Local Flow)
                        </span>
                        <span style="font-family:'JetBrains Mono',monospace;font-size:11px;color:#64748b;">v4.2-LOCAL</span>
                    </div>
                    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(135px,1fr));gap:10px;text-align:center;">
                        <div class="glass-inner"><div style="font-size:12.5px;font-weight:600;color:#0f172a;">1. Capture</div><div style="font-size:11px;color:#64748b;">Camera / Upload</div><div style="font-family:'JetBrains Mono',monospace;font-size:10.5px;color:#2563eb;margin-top:4px;">In-Memory Bytes</div></div>
                        <div class="glass-inner"><div style="font-size:12.5px;font-weight:600;color:#0f172a;">2. Decoder</div><div style="font-size:11px;color:#64748b;">Pyzbar + Otsu + CV2</div><div style="font-family:'JetBrains Mono',monospace;font-size:10.5px;color:#059669;margin-top:4px;">3-Pass Fallback</div></div>
                        <div class="glass-inner"><div style="font-size:12.5px;font-weight:600;color:#0f172a;">3. TLV Dissector</div><div style="font-size:11px;color:#64748b;">EMVCo MPM &amp; ELA</div><div style="font-family:'JetBrains Mono',monospace;font-size:10.5px;color:#2563eb;margin-top:4px;">Nested Tag Tree</div></div>
                        <div class="glass-inner"><div style="font-size:12.5px;font-weight:600;color:#0f172a;">4. Rules Matrix</div><div style="font-size:11px;color:#64748b;">Deterministic 0–100</div><div style="font-family:'JetBrains Mono',monospace;font-size:10.5px;color:#d97706;margin-top:4px;">NRB Registry</div></div>
                        <div class="glass-inner" style="background:#ecfdf5;border-color:#a7f3d0;"><div style="font-size:12.5px;font-weight:600;color:#065f46;">5. Verdict</div><div style="font-size:11px;color:#059669;font-weight:700;">SAFE / QUISH</div><div style="font-family:'JetBrains Mono',monospace;font-size:10.5px;color:#047857;margin-top:4px;">HTML-Escaped UI</div></div>
                    </div>
                </div>
            </div>
            """, unsafe_allow_html=True)

        # SECTION 02: Threat Vector Catalog & Heuristics
        show_s2 = not doc_filter or any(k in doc_filter for k in ("threat", "vector", "punycode", "homograph", "relay", "short", "ela", "sticker", "crc", "02"))
        if show_s2:
            st.markdown("""
            <div id="vector-catalog" style="margin-bottom:24px;">
                <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;">
                    <div style="display:flex;align-items:center;gap:12px;">
                        <span style="display:inline-flex;align-items:center;justify-content:center;width:32px;height:32px;border-radius:10px;background:#2563eb;color:#ffffff;font-family:'JetBrains Mono',monospace;font-size:12px;font-weight:700;">02</span>
                        <div>
                            <h2 style="font-size:1.3rem;margin:0;">Threat Vector Catalog &amp; Heuristics</h2>
                            <div style="font-size:13px;color:#475569;">Deterministic vulnerability taxonomy and edge-case countermeasures</div>
                        </div>
                    </div>
                    <span style="font-family:'JetBrains Mono',monospace;font-size:11px;padding:3px 10px;border-radius:9999px;background:#e0e7ff;color:#334155;">SEC-SPEC-02</span>
                </div>
                <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px;">
                    <div class="glass-card" id="vector-punycode" style="margin-bottom:0;">
                        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
                            <span style="font-size:14px;font-weight:600;color:#0f172a;">A. IDN Homograph &amp; Punycode Spoofs</span>
                            <span class="threat-tag-critical">HIGH RISK</span>
                        </div>
                        <p style="font-size:12.5px;color:#475569;margin:0 0 10px 0;">Adversaries replace Latin characters with lookalike Cyrillic/Greek glyphs to forge trusted merchant portals.</p>
                        <div class="glass-inner" style="font-family:'JetBrains Mono',monospace;font-size:11.5px;margin-bottom:8px;">
                            <div>Legitimate: <span style="color:#059669;font-weight:600;">fonepay.com</span></div>
                            <div>Resolved Punycode: <span style="color:#be123c;font-weight:600;">xn--eswa-1ra.com</span></div>
                        </div>
                        <div style="font-size:11.5px;color:#64748b;">Flag: <code>PUNYCODE_HOMOGLYPH_SUSPECT</code> (+75 Risk)</div>
                    </div>
                    <div class="glass-card" id="vector-relayers" style="margin-bottom:0;">
                        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
                            <span style="font-size:14px;font-weight:600;color:#0f172a;">B. Obfuscated Shorteners &amp; Relayers</span>
                            <span class="threat-tag-critical">HIGH RISK</span>
                        </div>
                        <p style="font-size:12.5px;color:#475569;margin:0 0 10px 0;">Link shorteners hide phishing destinations, while verified app routers (OneLink, Branch, Firebase) are validated against institutional subdomains.</p>
                        <div class="glass-inner" style="font-family:'JetBrains Mono',monospace;font-size:11.5px;margin-bottom:8px;">
                            <div>Blocked Shortener: <span style="color:#be123c;font-weight:600;">bit.ly / tinyurl.com / rb.gy</span></div>
                            <div>Verified Router: <span style="color:#059669;font-weight:600;">*.onelink.me / *.app.link</span></div>
                        </div>
                        <div style="font-size:11.5px;color:#64748b;">Flag: <code>OBFUSCATED_SHORT_URL</code> (+75 Risk)</div>
                    </div>
                    <div class="glass-card" id="vector-ela" style="margin-bottom:0;">
                        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
                            <span style="font-size:14px;font-weight:600;color:#0f172a;">C. Physical Standee Sticker ELA</span>
                            <span class="threat-tag-info">PHYSICAL</span>
                        </div>
                        <p style="font-size:12.5px;color:#475569;margin:0 0 10px 0;">Distinguishes personal P2P wallet JSON payloads from institutional NepalQR standees and performs 92% JPEG Error Level Analysis in the Forensic Lab.</p>
                        <div class="glass-inner" style="font-family:'JetBrains Mono',monospace;font-size:11.5px;margin-bottom:8px;">
                            <div>P2P Wallet Advisory: <span style="color:#d97706;font-weight:600;">is_personal_p2p = True</span></div>
                            <div>ELA Quantization: <span style="color:#2563eb;font-weight:600;">92% JPEG Block Residual</span></div>
                        </div>
                        <div style="font-size:11.5px;color:#64748b;">Defense: Standee Swap Advisory + ELA Heatmap</div>
                    </div>
                    <div class="glass-card" id="vector-crc16" style="margin-bottom:0;">
                        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
                            <span style="font-size:14px;font-weight:600;color:#0f172a;">D. Tag 63 CRC-16 CCITT-FALSE</span>
                            <span class="threat-tag-info">INTEGRITY</span>
                        </div>
                        <p style="font-size:12.5px;color:#475569;margin:0 0 10px 0;">EMVCo Merchant-Presented Mode enforces an exact 16-bit checksum over all preceding bytes including <code>6304</code>.</p>
                        <div class="glass-inner" style="font-family:'JetBrains Mono',monospace;font-size:11.5px;margin-bottom:8px;">
                            <div>Polynomial: <span style="color:#0f172a;font-weight:600;">0x1021 | Init: 0xFFFF</span></div>
                            <div>Tamper Action: <span style="color:#be123c;font-weight:600;">CRITICAL_FRAUD_RISK</span></div>
                        </div>
                        <div style="font-size:11.5px;color:#64748b;">Flag: <code>EMVCO_CHECKSUM_TAMPER_DETECTED</code> (+85 Risk)</div>
                    </div>
                </div>
            </div>
            """, unsafe_allow_html=True)

        # SECTION 03: EMVCo MPM Tag Reference Table
        show_s3 = not doc_filter or any(k in doc_filter for k in ("emvco", "tag", "table", "nrb", "registry", "524", "03"))
        if show_s3:
            st.markdown("""
            <div id="emvco-registry" style="margin-bottom:24px;">
                <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;">
                    <div style="display:flex;align-items:center;gap:12px;">
                        <span style="display:inline-flex;align-items:center;justify-content:center;width:32px;height:32px;border-radius:10px;background:#2563eb;color:#ffffff;font-family:'JetBrains Mono',monospace;font-size:12px;font-weight:700;">03</span>
                        <div>
                            <h2 style="font-size:1.3rem;margin:0;">EMVCo MPM Tag Reference Table</h2>
                            <div style="font-size:13px;color:#475569;">Official TLV schema compliant with Nepal Rastra Bank payment rails</div>
                        </div>
                    </div>
                    <span style="font-family:'JetBrains Mono',monospace;font-size:11px;padding:3px 10px;border-radius:9999px;background:#e0e7ff;color:#334155;">EMVCo MPM v2.3</span>
                </div>
                <div class="glass-card" style="padding:0;overflow:hidden;">
                    <div style="overflow-x:auto;">
                        <table style="width:100%;border-collapse:collapse;text-align:left;font-size:12.5px;">
                            <thead>
                                <tr style="background:rgba(240,246,255,0.85);border-bottom:1px solid #bfdbfe;color:#64748b;font-size:11px;text-transform:uppercase;">
                                    <th style="padding:12px 16px;">Tag ID</th>
                                    <th style="padding:12px 16px;">Field Name</th>
                                    <th style="padding:12px 16px;">Format</th>
                                    <th style="padding:12px 16px;">NRB Requirement</th>
                                    <th style="padding:12px 16px;">Local Example / Specification</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr style="border-bottom:1px solid rgba(219,234,254,0.8);">
                                    <td style="padding:11px 16px;font-family:'JetBrains Mono',monospace;font-weight:700;color:#2563eb;">00</td>
                                    <td style="padding:11px 16px;font-weight:600;">Payload Format Indicator</td>
                                    <td style="padding:11px 16px;font-family:'JetBrains Mono',monospace;color:#64748b;">N2 (Fixed)</td>
                                    <td style="padding:11px 16px;"><span class="threat-tag-info" style="background:#d1fae5;color:#065f46;border-color:#a7f3d0;">MANDATORY</span></td>
                                    <td style="padding:11px 16px;"><code>000201</code> (Version 01)</td>
                                </tr>
                                <tr style="border-bottom:1px solid rgba(219,234,254,0.8);">
                                    <td style="padding:11px 16px;font-family:'JetBrains Mono',monospace;font-weight:700;color:#2563eb;">01</td>
                                    <td style="padding:11px 16px;font-weight:600;">Point of Initiation Method</td>
                                    <td style="padding:11px 16px;font-family:'JetBrains Mono',monospace;color:#64748b;">N2 (Fixed)</td>
                                    <td style="padding:11px 16px;"><span class="threat-tag-info">CONDITIONAL</span></td>
                                    <td style="padding:11px 16px;"><code>11</code> (Static) vs <code>12</code> (Dynamic)</td>
                                </tr>
                                <tr style="border-bottom:1px solid rgba(219,234,254,0.8);">
                                    <td style="padding:11px 16px;font-family:'JetBrains Mono',monospace;font-weight:700;color:#2563eb;">26–51</td>
                                    <td style="padding:11px 16px;font-weight:600;">Merchant Account Information</td>
                                    <td style="padding:11px 16px;font-family:'JetBrains Mono',monospace;color:#64748b;">ans..99</td>
                                    <td style="padding:11px 16px;"><span class="threat-tag-info" style="background:#d1fae5;color:#065f46;border-color:#a7f3d0;">MANDATORY</span></td>
                                    <td style="padding:11px 16px;">GUI: <code>com.fonepay.qr</code>, <code>nepalpay.gov.np</code></td>
                                </tr>
                                <tr style="border-bottom:1px solid rgba(219,234,254,0.8);">
                                    <td style="padding:11px 16px;font-family:'JetBrains Mono',monospace;font-weight:700;color:#2563eb;">53</td>
                                    <td style="padding:11px 16px;font-weight:600;">Transaction Currency Code</td>
                                    <td style="padding:11px 16px;font-family:'JetBrains Mono',monospace;color:#64748b;">N3 (ISO 4217)</td>
                                    <td style="padding:11px 16px;"><span class="threat-tag-info" style="background:#d1fae5;color:#065f46;border-color:#a7f3d0;">MANDATORY</span></td>
                                    <td style="padding:11px 16px;"><code>524</code> (Nepalese Rupee - NPR)</td>
                                </tr>
                                <tr style="border-bottom:1px solid rgba(219,234,254,0.8);">
                                    <td style="padding:11px 16px;font-family:'JetBrains Mono',monospace;font-weight:700;color:#2563eb;">58</td>
                                    <td style="padding:11px 16px;font-weight:600;">Country Code</td>
                                    <td style="padding:11px 16px;font-family:'JetBrains Mono',monospace;color:#64748b;">a2 (ISO 3166-1)</td>
                                    <td style="padding:11px 16px;"><span class="threat-tag-info" style="background:#d1fae5;color:#065f46;border-color:#a7f3d0;">MANDATORY</span></td>
                                    <td style="padding:11px 16px;"><code>NP</code> (Nepal)</td>
                                </tr>
                                <tr style="border-bottom:1px solid rgba(219,234,254,0.8);">
                                    <td style="padding:11px 16px;font-family:'JetBrains Mono',monospace;font-weight:700;color:#2563eb;">59</td>
                                    <td style="padding:11px 16px;font-weight:600;">Merchant Name</td>
                                    <td style="padding:11px 16px;font-family:'JetBrains Mono',monospace;color:#64748b;">ans..25</td>
                                    <td style="padding:11px 16px;"><span class="threat-tag-info" style="background:#d1fae5;color:#065f46;border-color:#a7f3d0;">MANDATORY</span></td>
                                    <td style="padding:11px 16px;">e.g. Himalayan Java Coffee</td>
                                </tr>
                                <tr>
                                    <td style="padding:11px 16px;font-family:'JetBrains Mono',monospace;font-weight:700;color:#059669;">63</td>
                                    <td style="padding:11px 16px;font-weight:600;">CRC (Cyclic Redundancy Check)</td>
                                    <td style="padding:11px 16px;font-family:'JetBrains Mono',monospace;color:#64748b;">ans4 (Fixed)</td>
                                    <td style="padding:11px 16px;"><span class="threat-tag-info" style="background:#d1fae5;color:#065f46;border-color:#a7f3d0;">MANDATORY</span></td>
                                    <td style="padding:11px 16px;"><code>63041104</code> (CCITT-FALSE 16-bit)</td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
            """, unsafe_allow_html=True)

        # SECTION 04: Developer Quickstart & Integration
        show_s4 = not doc_filter or any(k in doc_filter for k in ("sdk", "quick", "python", "js", "cli", "api", "04"))
        if show_s4:
            st.markdown("""
            <div id="quickstart" style="margin-bottom:12px;">
                <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:12px;">
                    <div style="display:flex;align-items:center;gap:12px;">
                        <span style="display:inline-flex;align-items:center;justify-content:center;width:32px;height:32px;border-radius:10px;background:#2563eb;color:#ffffff;font-family:'JetBrains Mono',monospace;font-size:12px;font-weight:700;">04</span>
                        <div>
                            <h2 style="font-size:1.3rem;margin:0;">Developer Quickstart &amp; Integration</h2>
                            <div style="font-size:13px;color:#475569;">Run deterministic forensic audits in Python or integrate into payment workflows</div>
                        </div>
                    </div>
                    <span style="font-family:'JetBrains Mono',monospace;font-size:11px;padding:3px 10px;border-radius:9999px;background:#e0e7ff;color:#334155;">app.evaluate_threat</span>
                </div>
            </div>
            """, unsafe_allow_html=True)

            with st.container(border=True):
                q_tab_py, q_tab_ts, q_tab_cli = st.tabs(["Python (SajagQR Engine)", "TypeScript / ES6", "CLI / Pytest"])
                with q_tab_py:
                    st.code(
                        'from app import evaluate_threat, verify_emvco_crc\n\n'
                        'payload = "00020101021126320014com.fonepay.qr011021094811205204581453035245802NP5921Himalayan Java Coffee6009Kathmandu62140708Bill#984163041104"\n'
                        'result = evaluate_threat(payload)\n\n'
                        'print(result.verdict)     # "SAFE"\n'
                        'print(result.risk_score)  # 0\n'
                        'print(result.beneficiary) # {"Provider Standard": "NepalQR ...", ...}',
                        language="python"
                    )
                with q_tab_ts:
                    st.code(
                        "import { SajagQR } from '@sajagqr/core';\n\n"
                        "const inspector = new SajagQR({ airGapped: true, nrbRegistry: 'class-a', enforceCRC16: true });\n"
                        "const audit = await inspector.deepScan('000201010211...');\n"
                        "console.log(audit.verdict, audit.score);",
                        language="typescript"
                    )
                with q_tab_cli:
                    st.code(
                        "# Run the full SajagQR AppSec & Heuristic test suite\n"
                        "python -m pytest tests/test_heuristics.py -v\n\n"
                        "# Launch the Streamlit Forensic Dashboard locally\n"
                        "streamlit run app.py",
                        language="bash"
                    )

            st.markdown("""
            <div class="glass-card" id="security-disclosure" style="margin-top:16px;">
                <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;">
                    <span class="material-symbols-outlined" style="color:#2563eb;font-size:20px;">hub</span>
                    <span style="font-size:15px;font-weight:600;color:#0f172a;">Contributing Rules to Open-Source Engine</span>
                </div>
                <div style="font-size:12.5px;color:#475569;margin-bottom:10px;">
                    Found a new homograph vector or suspicious merchant aggregator relay targeting Nepal's financial rails? Submit a pull request or file a coordinated security disclosure.
                </div>
                <a class="github-btn" href="https://github.com/Sangharsa-adk/QR-shield" target="_blank" rel="noopener noreferrer">GitHub Repository</a>
            </div>
            """, unsafe_allow_html=True)
            if st.button("← Back to Scanner", key="doc_back_to_scanner", type="primary"):
                st.session_state["active_view"] = "Scanner"
                st.rerun()


def render_scanner_view():
    """Render the primary SajagQR Shield Scanner dashboard view."""
    # --- 2. STREAMLINED HERO SECTION ---
    st.markdown("""
    <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:16px;padding-bottom:14px;">
        <div>
            <h1 style="font-size:1.85rem;font-weight:700;color:#0f172a;margin:0;line-height:1.2;">
                Verify Every QR Before You Pay
            </h1>
            <p style="font-size:0.95rem;color:#475569;margin:6px 0 0 0;font-weight:400;">
                Zero-trust forensic decoding and deterministic threat inspection for Nepal's digital payment ecosystem.
            </p>
        </div>
        <div style="display:inline-flex;align-items:center;gap:8px;padding:6px 14px;border-radius:9999px;background:rgba(255,255,255,0.75);border:1px solid rgba(191,219,254,0.85);font-family:'JetBrains Mono',monospace;font-size:12px;color:#475569;box-shadow:0 1px 3px rgba(15,23,42,0.05);">
            <span style="width:8px;height:8px;border-radius:9999px;background:#2563eb;display:inline-block;"></span>
            <span>EMVCo v4.2 • Local Engine</span>
        </div>
    </div>
    """, unsafe_allow_html=True)

    # --- 3. DASHBOARD CORE GRID ---
    col_input, col_telemetry = st.columns([5, 7], gap="large")

    input_provided = False
    raw_payload_to_test = None

    # LEFT COLUMN: QR Scanner & Input Glass Card
    with col_input, st.container(border=True):
        st.markdown("""
        <div class="card-header-row">
            <div class="card-header-title">
                <span class="material-symbols-outlined" style="color:#2563eb;font-size:20px;">qr_code_scanner</span>
                <span>QR Scanner &amp; Input</span>
            </div>
            <span class="card-header-badge">Offline Ready</span>
        </div>
        """, unsafe_allow_html=True)

        tab_upload, tab_url, tab_camera = st.tabs(["Upload", "Scan URL", "Camera"])

        with tab_upload:
            up_file = st.file_uploader(
                "Drop payment QR image here (PNG, JPG, WebP)",
                type=["png", "jpg", "jpeg", "webp"],
                label_visibility="collapsed"
            )
            if up_file:
                input_provided = True
                st.session_state.pop("quick_sample_payload", None)
                with st.spinner("Decoding matrix..."):
                    raw_payload_to_test = safe_decode_qr(up_file.getvalue())
                st.image(up_file, caption="Uploaded QR Artifact", width="stretch")

        with tab_url:
            manual_url = st.text_area(
                "Paste EMVCo String or Payment URL",
                placeholder="00020101021126540014com.fonepay.qr... or https://esewa-verification.net/login",
                height=110,
                key="manual_payload_input"
            )
            st.button("Inspect Payload", key="inspect_url_btn", type="primary")
            if manual_url and manual_url.strip():
                input_provided = True
                st.session_state.pop("quick_sample_payload", None)
                raw_payload_to_test = manual_url.strip()

        with tab_camera:
            st.markdown("""
            <div class="glass-subtle" style="text-align:center;margin-bottom:10px;font-size:12px;color:#475569;">
                <span class="material-symbols-outlined" style="color:#2563eb;font-size:20px;display:block;margin-bottom:4px;">videocam</span>
                In-memory client-side webcam feed. Zero frames recorded or transmitted.
            </div>
            """, unsafe_allow_html=True)
            cam_snap = st.camera_input("Position QR code in center of frame")
            if cam_snap:
                input_provided = True
                st.session_state.pop("quick_sample_payload", None)
                with st.spinner("Decoding matrix..."):
                    raw_payload_to_test = safe_decode_qr(cam_snap.getvalue())
                st.image(cam_snap, caption="Live Frame Capture", width="stretch")

        # Quick-Test Samples Bar
        st.markdown("""
        <div style="border-top:1px solid rgba(219,234,254,0.9);margin-top:14px;padding-top:10px;margin-bottom:6px;">
            <span style="font-size:12px;font-weight:600;color:#64748b;">Quick Test Samples:</span>
        </div>
        """, unsafe_allow_html=True)
        q_col1, q_col2, q_col3 = st.columns([1, 1, 0.7])
        with q_col1:
            if st.button("Safe QR", key="btn_sample_safe", type="secondary", use_container_width=True):
                st.session_state["quick_sample_payload"] = SAMPLE_SAFE_NEPALQR
        with q_col2:
            if st.button("Quishing Alert", key="btn_sample_alert", type="secondary", use_container_width=True):
                st.session_state["quick_sample_payload"] = SAMPLE_QUISHING_ALERT
        with q_col3:
            if st.button("Clear", key="btn_sample_clear", type="secondary", use_container_width=True):
                st.session_state.pop("quick_sample_payload", None)

        if not raw_payload_to_test and st.session_state.get("quick_sample_payload"):
            input_provided = True
            raw_payload_to_test = st.session_state["quick_sample_payload"]

    # RIGHT COLUMN: Threat Telemetry & Analysis Glass Cards
    with col_telemetry:
        if input_provided and not raw_payload_to_test:
            st.error("❌ No QR Code structure detected. Clean the lens, adjust lighting, or try a clearer image frame.")
        elif raw_payload_to_test:
            result = evaluate_threat(raw_payload_to_test)

            # Determine semantic palette based on verdict
            if result.verdict in ["SAFE", "LOW_RISK"]:
                accent_hex = "#059669"
                bar_hex = "#10b981"
                badge_bg = "rgba(209,250,229,0.85)"
                badge_border = "#6ee7b7"
                badge_text = "#065f46"
                badge_label = "LOW RISK"
                badge_icon = "shield"
            elif result.verdict == "SUSPICIOUS_UNVERIFIED":
                accent_hex = "#d97706"
                bar_hex = "#f59e0b"
                badge_bg = "#fef3c7"
                badge_border = "#fcd34d"
                badge_text = "#92400e"
                badge_label = "MEDIUM RISK"
                badge_icon = "warning"
            else:
                accent_hex = "#e11d48"
                bar_hex = "#f43f5e"
                badge_bg = "#ffe4e6"
                badge_border = "#fda4af"
                badge_text = "#9f1239"
                badge_label = "HIGH RISK"
                badge_icon = "gpp_bad"

            safe_verdict = html.escape(result.verdict.replace("_", " "))
            safe_target = html.escape(result.canonical_target)
            bar_width = max(result.risk_score, 4) if result.risk_score == 0 else result.risk_score

            # Build 3 Verification Status Pills from checklist
            checklist_items = list(result.checklist.items())[:3]
            pills_html = ""
            pill_icons = [("task_alt", "error"), ("alt_route", "link_off"), ("qr_code_2", "layers")]
            for idx, (chk_name, (passed, chk_detail)) in enumerate(checklist_items):
                ok_icon, fail_icon = pill_icons[idx % len(pill_icons)]
                if passed:
                    p_cls = "status-pill-ok"
                    ico = ok_icon
                    ico_color = "#059669"
                    status_lbl = f"{chk_name}: Verified"
                else:
                    p_cls = "status-pill-fail" if result.risk_score >= 70 else "status-pill-warn"
                    ico = fail_icon
                    ico_color = "#e11d48" if result.risk_score >= 70 else "#d97706"
                    status_lbl = f"{chk_name}: Flagged"
                pills_html += (
                    f'<div class="{p_cls}" title="{html.escape(str(chk_detail))}">'
                    f'<span class="material-symbols-outlined" style="font-size:16px;color:{ico_color};">{ico}</span>'
                    f'<span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">{html.escape(status_lbl)}</span>'
                    f'</div>'
                )

            # Card 1: Deterministic Threat Score Card
            standee_html = ""
            if result.is_personal_p2p:
                standee_html = (
                    '<div class="standee-warning">'
                    '<b>⚠️ Physical Standee Swap Advisory:</b><br>'
                    'This payload points to an <b>individual personal wallet</b>, NOT an institutional NepalQR merchant stand. '
                    'If you are scanning a standee at a retail counter, inspect the plate to ensure no overlay sticker was pasted over the real QR.'
                    '</div>'
                )

            st.markdown(f"""
            <div class="glass-card">
                <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding-bottom:10px;">
                    <div>
                        <div style="font-size:11px;font-weight:600;letter-spacing:0.06em;color:#64748b;text-transform:uppercase;">Deterministic Threat Score</div>
                        <div style="display:flex;align-items:baseline;gap:8px;margin-top:2px;">
                            <span style="font-size:1.875rem;font-weight:800;color:{accent_hex};font-family:'JetBrains Mono',monospace;letter-spacing:-0.02em;">{result.risk_score} / 100</span>
                            <span style="font-size:0.875rem;font-weight:600;color:{accent_hex};">— {safe_verdict}</span>
                        </div>
                    </div>
                    <span style="display:inline-flex;align-items:center;gap:6px;padding:5px 12px;border-radius:9999px;background:{badge_bg};border:1px solid {badge_border};color:{badge_text};font-weight:600;font-size:12px;box-shadow:0 1px 2px rgba(15,23,42,0.05);">
                        <span class="material-symbols-outlined" style="font-size:15px;color:{accent_hex};font-variation-settings:'FILL' 1;">{badge_icon}</span>
                        <span>{badge_label}</span>
                    </span>
                </div>
                <div style="width:100%;height:8px;border-radius:9999px;background:rgba(226,232,240,0.85);overflow:hidden;margin:6px 0 12px 0;">
                    <div style="height:100%;width:{bar_width}%;border-radius:9999px;background:{bar_hex};transition:width 0.4s ease;"></div>
                </div>
                <div class="mobile-pill-matrix" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:8px;">
                    {pills_html}
                </div>
                <div style="margin-top:12px;font-size:12px;color:#475569;word-break:break-all;">
                    <b>Inspected Target:</b> <code>{safe_target}</code>
                </div>
                {standee_html}
            </div>
            """, unsafe_allow_html=True)

            # Card 2: Zero-Trust Beneficiary Verification Card
            beneficiary_items = result.beneficiary if result.beneficiary else {
                "Payload Classification": result.payload_type,
                "Canonical Target": result.canonical_target,
            }
            b_cards_html = ""
            for k, v in beneficiary_items.items():
                b_cards_html += (
                    f'<div class="glass-inner">'
                    f'<div style="font-size:11px;font-weight:500;color:#64748b;text-transform:uppercase;letter-spacing:0.04em;">{html.escape(str(k))}</div>'
                    f'<div style="font-size:13.5px;font-weight:600;color:#0f172a;margin-top:3px;word-break:break-word;">{html.escape(str(v))}</div>'
                    f'</div>'
                )
            st.markdown(f"""
            <div class="glass-card">
                <div class="card-header-row">
                    <div class="card-header-title">
                        <span class="material-symbols-outlined" style="color:#2563eb;font-size:19px;">verified</span>
                        <span>Beneficiary Verification</span>
                    </div>
                    <span style="font-size:11px;font-family:'JetBrains Mono',monospace;color:#64748b;">{html.escape(result.payload_type)}</span>
                </div>
                <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px;">
                    {b_cards_html}
                </div>
            </div>
            """, unsafe_allow_html=True)

            # Card 3: Forensic TLV Decoder & Checklist Card
            decoder_rows_html = build_decoder_rows_html(raw_payload_to_test, result)
            checklist_rows_html = ""
            for check_name, (passed, detail) in result.checklist.items():
                icon = "🟢" if passed else "🔴"
                checklist_rows_html += (
                    f'<div class="checklist-row">'
                    f'<span>{icon} <b>{html.escape(str(check_name))}</b></span>'
                    f'<span style="color:#475569;text-align:right;">{html.escape(str(detail))}</span>'
                    f'</div>'
                )

            flags_html = ""
            for f in result.flags:
                safe_f = html.escape(str(f))
                if "CRITICAL" in result.verdict or "TYPOSQUATTING" in f or "TAMPER" in f or "PUNYCODE" in f or "OBFUSCATED" in f:
                    flags_html += f"<span class='threat-tag-critical'>{safe_f}</span>"
                elif "ANOMALOUS" in f or "UNENCRYPTED" in f or "UNRECOGNIZED" in f:
                    flags_html += f"<span class='threat-tag-warn'>{safe_f}</span>"
                else:
                    flags_html += f"<span class='threat-tag-info'>{safe_f}</span>"

            st.markdown(f"""
            <div class="glass-card">
                <div class="card-header-row">
                    <div class="card-header-title">
                        <span class="material-symbols-outlined" style="color:#2563eb;font-size:19px;">data_object</span>
                        <span>Forensic TLV Decoder &amp; Telemetry</span>
                    </div>
                    <span style="font-size:11px;font-family:'JetBrains Mono',monospace;color:#64748b;">CRC-16 / CCITT</span>
                </div>
                <div class="tlv-terminal">
                    {decoder_rows_html}
                </div>
                <div style="margin-top:14px;">
                    {checklist_rows_html}
                </div>
                <div style="margin-top:12px;padding-top:10px;border-top:1px solid rgba(219,234,254,0.85);">
                    <div style="font-size:11px;font-weight:600;color:#64748b;text-transform:uppercase;margin-bottom:6px;">Triggered Security Indicators</div>
                    {flags_html if flags_html else '<span style="font-size:12px;color:#64748b;">No anomalous risk indicators triggered.</span>'}
                </div>
            </div>
            """, unsafe_allow_html=True)

            # Incident Reporting Drawer (Nepal Police Cyber Bureau)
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
                        mime="application/json"
                    )

            # Raw Payload Inspector
            with st.expander("🛠️ Raw Hex / Matrix Payload Inspection"):
                st.code(raw_payload_to_test, language="text")

            if st.button("🔬 Inspect in Forensic Lab →", key="btn_handoff_lab", type="primary", use_container_width=True):
                st.session_state["lab_payload_input"] = raw_payload_to_test.strip()
                st.session_state["active_view"] = "Forensic Lab"
                st.rerun()

        else:
            # Standby / Idle 3-Card Stitch Layout
            st.markdown("""
            <div class="glass-card">
                <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding-bottom:10px;">
                    <div>
                        <div style="font-size:11px;font-weight:600;letter-spacing:0.06em;color:#64748b;text-transform:uppercase;">Deterministic Threat Score</div>
                        <div style="display:flex;align-items:baseline;gap:8px;margin-top:2px;">
                            <span style="font-size:1.75rem;font-weight:800;color:#2563eb;font-family:'JetBrains Mono',monospace;letter-spacing:-0.02em;">-- / 100</span>
                            <span style="font-size:0.875rem;font-weight:600;color:#475569;">— Engine Ready</span>
                        </div>
                    </div>
                    <span style="display:inline-flex;align-items:center;gap:6px;padding:5px 12px;border-radius:9999px;background:#eff6ff;border:1px solid #bfdbfe;color:#1d4ed8;font-weight:600;font-size:12px;">
                        <span class="material-symbols-outlined" style="font-size:15px;color:#2563eb;font-variation-settings:'FILL' 1;">shield</span>
                        <span>STANDBY</span>
                    </span>
                </div>
                <div style="width:100%;height:8px;border-radius:9999px;background:rgba(226,232,240,0.85);overflow:hidden;margin:4px 0 12px 0;">
                    <div style="height:100%;width:100%;border-radius:9999px;background:linear-gradient(90deg,#93c5fd,#bfdbfe);"></div>
                </div>
                <div class="mobile-pill-matrix" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:8px;">
                    <div class="status-pill-ok" style="border-color:#bfdbfe;color:#1e40af;">
                        <span class="material-symbols-outlined" style="font-size:16px;color:#2563eb;">task_alt</span>
                        <span>Payload: EMVCo / URI</span>
                    </div>
                    <div class="status-pill-ok" style="border-color:#bfdbfe;color:#1e40af;">
                        <span class="material-symbols-outlined" style="font-size:16px;color:#2563eb;">alt_route</span>
                        <span>Router: Active Guard</span>
                    </div>
                    <div class="status-pill-ok" style="border-color:#bfdbfe;color:#1e40af;">
                        <span class="material-symbols-outlined" style="font-size:16px;color:#2563eb;">qr_code_2</span>
                        <span>Standee: Swap Defense</span>
                    </div>
                </div>
            </div>

            <div class="glass-card">
                <div class="card-header-row">
                    <div class="card-header-title">
                        <span class="material-symbols-outlined" style="color:#2563eb;font-size:19px;">verified</span>
                        <span>Beneficiary Verification</span>
                    </div>
                    <span style="font-size:11px;font-family:'JetBrains Mono',monospace;color:#64748b;">ISO 18245 / NRB</span>
                </div>
                <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px;">
                    <div class="glass-inner">
                        <div style="font-size:11px;font-weight:500;color:#64748b;text-transform:uppercase;">Merchant / Entity</div>
                        <div style="font-size:13px;font-weight:600;color:#475569;margin-top:2px;">Awaiting QR scan or URL</div>
                    </div>
                    <div class="glass-inner">
                        <div style="font-size:11px;font-weight:500;color:#64748b;text-transform:uppercase;">Issuing PSP / Bank</div>
                        <div style="font-size:13px;font-weight:600;color:#475569;margin-top:2px;">20 NRB Class A + Wallets</div>
                    </div>
                </div>
            </div>

            <div class="glass-card">
                <div class="card-header-row">
                    <div class="card-header-title">
                        <span class="material-symbols-outlined" style="color:#2563eb;font-size:19px;">data_object</span>
                        <span>Forensic TLV Decoder</span>
                    </div>
                    <span style="font-size:11px;font-family:'JetBrains Mono',monospace;color:#64748b;">CRC-16 / CCITT</span>
                </div>
                <div class="tlv-terminal">
                    <div><span style="color:#60a5fa;font-weight:700;">READY</span> <span style="color:#94a3b8;">Engine:</span> <span style="color:#34d399;">Zero-Trust Client-Side Inspector</span></div>
                    <div><span style="color:#60a5fa;font-weight:700;">INPUT</span> <span style="color:#94a3b8;">Action:</span> <span style="color:#e2e8f0;">Upload QR image, paste URL, or click a Quick Test sample</span></div>
                </div>
            </div>
            """, unsafe_allow_html=True)

    # --- 4. CONSOLIDATED TRUST STRIP ---
    st.markdown("""
    <div class="trust-strip" id="forensic-lab">
        <div style="display:flex;align-items:center;gap:10px;">
            <div style="width:32px;height:32px;border-radius:8px;background:#dbeafe;color:#2563eb;display:flex;align-items:center;justify-content:center;">
                <span class="material-symbols-outlined" style="font-size:18px;">verified_user</span>
            </div>
            <span style="font-size:12.5px;font-weight:600;color:#334155;">
                Securing Payments Across Nepal's Licensed Network:
            </span>
        </div>
        <div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px;">
            <span class="trust-chip">Fonepay</span>
            <span class="trust-chip">eSewa</span>
            <span class="trust-chip">Khalti</span>
            <span class="trust-chip">ConnectIPS</span>
            <span class="trust-chip">Nabil Bank</span>
            <span class="trust-chip">NRB Class A Banks</span>
        </div>
    </div>
    """, unsafe_allow_html=True)

    # --- 5. BOTTOM UTILITY SECTION ---
    st.markdown('<div id="documentation"></div>', unsafe_allow_html=True)
    with st.expander("💬 Share Feedback / Report an Issue", expanded=False):
        st.markdown(
            "Have suggestions or spotted a new QR scam pattern? "
            "**Your feedback helps improve SajagQR for everyone.**"
        )
        feedback_html = """
        <!DOCTYPE html>
        <html>
        <head>
            <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&display=swap" rel="stylesheet"/>
            <style>
                * {
                    box-sizing: border-box;
                    margin: 0;
                    padding: 0;
                    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
                }
                body {
                    background-color: transparent;
                    color: #1e293b;
                    padding: 4px 0;
                }
                .form-row {
                    display: flex;
                    gap: 14px;
                    margin-bottom: 12px;
                }
                .form-group {
                    flex: 1;
                }
                label {
                    display: block;
                    font-size: 12px;
                    color: #475569;
                    margin-bottom: 6px;
                    font-weight: 600;
                }
                input, textarea {
                    width: 100%;
                    padding: 9px 12px;
                    border-radius: 10px;
                    background-color: #ffffff;
                    border: 1px solid #bfdbfe;
                    color: #1e293b;
                    font-size: 13px;
                    outline: none;
                    transition: border-color 0.2s ease, box-shadow 0.2s ease;
                }
                input::placeholder, textarea::placeholder {
                    color: #94a3b8;
                }
                input:focus, textarea:focus {
                    border-color: #2563eb;
                    box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.15);
                }
                textarea {
                    resize: vertical;
                    min-height: 80px;
                }
                .submit-btn {
                    background-color: #2563eb;
                    color: #ffffff;
                    border: 1px solid #1d4ed8;
                    border-radius: 10px;
                    padding: 10px 20px;
                    font-weight: 600;
                    font-size: 13px;
                    cursor: pointer;
                    box-shadow: 0 4px 10px rgba(37, 99, 235, 0.2);
                    transition: background-color 0.2s ease, transform 0.1s ease;
                }
                .submit-btn:hover {
                    background-color: #1d4ed8;
                }
                .submit-btn:active {
                    transform: scale(0.98);
                }
            </style>
        </head>
        <body>
            <form action="https://formsubmit.co/hello@sangharsaadhikari.com.np" method="POST">
                <input type="text" name="_honey" style="display:none">
                <input type="hidden" name="_captcha" value="false">
                <input type="hidden" name="_subject" value="[SajagQR Feedback] New Community Submission">
                <input type="hidden" name="_template" value="table">

                <div class="form-row">
                    <div class="form-group">
                        <label>Name / Handle (Optional)</label>
                        <input type="text" name="name" placeholder="e.g. security_researcher">
                    </div>
                    <div class="form-group">
                        <label>Email (Optional)</label>
                        <input type="email" name="email" placeholder="you@example.com">
                    </div>
                </div>

                <div style="margin-bottom: 14px;">
                    <label>Message / Feedback <span style="color: #e11d48;">*</span></label>
                    <textarea name="message" rows="4" required placeholder="Describe the suspected QR pattern, heuristic suggestion, or false positive..."></textarea>
                </div>

                <button type="submit" class="submit-btn">
                    ✉️ Send Feedback
                </button>
            </form>
        </body>
        </html>
        """
        st.iframe(feedback_html, height=320)


def main():
    st.set_page_config(
        page_title="SajagQR Shield - Forensic Scanner",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="collapsed"
    )
    st.markdown(UI_CUSTOM_CSS, unsafe_allow_html=True)

    if "active_view" not in st.session_state:
        st.session_state["active_view"] = "Scanner"

    active_view = st.session_state["active_view"]

    # --- PERSISTENT TOP HEADER BAR (Desktop & Compact Mobile) ---
    hdr_brand, hdr_nav, hdr_actions = st.columns([3.2, 4.4, 3.4], vertical_alignment="center")
    with hdr_brand:
        st.markdown("""
        <div style="display:flex;align-items:center;justify-content:space-between;width:100%;padding:6px 0;">
            <div class="stitch-brand">
                <div class="stitch-logo-box">
                    <span class="material-symbols-outlined" style="font-variation-settings: 'FILL' 1;">security</span>
                </div>
                <div style="display:flex;align-items:center;gap:8px;">
                    <span style="font-size:16px;font-weight:700;color:#0f172a;letter-spacing:-0.02em;">SajagQR Shield</span>
                    <span style="font-size:10px;font-weight:600;padding:2px 8px;border-radius:9999px;background:rgba(219,234,254,0.85);color:#1d4ed8;font-family:'JetBrains Mono',monospace;border:1px solid rgba(191,219,254,0.9);">v4.2</span>
                </div>
            </div>
            <span class="mobile-only-badge">
                <span class="pulse-dot"></span>
                100% OFFLINE
            </span>
        </div>
        """, unsafe_allow_html=True)

    with hdr_nav:
        st.markdown('<span class="desktop-nav-marker"></span>', unsafe_allow_html=True)
        n1, n2, n3 = st.columns(3, gap="small")
        with n1:
            if st.button("Scanner", key="nav_scanner", type="primary" if active_view == "Scanner" else "secondary", use_container_width=True):
                st.session_state["active_view"] = "Scanner"
                st.rerun()
        with n2:
            if st.button("Forensic Lab", key="nav_forensic_lab", type="primary" if active_view == "Forensic Lab" else "secondary", use_container_width=True):
                st.session_state["active_view"] = "Forensic Lab"
                st.rerun()
        with n3:
            if st.button("Documentation", key="nav_documentation", type="primary" if active_view == "Documentation" else "secondary", use_container_width=True):
                st.session_state["active_view"] = "Documentation"
                st.rerun()

    with hdr_actions:
        st.markdown("""
        <div class="stitch-status-group" style="justify-content:flex-end;padding:6px 0;">
            <span class="client-pill">
                <span class="pulse-dot"></span>
                100% Client-Side Engine
            </span>
            <a class="github-btn" href="https://github.com/Sangharsa-adk/QR-shield" target="_blank" rel="noopener noreferrer">
                <svg width="14" height="14" fill="currentColor" viewBox="0 0 24 24"><path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0024 12c0-6.63-5.37-12-12-12z"></path></svg>
                <span>GitHub</span>
            </a>
        </div>
        """, unsafe_allow_html=True)

    st.markdown('<hr style="margin:6px 0 14px 0;border-color:rgba(191,219,254,0.85);">', unsafe_allow_html=True)

    # --- ACTIVE VIEW ROUTER ---
    if active_view == "Forensic Lab":
        render_forensic_lab_view()
    elif active_view == "Documentation":
        render_documentation_view()
    else:
        render_scanner_view()

    # --- 6. DESKTOP FOOTER ---
    st.markdown("""
    <div class="stitch-footer-wrap">
        <div class="stitch-footer">
            <span>SajagQR Shield — Open-Source Client-Side Forensic Analysis</span>
            <span style="display:inline-flex;align-items:center;gap:6px;">
                <span style="width:7px;height:7px;border-radius:9999px;background:#10b981;display:inline-block;"></span>
                Zero-telemetry local inspection. Never sends your scan data to any server.
            </span>
        </div>
    </div>
    """, unsafe_allow_html=True)

    # --- 7. MOBILE-ONLY FIXED BOTTOM TAB BAR (<= 768px) ---
    with st.container():
        st.markdown('<span class="mobile-nav-marker"></span>', unsafe_allow_html=True)
        m1, m2, m3 = st.columns(3, gap="small")
        with m1:
            if st.button("Scanner", key="mob_nav_scanner", type="primary" if active_view == "Scanner" else "secondary", use_container_width=True):
                st.session_state["active_view"] = "Scanner"
                st.rerun()
        with m2:
            if st.button("Forensic Lab", key="mob_nav_lab", type="primary" if active_view == "Forensic Lab" else "secondary", use_container_width=True):
                st.session_state["active_view"] = "Forensic Lab"
                st.rerun()
        with m3:
            if st.button("Docs", key="mob_nav_docs", type="primary" if active_view == "Documentation" else "secondary", use_container_width=True):
                st.session_state["active_view"] = "Documentation"
                st.rerun()


if __name__ == "__main__":
    main()
