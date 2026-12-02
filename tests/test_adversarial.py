"""Adversarial security & robustness test suite for SajagQR Shield."""

import html
import time
from types import SimpleNamespace

import cv2
import numpy as np
import pytest

from app import (
    _select_highest_risk_qr,
    evaluate_threat,
    parse_nepalqr_emvco,
    safe_decode_qr,
    verify_emvco_crc,
)


class TestXSSAndInjectionInEMVCo:
    """Ensure malicious HTML/JS in Tag 59/60 cannot survive UI sanitization."""

    @pytest.mark.parametrize(
        "xss_name",
        [
            "<script>alert(1)</script>",
            '<img src=x onerror="fetch(1)">',
            "<svg onload=alert(document.domain)>",
        ],
    )
    def test_xss_in_tag59_is_escaped(self, xss_name):
        body = f"0002010102125802NP59{len(xss_name):02d}{xss_name}6009Kathmandu6304"
        parsed = parse_nepalqr_emvco(body + "0000")
        escaped = html.escape(parsed["Merchant POS Name"])
        assert "<script>" not in escaped
        assert "<img" not in escaped
        assert "<svg" not in escaped
        assert "&lt;" in escaped


class TestTLVBoundaryAndCrashResilience:
    """Truncated, non-numeric, and malformed TLV payloads must never crash."""

    @pytest.mark.parametrize(
        "malformed",
        [
            "",
            "0002015802NP5999ABC",
            "0002015802NP59XXABC",
            "0002015802NP60-5Kathmandu",
            "0002015802NP6304",
            "0002015802NP6304ZZZZ",
            "0002015802NPZZ02AB",
        ],
    )
    def test_malformed_tlv_never_raises(self, malformed):
        parsed = parse_nepalqr_emvco(malformed)
        assert isinstance(parsed, dict)
        assert verify_emvco_crc(malformed) is False
        res = evaluate_threat(malformed)
        assert res.risk_score >= 0

    def test_forged_crc16_flags_critical(self):
        forged = "0002010102125802NP5917Demo Merchant POS6009Kathmandu6304BEEF"
        res = evaluate_threat(forged)
        assert res.verdict == "CRITICAL_FRAUD_RISK"
        assert res.risk_score == 85
        assert "EMVCO_CHECKSUM_TAMPER_DETECTED" in res.flags


class TestDomainAndSchemeSpoofingBypasses:
    """Nested subdomains, userinfo @, naked IPs, and script URIs must be caught."""

    def test_nested_subdomain_spoof_is_critical(self):
        res = evaluate_threat("https://esewa.com.np.evil.com/login")
        assert res.verdict == "CRITICAL_FRAUD_RISK"
        assert "TYPOSQUATTING_TARGETING_ESEWA" in res.flags

    def test_userinfo_authority_spoof_is_critical(self):
        res = evaluate_threat("https://evil.com@esewa.com.np/login")
        assert res.verdict == "CRITICAL_FRAUD_RISK"
        assert "URL_USERINFO_SPOOFING" in res.flags

    def test_percent_encoded_host_is_critical(self):
        res = evaluate_threat("https://esewa%2ecom.evil.top/login")
        assert res.verdict == "CRITICAL_FRAUD_RISK"
        assert "URL_ENCODED_HOST_OBFUSCATION" in res.flags

    def test_punycode_domain_is_critical(self):
        res = evaluate_threat("https://xn--eswa-1ra.com/login")
        assert res.verdict == "CRITICAL_FRAUD_RISK"
        assert "PUNYCODE_HOMOGLYPH_SUSPECT" in res.flags

    def test_naked_ipv4_host_is_critical(self):
        res = evaluate_threat("http://192.168.1.50/pay")
        assert res.verdict == "CRITICAL_FRAUD_RISK"
        assert "NAKED_IP_ADDRESS_HOST" in res.flags

    @pytest.mark.parametrize(
        "uri",
        [
            "JaVaScRiPt:alert(document.cookie)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "file:///etc/passwd",
        ],
    )
    def test_dangerous_uri_schemes_are_critical(self, uri):
        res = evaluate_threat(uri)
        assert res.verdict == "CRITICAL_FRAUD_RISK"
        assert "DANGEROUS_URI_SCHEME" in res.flags

    @pytest.mark.parametrize("uri", ["tel:+9779800000000", "smsto:9800000000:PAY"])
    def test_telecom_dialer_schemes_are_suspicious(self, uri):
        res = evaluate_threat(uri)
        assert res.verdict == "SUSPICIOUS_UNVERIFIED"
        assert "TELECOM_DIALER_URI" in res.flags


class TestWifiAndDropperVectors:
    """Open Wi-Fi QRs and mobile binary droppers must be flagged."""

    @pytest.mark.parametrize(
        "wifi_qr",
        [
            "WIFI:T:nopass;S:Free_Nepal_WiFi;;",
            "WIFI:T:WEP;S:LegacyRouter;P:12345;;",
            "WIFI:S:ImplicitOpenNet;;",
        ],
    )
    def test_open_or_wep_wifi_qr_is_critical(self, wifi_qr):
        res = evaluate_threat(wifi_qr)
        assert res.verdict == "CRITICAL_FRAUD_RISK"
        assert "INSECURE_OPEN_WIFI_QR" in res.flags

    def test_wpa_wifi_qr_is_low_risk(self):
        res = evaluate_threat("WIFI:T:WPA;S:CoffeeShop;P:SecurePass123;;")
        assert res.verdict == "LOW_RISK"
        assert "WPA_ENCRYPTED_WIFI_QR" in res.flags

    @pytest.mark.parametrize(
        "dropper_url",
        [
            "https://cdn-update.top/f1soft-kyc.apk",
            "https://portal-sync.xyz/wallet.ipa",
            "https://mdm-enroll.info/profile.mobileconfig",
        ],
    )
    def test_mobile_binary_dropper_is_critical(self, dropper_url):
        res = evaluate_threat(dropper_url)
        assert res.verdict == "CRITICAL_FRAUD_RISK"
        assert "MOBILE_BINARY_DROPPER_URL" in res.flags


class TestMultiQRAndDecompressionDefense:
    """Polyglot QR selection and oversized image rejection."""

    def test_polyglot_qr_selects_highest_risk_payload(self):
        benign = SimpleNamespace(data=b"https://esewa.com.np/")
        malicious = SimpleNamespace(data=b"https://esewa-verify.top/wallet.apk")
        selected = _select_highest_risk_qr([benign, malicious])
        assert selected == "https://esewa-verify.top/wallet.apk"

    def test_oversized_image_is_rejected_safely(self):
        huge = np.zeros((4200, 4200, 3), dtype=np.uint8)
        ok, encoded = cv2.imencode(".png", huge)
        assert ok
        assert safe_decode_qr(encoded.tobytes()) is None


class TestAdversarialReDoS:
    """Ensure 50,000-character inputs evaluate in linear time."""

    @pytest.mark.parametrize(
        "payload",
        [
            "WIFI:T:WPA;" + ("A" * 50_000),
            "https://example.com/" + ("a" * 50_000) + ".apk",
            "javascript:" + ("x" * 50_000),
        ],
    )
    def test_large_payload_evaluates_under_half_second(self, payload):
        start = time.perf_counter()
        evaluate_threat(payload)
        assert time.perf_counter() - start < 0.5
