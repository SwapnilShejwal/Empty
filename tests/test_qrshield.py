"""Automated unit and integration tests for QRShield Pro."""

from __future__ import annotations

import socket
import sys
import threading
import time
from pathlib import Path

import pytest
import requests
import uvicorn

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from database import Database
from ip_checker import analyze_ip_or_host
from qr_decoder import decode_qr_bytes, generate_qr_png
from security_engine import analyze_qr_payload


@pytest.fixture()
def temp_db(tmp_path: Path) -> Database:
    db = Database(db_path=tmp_path / "test_qrshield.db")
    # Disable external network lookups for deterministic offline tests
    db.update_settings(
        {
            "enable_tls_check": False,
            "enable_dns_check": False,
            "enable_ip_geo_check": False,
            "enable_shortener_unroll": False,
        },
        admin_username="test_setup",
    )
    return db


class LiveClient:
    """Thin requests.Session wrapper pointing at a temporary live Uvicorn server."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.session = requests.Session()

    def get(self, path: str, **kwargs):
        return self.session.get(f"{self.base_url}{path}", **kwargs)

    def post(self, path: str, **kwargs):
        return self.session.post(f"{self.base_url}{path}", **kwargs)

    def delete(self, path: str, **kwargs):
        return self.session.delete(f"{self.base_url}{path}", **kwargs)


@pytest.fixture()
def client(tmp_path: Path):
    app = create_app(db_path=tmp_path / "test_app.db")
    app.state.db.update_settings(
        {
            "enable_tls_check": False,
            "enable_dns_check": False,
            "enable_ip_geo_check": False,
            "enable_shortener_unroll": False,
        },
        admin_username="test_setup",
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    for _ in range(40):
        try:
            r = requests.get(f"{base_url}/health", timeout=0.5)
            if r.status_code == 200:
                break
        except Exception:
            time.sleep(0.1)

    yield LiveClient(base_url)

    server.should_exit = True
    thread.join(timeout=3)


def test_qr_generate_and_decode_roundtrip():
    payload = "https://www.google.com/search?q=qrshield"
    png_bytes = generate_qr_png(payload)
    decoded, stage = decode_qr_bytes(png_bytes)
    assert decoded == payload
    assert stage != "not_detected"


def test_security_engine_verdicts(temp_db: Database):
    # 1. Safe whitelisted URL
    safe = analyze_qr_payload("https://www.google.com", temp_db)
    assert safe["verdict"] == "SAFE"
    assert safe["navigation_policy"] == "ALLOW"

    # 2. Suspicious shortener (HTTP +22 + shortener +26 = 48 -> SUSPICIOUS 26..59)
    susp = analyze_qr_payload("http://bit.ly/3xDemoTest", temp_db)
    assert susp["verdict"] == "SUSPICIOUS"
    assert susp["navigation_policy"] == "ALLOW_WITH_WARNING"

    # 3. Malicious raw IP + phishing keywords
    mal = analyze_qr_payload("http://192.168.1.50/sbi-kyc-login/verify", temp_db)
    assert mal["verdict"] == "MALICIOUS"
    assert mal["navigation_policy"] == "BLOCK_AND_RETURN"
    assert mal["risk_score"] >= 60

    # 4. Lookalike / Homograph + suspicious TLD + login keyword
    lookalike = analyze_qr_payload("https://paypa1-verify.xyz/login", temp_db)
    assert lookalike["verdict"] == "MALICIOUS"

    # 5. Fake UPI refund lure
    upi_scam = analyze_qr_payload(
        "upi://pay?pa=refund99@ybl&pn=ClaimPrize&am=4999&tn=LotteryRefund",
        temp_db,
    )
    assert upi_scam["verdict"] == "MALICIOUS"


def test_ip_checker_private_and_blacklist(temp_db: Database):
    priv = analyze_ip_or_host("192.168.1.10", temp_db, enable_geo=False)
    assert priv["is_private"] is True
    assert priv["verdict"] in ("SUSPICIOUS", "MALICIOUS")

    bl = analyze_ip_or_host("evil-site.example", temp_db, enable_geo=False)
    assert bl["verdict"] == "MALICIOUS"
    assert bl["risk_score"] >= 60


def test_end_to_end_scan_redirect_and_bounce_back(client: LiveClient):
    # Public home page loads
    r_home = client.get("/")
    assert r_home.status_code == 200
    assert "QRShield Pro" in r_home.text

    # Upload QR image -> Safe
    safe_png = generate_qr_png("https://www.google.com")
    r_up = client.post(
        "/api/scan/image",
        files={"file": ("safe.png", safe_png, "image/png")},
        data={"source_type": "image"},
    )
    assert r_up.status_code == 200
    safe_data = r_up.json()
    assert safe_data["detected"] is True
    assert safe_data["verdict"] == "SAFE"

    # Safe /go/{uid} renders safe redirect page
    r_go_safe = client.get(f"/go/{safe_data['scan_uid']}", allow_redirects=False)
    assert r_go_safe.status_code == 200
    assert "VERIFIED SAFE" in r_go_safe.text

    # Suspicious /go/{uid} renders caution interstitial taking user to site
    r_susp = client.post("/api/scan/payload", json={"payload": "http://bit.ly/demo123"})
    susp_uid = r_susp.json()["scan_uid"]
    r_go_susp = client.get(f"/go/{susp_uid}", allow_redirects=False)
    assert r_go_susp.status_code == 200
    assert "Proceed to Website" in r_go_susp.text

    # Malicious /go/{uid} bounces BACK to /?blocked_scan={uid} and shows popup!
    r_mal = client.post(
        "/api/scan/payload",
        json={"payload": "http://192.168.1.99/login/verify"},
    )
    mal_uid = r_mal.json()["scan_uid"]
    r_go_mal = client.get(f"/go/{mal_uid}", allow_redirects=False)
    assert r_go_mal.status_code == 302
    assert f"/?blocked_scan={mal_uid}" in r_go_mal.headers["location"]

    r_bounced = client.get(r_go_mal.headers["location"])
    assert r_bounced.status_code == 200
    assert "modal-backdrop open" in r_bounced.text
    assert "FAKE / MALICIOUS LINK BLOCKED!" in r_bounced.text


def test_admin_auth_rules_and_maintenance_mode(client: LiveClient):
    # Unauthenticated admin API should fail with 401
    assert client.get("/api/admin/overview").status_code == 401

    # Login as seeded admin
    r_login = client.post(
        "/admin/login",
        data={"username": "admin", "password": "Admin@123"},
        allow_redirects=False,
    )
    assert r_login.status_code == 302
    assert r_login.headers["location"] == "/admin"

    # Turn ON Under Maintenance mode
    r_maint = client.post(
        "/api/admin/settings",
        json={
            "maintenance_mode": True,
            "maintenance_title": "Maintenance Test",
            "maintenance_message": "Upgrading DB",
            "maintenance_eta": "10 mins",
        },
    )
    assert r_maint.status_code == 200
    assert r_maint.json()["settings"]["maintenance_mode"] is True

    # Public routes return 503 Maintenance Page
    r_pub = client.get("/")
    assert r_pub.status_code == 503
    assert "Maintenance Test" in r_pub.text
    assert client.post("/api/scan/payload", json={"payload": "https://google.com"}).status_code == 503

    # Admin Panel remains accessible!
    assert client.get("/admin").status_code == 200

    # Turn OFF Maintenance mode
    client.post("/api/admin/settings", json={"maintenance_mode": False})
    assert client.get("/").status_code == 200

    # Add & delete custom blacklist rule
    r_rule = client.post(
        "/api/admin/rules",
        json={
            "rule_type": "blacklist",
            "pattern": "bad-qr-scam.example",
            "category": "Test",
            "severity_points": 90,
            "notes": "Unit test block",
        },
    )
    assert r_rule.status_code == 201
    rule_id = r_rule.json()["rule"]["id"]

    # Verify newly blacklisted domain is flagged MALICIOUS
    r_check = client.post("/api/scan/payload", json={"payload": "https://bad-qr-scam.example"})
    assert r_check.json()["verdict"] == "MALICIOUS"

    # Delete rule & submit report & export CSV
    assert client.delete(f"/api/admin/rules/{rule_id}").status_code == 200
    assert client.post("/api/report", json={"payload": "http://bad.test", "description": "fake"}).status_code == 201
    r_csv = client.get("/api/admin/export-scans")
    assert r_csv.status_code == 200
    assert "scan_uid" in r_csv.text
