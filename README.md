# QRShield Pro — Fake QR Code Detection & Cyber Security System

A full-stack **Fake QR Code Detection System** with SQLite database persistence, live webcam & image QR decoding, multi-layer threat intelligence, **IP Address Checker**, **Safe-Guard Redirect & Auto-Bounce-Back Popup**, **Under Maintenance Mode**, and a full **Admin Control Panel**.

## Features

- **QR Code Scanner & Analyzer**:
  - Drag & drop QR image upload (OpenCV multi-stage preprocessing: grayscale, 2x upscale, CLAHE contrast, adaptive threshold, sharpen, inverted)
  - Live Webcam QR scanner
  - Manual URL / UPI / Payload inspector with built-in test cases
- **Safe Redirect & Malicious Bounce-Back Popup (`/go/{scan_uid}`)**:
  - **SAFE**: Redirects cleanly to the verified website.
  - **SUSPICIOUS**: Displays risk breakdown and lets the user proceed to the website with a caution interstitial.
  - **MALICIOUS / FAKE**: Automatically blocks navigation and bounces the user back to `/` with a prominent **Security Alert Popup Modal** explaining every threat indicator.
- **IP Address Checker (`/api/ip-check`)**:
  - Resolves domains or inspects IPv4/IPv6 addresses for private/bogon ranges, reverse DNS (PTR), geolocation, ISP/ASN, proxy/VPN flags, and blacklist matches.
- **SQLite Database (`qrshield.db`)**:
  - Tables: `admins`, `system_settings`, `threat_rules`, `scan_logs`, `ip_checks`, `incident_reports`, `audit_logs`.
- **Admin Panel (`/admin`)**:
  - Default login: `admin` / `Admin@123` (changeable in Admin Panel or via `QRSHIELD_ADMIN_PASSWORD` env var).
  - **Under Maintenance Mode** toggle with custom title, message, and ETA.
  - **Blacklist / Whitelist / Keywords / TLDs** manager.
  - **Security Engine Controls** (risk thresholds, TLS check, DNS check, IP Geo, URL shortener unrolling, homograph/typosquatting, UPI fraud detection).
  - **Scan Logs & Forensics**, CSV export, **Incident Reports Queue**, and **Admin Audit Logs**.

## Run Locally

```bash
python app.py
```

Open `http://127.0.0.1:8000` in your browser, and `http://127.0.0.1:8000/admin` for the Admin Panel.

## Run Tests

```bash
pytest
```
