"""
SQLite Database Layer for QRShield Pro — Fake QR Code Detection System.
Handles schema creation, default seed data, system settings, threat rules,
scan logs, IP checks, incident reports, admin accounts, and audit logs.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

DEFAULT_DB_PATH = Path(
    os.environ.get(
        "QRSHIELD_DB_PATH",
        str(Path(__file__).resolve().parent / "qrshield.db"),
    )
)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def hash_password(password: str, salt: str | None = None) -> str:
    """Hash a password using salted PBKDF2-HMAC-SHA256."""
    actual_salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        actual_salt.encode("utf-8"),
        200_000,
    ).hex()
    return f"pbkdf2_sha256${actual_salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2 hash."""
    try:
        algo, salt, digest = stored_hash.split("$", 2)
    except ValueError:
        return False
    if algo != "pbkdf2_sha256":
        return False
    candidate = hash_password(password, salt)
    return hmac.compare_digest(candidate, stored_hash)


DEFAULT_SETTINGS: dict[str, str] = {
    "maintenance_mode": "false",
    "maintenance_title": "System Under Scheduled Maintenance",
    "maintenance_message": (
        "QRShield security nodes are currently undergoing threat database upgrades "
        "and engine calibration. Please check back shortly."
    ),
    "maintenance_eta": "30 Minutes",
    "safe_max_score": "25",
    "suspicious_max_score": "59",
    "auto_block_malicious": "true",
    "auto_redirect_safe": "false",
    "allow_suspicious_proceed": "true",
    "enable_tls_check": "true",
    "enable_dns_check": "true",
    "enable_ip_geo_check": "true",
    "enable_shortener_unroll": "true",
    "enable_homograph_check": "true",
    "enable_upi_check": "true",
}

DEFAULT_THREAT_RULES: list[tuple[str, str, str, int, str]] = [
    # Whitelist trusted domains
    ("whitelist", "google.com", "Trusted Platform", 0, "Verified Google domain"),
    ("whitelist", "github.com", "Trusted Platform", 0, "Verified GitHub domain"),
    ("whitelist", "wikipedia.org", "Trusted Platform", 0, "Verified Wikipedia domain"),
    ("whitelist", "npci.org.in", "Trusted Banking/UPI", 0, "National Payments Corporation of India"),
    ("whitelist", "sbi.co.in", "Trusted Banking/UPI", 0, "State Bank of India official portal"),
    ("whitelist", "hdfcbank.com", "Trusted Banking/UPI", 0, "HDFC Bank official portal"),
    # Blacklist known phishing / demo threats
    ("blacklist", "evil-site.example", "Phishing Demo", 85, "Known quishing demonstration host"),
    ("blacklist", "phish-login-secure.xyz", "Phishing", 90, "Credential harvesting domain"),
    ("blacklist", "claim-upi-refund.top", "Fake Payment", 90, "Fake UPI refund scam portal"),
    ("blacklist", "kyc-update-alert.tk", "Banking Scam", 90, "Fake KYC suspension lure"),
    # Suspicious TLDs
    ("tld", ".tk", "High-Risk TLD", 20, "Frequently abused free TLD"),
    ("tld", ".ml", "High-Risk TLD", 20, "Frequently abused free TLD"),
    ("tld", ".ga", "High-Risk TLD", 20, "Frequently abused free TLD"),
    ("tld", ".cf", "High-Risk TLD", 20, "Frequently abused free TLD"),
    ("tld", ".gq", "High-Risk TLD", 20, "Frequently abused free TLD"),
    ("tld", ".xyz", "Elevated-Risk TLD", 12, "Commonly used in disposable phishing sites"),
    ("tld", ".top", "Elevated-Risk TLD", 15, "Commonly used in scam campaigns"),
    ("tld", ".click", "Elevated-Risk TLD", 15, "High-abuse marketing/phishing TLD"),
    ("tld", ".loan", "Elevated-Risk TLD", 15, "Commonly used in financial lures"),
    # Phishing Keywords
    ("keyword", "login", "Credential Lure", 10, "Requests authentication"),
    ("keyword", "verify", "Credential Lure", 10, "Account verification social engineering"),
    ("keyword", "kyc", "Financial Scam", 15, "KYC update scam indicator"),
    ("keyword", "otp", "Financial Scam", 15, "OTP harvesting lure"),
    ("keyword", "urgent", "Urgency Lure", 10, "Artificial urgency pressure"),
    ("keyword", "suspended", "Urgency Lure", 12, "Account suspension scare tactic"),
    ("keyword", "refund", "Payment Scam", 12, "Fake refund lure"),
    ("keyword", "reward", "Prize Scam", 10, "Fake reward/cashback lure"),
    ("keyword", "claim", "Prize Scam", 10, "Fake claim portal"),
    ("keyword", "bank", "Brand Impersonation", 10, "Generic banking lure"),
    ("keyword", "wallet", "Financial Scam", 10, "Wallet drain lure"),
    ("keyword", "password", "Credential Lure", 12, "Password reset lure"),
]


class Database:
    """Thread-safe SQLite database wrapper for QRShield Pro."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Yield a SQLite connection with Row factory and auto-commit/rollback."""
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        """Create database tables and seed initial configuration if empty."""
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS admins (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'superadmin',
                    created_at TEXT NOT NULL,
                    last_login TEXT
                );

                CREATE TABLE IF NOT EXISTS system_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS threat_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_type TEXT NOT NULL CHECK(rule_type IN ('blacklist', 'whitelist', 'keyword', 'tld')),
                    pattern TEXT NOT NULL,
                    category TEXT NOT NULL DEFAULT 'General',
                    severity_points INTEGER NOT NULL DEFAULT 20,
                    notes TEXT DEFAULT '',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_by TEXT DEFAULT 'system',
                    created_at TEXT NOT NULL,
                    UNIQUE(rule_type, pattern)
                );

                CREATE TABLE IF NOT EXISTS scan_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_uid TEXT UNIQUE NOT NULL,
                    source_type TEXT NOT NULL,
                    raw_payload TEXT NOT NULL,
                    payload_type TEXT NOT NULL,
                    domain TEXT DEFAULT '',
                    resolved_ip TEXT DEFAULT '',
                    risk_score INTEGER NOT NULL,
                    verdict TEXT NOT NULL CHECK(verdict IN ('SAFE', 'SUSPICIOUS', 'MALICIOUS')),
                    action_taken TEXT NOT NULL DEFAULT 'INSPECTED',
                    findings_json TEXT NOT NULL DEFAULT '[]',
                    tls_info_json TEXT NOT NULL DEFAULT '{}',
                    ip_info_json TEXT NOT NULL DEFAULT '{}',
                    client_ip TEXT DEFAULT '',
                    user_agent TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ip_checks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_input TEXT NOT NULL,
                    resolved_ip TEXT NOT NULL,
                    is_private INTEGER NOT NULL DEFAULT 0,
                    country TEXT DEFAULT 'Unknown',
                    region TEXT DEFAULT '',
                    city TEXT DEFAULT '',
                    isp TEXT DEFAULT 'Unknown',
                    asn TEXT DEFAULT '',
                    reverse_dns TEXT DEFAULT '',
                    risk_score INTEGER NOT NULL DEFAULT 0,
                    verdict TEXT NOT NULL DEFAULT 'SAFE',
                    flags_json TEXT NOT NULL DEFAULT '[]',
                    checked_by_ip TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incident_reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    payload TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    reporter_email TEXT DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN', 'REVIEWED', 'BLACKLISTED', 'DISMISSED')),
                    admin_note TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    admin_username TEXT NOT NULL,
                    action TEXT NOT NULL,
                    details TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_scan_logs_verdict ON scan_logs(verdict);
                CREATE INDEX IF NOT EXISTS idx_scan_logs_created ON scan_logs(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_threat_rules_type ON threat_rules(rule_type, is_active);
                """
            )
            self._seed_defaults(conn)

    def _seed_defaults(self, conn: sqlite3.Connection) -> None:
        now = utc_now_iso()

        # Default admin account (admin / Admin@123)
        existing_admin = conn.execute("SELECT COUNT(*) AS c FROM admins").fetchone()["c"]
        if existing_admin == 0:
            default_pw = os.environ.get("QRSHIELD_ADMIN_PASSWORD", "Admin@123")
            conn.execute(
                "INSERT INTO admins (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                ("admin", hash_password(default_pw), "superadmin", now),
            )

        # System settings
        for key, val in DEFAULT_SETTINGS.items():
            conn.execute(
                "INSERT OR IGNORE INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)",
                (key, val, now),
            )

        # Seed threat rules only if table is completely empty
        existing_rules = conn.execute("SELECT COUNT(*) AS c FROM threat_rules").fetchone()["c"]
        if existing_rules == 0:
            for rule_type, pattern, category, points, notes in DEFAULT_THREAT_RULES:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO threat_rules
                    (rule_type, pattern, category, severity_points, notes, is_active, created_by, created_at)
                    VALUES (?, ?, ?, ?, ?, 1, 'system', ?)
                    """,
                    (rule_type, pattern.lower(), category, points, notes, now),
                )

    # ------------------------------------------------------------------
    # Settings Helpers
    # ------------------------------------------------------------------
    def get_settings(self) -> dict[str, Any]:
        """Return all system settings parsed into appropriate types."""
        with self.connect() as conn:
            rows = conn.execute("SELECT key, value FROM system_settings").fetchall()
        raw = {r["key"]: r["value"] for r in rows}
        merged = {**DEFAULT_SETTINGS, **raw}
        bool_keys = {
            "maintenance_mode",
            "auto_block_malicious",
            "auto_redirect_safe",
            "allow_suspicious_proceed",
            "enable_tls_check",
            "enable_dns_check",
            "enable_ip_geo_check",
            "enable_shortener_unroll",
            "enable_homograph_check",
            "enable_upi_check",
        }
        int_keys = {"safe_max_score", "suspicious_max_score"}
        parsed: dict[str, Any] = {}
        for k, v in merged.items():
            if k in bool_keys:
                parsed[k] = str(v).lower() in ("1", "true", "yes", "on")
            elif k in int_keys:
                try:
                    parsed[k] = int(v)
                except ValueError:
                    parsed[k] = int(DEFAULT_SETTINGS[k])
            else:
                parsed[k] = v
        return parsed

    def update_settings(self, updates: dict[str, Any], admin_username: str = "admin") -> dict[str, Any]:
        """Persist settings updates and log an admin audit entry."""
        now = utc_now_iso()
        with self.connect() as conn:
            for key, val in updates.items():
                if key not in DEFAULT_SETTINGS:
                    continue
                str_val = str(val).lower() if isinstance(val, bool) else str(val)
                conn.execute(
                    """
                    INSERT INTO system_settings (key, value, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                    """,
                    (key, str_val, now),
                )
            conn.execute(
                "INSERT INTO audit_logs (admin_username, action, details, created_at) VALUES (?, ?, ?, ?)",
                (admin_username, "UPDATE_SETTINGS", json.dumps(updates), now),
            )
        return self.get_settings()

    # ------------------------------------------------------------------
    # Threat Rules Helpers
    # ------------------------------------------------------------------
    def list_rules(self, rule_type: str | None = None, active_only: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM threat_rules WHERE 1=1"
        params: list[Any] = []
        if rule_type:
            query += " AND rule_type = ?"
            params.append(rule_type)
        if active_only:
            query += " AND is_active = 1"
        query += " ORDER BY id DESC"
        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def add_rule(
        self,
        rule_type: str,
        pattern: str,
        category: str,
        severity_points: int,
        notes: str,
        admin_username: str,
    ) -> dict[str, Any]:
        clean_pattern = pattern.strip().lower()
        if not clean_pattern:
            raise ValueError("Pattern cannot be empty")
        if rule_type not in ("blacklist", "whitelist", "keyword", "tld"):
            raise ValueError("Invalid rule_type")
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO threat_rules
                (rule_type, pattern, category, severity_points, notes, is_active, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (rule_type, clean_pattern, category.strip() or "Custom", int(severity_points), notes.strip(), admin_username, now),
            )
            rule_id = cur.lastrowid
            conn.execute(
                "INSERT INTO audit_logs (admin_username, action, details, created_at) VALUES (?, ?, ?, ?)",
                (admin_username, "ADD_RULE", f"{rule_type}: {clean_pattern} ({severity_points} pts)", now),
            )
            row = conn.execute("SELECT * FROM threat_rules WHERE id = ?", (rule_id,)).fetchone()
        return dict(row)

    def toggle_rule(self, rule_id: int, admin_username: str) -> dict[str, Any] | None:
        now = utc_now_iso()
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM threat_rules WHERE id = ?", (rule_id,)).fetchone()
            if not row:
                return None
            new_state = 0 if row["is_active"] else 1
            conn.execute("UPDATE threat_rules SET is_active = ? WHERE id = ?", (new_state, rule_id))
            conn.execute(
                "INSERT INTO audit_logs (admin_username, action, details, created_at) VALUES (?, ?, ?, ?)",
                (admin_username, "TOGGLE_RULE", f"Rule #{rule_id} ({row['pattern']}) -> active={new_state}", now),
            )
            updated = conn.execute("SELECT * FROM threat_rules WHERE id = ?", (rule_id,)).fetchone()
        return dict(updated)

    def delete_rule(self, rule_id: int, admin_username: str) -> bool:
        now = utc_now_iso()
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM threat_rules WHERE id = ?", (rule_id,)).fetchone()
            if not row:
                return False
            conn.execute("DELETE FROM threat_rules WHERE id = ?", (rule_id,))
            conn.execute(
                "INSERT INTO audit_logs (admin_username, action, details, created_at) VALUES (?, ?, ?, ?)",
                (admin_username, "DELETE_RULE", f"Deleted rule #{rule_id}: {row['rule_type']}={row['pattern']}", now),
            )
        return True

    # ------------------------------------------------------------------
    # Scan Logs Helpers
    # ------------------------------------------------------------------
    def record_scan(self, data: dict[str, Any]) -> dict[str, Any]:
        scan_uid = data.get("scan_uid") or uuid.uuid4().hex[:12]
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO scan_logs (
                    scan_uid, source_type, raw_payload, payload_type, domain, resolved_ip,
                    risk_score, verdict, action_taken, findings_json, tls_info_json,
                    ip_info_json, client_ip, user_agent, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_uid,
                    data.get("source_type", "url"),
                    data.get("raw_payload", ""),
                    data.get("payload_type", "TEXT"),
                    data.get("domain", ""),
                    data.get("resolved_ip", ""),
                    int(data.get("risk_score", 0)),
                    data.get("verdict", "SAFE"),
                    data.get("action_taken", "INSPECTED"),
                    json.dumps(data.get("findings", [])),
                    json.dumps(data.get("tls_info", {})),
                    json.dumps(data.get("ip_info", {})),
                    data.get("client_ip", ""),
                    data.get("user_agent", "")[:240],
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM scan_logs WHERE scan_uid = ?", (scan_uid,)).fetchone()
        return self._hydrate_scan(row)

    def get_scan(self, scan_uid: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM scan_logs WHERE scan_uid = ?", (scan_uid,)).fetchone()
        return self._hydrate_scan(row) if row else None

    def update_scan_action(self, scan_uid: str, action_taken: str) -> None:
        with self.connect() as conn:
            conn.execute("UPDATE scan_logs SET action_taken = ? WHERE scan_uid = ?", (action_taken, scan_uid))

    def list_scans(self, limit: int = 50, verdict: str | None = None, search: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM scan_logs WHERE 1=1"
        params: list[Any] = []
        if verdict and verdict in ("SAFE", "SUSPICIOUS", "MALICIOUS"):
            query += " AND verdict = ?"
            params.append(verdict)
        if search:
            like = f"%{search.strip()}%"
            query += " AND (raw_payload LIKE ? OR domain LIKE ? OR resolved_ip LIKE ?)"
            params.extend([like, like, like])
        query += " ORDER BY id DESC LIMIT ?"
        params.append(int(limit))
        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._hydrate_scan(r) for r in rows]

    @staticmethod
    def _hydrate_scan(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["findings"] = json.loads(d.pop("findings_json", "[]") or "[]")
        d["tls_info"] = json.loads(d.pop("tls_info_json", "{}") or "{}")
        d["ip_info"] = json.loads(d.pop("ip_info_json", "{}") or "{}")
        return d

    # ------------------------------------------------------------------
    # IP Checks Helpers
    # ------------------------------------------------------------------
    def record_ip_check(self, data: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO ip_checks (
                    target_input, resolved_ip, is_private, country, region, city,
                    isp, asn, reverse_dns, risk_score, verdict, flags_json, checked_by_ip, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    data.get("target_input", ""),
                    data.get("resolved_ip", ""),
                    1 if data.get("is_private") else 0,
                    data.get("country", "Unknown"),
                    data.get("region", ""),
                    data.get("city", ""),
                    data.get("isp", "Unknown"),
                    data.get("asn", ""),
                    data.get("reverse_dns", ""),
                    int(data.get("risk_score", 0)),
                    data.get("verdict", "SAFE"),
                    json.dumps(data.get("flags", [])),
                    data.get("checked_by_ip", ""),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM ip_checks WHERE id = ?", (cur.lastrowid,)).fetchone()
        return self._hydrate_ip_check(row)

    def list_ip_checks(self, limit: int = 30) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM ip_checks ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
        return [self._hydrate_ip_check(r) for r in rows]

    @staticmethod
    def _hydrate_ip_check(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["is_private"] = bool(d["is_private"])
        d["flags"] = json.loads(d.pop("flags_json", "[]") or "[]")
        return d

    # ------------------------------------------------------------------
    # Incident Reports Helpers
    # ------------------------------------------------------------------
    def create_report(self, payload: str, description: str, reporter_email: str = "") -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO incident_reports (payload, description, reporter_email, status, created_at)
                VALUES (?, ?, ?, 'OPEN', ?)
                """,
                (payload.strip(), description.strip(), reporter_email.strip(), now),
            )
            row = conn.execute("SELECT * FROM incident_reports WHERE id = ?", (cur.lastrowid,)).fetchone()
        return dict(row)

    def list_reports(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM incident_reports ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
        return [dict(r) for r in rows]

    def update_report_status(
        self, report_id: int, status: str, admin_note: str, admin_username: str
    ) -> dict[str, Any] | None:
        if status not in ("OPEN", "REVIEWED", "BLACKLISTED", "DISMISSED"):
            raise ValueError("Invalid report status")
        now = utc_now_iso()
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM incident_reports WHERE id = ?", (report_id,)).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE incident_reports SET status = ?, admin_note = ? WHERE id = ?",
                (status, admin_note.strip(), report_id),
            )
            conn.execute(
                "INSERT INTO audit_logs (admin_username, action, details, created_at) VALUES (?, ?, ?, ?)",
                (admin_username, "UPDATE_REPORT", f"Report #{report_id} -> {status}", now),
            )
            updated = conn.execute("SELECT * FROM incident_reports WHERE id = ?", (report_id,)).fetchone()
        return dict(updated)

    # ------------------------------------------------------------------
    # Admin Auth & Audit Helpers
    # ------------------------------------------------------------------
    def authenticate_admin(self, username: str, password: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM admins WHERE username = ?", (username.strip(),)).fetchone()
            if not row or not verify_password(password, row["password_hash"]):
                return None
            now = utc_now_iso()
            conn.execute("UPDATE admins SET last_login = ? WHERE id = ?", (now, row["id"]))
            conn.execute(
                "INSERT INTO audit_logs (admin_username, action, details, created_at) VALUES (?, ?, ?, ?)",
                (row["username"], "ADMIN_LOGIN", "Authenticated successfully", now),
            )
        return {"id": row["id"], "username": row["username"], "role": row["role"]}

    def change_admin_password(self, username: str, current_pw: str, new_pw: str) -> bool:
        if len(new_pw) < 6:
            raise ValueError("New password must be at least 6 characters")
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM admins WHERE username = ?", (username,)).fetchone()
            if not row or not verify_password(current_pw, row["password_hash"]):
                return False
            now = utc_now_iso()
            conn.execute(
                "UPDATE admins SET password_hash = ? WHERE id = ?",
                (hash_password(new_pw), row["id"]),
            )
            conn.execute(
                "INSERT INTO audit_logs (admin_username, action, details, created_at) VALUES (?, ?, ?, ?)",
                (username, "CHANGE_PASSWORD", "Admin password updated", now),
            )
        return True

    def create_admin(self, username: str, password: str, role: str, creator: str) -> dict[str, Any]:
        clean_user = username.strip()
        if len(clean_user) < 3 or len(password) < 6:
            raise ValueError("Username >= 3 chars and password >= 6 chars required")
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                "INSERT INTO admins (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                (clean_user, hash_password(password), role, now),
            )
            conn.execute(
                "INSERT INTO audit_logs (admin_username, action, details, created_at) VALUES (?, ?, ?, ?)",
                (creator, "CREATE_ADMIN", f"Created admin user '{clean_user}' ({role})", now),
            )
            row = conn.execute(
                "SELECT id, username, role, created_at, last_login FROM admins WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
        return dict(row)

    def list_admins(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT id, username, role, created_at, last_login FROM admins ORDER BY id ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def list_audit_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (int(limit),)
            ).fetchall()
        return [dict(r) for r in rows]

    def get_dashboard_stats(self) -> dict[str, Any]:
        with self.connect() as conn:
            total_scans = conn.execute("SELECT COUNT(*) AS c FROM scan_logs").fetchone()["c"]
            safe_count = conn.execute("SELECT COUNT(*) AS c FROM scan_logs WHERE verdict='SAFE'").fetchone()["c"]
            suspicious_count = conn.execute(
                "SELECT COUNT(*) AS c FROM scan_logs WHERE verdict='SUSPICIOUS'"
            ).fetchone()["c"]
            malicious_count = conn.execute(
                "SELECT COUNT(*) AS c FROM scan_logs WHERE verdict='MALICIOUS'"
            ).fetchone()["c"]
            blocked_returned = conn.execute(
                "SELECT COUNT(*) AS c FROM scan_logs WHERE action_taken='BLOCKED_RETURNED'"
            ).fetchone()["c"]
            total_ip_checks = conn.execute("SELECT COUNT(*) AS c FROM ip_checks").fetchone()["c"]
            open_reports = conn.execute(
                "SELECT COUNT(*) AS c FROM incident_reports WHERE status='OPEN'"
            ).fetchone()["c"]
            active_rules = conn.execute(
                "SELECT COUNT(*) AS c FROM threat_rules WHERE is_active=1"
            ).fetchone()["c"]
        return {
            "total_scans": total_scans,
            "safe_count": safe_count,
            "suspicious_count": suspicious_count,
            "malicious_count": malicious_count,
            "blocked_returned": blocked_returned,
            "total_ip_checks": total_ip_checks,
            "open_reports": open_reports,
            "active_rules": active_rules,
        }
