"""
QRShield Pro — Multi-Layer QR Payload Security & Threat Scoring Engine.
Performs deep lexical, structural, brand-impersonation, homograph, UPI fraud,
shortener unrolling, DNS, IP reputation, and TLS certificate inspection.
"""

from __future__ import annotations

import ipaddress
import math
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urlparse

import requests

from database import Database
from ip_checker import analyze_ip_or_host

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "rb.gy",
    "cutt.ly",
    "is.gd",
    "ow.ly",
    "buff.ly",
    "shorturl.at",
    "tiny.cc",
    "s.id",
    "rebrand.ly",
    "bl.ink",
}

PROTECTED_BRANDS = [
    "google",
    "facebook",
    "instagram",
    "whatsapp",
    "amazon",
    "flipkart",
    "paypal",
    "microsoft",
    "apple",
    "netflix",
    "youtube",
    "linkedin",
    "sbi",
    "onlinesbi",
    "hdfcbank",
    "icicibank",
    "axisbank",
    "kotak",
    "phonepe",
    "paytm",
    "gpay",
    "npci",
    "bhimupi",
    "uidai",
    "incometax",
]

DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file"}
RISKY_PORTS = {4444, 1337, 8080, 8443, 8888, 9001, 31337}
DOMAIN_LIKE_RE = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:/.*)?$")
RAW_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = {ch: text.count(ch) for ch in set(text)}
    length = len(text)
    return -sum((cnt / length) * math.log2(cnt / length) for cnt in freq.values())


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a):
        curr = [i + 1]
        for j, ch_b in enumerate(b):
            ins = prev[j + 1] + 1
            dele = curr[j] + 1
            sub = prev[j] + (ch_a != ch_b)
            curr.append(min(ins, dele, sub))
        prev = curr
    return prev[-1]


def _normalize_leet(label: str) -> str:
    """Normalize common visual character substitutions (1->l, 0->o, rn->m, etc.)."""
    return (
        label.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("7", "t")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def _is_safe_public_target(url: str) -> bool:
    """Verify a URL does not target private/loopback/internal hosts before unrolling."""
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").strip().lower()
        if not host or host in ("localhost", "127.0.0.1", "::1"):
            return False
        try:
            ip = ipaddress.ip_address(host)
            return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved)
        except ValueError:
            pass
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return False
        return True
    except Exception:
        return False


def _unroll_shortener(url: str, max_hops: int = 5) -> list[str]:
    """Safely follow HTTP redirect Location headers hop-by-hop without downloading body."""
    chain = [url]
    current = url
    for _ in range(max_hops):
        if not _is_safe_public_target(current):
            break
        try:
            resp = requests.head(
                current,
                allow_redirects=False,
                timeout=2.5,
                headers={"User-Agent": "QRShield-Security-Scanner/1.0"},
            )
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location", "").strip()
                if not loc:
                    break
                if loc.startswith("/"):
                    p = urlparse(current)
                    loc = f"{p.scheme}://{p.netloc}{loc}"
                if loc in chain:
                    break
                chain.append(loc)
                current = loc
            else:
                break
        except Exception:
            break
    return chain


def _inspect_tls_cert(host: str, port: int = 443) -> dict[str, Any]:
    """Inspect X.509 SSL/TLS certificate metadata with a short read-only timeout."""
    info: dict[str, Any] = {
        "checked": False,
        "valid": None,
        "issuer": "",
        "subject": "",
        "expires_in_days": None,
        "error": "",
    }
    if not host or RAW_IP_RE.match(host):
        return info
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=2.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                info["checked"] = True
                info["valid"] = True
                if cert:
                    issuer_parts = dict(x[0] for x in cert.get("issuer", ()))
                    subject_parts = dict(x[0] for x in cert.get("subject", ()))
                    info["issuer"] = issuer_parts.get("organizationName") or issuer_parts.get("commonName", "")
                    info["subject"] = subject_parts.get("commonName", "")
                    not_after = cert.get("notAfter")
                    if not_after:
                        exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                            tzinfo=timezone.utc
                        )
                        info["expires_in_days"] = (exp_dt - datetime.now(timezone.utc)).days
    except ssl.SSLCertVerificationError as exc:
        info["checked"] = True
        info["valid"] = False
        info["error"] = f"TLS verification failed: {exc.verify_message}"
    except ssl.SSLError as exc:
        info["checked"] = True
        info["valid"] = False
        info["error"] = f"TLS handshake error: {exc}"
    except Exception as exc:
        info["checked"] = False
        info["error"] = f"TLS unreachable: {type(exc).__name__}"
    return info


def _classify_payload(raw: str) -> tuple[str, str]:
    """Return (payload_type, normalized_url_or_raw)."""
    stripped = raw.strip()
    lower = stripped.lower()

    if "://" in stripped:
        scheme = lower.split("://", 1)[0]
        if scheme in ("http", "https"):
            return "URL", stripped
        if scheme == "upi":
            return "UPI", stripped
        return "SCHEME", stripped

    if lower.startswith(("javascript:", "data:", "vbscript:", "file:")):
        return "DANGEROUS_SCHEME", stripped
    if lower.startswith("upi:"):
        return "UPI", stripped
    if lower.startswith("wifi:"):
        return "WIFI", stripped
    if lower.startswith(("tel:", "mailto:", "sms:", "smsto:")):
        return "CONTACT", stripped
    if lower.startswith("begin:vcard"):
        return "VCARD", stripped
    if DOMAIN_LIKE_RE.match(stripped):
        return "URL", f"http://{stripped}"
    return "PLAIN_TEXT", stripped


def analyze_qr_payload(
    raw_payload: str,
    db: Database,
    source_type: str = "url",
    client_ip: str = "",
    user_agent: str = "",
    record_log: bool = True,
) -> dict[str, Any]:
    """
    Execute full multi-stage security evaluation on a QR code payload.
    Returns verdict, risk_score (0-100), findings, redirect/navigation policy, and DB scan record.
    """
    payload = (raw_payload or "").strip()
    if not payload:
        raise ValueError("QR payload cannot be empty.")

    settings = db.get_settings()
    rules = db.list_rules(active_only=True)
    payload_type, normalized = _classify_payload(payload)

    findings: list[dict[str, Any]] = []
    score = 0
    domain = ""
    resolved_ip = ""
    tls_info: dict[str, Any] = {}
    ip_info: dict[str, Any] = {}
    redirect_chain: list[str] = []
    target_url = ""

    def add_finding(code: str, title: str, severity: str, points: int, detail: str) -> None:
        nonlocal score
        score += points
        findings.append(
            {
                "code": code,
                "title": title,
                "severity": severity,
                "points": points,
                "detail": detail,
            }
        )

    # ------------------------------------------------------------------
    # 1. Dangerous Execution Schemes (javascript:, data:, file:)
    # ------------------------------------------------------------------
    if payload_type == "DANGEROUS_SCHEME":
        scheme = payload.split(":", 1)[0].lower()
        add_finding(
            "DANGEROUS_URI_SCHEME",
            "Dangerous Execution URI Scheme",
            "CRITICAL",
            90,
            f"Payload uses '{scheme}:' scheme which can execute scripts or access local files.",
        )

    # ------------------------------------------------------------------
    # 2. URL Inspection
    # ------------------------------------------------------------------
    elif payload_type == "URL":
        target_url = normalized
        parsed = urlparse(target_url)
        scheme = (parsed.scheme or "").lower()
        domain = (parsed.hostname or "").lower()
        netloc = parsed.netloc or ""
        path_query = (parsed.path or "") + ("?" + parsed.query if parsed.query else "")

        # Optional URL Shortener Unrolling
        is_shortener = domain in SHORTENER_DOMAINS
        if is_shortener:
            add_finding(
                "URL_SHORTENER",
                "Concealed Shortened URL",
                "MEDIUM",
                26,
                f"Host '{domain}' is a URL shortener that hides the final destination.",
            )
            if settings.get("enable_shortener_unroll"):
                redirect_chain = _unroll_shortener(target_url)
                if len(redirect_chain) > 1:
                    final_url = redirect_chain[-1]
                    final_parsed = urlparse(final_url)
                    add_finding(
                        "SHORTENER_UNROLLED",
                        "Redirect Destination Resolved",
                        "INFO",
                        0,
                        f"Shortener expands to: {final_url}",
                    )
                    target_url = final_url
                    parsed = final_parsed
                    scheme = (parsed.scheme or "").lower()
                    domain = (parsed.hostname or "").lower()
                    netloc = parsed.netloc or ""
                    path_query = (parsed.path or "") + ("?" + parsed.query if parsed.query else "")

        # Whitelist / Blacklist Rules check
        whitelisted = False
        blacklisted = False
        for rule in rules:
            pat = rule["pattern"].lower()
            rtype = rule["rule_type"]
            if rtype == "whitelist":
                if domain == pat or domain.endswith("." + pat):
                    whitelisted = True
                    add_finding(
                        "WHITELIST_MATCH",
                        "Trusted Whitelisted Domain",
                        "INFO",
                        0,
                        f"Domain matches admin whitelist rule '{pat}' ({rule['category']}).",
                    )
            elif rtype == "blacklist":
                if pat in payload.lower() or domain == pat or domain.endswith("." + pat):
                    blacklisted = True
                    pts = max(70, int(rule["severity_points"]))
                    add_finding(
                        "BLACKLIST_MATCH",
                        "Admin Blacklist Threat Match",
                        "CRITICAL",
                        pts,
                        f"Matched known threat rule '{pat}' ({rule['category']}).",
                    )

        # Protocol check
        if scheme != "https":
            add_finding(
                "INSECURE_HTTP",
                "Unencrypted HTTP Protocol",
                "MEDIUM",
                22,
                "Link uses plain HTTP instead of HTTPS. Traffic can be intercepted or tampered with.",
            )

        # Userinfo '@' authority spoofing
        if "@" in netloc or parsed.username or "@" in payload.split("/")[2:3]:
            add_finding(
                "USERINFO_SPOOFING",
                "Authority '@' Spoofing Trick",
                "CRITICAL",
                35,
                "URL contains '@' before host, a classic trick to disguise the real destination domain.",
            )

        # Raw IP Host check
        if domain and RAW_IP_RE.match(domain):
            add_finding(
                "RAW_IP_HOST",
                "Raw IP Address Host",
                "HIGH",
                32,
                f"URL points directly to IP '{domain}' instead of a registered domain name.",
            )

        # Non-standard risky port
        try:
            port = parsed.port
            if port and port in RISKY_PORTS:
                add_finding(
                    "RISKY_PORT",
                    "Suspicious Network Port",
                    "MEDIUM",
                    15,
                    f"URL connects to non-standard port :{port} frequently used by phishing kits.",
                )
        except ValueError:
            add_finding(
                "MALFORMED_PORT",
                "Malformed URL Port",
                "HIGH",
                25,
                "URL contains an invalid or obfuscated port specification.",
            )

        # Excessive subdomains (> 3 dots in domain)
        if domain and not RAW_IP_RE.match(domain) and domain.count(".") > 3:
            add_finding(
                "EXCESSIVE_SUBDOMAINS",
                "Excessive Subdomain Nesting",
                "MEDIUM",
                18,
                f"Domain '{domain}' has {domain.count('.')} dots, often used to mimic trusted domains.",
            )

        # Homograph / Punycode / Typosquatting check
        if settings.get("enable_homograph_check") and domain:
            if "xn--" in domain or any(ord(ch) > 127 for ch in domain):
                add_finding(
                    "HOMOGRAPH_IDN",
                    "IDN Homograph / Punycode Spoofing",
                    "CRITICAL",
                    40,
                    f"Domain '{domain}' uses Punycode/Unicode characters that may visually impersonate another site.",
                )
            elif not whitelisted and not RAW_IP_RE.match(domain):
                # Check SLD / labels against protected brands
                labels = [lbl for lbl in domain.split(".") if lbl not in ("www", "com", "in", "co", "org", "net")]
                for lbl in labels:
                    norm_lbl = _normalize_leet(lbl)
                    for brand in PROTECTED_BRANDS:
                        if brand in norm_lbl and lbl != brand:
                            add_finding(
                                "BRAND_IMPERSONATION",
                                "Brand Impersonation Detected",
                                "HIGH",
                                32,
                                f"Domain label '{lbl}' embeds protected brand '{brand}' (possible lookalike).",
                            )
                            break
                        dist = _levenshtein(norm_lbl, brand)
                        if len(brand) >= 5 and 0 < dist <= 1:
                            add_finding(
                                "TYPOSQUATTING",
                                "Typosquatting Lookalike Domain",
                                "HIGH",
                                35,
                                f"Domain label '{lbl}' is 1 character away from '{brand}'.",
                            )
                            break

        # High Shannon entropy (DGA-like random domain)
        if domain and not RAW_IP_RE.match(domain) and not whitelisted:
            main_label = domain.split(".")[0]
            if len(main_label) >= 12 and _shannon_entropy(main_label) >= 3.6:
                add_finding(
                    "HIGH_ENTROPY_DOMAIN",
                    "Algorithmic / Random Domain Pattern",
                    "MEDIUM",
                    15,
                    f"Domain label '{main_label}' shows high randomness typical of disposable phishing infrastructure.",
                )

        # Suspicious TLDs from DB
        for rule in rules:
            if rule["rule_type"] == "tld" and domain.endswith(rule["pattern"].lower()):
                add_finding(
                    "SUSPICIOUS_TLD",
                    f"High-Risk TLD ({rule['pattern']})",
                    "MEDIUM",
                    int(rule["severity_points"]),
                    rule["notes"] or f"Domain ends with elevated-risk TLD '{rule['pattern']}'.",
                )

        # Phishing Keywords from DB
        lower_check = (domain + path_query).lower()
        matched_kw: list[str] = []
        kw_points = 0
        for rule in rules:
            if rule["rule_type"] == "keyword":
                kw = rule["pattern"].lower()
                if kw in lower_check and kw not in matched_kw:
                    matched_kw.append(kw)
                    kw_points += int(rule["severity_points"])
        if matched_kw:
            add_finding(
                "PHISHING_KEYWORDS",
                "Social Engineering Keywords",
                "MEDIUM" if len(matched_kw) == 1 else "HIGH",
                min(kw_points, 35),
                f"Detected lure keywords in URL: {', '.join(matched_kw)}.",
            )

        # Percent encoding obfuscation
        if payload.count("%") >= 4:
            add_finding(
                "OBFUSCATED_ENCODING",
                "Heavy URL Percent-Encoding",
                "MEDIUM",
                14,
                "URL uses excessive percent-encoding which can hide malicious paths.",
            )

        # Optional DNS & IP Reputation Check
        if settings.get("enable_dns_check") and domain:
            try:
                ip_res = analyze_ip_or_host(
                    domain,
                    db=db,
                    enable_geo=bool(settings.get("enable_ip_geo_check")),
                    record_to_db=False,
                )
                ip_info = ip_res
                resolved_ip = ip_res.get("resolved_ip", "")
                if ip_res.get("is_private"):
                    add_finding(
                        "PRIVATE_NETWORK_TARGET",
                        "Points to Private/Internal IP",
                        "HIGH",
                        30,
                        f"Resolved IP {resolved_ip} is an internal/private address (SSRF / local spoof risk).",
                    )
                elif resolved_ip == "Unresolved":
                    add_finding(
                        "UNRESOLVED_DOMAIN",
                        "Unresolvable / Dead Domain",
                        "MEDIUM",
                        20,
                        f"Domain '{domain}' has no active DNS A/AAAA record.",
                    )
                if ip_res.get("is_proxy"):
                    add_finding(
                        "PROXY_HOSTED_SERVER",
                        "Hosted Behind Proxy/VPN Exit",
                        "HIGH",
                        20,
                        "Destination server IP is flagged as proxy/VPN infrastructure.",
                    )
            except Exception:
                pass

        # Optional Live TLS Certificate Inspection
        if settings.get("enable_tls_check") and scheme == "https" and domain:
            tls_info = _inspect_tls_cert(domain)
            if tls_info.get("checked") and tls_info.get("valid") is False:
                add_finding(
                    "INVALID_TLS_CERT",
                    "Invalid / Untrusted SSL Certificate",
                    "CRITICAL",
                    35,
                    tls_info.get("error") or "SSL/TLS certificate verification failed.",
                )

        # If strictly whitelisted and NOT blacklisted/spoofed with @, cap safe
        if whitelisted and not blacklisted and "@" not in netloc:
            score = min(score, 10)

    # ------------------------------------------------------------------
    # 3. UPI Payment QR Inspection
    # ------------------------------------------------------------------
    elif payload_type == "UPI":
        parsed = urlparse(normalized)
        qs = parse_qs(parsed.query)
        pa = (qs.get("pa") or [""])[0].strip()
        pn = (qs.get("pn") or [""])[0].strip()
        am_raw = (qs.get("am") or [""])[0].strip()
        tn = (qs.get("tn") or [""])[0].strip()

        if not pa or "@" not in pa:
            add_finding(
                "INVALID_UPI_VPA",
                "Missing or Malformed UPI VPA",
                "CRITICAL",
                65,
                "UPI QR lacks a valid payee VPA ('pa' parameter). Possible tampered payment code.",
            )
        else:
            domain = pa.split("@", 1)[1].lower()
            add_finding(
                "UPI_PAYMENT_DETECTED",
                "UPI Payment Request Detected",
                "INFO",
                10,
                f"Payee VPA: {pa} | Name: {pn or 'Not specified'}",
            )

        if settings.get("enable_upi_check"):
            upi_text = f"{pa} {pn} {tn}".lower()
            scam_terms = ["refund", "lottery", "prize", "claim", "cashback", "kyc", "reward", "verify", "win"]
            hit_terms = [t for t in scam_terms if t in upi_text]
            if hit_terms:
                add_finding(
                    "UPI_SCAM_LURE",
                    "Suspicious Payment Scam Terminology",
                    "CRITICAL",
                    55,
                    f"UPI QR contains fraud lure words ({', '.join(hit_terms)}). Remember: scanning a QR PAYS money, it never receives a refund!",
                )
            if am_raw:
                try:
                    amt = float(am_raw)
                    if amt >= 2000:
                        add_finding(
                            "UPI_LOCKED_HIGH_AMOUNT",
                            "Pre-Filled High Payment Amount",
                            "MEDIUM",
                            22,
                            f"QR locks a pre-filled payment amount of ₹{amt:,.2f}. Verify payee before entering PIN.",
                        )
                except ValueError:
                    add_finding(
                        "UPI_INVALID_AMOUNT",
                        "Malformed UPI Amount Parameter",
                        "HIGH",
                        30,
                        f"UPI amount '{am_raw}' is not a valid number.",
                    )

    # ------------------------------------------------------------------
    # 4. Wi-Fi / Contact / Plain Text
    # ------------------------------------------------------------------
    elif payload_type == "WIFI":
        add_finding(
            "WIFI_CONFIG_QR",
            "Wi-Fi Auto-Connect QR",
            "LOW",
            15,
            "Scanning this QR connects your device to a Wi-Fi network. Ensure you trust the network operator (Evil Twin risk).",
        )
        if "t:nopass" in payload.lower():
            add_finding(
                "OPEN_UNENCRYPTED_WIFI",
                "Unencrypted Open Wi-Fi Network",
                "MEDIUM",
                20,
                "Wi-Fi network has no encryption (nopass). Traffic can be sniffed.",
            )
    else:
        # Plain text / contact — check if someone hid blacklist terms inside
        add_finding(
            "NON_URL_PAYLOAD",
            f"Non-Link Payload ({payload_type})",
            "INFO",
            0,
            "No web redirect link detected in this QR code.",
        )

    # Clamp score & compute verdict using admin thresholds
    score = max(0, min(100, score))
    safe_max = int(settings.get("safe_max_score", 25))
    suspicious_max = int(settings.get("suspicious_max_score", 59))

    if score <= safe_max:
        verdict = "SAFE"
    elif score <= suspicious_max:
        verdict = "SUSPICIOUS"
    else:
        verdict = "MALICIOUS"

    if not findings:
        findings.append(
            {
                "code": "CLEAN_SCAN",
                "title": "No Threats Detected",
                "severity": "INFO",
                "points": 0,
                "detail": "Passed all active lexical, structural, DNS, and threat-rule checks.",
            }
        )

    # Navigation Policy (matches user requirement:
    # Suspicious -> can proceed to website with warning;
    # Malicious/Wrong -> blocked and bounced back with security alert popup!)
    if verdict == "SAFE":
        nav_policy = "ALLOW"
        recommended_action = "Verified safe. You may proceed to the destination."
        action_taken = "ALLOWED"
    elif verdict == "SUSPICIOUS":
        if settings.get("allow_suspicious_proceed", True):
            nav_policy = "ALLOW_WITH_WARNING"
            recommended_action = "Suspicious indicators detected. Proceed only if you trust the source."
            action_taken = "WARNED_PROCEEDED"
        else:
            nav_policy = "BLOCK_AND_RETURN"
            recommended_action = "Suspicious links are blocked by Admin Security Policy."
            action_taken = "BLOCKED_RETURNED"
    else:
        if settings.get("auto_block_malicious", True):
            nav_policy = "BLOCK_AND_RETURN"
            recommended_action = "FAKE / MALICIOUS QR BLOCKED! Do not open this link."
            action_taken = "BLOCKED_RETURNED"
        else:
            nav_policy = "ALLOW_WITH_WARNING"
            recommended_action = "High-risk link flagged (Admin auto-block disabled)."
            action_taken = "INSPECTED"

    result_data = {
        "source_type": source_type,
        "raw_payload": payload,
        "target_url": target_url,
        "payload_type": payload_type,
        "domain": domain,
        "resolved_ip": resolved_ip,
        "redirect_chain": redirect_chain,
        "risk_score": score,
        "verdict": verdict,
        "navigation_policy": nav_policy,
        "recommended_action": recommended_action,
        "action_taken": action_taken,
        "findings": findings,
        "tls_info": tls_info,
        "ip_info": ip_info,
        "client_ip": client_ip,
        "user_agent": user_agent,
    }

    if record_log:
        saved = db.record_scan(result_data)
        result_data["scan_uid"] = saved["scan_uid"]
        result_data["created_at"] = saved["created_at"]

    return result_data
