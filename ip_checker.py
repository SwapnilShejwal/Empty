"""
IP Address & Network Reputation Checker Module.
Supports IPv4, IPv6, and domain/URL targets. Checks private/bogon ranges,
DNS resolution, reverse PTR, database blacklists, and optional geolocation/ISP/proxy info.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any
from urllib.parse import urlparse

import requests

from database import Database


def extract_host(target: str) -> str:
    """Normalize raw IP, domain, or URL into a clean host string."""
    raw = target.strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or ""
    else:
        # Strip path/port if user pasted domain:port/path
        host = raw.split("/")[0].strip()
        # Handle IPv6 bracketed notation [::1]:8080
        if host.startswith("[") and "]" in host:
            host = host[1 : host.index("]")]
        elif host.count(":") == 1:
            host = host.split(":")[0]
    return host.strip().lower()


def analyze_ip_or_host(
    target: str,
    db: Database,
    enable_geo: bool = True,
    client_ip: str = "",
    record_to_db: bool = True,
) -> dict[str, Any]:
    """
    Analyze an IP address or domain host for reputation, geolocation, and security flags.
    """
    host = extract_host(target)
    if not host:
        raise ValueError("Please enter a valid IP address or domain name.")

    flags: list[dict[str, Any]] = []
    score = 0

    # Resolve IP if host is a domain
    resolved_ip = ""
    all_ips: list[str] = []
    is_direct_ip = False
    try:
        ip_obj = ipaddress.ip_address(host)
        resolved_ip = str(ip_obj)
        all_ips = [resolved_ip]
        is_direct_ip = True
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            seen: list[str] = []
            for info in infos:
                addr = info[4][0]
                if addr not in seen:
                    seen.append(addr)
            all_ips = seen
            if seen:
                resolved_ip = seen[0]
        except socket.gaierror:
            flags.append(
                {
                    "code": "DNS_FAILED",
                    "severity": "HIGH",
                    "points": 30,
                    "detail": f"Domain '{host}' could not be resolved via DNS (NXDOMAIN or offline).",
                }
            )
            score += 30

    is_private = False
    ip_version = None
    ip_class = "Unresolved"

    if resolved_ip:
        ip_obj = ipaddress.ip_address(resolved_ip)
        ip_version = f"IPv{ip_obj.version}"
        is_private = bool(
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
        )
        if ip_obj.is_loopback:
            ip_class = "Loopback"
        elif ip_obj.is_private:
            ip_class = "Private (RFC 1918 / Local)"
        elif ip_obj.is_link_local:
            ip_class = "Link-Local"
        elif ip_obj.is_reserved:
            ip_class = "Reserved / Bogon"
        else:
            ip_class = "Public Routable"

        if is_private:
            flags.append(
                {
                    "code": "PRIVATE_OR_INTERNAL_IP",
                    "severity": "HIGH",
                    "points": 35,
                    "detail": f"{resolved_ip} is a {ip_class} address. Public QR links pointing here indicate SSRF or local-network spoofing.",
                }
            )
            score += 35

    # Check Database Rules (blacklist / whitelist)
    rules = db.list_rules(active_only=True)
    whitelisted = False
    for rule in rules:
        pat = rule["pattern"].lower()
        matched = pat == host or pat == resolved_ip or (not is_direct_ip and host.endswith("." + pat))
        if not matched:
            continue
        if rule["rule_type"] == "whitelist":
            whitelisted = True
            flags.append(
                {
                    "code": "WHITELISTED",
                    "severity": "INFO",
                    "points": 0,
                    "detail": f"Matched trusted whitelist rule: {pat} ({rule['category']})",
                }
            )
        elif rule["rule_type"] == "blacklist":
            pts = max(60, int(rule["severity_points"]))
            score += pts
            flags.append(
                {
                    "code": "BLACKLISTED",
                    "severity": "CRITICAL",
                    "points": pts,
                    "detail": f"Matched admin blacklist rule: {pat} ({rule['category']})",
                }
            )

    # Reverse DNS (PTR)
    reverse_dns = ""
    if resolved_ip and not is_private:
        try:
            old_timeout = socket.getdefaulttimeout()
            socket.setdefaulttimeout(2.0)
            try:
                rdns_host, _, _ = socket.gethostbyaddr(resolved_ip)
                reverse_dns = rdns_host
            finally:
                socket.setdefaulttimeout(old_timeout)
        except Exception:
            reverse_dns = "No PTR record"

    # Optional Geolocation & ASN / Proxy Lookup (public IPs only)
    country = "Local / Private" if is_private else "Unknown"
    region = ""
    city = ""
    isp = "Local Network" if is_private else "Unknown"
    asn = ""
    is_proxy = False
    is_hosting = False

    if enable_geo and resolved_ip and not is_private:
        try:
            resp = requests.get(
                f"http://ip-api.com/json/{resolved_ip}",
                params={
                    "fields": "status,country,regionName,city,isp,as,proxy,hosting,query"
                },
                timeout=2.5,
            )
            if resp.status_code == 200:
                geo = resp.json()
                if geo.get("status") == "success":
                    country = geo.get("country") or "Unknown"
                    region = geo.get("regionName") or ""
                    city = geo.get("city") or ""
                    isp = geo.get("isp") or "Unknown"
                    asn = geo.get("as") or ""
                    is_proxy = bool(geo.get("proxy"))
                    is_hosting = bool(geo.get("hosting"))
        except Exception:
            pass

    if is_proxy:
        score += 30
        flags.append(
            {
                "code": "PROXY_VPN_EXIT",
                "severity": "HIGH",
                "points": 30,
                "detail": "IP is flagged as an anonymizing Proxy / VPN / Tor exit node.",
            }
        )

    if is_hosting and not whitelisted:
        score += 10
        flags.append(
            {
                "code": "DATACENTER_HOSTING",
                "severity": "LOW",
                "points": 10,
                "detail": "Hosted on cloud/datacenter infrastructure (common for ephemeral phishing servers).",
            }
        )

    if is_direct_ip and not is_private and not whitelisted:
        score += 15
        flags.append(
            {
                "code": "RAW_IP_USAGE",
                "severity": "MEDIUM",
                "points": 15,
                "detail": "Direct IP usage without a verified domain name.",
            }
        )

    if whitelisted and score < 60:
        score = 0

    score = max(0, min(100, score))
    if score >= 60:
        verdict = "MALICIOUS"
    elif score >= 26:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    if not flags:
        flags.append(
            {
                "code": "CLEAN_IP",
                "severity": "INFO",
                "points": 0,
                "detail": "No blacklist hits or high-risk network anomalies detected.",
            }
        )

    result = {
        "target_input": target.strip(),
        "host": host,
        "resolved_ip": resolved_ip or "Unresolved",
        "all_ips": all_ips,
        "ip_version": ip_version or "Unknown",
        "ip_class": ip_class,
        "is_private": is_private,
        "country": country,
        "region": region,
        "city": city,
        "isp": isp,
        "asn": asn,
        "reverse_dns": reverse_dns,
        "is_proxy": is_proxy,
        "is_hosting": is_hosting,
        "risk_score": score,
        "verdict": verdict,
        "flags": flags,
        "checked_by_ip": client_ip,
    }

    if record_to_db:
        saved = db.record_ip_check(result)
        result["id"] = saved["id"]
        result["created_at"] = saved["created_at"]

    return result
