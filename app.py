"""
QRShield Pro — Main Starlette Web Application.
Provides the Public Fake QR Scanner, Webcam Frame Decoder, IP Address Checker,
QR Generator, Safe Redirect / Auto-Bounce-Back Guard, Maintenance Mode, and Admin Panel.
"""

from __future__ import annotations

import csv
import io
import os
import secrets
from pathlib import Path
from typing import Any

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.requests import Request
from starlette.responses import (
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from database import DEFAULT_DB_PATH, Database
from ip_checker import analyze_ip_or_host
from qr_decoder import decode_qr_bytes, generate_qr_png
from security_engine import analyze_qr_payload

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


def create_app(db_path: Path | str = DEFAULT_DB_PATH) -> Starlette:
    db = Database(db_path=db_path)
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    secret_key = os.environ.get("QRSHIELD_SESSION_SECRET") or secrets.token_hex(32)

    def current_admin(request: Request) -> dict[str, Any] | None:
        return request.session.get("admin_user")

    def require_admin_json(request: Request) -> dict[str, Any] | JSONResponse:
        admin = current_admin(request)
        if not admin:
            return JSONResponse({"error": "Admin authentication required."}, status_code=401)
        return admin

    def is_maintenance_blocked(request: Request) -> tuple[bool, dict[str, Any]]:
        settings = db.get_settings()
        if not settings.get("maintenance_mode"):
            return False, settings
        path = request.url.path
        if (
            path.startswith("/admin")
            or path.startswith("/api/admin")
            or path.startswith("/static")
            or path == "/health"
        ):
            return False, settings
        return True, settings

    # ------------------------------------------------------------------
    # Public Pages
    # ------------------------------------------------------------------
    async def health(request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": "QRShield Pro"})

    async def home_page(request: Request) -> Response:
        blocked, settings = is_maintenance_blocked(request)
        if blocked:
            return templates.TemplateResponse(
                request,
                "maintenance.html",
                {"settings": settings},
                status_code=503,
            )

        blocked_scan_uid = request.query_params.get("blocked_scan", "").strip()
        blocked_scan = db.get_scan(blocked_scan_uid) if blocked_scan_uid else None
        stats = db.get_dashboard_stats()
        recent_scans = db.list_scans(limit=8)
        recent_ips = db.list_ip_checks(limit=6)
        return templates.TemplateResponse(
            request,
            "index.html",
            {
                "settings": settings,
                "stats": stats,
                "recent_scans": recent_scans,
                "recent_ips": recent_ips,
                "blocked_scan": blocked_scan,
                "is_admin": bool(current_admin(request)),
            },
        )

    async def go_redirect_guard(request: Request) -> Response:
        """
        Safe Redirect & Bounce-Back Guard:
        - SAFE: takes user cleanly to destination via safe interstitial.
        - SUSPICIOUS: takes user to destination with clear Security Warning interstitial.
        - MALICIOUS / WRONG: blocks navigation & brings user BACK to '/' with alert popup!
        """
        blocked, settings = is_maintenance_blocked(request)
        if blocked:
            return templates.TemplateResponse(
                request,
                "maintenance.html",
                {"settings": settings},
                status_code=503,
            )

        scan_uid = request.path_params["scan_uid"]
        scan = db.get_scan(scan_uid)
        if not scan:
            return RedirectResponse(url="/", status_code=302)

        verdict = scan["verdict"]
        target_url = ""
        raw = scan["raw_payload"].strip()
        if scan["payload_type"] == "URL":
            target_url = raw if "://" in raw else f"http://{raw}"
        elif raw.lower().startswith("upi://"):
            target_url = raw

        # If MALICIOUS (or suspicious when admin disables suspicious proceed) -> bounce back with popup!
        if verdict == "MALICIOUS" and settings.get("auto_block_malicious", True):
            db.update_scan_action(scan_uid, "BLOCKED_RETURNED")
            return RedirectResponse(url=f"/?blocked_scan={scan_uid}", status_code=302)

        if verdict == "SUSPICIOUS" and not settings.get("allow_suspicious_proceed", True):
            db.update_scan_action(scan_uid, "BLOCKED_RETURNED")
            return RedirectResponse(url=f"/?blocked_scan={scan_uid}", status_code=302)

        if not target_url:
            return RedirectResponse(url="/", status_code=302)

        if verdict == "SUSPICIOUS":
            db.update_scan_action(scan_uid, "WARNED_PROCEEDED")
        else:
            db.update_scan_action(scan_uid, "ALLOWED")

        return templates.TemplateResponse(
            request,
            "go.html",
            {
                "scan": scan,
                "target_url": target_url,
                "settings": settings,
            },
        )

    # ------------------------------------------------------------------
    # Public Security APIs
    # ------------------------------------------------------------------
    async def api_scan_image(request: Request) -> JSONResponse:
        blocked, settings = is_maintenance_blocked(request)
        if blocked:
            return JSONResponse(
                {"error": settings["maintenance_message"], "maintenance": True},
                status_code=503,
            )

        form = await request.form()
        upload = form.get("file")
        source_type = str(form.get("source_type") or "image")
        if upload is None or not hasattr(upload, "read"):
            return JSONResponse({"error": "No image file provided."}, status_code=400)

        image_bytes = await upload.read()
        if len(image_bytes) > 10 * 1024 * 1024:
            return JSONResponse({"error": "Image file exceeds 10 MB limit."}, status_code=400)

        decoded, stage = decode_qr_bytes(image_bytes)
        if not decoded:
            return JSONResponse(
                {
                    "detected": False,
                    "stage": stage,
                    "error": "No QR code detected in the image. Try a clearer or closer capture.",
                },
                status_code=200,
            )

        result = analyze_qr_payload(
            decoded,
            db=db,
            source_type=source_type,
            client_ip=get_client_ip(request),
            user_agent=request.headers.get("user-agent", ""),
            record_log=True,
        )
        result["detected"] = True
        result["decode_stage"] = stage
        return JSONResponse(result)

    async def api_scan_payload(request: Request) -> JSONResponse:
        blocked, settings = is_maintenance_blocked(request)
        if blocked:
            return JSONResponse(
                {"error": settings["maintenance_message"], "maintenance": True},
                status_code=503,
            )

        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "Invalid JSON body."}, status_code=400)

        payload = str(body.get("payload") or "").strip()
        source_type = str(body.get("source_type") or "url")
        if not payload:
            return JSONResponse({"error": "Payload cannot be empty."}, status_code=400)

        result = analyze_qr_payload(
            payload,
            db=db,
            source_type=source_type,
            client_ip=get_client_ip(request),
            user_agent=request.headers.get("user-agent", ""),
            record_log=True,
        )
        result["detected"] = True
        return JSONResponse(result)

    async def api_ip_check(request: Request) -> JSONResponse:
        blocked, settings = is_maintenance_blocked(request)
        if blocked:
            return JSONResponse(
                {"error": settings["maintenance_message"], "maintenance": True},
                status_code=503,
            )

        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "Invalid JSON body."}, status_code=400)

        target = str(body.get("target") or "").strip()
        if not target:
            return JSONResponse({"error": "Please enter an IP address or domain."}, status_code=400)

        try:
            res = analyze_ip_or_host(
                target,
                db=db,
                enable_geo=bool(settings.get("enable_ip_geo_check", True)),
                client_ip=get_client_ip(request),
                record_to_db=True,
            )
            return JSONResponse(res)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def api_ip_history(request: Request) -> JSONResponse:
        return JSONResponse({"items": db.list_ip_checks(limit=15)})

    async def api_qr_generate(request: Request) -> Response:
        blocked, settings = is_maintenance_blocked(request)
        if blocked:
            return JSONResponse({"error": "Under maintenance", "maintenance": True}, status_code=503)

        payload = request.query_params.get("payload", "").strip()
        if not payload:
            return JSONResponse({"error": "Missing payload query parameter."}, status_code=400)
        if len(payload) > 1200:
            return JSONResponse({"error": "Payload too long for QR code."}, status_code=400)

        png_bytes = generate_qr_png(payload)
        return Response(
            content=png_bytes,
            media_type="image/png",
            headers={"Content-Disposition": 'inline; filename="qrshield-code.png"'},
        )

    async def api_report_qr(request: Request) -> JSONResponse:
        blocked, settings = is_maintenance_blocked(request)
        if blocked:
            return JSONResponse(
                {"error": settings["maintenance_message"], "maintenance": True},
                status_code=503,
            )

        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "Invalid JSON body."}, status_code=400)

        payload = str(body.get("payload") or "").strip()
        description = str(body.get("description") or "").strip()
        email = str(body.get("reporter_email") or "").strip()
        if not payload:
            return JSONResponse({"error": "QR URL or payload is required."}, status_code=400)

        report = db.create_report(payload=payload, description=description, reporter_email=email)
        return JSONResponse({"success": True, "report": report}, status_code=201)

    async def api_public_status(request: Request) -> JSONResponse:
        settings = db.get_settings()
        return JSONResponse(
            {
                "maintenance_mode": settings["maintenance_mode"],
                "stats": db.get_dashboard_stats(),
                "recent_scans": db.list_scans(limit=8),
            }
        )

    # ------------------------------------------------------------------
    # Admin Authentication & Panel Pages
    # ------------------------------------------------------------------
    async def admin_login_page(request: Request) -> Response:
        if current_admin(request):
            return RedirectResponse(url="/admin", status_code=302)
        return templates.TemplateResponse(request, "admin_login.html", {"error": ""})

    async def admin_login_submit(request: Request) -> Response:
        form = await request.form()
        username = str(form.get("username") or "").strip()
        password = str(form.get("password") or "")
        user = db.authenticate_admin(username, password)
        if not user:
            return templates.TemplateResponse(
                request,
                "admin_login.html",
                {"error": "Invalid username or password."},
                status_code=401,
            )
        request.session["admin_user"] = user
        return RedirectResponse(url="/admin", status_code=302)

    async def admin_logout(request: Request) -> Response:
        request.session.clear()
        return RedirectResponse(url="/admin/login", status_code=302)

    async def admin_panel_page(request: Request) -> Response:
        admin = current_admin(request)
        if not admin:
            return RedirectResponse(url="/admin/login", status_code=302)
        return templates.TemplateResponse(
            request,
            "admin.html",
            {
                "admin": admin,
                "settings": db.get_settings(),
                "stats": db.get_dashboard_stats(),
            },
        )

    # ------------------------------------------------------------------
    # Admin Management APIs
    # ------------------------------------------------------------------
    async def api_admin_overview(request: Request) -> JSONResponse:
        auth = require_admin_json(request)
        if isinstance(auth, JSONResponse):
            return auth
        verdict = request.query_params.get("verdict", "").strip() or None
        search = request.query_params.get("search", "").strip() or None
        return JSONResponse(
            {
                "admin": auth,
                "stats": db.get_dashboard_stats(),
                "settings": db.get_settings(),
                "rules": db.list_rules(),
                "scans": db.list_scans(limit=100, verdict=verdict, search=search),
                "ip_checks": db.list_ip_checks(limit=50),
                "reports": db.list_reports(limit=50),
                "admins": db.list_admins(),
                "audit_logs": db.list_audit_logs(limit=60),
            }
        )

    async def api_admin_update_settings(request: Request) -> JSONResponse:
        auth = require_admin_json(request)
        if isinstance(auth, JSONResponse):
            return auth
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "Invalid JSON body."}, status_code=400)

        # Validate score thresholds if provided
        safe_max = body.get("safe_max_score")
        susp_max = body.get("suspicious_max_score")
        if safe_max is not None and susp_max is not None:
            if int(safe_max) >= int(susp_max):
                return JSONResponse(
                    {"error": "Safe max score must be strictly less than Suspicious max score."},
                    status_code=400,
                )

        updated = db.update_settings(body, admin_username=auth["username"])
        return JSONResponse({"success": True, "settings": updated})

    async def api_admin_add_rule(request: Request) -> JSONResponse:
        auth = require_admin_json(request)
        if isinstance(auth, JSONResponse):
            return auth
        try:
            body = await request.json()
            rule = db.add_rule(
                rule_type=str(body.get("rule_type") or ""),
                pattern=str(body.get("pattern") or ""),
                category=str(body.get("category") or "Custom"),
                severity_points=int(body.get("severity_points") or 20),
                notes=str(body.get("notes") or ""),
                admin_username=auth["username"],
            )
            return JSONResponse({"success": True, "rule": rule}, status_code=201)
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def api_admin_toggle_rule(request: Request) -> JSONResponse:
        auth = require_admin_json(request)
        if isinstance(auth, JSONResponse):
            return auth
        rule_id = int(request.path_params["rule_id"])
        rule = db.toggle_rule(rule_id, admin_username=auth["username"])
        if not rule:
            return JSONResponse({"error": "Rule not found."}, status_code=404)
        return JSONResponse({"success": True, "rule": rule})

    async def api_admin_delete_rule(request: Request) -> JSONResponse:
        auth = require_admin_json(request)
        if isinstance(auth, JSONResponse):
            return auth
        rule_id = int(request.path_params["rule_id"])
        ok = db.delete_rule(rule_id, admin_username=auth["username"])
        if not ok:
            return JSONResponse({"error": "Rule not found."}, status_code=404)
        return JSONResponse({"success": True})

    async def api_admin_quick_blacklist(request: Request) -> JSONResponse:
        auth = require_admin_json(request)
        if isinstance(auth, JSONResponse):
            return auth
        try:
            body = await request.json()
            pattern = str(body.get("pattern") or "").strip().lower()
            notes = str(body.get("notes") or "Blacklisted from Admin Scan Logs").strip()
            rule = db.add_rule(
                rule_type="blacklist",
                pattern=pattern,
                category="Admin Block",
                severity_points=90,
                notes=notes,
                admin_username=auth["username"],
            )
            return JSONResponse({"success": True, "rule": rule}, status_code=201)
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def api_admin_update_report(request: Request) -> JSONResponse:
        auth = require_admin_json(request)
        if isinstance(auth, JSONResponse):
            return auth
        report_id = int(request.path_params["report_id"])
        try:
            body = await request.json()
            status = str(body.get("status") or "REVIEWED")
            note = str(body.get("admin_note") or "")
            updated = db.update_report_status(report_id, status, note, auth["username"])
            if not updated:
                return JSONResponse({"error": "Report not found."}, status_code=404)

            if status == "BLACKLISTED" and body.get("blacklist_pattern"):
                try:
                    db.add_rule(
                        rule_type="blacklist",
                        pattern=str(body["blacklist_pattern"]),
                        category="Reported Threat",
                        severity_points=90,
                        notes=f"Blacklisted from Report #{report_id}",
                        admin_username=auth["username"],
                    )
                except Exception:
                    pass

            return JSONResponse({"success": True, "report": updated})
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def api_admin_change_password(request: Request) -> JSONResponse:
        auth = require_admin_json(request)
        if isinstance(auth, JSONResponse):
            return auth
        try:
            body = await request.json()
            ok = db.change_admin_password(
                auth["username"],
                str(body.get("current_password") or ""),
                str(body.get("new_password") or ""),
            )
            if not ok:
                return JSONResponse({"error": "Current password is incorrect."}, status_code=400)
            return JSONResponse({"success": True})
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def api_admin_create_user(request: Request) -> JSONResponse:
        auth = require_admin_json(request)
        if isinstance(auth, JSONResponse):
            return auth
        try:
            body = await request.json()
            created = db.create_admin(
                username=str(body.get("username") or ""),
                password=str(body.get("password") or ""),
                role=str(body.get("role") or "analyst"),
                creator=auth["username"],
            )
            return JSONResponse({"success": True, "admin": created}, status_code=201)
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def api_admin_export_scans(request: Request) -> Response:
        auth = require_admin_json(request)
        if isinstance(auth, JSONResponse):
            return auth
        scans = db.list_scans(limit=1000)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "scan_uid",
                "created_at",
                "source_type",
                "payload_type",
                "domain",
                "resolved_ip",
                "risk_score",
                "verdict",
                "action_taken",
                "raw_payload",
            ]
        )
        for s in scans:
            writer.writerow(
                [
                    s["scan_uid"],
                    s["created_at"],
                    s["source_type"],
                    s["payload_type"],
                    s["domain"],
                    s["resolved_ip"],
                    s["risk_score"],
                    s["verdict"],
                    s["action_taken"],
                    s["raw_payload"],
                ]
            )
        return StreamingResponse(
            iter([buf.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="qrshield_scan_logs.csv"'},
        )

    routes = [
        Route("/health", health, methods=["GET"]),
        Route("/", home_page, methods=["GET"]),
        Route("/go/{scan_uid}", go_redirect_guard, methods=["GET"]),
        Route("/api/scan/image", api_scan_image, methods=["POST"]),
        Route("/api/scan/payload", api_scan_payload, methods=["POST"]),
        Route("/api/ip-check", api_ip_check, methods=["POST"]),
        Route("/api/ip-history", api_ip_history, methods=["GET"]),
        Route("/api/qr-generate", api_qr_generate, methods=["GET"]),
        Route("/api/report", api_report_qr, methods=["POST"]),
        Route("/api/public-status", api_public_status, methods=["GET"]),
        Route("/admin/login", admin_login_page, methods=["GET"]),
        Route("/admin/login", admin_login_submit, methods=["POST"]),
        Route("/admin/logout", admin_logout, methods=["POST"]),
        Route("/admin", admin_panel_page, methods=["GET"]),
        Route("/api/admin/overview", api_admin_overview, methods=["GET"]),
        Route("/api/admin/settings", api_admin_update_settings, methods=["POST"]),
        Route("/api/admin/rules", api_admin_add_rule, methods=["POST"]),
        Route("/api/admin/rules/{rule_id:int}/toggle", api_admin_toggle_rule, methods=["POST"]),
        Route("/api/admin/rules/{rule_id:int}", api_admin_delete_rule, methods=["DELETE"]),
        Route("/api/admin/quick-blacklist", api_admin_quick_blacklist, methods=["POST"]),
        Route("/api/admin/reports/{report_id:int}", api_admin_update_report, methods=["POST"]),
        Route("/api/admin/password", api_admin_change_password, methods=["POST"]),
        Route("/api/admin/users", api_admin_create_user, methods=["POST"]),
        Route("/api/admin/export-scans", api_admin_export_scans, methods=["GET"]),
        Mount("/static", app=StaticFiles(directory=str(STATIC_DIR)), name="static"),
    ]

    app = Starlette(
        debug=False,
        routes=routes,
        middleware=[Middleware(SessionMiddleware, secret_key=secret_key, max_age=86400)],
    )
    app.state.db = db
    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=False)
