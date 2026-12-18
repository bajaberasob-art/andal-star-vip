"""Private router configuration. No credentials in cookies, HTML or flash messages."""

import base64
import hashlib
import hmac
import json
import ssl
from datetime import datetime, timezone
from cryptography.fernet import Fernet, InvalidToken
from flask import abort, render_template, request, session, redirect, flash
from werkzeug.security import check_password_hash
import mikrotik


def setup(app, db, User):
    class RouterSettings(db.Model):
        id = db.Column(db.Integer, primary_key=True)
        sealed = db.Column(db.Text, nullable=False)
        enabled = db.Column(db.Boolean, nullable=False)
        tested = db.Column(db.String(32), nullable=False)
        catalog = db.Column(db.JSON, nullable=False)

    def cipher():
        digest = hmac.new(app.config["SECRET_KEY"].encode(), b"andal/router/v1", hashlib.sha256)
        return Fernet(base64.urlsafe_b64encode(digest.digest()))

    def unpack(row):
        if row:
            try:
                return json.loads(cipher().decrypt(row.sealed.encode()))
            except InvalidToken:
                return None

    def active():
        row = db.session.get(RouterSettings, 1)
        return unpack(row) if row and row.enabled else None

    def summary():
        row = db.session.get(RouterSettings, 1)
        return dict(
            connected=bool(row and row.enabled and unpack(row)),
            catalog=row.catalog if row else {},
            tested=row.tested if row else None,
        )

    @app.after_request
    def secure_form(response):
        if request.endpoint == "router_settings":
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
            )
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["Cache-Control"] = "private, no-store"
        return response

    @app.route("/admin/mikrotik", methods=["GET", "POST"])
    def router_settings():
        if session.get("role") != "admin" or not session.get("user_id"):
            abort(403)
        admin = db.session.get(User, session["user_id"])
        if not admin or admin.role != "admin":
            abort(403)
        if not request.is_secure:
            abort(403, "افتح لوحة الإدارة عبر HTTPS")
        row = db.session.get(RouterSettings, 1)
        previous = unpack(row)
        if request.method == "GET":
            visible = {k: v for k, v in (previous or {}).items() if k != "password"}
            return render_template("mikrotik.html", values=visible, **summary())

        form = request.form
        if not check_password_hash(admin.password_hash, form.get("admin_password", "")):
            flash("تحقق من كلمة مرور حساب الإدارة في الموقع", "error")
            return redirect(request.path)
        action = form.get("action")
        if action == "stop" and row:
            row.enabled = False
            app.extensions["andal_audit"]("إيقاف الربط", "MikroTik")
            db.session.commit()
            flash("توقف الإصدار المباشر. يستمر البيع من المخزون.", "success")
            return redirect(request.path)
        if action not in {"test", "save"}:
            abort(400)
        cfg = {k: form.get(k, "").strip() for k in ("host", "user", "customer", "ca")}
        cfg["port"] = form.get("port", type=int)
        cfg["password"] = form.get("password", "")
        if (
            not cfg["password"]
            and previous
            and all(previous[k] == cfg[k] for k in ("host", "port", "user", "ca"))
        ):
            cfg["password"] = previous["password"]
        if (
            not cfg["port"]
            or not 1 <= cfg["port"] <= 65535
            or not cfg["password"]
            or not cfg["host"]
            or not cfg["user"]
            or not cfg["customer"]
            or len(cfg["ca"]) > 16384
            or (
                cfg["ca"]
                and (
                    "PRIVATE KEY" in cfg["ca"]
                    or not cfg["ca"].startswith("-----BEGIN CERTIFICATE-----")
                )
            )
        ):
            flash("راجع الحقول. أدخل كلمة مرور الراوتر عند تغيير عنوانه أو حسابه أو شهادته.", "error")
            return redirect(request.path)
        try:
            catalog = mikrotik.profiles(cfg)
        except ssl.SSLError:
            flash("تعذر التحقق من شهادة API-SSL. راجع الاسم والشهادة والمنفذ.", "error")
        except (OSError, ValueError):
            flash("تعذر الوصول. تحقق من العنوان العام والمنفذ والسماح لاتصال الاستضافة.", "error")
        except Exception:
            flash(
                "تعذر تسجيل الدخول أو قراءة البروفايلات. تحقق من الصلاحيات وUser Manager 6.",
                "error",
            )
        else:
            if action == "save":
                row = row or RouterSettings(id=1)
                row.sealed = cipher().encrypt(json.dumps(cfg).encode()).decode()
                row.enabled = True
                row.catalog = catalog
                row.tested = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                db.session.add(row)
                app.extensions["andal_audit"]("حفظ الربط", "نجح التحقق من البروفايلات")
                db.session.commit()
                flash("نجح الاتصال وحُفظت الإعدادات والبروفايلات", "success")
                if form.get("compare"):
                    return app.extensions["scan_inventory"]()
                return redirect("/admin/stock")
            flash("نجح الاتصال دون حفظ. أدخل كلمة المرور مجددًا عند الحفظ.", "success")
            return render_template(
                "mikrotik.html",
                values={k: v for k, v in cfg.items() if k != "password"},
                **{**summary(), "catalog": catalog}
            )
        return redirect(request.path)

    return active, summary
