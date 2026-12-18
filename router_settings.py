"""Private router configuration. No credentials in cookies, HTML or flash messages."""

import base64
import hashlib
import hmac
import json
import ssl
import re
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from datetime import datetime, timezone
from cryptography.fernet import Fernet, InvalidToken
from flask import abort, render_template, request, session, redirect, flash
from werkzeug.security import check_password_hash
import mikrotik



def read_ca(text, upload):
    """Only keep public CA certificates, never keys or uploaded filenames."""
    raw = upload.read(16385) if upload and upload.filename else text.encode()
    if not raw:
        return ""
    if len(raw) > 16384 or b"PRIVATE KEY" in raw:
        raise ValueError
    raw = raw.removeprefix(b"\xef\xbb\xbf")
    if raw.startswith(b"\x30"):
        cert = x509.load_der_x509_certificate(raw)
        if cert.public_bytes(Encoding.DER) != raw:
            raise ValueError
        certs = [cert]
    else:
        blocks = re.findall(rb"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----", raw)
        if not blocks or raw.count(b"-----BEGIN") != len(blocks):
            raise ValueError
        certs = [x509.load_der_x509_certificate(base64.b64decode(b"".join(b.split()), validate=True))
                 for b in blocks]
    for cert in certs:
        if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError
    return "".join(c.public_bytes(Encoding.PEM).decode() for c in certs)


def tls_message(exc, custom_ca):
    if isinstance(exc, ssl.SSLCertVerificationError):
        code = getattr(exc, "verify_code", None)
        msg = {
            9: "الشهادة لم يبدأ مفعولها. راجع وقت الراوتر وتاريخ إصدار الشهادة.",
            10: "انتهت صلاحية شهادة الخادم أو جهة الإصدار. راجع التواريخ.",
            62: "اسم الخادم لا يطابق الشهادة. استخدم اسم IP Cloud الموجود في DNS للشهادة.",
            64: "عنوان IP لا يطابق الشهادة. استخدم اسم IP Cloud بدل الرقم.",
            26: "الشهادة غير مخصصة للخادم. تأكد من وجود tls-server في شهادة API-SSL.",
            68: "توقيع الشهادة ضعيف. أعد إصدار الشهادة باستخدام SHA-256 أو أقوى.",
        }.get(code)
        if code in (18, 19, 20, 21):
            msg = ("تعذر إثبات أن شهادة الخادم موقعة من الجهة المرفوعة. تحقق من ربط AndalAPI ورفع AndalCA."
                   if custom_ca else "جهة الإصدار غير موثوقة. ارفع شهادة AndalCA العامة بصيغة CRT.")
        return f"{msg or 'تعذر التحقق من سلسلة شهادات الراوتر.'} (TLS {code})"
    reason = getattr(exc, "reason", "")
    if reason == "WRONG_VERSION_NUMBER":
        return "الخدمة لا تتحدث TLS. راجع منفذ api-ssl والتحويل إليه."
    if reason in ("SSLV3_ALERT_HANDSHAKE_FAILURE", "TLSV1_ALERT_PROTOCOL_VERSION", "UNEXPECTED_EOF_WHILE_READING"):
        return "تعذر إتمام اتصال TLS. تأكد من تعيين شهادة خادم لخدمة api-ssl ودعم TLS 1.2."
    return "فشل اتصال TLS. راجع خدمة api-ssl وشهادة الخادم."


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
        try:
            cfg["ca"] = read_ca(cfg["ca"], request.files.get("ca_file"))
        except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension):
            flash("ملف CA غير صالح. ارفع شهادة AndalCA العامة وحدها، لا شهادة الخادم أو المفتاح الخاص.", "error")
            return redirect(request.path)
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
        except ssl.SSLError as exc:
            flash(tls_message(exc, bool(cfg["ca"])), "error")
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
        visible = {k: v for k, v in cfg.items() if k != "password"}
        return render_template("mikrotik.html", values=visible, **summary())

    return active, summary
