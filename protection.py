"""Second-factor enrollment and login checks for Andel Star."""

import base64
import hmac
import io
import secrets
import time
from datetime import datetime, timezone
from types import SimpleNamespace

import pyotp
import qrcode
from qrcode.image.svg import SvgPathImage
from cryptography.fernet import Fernet, InvalidToken
from flask import g, abort, flash, jsonify, redirect, render_template, request, session
from werkzeug.security import check_password_hash
from sqlalchemy import or_, and_


def install(app, db, User, audit):
    class Factor(db.Model):
        uid = db.Column(db.Integer, db.ForeignKey("user.id"), primary_key=True)
        seed = db.Column(db.Text)
        epoch = db.Column(db.String(48))
        codes = db.Column(db.JSON)
        last = db.Column(db.BigInteger)
        pending = db.Column(db.Text)
        pending_until = db.Column(db.BigInteger)

    class LoginAttempt(db.Model):
        id = db.Column(db.Integer, primary_key=True)
        account = db.Column(db.String(64), index=True)
        uid = db.Column(db.Integer, index=True)
        origin = db.Column(db.String(64), index=True)
        moment = db.Column(db.BigInteger, index=True)
        kind = db.Column(db.String(24))
        result = db.Column(db.String(12))

    def digest(value):
        return hmac.digest(app.secret_key.encode(), ("andal-auth:" + value).encode(), "sha256").hex()

    def cipher():
        return Fernet(base64.urlsafe_b64encode(bytes.fromhex(digest("otp-encryption-v1"))))

    def account(phone):
        return digest("phone:" + phone.strip().lower())

    def origin():
        return digest("client:" + (request.remote_addr or "local"))

    def blocked(phone):
        recent = LoginAttempt.query.filter(
            LoginAttempt.moment >= int(time.time()) - 600, LoginAttempt.result == "failed"
        )
        return (
            recent.filter_by(account=account(phone)).count() >= 6
            or recent.filter_by(origin=origin()).count() >= 30
        )

    def record(user, phone, kind, result):
        db.session.add(
            LoginAttempt(
                account=account(phone),
                origin=origin(),
                uid=user.id if user else None,
                kind=kind,
                result=result,
                moment=int(time.time()),
            )
        )
        db.session.commit()

    @app.before_request
    def check_session():
        g.office_nonce = secrets.token_urlsafe(18)
        if request.endpoint in ("static", "logout"):
            return
        uid = session.get("user_id")
        if uid and session.get("role") == "admin":
            f = db.session.get(Factor, uid)
            if f and f.epoch and session.get("admin_epoch") != f.epoch:
                session.clear()
                if request.method == "GET":
                    return redirect("/login")
                abort(403)
        if request.endpoint in ("login", "verify_otp") and request.method == "POST":
            if not session.get("card_csrf") or session.get("card_csrf") != request.form.get("csrf"):
                abort(400)

    @app.after_request
    def secure(resp):
        if request.endpoint in ("verify_otp", "security", "login"):
            resp.headers["Cache-Control"] = "private, no-store"
            resp.headers["X-Frame-Options"] = "DENY"
            resp.headers["Referrer-Policy"] = "no-referrer"
        if request.endpoint in ("verify_otp", "security"):
            resp.headers["Content-Security-Policy"] = (
                f"default-src 'self'; script-src 'nonce-{g.get('office_nonce','')}' ; img-src data: 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
            )
        return resp

    def grant(user):
        session.clear()
        session.update(user_id=user.id, role=user.role, full_name=user.full_name)
        if user.role == "admin":
            f = db.session.get(Factor, user.id)
            if f:
                session["admin_epoch"] = f.epoch
            return "/admin/dashboard"
        return "/dashboard"

    def first_factor(user, kind):
        session.clear()
        f = db.session.get(Factor, user.id) if user.role == "admin" else None
        if f and f.seed:
            session.update(pending_user=user.id, otp_until=int(time.time()) + 300, otp_epoch=f.epoch)
            record(user, user.phone, kind, "pending")
            return "/login/verify"
        target = grant(user)
        record(user, user.phone, kind, "success")
        return target

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            phone = request.form.get("phone", "").strip()[:40]
            user = User.query.filter_by(phone=phone).first()
            if blocked(phone):
                record(user, phone, "password", "blocked")
                flash("محاولات كثيرة. حاول بعد ١٠ دقائق.", "error")
                return render_template("login.html"), 429
            if user and check_password_hash(user.password_hash, request.form.get("password", "")):
                return redirect(first_factor(user, "password"))
            record(user, phone, "password", "failed")
            flash("بيانات الدخول غير صحيحة", "error")
        return render_template("login.html")

    def totp_step(seed, code, last):
        if len(code) != 6 or not code.isascii() or not code.isdigit():
            return None
        try:
            key = cipher().decrypt(seed.encode()).decode()
        except InvalidToken:
            return None
        clock = int(time.time()) // 30
        for step in (clock, clock - 1, clock + 1):
            if step > (last or 0) and secrets.compare_digest(pyotp.TOTP(key).at(step * 30), code):
                return step
        return None

    def consume(f, code):
        step = totp_step(f.seed, code, f.last)
        if step is not None:
            f.last = step
            return "totp"
        key = digest("recovery:" + code.lower())
        if key in (f.codes or []):
            f.codes = [v for v in f.codes if v != key]
            return "recovery"
        return None

    @app.route("/login/verify", methods=["GET", "POST"])
    def verify_otp():
        uid = session.get("pending_user")
        if not uid or session.get("otp_until", 0) < time.time():
            return redirect("/login")
        u = db.session.get(User, uid)
        f = Factor.query.filter_by(uid=uid).populate_existing().with_for_update().first()
        if not u or u.role != "admin" or not f or not f.seed or session.get("otp_epoch") != f.epoch:
            session.clear()
            return redirect("/login")
        if request.method == "POST":
            if blocked(u.phone):
                record(u, u.phone, "totp", "blocked")
                return (
                    render_template("verify_otp.html", error="انتظر ١٠ دقائق ثم سجّل الدخول من جديد."),
                    429,
                )
            method = consume(f, request.form.get("code", "").strip())
            if method:
                record(u, u.phone, method, "success")
                return redirect(grant(u))
            record(u, u.phone, "totp", "failed")
            return (
                render_template(
                    "verify_otp.html", error="الرمز غير صحيح أو سبق استخدامه. انتظر رمزًا جديدًا."
                ),
                400,
            )
        return render_template("verify_otp.html")

    @app.route("/admin/security", methods=["GET", "POST"])
    def security():
        if not request.is_secure:
            abort(403, "استخدم HTTPS")
        u = db.session.get(User, session["user_id"])
        f = Factor.query.filter_by(uid=u.id).populate_existing().with_for_update().first()
        codes = []
        qr = seed = None
        if request.method == "POST":
            action = request.form.get("action")
            if blocked(u.phone):
                return render_template("admin_error.html", code=429), 429
            if not check_password_hash(u.password_hash, request.form.get("password", "")):
                record(u, u.phone, "settings", "failed")
                flash("تحقق من كلمة مرور الإدارة", "error")
                return redirect(request.path)
            if action == "begin" and not (f and f.seed):
                f = f or Factor(uid=u.id)
                seed = pyotp.random_base32()
                f.pending = cipher().encrypt(seed.encode()).decode()
                f.pending_until = int(time.time()) + 600
                db.session.add(f)
                db.session.commit()
                uri = pyotp.TOTP(seed).provisioning_uri(name=u.phone, issuer_name="Andel Star")
                buf = io.BytesIO()
                qrcode.make(uri, image_factory=SvgPathImage).save(buf)
                qr = base64.b64encode(buf.getvalue()).decode()
            elif action == "activate" and f and f.pending and not f.seed:
                step = totp_step(f.pending, request.form.get("code", "").strip(), 0)
                if step is None or f.pending_until < time.time():
                    record(u, u.phone, "settings", "failed")
                    flash("لم يكتمل التفعيل. أعد إنشاء الرمز وامسحه مجددًا.", "error")
                    return redirect(request.path)
                codes = [secrets.token_hex(8) for _ in range(8)]
                f.seed, f.pending, f.last = f.pending, None, step
                f.codes = [digest("recovery:" + v) for v in codes]
                f.epoch = secrets.token_hex(24)
                session["admin_epoch"] = f.epoch
                audit("الحماية", "تفعيل التحقق بخطوتين وإنهاء الجلسات السابقة")
                db.session.commit()
            elif action in ("disable", "rotate", "logout_others") and f and f.seed:
                if not consume(f, request.form.get("code", "").strip()):
                    record(u, u.phone, "settings", "failed")
                    flash("تحقق من الرمز أو انتظر الرمز التالي", "error")
                    return redirect(request.path)
                f.epoch = secrets.token_hex(24)
                session["admin_epoch"] = f.epoch
                if action == "disable":
                    f.seed = None
                    f.codes = []
                if action == "rotate":
                    codes = [secrets.token_hex(8) for _ in range(8)]
                    f.codes = [digest("recovery:" + v) for v in codes]
                audit(
                    "الحماية",
                    {
                        "disable": "تعطيل التحقق",
                        "rotate": "تجديد رموز الاسترداد",
                        "logout_others": "إنهاء الجلسات الأخرى",
                    }[action],
                )
                db.session.commit()
                if not codes:
                    return redirect(request.path)
            else:
                abort(400)
        attempts = LoginAttempt.query.order_by(LoginAttempt.id.desc()).limit(60).all()
        for a in attempts:
            a.when = datetime.fromtimestamp(a.moment, timezone.utc).strftime("%Y-%m-%d %H:%M")
        return render_template(
            "security.html", factor=f, qr=qr, seed=seed, codes=codes, attempts=attempts
        )

    return SimpleNamespace(
        first=first_factor, record=record, blocked=blocked, Attempt=LoginAttempt, Factor=Factor
    )
