"""Card supply and fulfilment. Existing vouchers without an Issue are manual."""

import os
import secrets
import time
from flask import abort, flash, jsonify, redirect, render_template, request, session
from sqlalchemy import func, or_


def install(app, db, Package, Voucher, User):
    class Supply(db.Model):
        package_id = db.Column(db.Integer, db.ForeignKey("package.id"), primary_key=True)
        profile = db.Column(db.String(64), nullable=False)
        mode = db.Column(db.String(12), nullable=False)
        mb = db.Column(db.Integer, nullable=False)
        digits = db.Column(db.Integer, nullable=False)
        paused = db.Column(db.Boolean, nullable=False, default=False)
        low = db.Column(db.Integer, nullable=False)

    class Heartbeat(db.Model):
        id = db.Column(db.Integer, primary_key=True)
        checked = db.Column(db.BigInteger, nullable=False)

    class Issue(db.Model):
        mode = db.Column(db.String(12), nullable=False)
        mb = db.Column(db.Integer, nullable=False)
        order = db.Column(db.String(48), unique=True)
        created = db.Column(db.BigInteger, nullable=False)
        claimed = db.Column(db.Boolean, default=False, nullable=False)
        voucher_id = db.Column(db.Integer, db.ForeignKey("voucher.id"), primary_key=True)
        key = db.Column(db.String(40), unique=True, nullable=False)
        profile = db.Column(db.String(64), nullable=False)

    class Receipt(db.Model):
        token = db.Column(db.String(64), primary_key=True)
        voucher_id = db.Column(db.Integer, db.ForeignKey("voucher.id"), unique=True)

    def csrf():
        return session.setdefault("card_csrf", secrets.token_hex(24))

    app.jinja_env.globals.update(card_csrf=csrf, order_token=lambda: secrets.token_hex(24))

    @app.before_request
    def protect():
        if (
            request.endpoint
            in {"configure_supply", "add_voucher", "add_package", "delete_package", "purchase"}
            and request.method == "POST"
        ):
            if not session.get("card_csrf") or request.form.get("csrf") != session["card_csrf"]:
                abort(400)

    @app.after_request
    def private(response):
        if request.endpoint in {"admin_stock", "sync", "myvouchers", "buy", "offers", "purchase"}:
            response.headers["Cache-Control"] = "private, no-store"
        return response

    def inventory(pid, status="available"):
        return Voucher.query.filter_by(package_id=pid, status=status).outerjoin(
            Issue, Voucher.id == Issue.voucher_id
        )

    def enqueue(cfg, order=None):
        for _ in range(10):
            code = str(secrets.randbelow(9 * 10 ** (cfg.digits - 1)) + 10 ** (cfg.digits - 1))
            if not Voucher.query.filter_by(mikrotik_username=code).first():
                break
        else:
            raise RuntimeError("No unique voucher generated")
        v = Voucher(
            package_id=cfg.package_id,
            status="pending",
            mikrotik_username=code,
            mikrotik_password="",
        )
        db.session.add(v)
        db.session.flush()
        job = Issue(
            voucher_id=v.id,
            key=secrets.token_hex(16),
            profile=cfg.profile,
            mode=cfg.mode,
            mb=cfg.mb,
            order=order,
            created=int(time.time()),
        )
        db.session.add(job)
        return v.id

    def online():
        stamp = db.session.get(Heartbeat, 1)
        return bool(
            stamp
            and stamp.checked > time.time() - 12
            and len(os.getenv("CARD_BRIDGE_TOKEN", "")) >= 32
        )

    def reserve(pid):
        token = request.form.get("order", "")
        if len(token) != 48 or not token.isalnum():
            abort(400)
        if db.session.get(Receipt, token) or Issue.query.filter_by(order=token).first():
            return None
        cfg = Supply.query.filter_by(package_id=pid).with_for_update().first()
        vid = None
        if cfg and not cfg.paused and cfg.mode != "manual" and online():
            vid = enqueue(cfg, token)
            db.session.commit()
            deadline = time.monotonic() + app.config.get("CARD_WAIT", 7)
            while time.monotonic() < deadline:
                time.sleep(0.35)
                state = db.session.query(Voucher.status).filter_by(id=vid).scalar()
                db.session.rollback()
                if state != "pending":
                    break
        v = None
        if vid:
            current = Voucher.query.filter_by(id=vid).with_for_update().one()
            if current.status == "ready":
                v = current
            elif current.status == "pending":
                current.status = "review"
        if not v:
            v = (
                inventory(pid)
                .order_by(Issue.voucher_id.is_(None), Voucher.id)
                .with_for_update(of=Voucher)
                .first()
            )
        if v:
            db.session.add(Receipt(token=token, voucher_id=v.id))
        elif vid:
            db.session.commit()
        return v

    @app.post("/admin/stock/<int:pid>")
    def configure_supply(pid):
        if session.get("role") != "admin":
            abort(403)
        Package.query.filter_by(id=pid).with_for_update().first_or_404()
        cfg = Supply.query.filter_by(package_id=pid).with_for_update().first()
        if "batch" in request.form:
            count = request.form.get("batch", type=int)
            if (
                not cfg
                or cfg.paused
                or cfg.mode == "manual"
                or not online()
                or not count
                or not 1 <= count <= 100
            ):
                flash("تأكد من اتصال الجسر والعدد من ١ إلى ١٠٠", "error")
            elif inventory(pid, "pending").first():
                flash("انتظر اكتمال الدفعة الحالية", "error")
            else:
                for _ in range(count):
                    enqueue(cfg)
                db.session.commit()
                flash(f"تم طلب {count} كرت للمخزون", "success")
            return redirect("/admin/stock")
        profile = request.form.get("profile", "").strip()
        mode = request.form.get("mode")
        mb = request.form.get("mb", type=int) if mode == "hotspot" else 0
        digits = request.form.get("digits", type=int)
        low = request.form.get("low", type=int)
        if (
            mode not in ("manual", "manager", "hotspot")
            or not digits
            or not 9 <= digits <= 16
            or low is None
            or not 0 <= low <= 5000
            or len(profile) > 64
            or not profile.isprintable()
            or (mode != "manual" and not profile)
            or (mode == "hotspot" and (not mb or not 1 <= mb <= 10000000))
        ):
            flash("تحقق من البروفايل والحجم وطول الرقم وحد التنبيه", "error")
        elif (
            cfg
            and (mode, profile, mb) != (cfg.mode, cfg.profile, cfg.mb)
            and any(
                inventory(pid, status).filter(Issue.voucher_id.isnot(None)).first()
                for status in ["available", "pending", "ready"]
            )
        ):
            flash(
                "يوجد إصدار معلّق أو كروت آلية متاحة. أنشئ باقة مستقلة للبروفايل الجديد.", "error"
            )
        else:
            if not cfg:
                cfg = Supply(package_id=pid)
                db.session.add(cfg)
            cfg.paused = "paused" in request.form
            cfg.mode, cfg.profile, cfg.mb, cfg.low, cfg.digits = mode, profile, mb, low, digits
            db.session.commit()
            flash("حُفظت إعدادات الباقة", "success")
        return redirect("/admin/stock")

    @app.post("/api/cards/sync")
    def sync():
        token = os.getenv("CARD_BRIDGE_TOKEN", "")
        if len(token) < 32 or not secrets.compare_digest(
            request.headers.get("Authorization", "").encode(), ("Bearer " + token).encode()
        ):
            abort(403)
        data = request.get_json()
        if not isinstance(data, dict):
            abort(400)
        if "key" in data:
            issue = Issue.query.filter_by(key=data["key"]).first_or_404()
            v = Voucher.query.filter_by(id=issue.voucher_id).with_for_update().one()
            if v.status == "pending" and issue.claimed:
                v.status = (
                    ("ready" if issue.order else "available")
                    if data.get("ok") is True
                    else "review"
                )
                db.session.commit()
            return jsonify(saved=True)

        now = int(time.time())
        stamp = db.session.get(Heartbeat, 1)
        if not stamp or stamp.checked < now - 4:
            db.session.merge(Heartbeat(id=1, checked=now))
            stale = db.session.query(Issue.voucher_id).filter(Issue.created < now - 600)
            Voucher.query.filter(
                Voucher.status.in_(["pending", "ready"]), Voucher.id.in_(stale)
            ).update({"status": "review"}, synchronize_session=False)
        row = (
            db.session.query(Issue, Voucher)
            .join(Voucher, Issue.voucher_id == Voucher.id)
            .filter(
                Voucher.status == "pending",
                Issue.claimed.is_(False),
                or_(Issue.order.is_(None), Issue.created >= now - 6),
            )
            .order_by(Issue.order.is_(None), Voucher.id)
            .with_for_update(skip_locked=True)
            .first()
        )
        jobs = []
        if row:
            issue, v = row
            issue.claimed = True
            jobs.append(
                dict(
                    key=issue.key,
                    mode=issue.mode,
                    mb=issue.mb,
                    profile=issue.profile,
                    username=v.mikrotik_username,
                )
            )
        db.session.commit()
        return jsonify(jobs=jobs)

    @app.get("/admin/stock")
    def admin_stock():
        if session.get("role") != "admin":
            return redirect("/login")
        counts = (
            db.session.query(
                Voucher.package_id,
                Voucher.status,
                Issue.voucher_id.isnot(None),
                func.count(Voucher.id),
            )
            .outerjoin(Issue, Voucher.id == Issue.voucher_id)
            .group_by(Voucher.package_id, Voucher.status, Issue.voucher_id.isnot(None))
        )
        totals = {(pid, status, auto): n for pid, status, auto, n in counts}
        packages = Package.query.order_by(Package.id).all()
        configs = {c.package_id: c for c in Supply.query.all()}
        for p in packages:
            p.cfg = configs.get(p.id)
            p.manual = totals.get((p.id, "available", False), 0)
            p.auto = totals.get((p.id, "available", True), 0)
            p.review = totals.get((p.id, "review", True), 0)
            p.pending = totals.get((p.id, "pending", True), 0)
            p.sold = sum(totals.get((p.id, "sold", x), 0) for x in (False, True))
        query = (
            db.session.query(Voucher, User, Issue)
            .outerjoin(User, Voucher.sold_to == User.id)
            .outerjoin(Issue, Voucher.id == Issue.voucher_id)
        )
        pid = request.args.get("pid", type=int)
        status = request.args.get("status")
        source = request.args.get("source")
        term = request.args.get("q", "").strip()[:60]
        if pid:
            query = query.filter(Voucher.package_id == pid)
        if status in {"available", "sold", "pending"}:
            query = query.filter(Voucher.status == status)
        if source in {"auto", "manual"}:
            query = query.filter(
                Issue.voucher_id.is_(None) if source == "manual" else Issue.voucher_id.isnot(None)
            )
        if term:
            query = query.filter(
                or_(
                    *(
                        col.contains(term, autoescape=True)
                        for col in (User.full_name, User.phone, Voucher.mikrotik_username)
                    )
                )
            )
        page = max(request.args.get("page", 1, type=int) or 1, 1)
        rows = query.order_by(Voucher.id.desc()).offset((page - 1) * 30).limit(31).all()
        return render_template(
            "admin_stock.html",
            packages=packages,
            rows=rows[:30],
            more=len(rows) > 30,
            page=page,
            bridge=online(),
            filters=dict(pid=pid or "", status=status or "", source=source or "", q=term),
        )

    return reserve, Supply
