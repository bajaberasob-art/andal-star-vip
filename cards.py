"""Card supply and fulfilment. Existing vouchers without an Issue are manual."""

import hotspot_expiry as expiry
import mikrotik
import router_settings
import secrets
import time
from flask import g, abort, flash, jsonify, redirect, render_template, request, session
from sqlalchemy import func, or_


def install(app, db, Package, Voucher, User):
    class Supply(db.Model):
        package_id = db.Column(db.Integer, db.ForeignKey("package.id"), primary_key=True)
        profile = db.Column(db.String(64), nullable=False)
        mode = db.Column(db.String(12), nullable=False)
        mb = db.Column(db.Integer, nullable=False)
        hotspot_days = db.Column(db.Integer)
        digits = db.Column(db.Integer, nullable=False)
        paused = db.Column(db.Boolean, nullable=False, default=False)
        low = db.Column(db.Integer, nullable=False)

    app.jinja_env.filters["gb"] = expiry.gigabytes
    active, summary = router_settings.setup(app, db, User)

    app.extensions["router_active"] = active
    app.extensions["router_summary"] = summary
    import hotspot_review
    hotspot_review.install(app, db, User, active, summary)
    import andel_cap
    andel_cap.install(app, db, User, active)

    class Issue(db.Model):
        mode = db.Column(db.String(12), nullable=False)
        mb = db.Column(db.Integer, nullable=False)
        hotspot_days = db.Column(db.Integer)
        order = db.Column(db.String(48), unique=True)
        created = db.Column(db.BigInteger, nullable=False)
        voucher_id = db.Column(db.Integer, db.ForeignKey("voucher.id"), primary_key=True)
        profile = db.Column(db.String(64), nullable=False)

    app.extensions["card_issue"] = Issue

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
            in {
                "router_settings",
                "configure_supply",
                "add_voucher",
                "add_package",
                "delete_package",
                "purchase",
            }
            and request.method == "POST"
        ):
            if not session.get("card_csrf") or request.form.get("csrf") != session["card_csrf"]:
                abort(400)

    @app.after_request
    def private(response):
        if request.endpoint in {
            "admin_stock",
            "configure_supply",
            "myvouchers",
            "buy",
            "offers",
            "purchase",
        }:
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
            profile=cfg.profile,
            mode=cfg.mode,
            mb=cfg.mb,
            hotspot_days=cfg.hotspot_days,
            order=order,
            created=int(time.time()),
        )
        db.session.add(job)
        return v.id

    def direct(cfg, token, connection):
        vid = enqueue(cfg, token)
        job = dict(
            stage="الاتصال بالراوتر",
            mode=cfg.mode,
            mb=cfg.mb,
            hotspot_days=cfg.hotspot_days,
            profile=cfg.profile,
            username=db.session.get(Voucher, vid).mikrotik_username,
        )
        # Persist the unique request before performing any external write.
        db.session.commit()
        reason = "لم تتطابق بيانات الكرت مع الإعدادات"
        try:
            ok = mikrotik.provision(connection, job)
        except Exception as exc:
            reason = mikrotik.failure_reason(exc)
            ok = False
        current = Voucher.query.filter_by(id=vid).with_for_update().one()
        if current.status != "pending":
            return None
        if not ok:
            current.status = "review"
            g.issue_error = f'{job["stage"]} · {reason}'
            g.issue_id = vid
            app.logger.warning("RouterOS issue #%d package=%d mode=%s: %s",
                               vid, current.package_id, job["mode"], g.issue_error)
            app.extensions["andal_audit"](
                "تعذر الإصدار",
                f'كرت #{vid} · باقة #{current.package_id} · {job["mode"]} · {job["profile"]} · {g.issue_error}',
                session.get("user_id"), token=f"issue:{vid}"
            )
            db.session.commit()
            return None
        return current

    def reserve(pid):
        token = request.form.get("order", "")
        if len(token) != 48 or not token.isalnum():
            abort(400)
        cfg = Supply.query.filter_by(package_id=pid).with_for_update().first()
        # Check idempotency after taking the package supply lock.
        if db.session.get(Receipt, token) or Issue.query.filter_by(order=token).first():
            g.order_repeated = True
            return None
        v = None
        if cfg and not cfg.paused and cfg.mode != "manual":
            connection = active()
            if connection:
                v = direct(cfg, token, connection)
        if not v:
            v = (
                inventory(pid)
                .filter(Voucher.sold_to.is_(None), ~Receipt.query.filter(Receipt.voucher_id == Voucher.id).exists())
                .order_by(Issue.voucher_id.is_(None), Voucher.id)
                .with_for_update(of=Voucher, skip_locked=True)
                .first()
            )
            if v:
                # Conditional claim also protects databases that ignore SELECT FOR UPDATE.
                claimed = Voucher.query.filter_by(id=v.id, status="available", sold_to=None).update(
                    {"status": "ready"}, synchronize_session=False)
                if claimed != 1:
                    return None
                db.session.refresh(v)
        if v:
            db.session.add(Receipt(token=token, voucher_id=v.id))
        return v

    @app.get("/admin/hotspot-days")
    def hotspot_days_help():
        if session.get("role") != "admin":
            abort(403)
        return render_template("hotspot_days.html", login=expiry.LOGIN, sweep=expiry.SWEEP,
                               schedule=expiry.SCHEDULE, **summary())

    @app.post("/admin/hotspot-days")
    def check_expiry():
        if session.get("role") != "admin":
            abort(403)
        profile = request.form.get("profile", "").strip()
        connection = active()
        if not connection or profile not in summary()["catalog"].get("hotspot", []):
            flash("اختر بروفايل Hotspot بعد حفظ الاتصال وتحديث البروفايلات.", "error")
        else:
            db.session.rollback()
            try:
                with mikrotik.connect(connection) as api:
                    ok = expiry.ready(api, profile)
                if ok:
                    flash(f"تطابق إعداد أول دخول والجدولة للبروفايل {profile}. لم يصدر كرت.", "success")
                else:
                    flash("لم يتطابق On Login أو المؤقت. تحقق من النص والاسم والفاصل والصلاحيات.", "error")
            except Exception:
                flash("تعذرت قراءة إعدادات الصلاحية. تحقق من الاتصال وصلاحية القراءة.", "error")
        return redirect(request.path)

    @app.post("/admin/stock/<int:pid>")
    def configure_supply(pid):
        if session.get("role") != "admin":
            abort(403)
        package = Package.query.filter_by(id=pid).with_for_update().first_or_404()
        cfg = Supply.query.filter_by(package_id=pid).with_for_update().first()
        if "batch" in request.form:
            token = request.form.get("batch", "")
            if len(token) != 48 or not token.isalnum():
                abort(400)
            connection = active()
            if not cfg or cfg.paused or cfg.mode == "manual" or not connection:
                return jsonify(ok=False), 409
            if Issue.query.filter_by(order=token).first():
                return jsonify(ok=False), 409
            v = direct(cfg, token, connection)
            if v:
                v.status = "available"
                app.extensions["andal_audit"]("إصدار للمخزون", f"كرت #{v.id} · باقة #{pid}")
                db.session.commit()
            return jsonify(ok=bool(v), reason=g.get("issue_error", ""))
        profile = request.form.get("profile", "").strip()
        mode = request.form.get("mode")
        mb, days = 0, None
        if mode == "hotspot":
            if "gb" in request.form:
                mb = expiry.megabytes(request.form["gb"])
                days = request.form.get("days", type=int)
                if not days or not 1 <= days <= 3650:
                    flash("أدخل عدد الأيام من أول دخول بين 1 و3650.", "error")
                    return redirect("/admin/stock")
            else:
                # A form left open before the upgrade cannot silently clear expiry.
                mb = request.form.get("mb", type=int)
                days = cfg.hotspot_days if cfg else None
        if mode == "hotspot" and profile == "Andel" and days and days > 30:
            flash("الحد الأعلى لبروفايل Andel هو 30 يومًا من أول دخول.", "error")
            return redirect("/admin/stock")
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
            and (mode, profile, mb, days) != (cfg.mode, cfg.profile, cfg.mb, cfg.hotspot_days)
            and any(
                inventory(pid, status).filter(Issue.voucher_id.isnot(None)).first()
                for status in ["available", "pending", "ready"]
            )
        ):
            flash("يوجد إصدار معلّق أو كروت آلية متاحة. أنشئ باقة مستقلة للبروفايل الجديد.", "error")
        else:
            if not cfg:
                cfg = Supply(package_id=pid)
                db.session.add(cfg)
            cfg.hotspot_days = days
            if days:
                package.validity_days = days
            cfg.paused = "paused" in request.form
            cfg.mode, cfg.profile, cfg.mb, cfg.low, cfg.digits = mode, profile, mb, low, digits
            app.extensions["andal_audit"](
                "ربط باقة", f"#{pid} · {mode} · {profile} · {digits} أرقام" + (f" · {expiry.gigabytes(mb)} جيجا · {days} يوم من أول دخول" if days else "")
            )
            db.session.commit()
            flash("حُفظت إعدادات الباقة. افحص إعداد أيام Hotspot قبل البيع." if days else "حُفظت إعدادات الباقة", "success")
        return redirect("/admin/stock")

    @app.get("/admin/stock")
    def admin_stock():
        if session.get("role") != "admin":
            return redirect("/login")
        expired = db.session.query(Issue.voucher_id).filter(Issue.created < int(time.time()) - 600)
        Voucher.query.filter(Voucher.status == "pending", Voucher.id.in_(expired)).update(
            {"status": "review"}, synchronize_session=False
        )
        db.session.commit()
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
        uid = request.args.get("uid", type=int)
        vid = request.args.get("vid", type=int)
        if uid:
            query = query.filter(Voucher.sold_to == uid)
        if vid:
            query = query.filter(Voucher.id == vid)
        status = request.args.get("status")
        source = request.args.get("source")
        term = request.args.get("q", "").strip()[:60]
        if pid:
            query = query.filter(Voucher.package_id == pid)
        if status in {"available", "sold", "pending", "review", "ready", "held"}:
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
        review_keys = [f"issue:{v.id}" for v, _, _ in rows if v.status == "review"]
        audit_model = app.extensions["card_audit_model"]
        reasons = {e.token: e.detail for e in audit_model.query.filter(
            audit_model.kind == "تعذر الإصدار", audit_model.token.in_(review_keys)
        )} if review_keys else {}
        return render_template(
            "admin_stock.html",
            reasons=reasons,
            packages=packages,
            suggestions=app.extensions["suggestions"](),
            rows=rows[:30],
            more=len(rows) > 30,
            page=page,
            **summary(),
            filters=dict(
                uid=uid or "",
                vid=vid or "",
                pid=pid or "",
                status=status or "",
                source=source or "",
                q=term,
            ),
        )

    return reserve, Supply
