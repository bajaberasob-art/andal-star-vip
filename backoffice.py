"""Administration, pricing and statements for Andel Star."""

import csv
import json
import hashlib
from itsdangerous import BadData, URLSafeTimedSerializer
import io
import math
import secrets
from datetime import datetime, timedelta, timezone, date
from decimal import Decimal, ROUND_HALF_UP
from types import SimpleNamespace
from flask import (
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    Response,
    g,
    has_request_context,
)
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from reconciliation import install_reconciliation

ADEN = timezone(timedelta(hours=3))
NAMES = ["🥉 Bronze", "🥈 Silver", "🥇 Gold", "💎 Diamond"]
DEFAULTS = [[0, 0, 0], [500, 5, 15], [1500, 10, 30], [3000, 15, 50]]
COLORS = ["#cd7f32", "#c0c0c0", "#fbbf24", "#38bdf8"]


def today():
    return datetime.now(ADEN).date().isoformat()


def timestamp():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")


def parse_date(value):
    if not value:
        return ""
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError:
        abort(400)


def period():
    a, b = (parse_date(request.values.get(k)) for k in ("start_date", "end_date"))
    if a and b and a > b:
        abort(400)
    return a, b


def bounded(q, col, dates):
    a, b = dates
    if a:
        q = q.filter(col >= a + " 00:00")
    if b:
        q = q.filter(col <= b + " 23:59:59")
    return q


def export(name, headers, rows):
    output = io.StringIO()
    output.write("\ufeff")
    writer = csv.writer(output)
    writer.writerow(headers)
    for row in rows:
        writer.writerow(
            [
                "'" + s if isinstance(s, str) and s.lstrip().startswith(("=", "+", "-", "@")) else s
                for s in row
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={name}.csv"},
    )


def amount(value):
    return float(Decimal(str(value)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def integer(name, lo, hi):
    n = request.form.get(name, type=int)
    if n is None or not lo <= n <= hi:
        abort(400)
    return n


def text(name, limit, required=True):
    value = request.form.get(name, "").strip()
    if len(value) > limit or (required and not value):
        abort(400)
    return value


def install(app, db, m):
    User, Package, Voucher, Purchase, Offer, Money, Points, Notice, Supply = [
        m[k]
        for k in (
            "User",
            "Package",
            "Voucher",
            "Purchase",
            "Offer",
            "FinancialTransaction",
            "PointsTransaction",
            "Notification",
            "Supply",
        )
    ]

    class AccountPolicy(db.Model):
        uid = db.Column(db.Integer, db.ForeignKey("user.id"), primary_key=True)
        paused = db.Column(db.Boolean, nullable=False, default=False)
        discount = db.Column(db.Integer, default=0, nullable=False)
        until = db.Column(db.String(10))
        note = db.Column(db.String(240))

    class LevelRules(db.Model):
        id = db.Column(db.Integer, primary_key=True)
        rules = db.Column(db.JSON, nullable=False)

    class Campaign(db.Model):
        offer_id = db.Column(db.Integer, db.ForeignKey("offer.id"), primary_key=True)
        start = db.Column(db.String(10))
        end = db.Column(db.String(10))
        minimum = db.Column(db.Integer, default=0)
        paused = db.Column(db.Boolean, nullable=False, default=False)

    class AuditEvent(db.Model):
        id = db.Column(db.Integer, primary_key=True)
        actor = db.Column(db.Integer, index=True)
        uid = db.Column(db.Integer, index=True)
        kind = db.Column(db.String(60), index=True)
        detail = db.Column(db.Text)
        created = db.Column(db.String(20), default=timestamp, index=True)
        token = db.Column(db.String(48), unique=True)

    class ProductState(db.Model):
        pid = db.Column(db.Integer, db.ForeignKey("package.id"), primary_key=True)
        hidden = db.Column(db.Boolean, default=False, nullable=False)

    def audit(kind, detail, uid=None, token=None):
        event = AuditEvent(
            actor=session.get("user_id"), uid=uid, kind=kind, detail=str(detail), token=token
        )
        db.session.add(event)
        return event

    app.extensions["andal_audit"] = audit
    app.extensions["card_audit_model"] = AuditEvent

    @app.before_request
    def auth():
        if request.path.startswith("/admin/"):
            if session.get("role") != "admin" or not session.get("user_id"):
                abort(403)
            admin = db.session.get(User, session["user_id"])
            if not admin or admin.role != "admin":
                abort(403)
        if request.method == "POST" and (
            request.path.startswith("/admin/")
            or request.endpoint
            in {"transfer_balance", "spin_wheel", "take_salfah", "convert_points", "change_password"}
        ):
            if (
                not session.get("card_csrf")
                or (request.form.get("csrf") or request.headers.get("X-CSRF-Token"))
                != session["card_csrf"]
            ):
                abort(400)
        if (
            session.get("role") == "customer"
            and session.get("user_id")
            and request.endpoint
            in {"purchase", "transfer_balance", "spin_wheel", "take_salfah", "convert_points"}
        ):
            if paused(session["user_id"]):
                abort(403, "الحساب موقوف عن العمليات المالية. تواصل مع الإدارة.")

    @app.errorhandler(400)
    @app.errorhandler(409)
    def invalid_action(error):
        if not request.path.startswith("/admin/") or request.accept_mimetypes.best == "application/json":
            return error
        return render_template("admin_error.html", code=error.code), error.code

    @app.after_request
    def no_cache(response):
        if request.path.startswith("/admin/") or request.endpoint in {
            "profile",
            "workspace",
            "convert_points",
            "myvouchers",
            "history",
            "dashboard",
        }:
            response.headers["Cache-Control"] = "private, no-store"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "same-origin"
        return response

    def rules():
        if has_request_context() and hasattr(g, "tiers"):
            return g.tiers
        row = db.session.get(LevelRules, 1)
        result = row.rules if row else DEFAULTS
        if has_request_context():
            g.tiers = result
        return result

    def tier(points):
        return max(i for i, t in enumerate(rules()) if t[0] <= max(points or 0, 0))

    def rank(points):
        i = tier(points)
        start, discount, bonus = rules()[i]
        next_at = rules()[i + 1][0] if i < 3 else None
        pct = max(0, int(100 * (points - start) / (next_at - start))) if next_at else 100
        benefit = f"خصم المستوى {discount}% ومكافأة تصل إلى {bonus} نقطة لكل شراء"
        if next_at:
            benefit += f" · متبقٍ {next_at-points} نقطة للترقية"
        return dict(color=COLORS[i], benefit=benefit, percent=f"{pct}%")

    def safe_points(points):
        return max(0, points - rules()[tier(points)][0]) // 100 * 100

    def conversion_summary(user, points):
        before = tier(user.points)
        remaining = user.points - points
        after = tier(remaining)
        minimum, discount, bonus = rules()[before]
        _, new_discount, new_bonus = rules()[after]
        lost = []
        if after < before:
            day = today()
            lost = [
                f"{title} ({pct}%)"
                for title, pct in db.session.query(Offer.title, Offer.discount)
                .join(Campaign, Offer.id == Campaign.offer_id)
                .join(Package, Offer.package_id == Package.id)
                .outerjoin(ProductState, ProductState.pid == Package.id)
                .filter(
                    ProductState.hidden.isnot(True),
                    Campaign.minimum > after,
                    Campaign.minimum <= before,
                    Campaign.paused.is_(False),
                    Offer.discount.between(1, 95),
                    or_(Campaign.start == "", Campaign.start <= day),
                    or_(Campaign.end == "", Campaign.end >= day),
                )
                .order_by(Offer.id)
            ]
        return dict(
            points=points,
            remaining=remaining,
            balance=user.balance,
            new_balance=amount(user.balance + points),
            current=NAMES[before],
            target=NAMES[after],
            drops=after < before,
            threshold=minimum,
            discount=discount,
            new_discount=new_discount,
            bonus=bonus,
            new_bonus=new_bonus,
            safe=safe_points(user.points),
            recover=max(0, minimum - remaining),
            lost=lost,
        )

    @app.post("/convert_points")
    def convert_points():
        if not session.get("user_id") or session.get("role") != "customer":
            return dict(success=False, message="سجّل الدخول من جديد"), 403
        form = request.form
        raw = form.get("points", "").strip()
        if not raw.isdecimal() or len(raw) > 10 or int(raw) < 100 or int(raw) % 100:
            return dict(success=False, message="اختر ١٠٠ نقطة أو أحد مضاعفاتها."), 400
        n = int(raw)
        preview = form.get("action") == "preview"
        q = User.query.filter_by(id=session["user_id"], role="customer")
        user = (q if preview else q.with_for_update().populate_existing()).first_or_404()
        if n > user.points:
            return (
                dict(success=False, message="النقاط المتاحة أقل من العدد المطلوب. حدّث الصفحة."),
                409,
            )
        info = conversion_summary(user, n)
        signer = URLSafeTimedSerializer(app.secret_key, salt="points-conversion-v1")
        fingerprint = hashlib.sha256(json.dumps([user.id, info], sort_keys=True).encode()).hexdigest()
        if preview:
            proof = signer.dumps([fingerprint, secrets.token_hex(24)])
            return dict(success=True, summary=info, proof=proof)
        if form.get("action") != "confirm":
            return dict(success=False, message="راجع تفاصيل التحويل أولًا."), 400
        try:
            expected, token = signer.loads(form.get("proof", ""), max_age=300)
        except BadData:
            return dict(success=False, message="انتهت صلاحية المعاينة. راجع التفاصيل مجددًا."), 409
        if fingerprint != expected or AuditEvent.query.filter_by(token=token).first():
            return (
                dict(
                    success=False,
                    message="تغيّرت بيانات الحساب أو المزايا، أو نُفّذ الطلب. حدّث الصفحة قبل التأكيد.",
                ),
                409,
            )
        if info["drops"] and form.get("accept_drop") != "yes":
            return dict(success=False, message="أكّد موافقتك على انخفاض المستوى أولًا."), 400
        user.points = info["remaining"]
        user.balance = info["new_balance"]
        db.session.add(Money(user_id=user.id, amount=n, transaction_type="تحويل نقاط"))
        db.session.add(Points(user_id=user.id, amount=-n, reason="تحويل إلى رصيد"))
        detail = f'{n} نقطة مقابل {n} ر.ي · المتبقي {user.points} · {info["current"]} {info["discount"]}% ← {info["target"]} {info["new_discount"]}%'
        audit("تحويل نقاط", detail, user.id, token)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return dict(success=False, message="سبق استخدام طلب التحويل. راجع كشفك."), 409
        return dict(
            success=True,
            message=f"تم تحويل {n:,} نقطة إلى رصيدك.",
            new_points=info["remaining"],
            new_balance=info["new_balance"],
        )

    def paused(uid):
        policy = db.session.get(AccountPolicy, uid)
        return policy and policy.paused

    def hidden(pid):
        state = db.session.get(ProductState, pid)
        return state and state.hidden

    def quote(user, p):
        i = tier(user.points)
        day = today()
        policy = db.session.get(AccountPolicy, user.id)
        personal = policy.discount if policy and (not policy.until or policy.until >= day) else 0
        offers = (
            db.session.query(Offer)
            .outerjoin(Campaign, Campaign.offer_id == Offer.id)
            .filter(
                Offer.package_id == p.id,
                Offer.discount.between(1, 95),
                or_(
                    Campaign.offer_id.is_(None),
                    db.and_(
                        Campaign.paused.is_(False),
                        Campaign.minimum <= i,
                        or_(Campaign.start == "", Campaign.start <= day),
                        or_(Campaign.end == "", Campaign.end >= day),
                    ),
                ),
            )
        )
        best = offers.order_by(Offer.discount.desc(), Offer.id).first()
        promo = max(personal, best.discount if best else 0)
        loyalty = rules()[i][1]
        wheel = max(0, min(user.active_discount or 0, 95))
        value = Decimal(str(p.price))
        for pct in (promo, loyalty, wheel):
            value *= Decimal(100 - pct) / 100
        final = max(0.1, amount(value)) if p.price > 0 else 0
        label = "خاص" if personal and personal == promo else "العرض"
        detail = f"{label} {promo}% · المستوى {loyalty}% · العجلة {wheel}%"
        rate = app.extensions["dealer_price"](user, p)
        if rate:
            # Wholesale and retail benefits cannot be stacked.
            if rate.price <= final:
                final = rate.price
                detail = f"سعر الجملة · عمولة {rate.percent}%"
            else:
                detail += f" · عمولة {rate.percent}%"
        return SimpleNamespace(
            dealer=bool(rate),
            commission=rate.percent if rate else 0,
            price=final,
            offer=best,
            detail=detail,
            promo=promo,
            effective=round(100 * (1 - final / p.price)) if p.price else 0,
        )

    app.jinja_env.globals.update(
        level_names=NAMES, level_id=tier, current_day=today, admin_token=lambda: secrets.token_hex(24)
    )
    app.jinja_env.filters["money"] = lambda n: f"{n or 0:,.2f}".rstrip("0").rstrip(".")

    @app.get("/admin/dashboard")
    def admin_dashboard():
        now = datetime.now(timezone.utc).date()
        days = [(now - timedelta(days=i)).isoformat() for i in range(6, -1, -1)]
        sums = {
            d: (n, v)
            for d, n, v in db.session.query(
                func.substr(Purchase.purchased_at, 1, 10),
                func.count(Purchase.id),
                func.sum(Purchase.amount_paid),
            )
            .filter(Purchase.purchased_at >= days[0])
            .group_by(func.substr(Purchase.purchased_at, 1, 10))
        }
        week = [(d, *sums.get(d, (0, 0))) for d in days]
        customers = (
            db.session.query(func.count(User.id), func.sum(User.balance), func.sum(User.debt))
            .filter_by(role="customer")
            .one()
        )
        stock = dict(
            db.session.query(Voucher.status, func.count(Voucher.id)).group_by(Voucher.status).all()
        )
        packs = (
            db.session.query(Package, func.count(Voucher.id), Supply.low)
            .outerjoin(Voucher, db.and_(Package.id == Voucher.package_id, Voucher.status == "available"))
            .outerjoin(Supply, Supply.package_id == Package.id)
            .group_by(Package.id, Supply.low)
            .all()
        )
        return render_template(
            "admin_dashboard.html",
            alerts=app.extensions["alerts"](),
            week=week,
            customers=customers,
            stock=stock,
            peak=max([1] + [w[2] for w in week]),
            low=[(p, n) for p, n, l in packs if n <= (5 if l is None else l)],
            recent=AuditEvent.query.order_by(AuditEvent.id.desc()).limit(6).all(),
            **app.extensions["router_summary"](),
        )

    @app.get("/admin/customers")
    @app.get("/admin/export_customers")
    def customers_list():
        query = request.args.get("q", "").strip()[:100]
        group = request.args.get("group", "")
        level = request.args.get("level", type=int)
        sort = request.args.get("sort", "recent")
        spend = (
            db.session.query(
                Purchase.user_id.label("uid"),
                func.sum(Purchase.amount_paid).label("paid"),
                func.count(Purchase.id).label("n"),
                func.max(Purchase.purchased_at).label("last"),
            )
            .group_by(Purchase.user_id)
            .subquery()
        )
        q = (
            db.session.query(User, AccountPolicy, spend.c.paid, spend.c.n, spend.c.last)
            .outerjoin(AccountPolicy, AccountPolicy.uid == User.id)
            .outerjoin(spend, spend.c.uid == User.id)
            .filter(User.role == "customer")
        )
        if query:
            q = q.filter(
                or_(
                    User.phone.contains(query, autoescape=True),
                    User.full_name.contains(query, autoescape=True),
                )
            )
        if group == "debt":
            q = q.filter(User.debt > 0)
        if group == "paused":
            q = q.filter(AccountPolicy.paused.is_(True))
        if group == "new":
            q = q.filter(spend.c.uid.is_(None))
        if group == "discount":
            q = q.filter(
                AccountPolicy.discount > 0,
                or_(AccountPolicy.until == "", AccountPolicy.until >= today()),
            )
        if level in range(4):
            q = q.filter(User.points >= rules()[level][0])
            if level < 3:
                q = q.filter(User.points < rules()[level + 1][0])
        totals = q.with_entities(
            func.count(User.id), func.sum(User.balance), func.sum(User.debt), func.sum(spend.c.paid)
        ).one()
        key = {
            "spent": func.coalesce(spend.c.paid, 0),
            "points": User.points,
            "debt": User.debt,
            "balance": User.balance,
        }.get(sort, User.id)
        q = q.order_by(key.desc(), User.id.desc())
        if request.path.endswith("export_customers"):
            return export(
                "customers",
                [
                    "الرقم",
                    "الاسم",
                    "الهاتف",
                    "المستوى",
                    "الرصيد",
                    "الدين",
                    "النقاط",
                    "المدفوع",
                    "الطلبات",
                    "آخر شراء",
                    "التسجيل",
                ],
                (
                    [
                        u.id,
                        u.full_name,
                        u.phone,
                        NAMES[tier(u.points)],
                        u.balance,
                        u.debt,
                        u.points,
                        s or 0,
                        n or 0,
                        d,
                        u.created_at,
                    ]
                    for u, _, s, n, d in q
                ),
            )
        page = max(1, request.args.get("page", 1, type=int))
        return render_template(
            "customers.html",
            rows=q.offset((page - 1) * 30).limit(30).all(),
            totals=totals,
            page=page,
            more=totals[0] > page * 30,
            level=level,
            group=group,
            sort=sort,
        )

    def customer(uid, lock=False):
        q = User.query.filter_by(id=uid, role="customer")
        return (q.with_for_update().populate_existing() if lock else q).first_or_404()

    @app.post("/admin/topup_customer/<int:uid>")
    @app.post("/admin/give_points")
    @app.post("/admin/account/<int:uid>")
    def adjust(uid=None):
        u = customer(uid or integer("user_id", 1, 2147483647), True)
        kind = (
            "topup"
            if "topup_customer" in request.path
            else "points" if "give_points" in request.path else request.form.get("action")
        )
        back = f"/admin/statement/{u.id}"
        token = text("token", 48)
        if len(token) != 48:
            abort(400)
        if AuditEvent.query.filter_by(token=token).first():
            flash("تم تنفيذ هذه العملية مسبقًا", "error")
            return redirect(back)
        reason = text("reason", 120, False)
        if kind == "policy":
            policy = db.session.get(AccountPolicy, u.id) or AccountPolicy(uid=u.id)
            policy.paused = "paused" in request.form
            policy.discount = integer("discount", 0, 95)
            policy.until = parse_date(request.form.get("until"))
            policy.note = text("note", 240, False)
            db.session.add(policy)
            label = "سياسة حساب"
            detail = f"خصم {policy.discount}% حتى {policy.until or 'إلغائه'} · {'موقوف' if policy.paused else 'نشط'}"
        elif kind == "points":
            n = integer("points", -1000000, 1000000)
            if not n or u.points + n < 0 or (n < 0 and not reason):
                abort(400)
            u.points += n
            label = "تعديل نقاط"
            detail = f"{n:+} نقطة · المتبقي {u.points} · {reason}"
            db.session.add(Points(user_id=u.id, amount=n, reason=reason or label))
        elif kind in ("topup", "withdraw"):
            n = request.form.get("amount", type=float)
            if not n or not math.isfinite(n) or not 0.1 <= n <= 100000000 or amount(n) != n:
                abort(400)
            if kind == "withdraw":
                if n > u.balance or not reason:
                    abort(400)
                delta = -n
                paid = 0
                label = "خصم رصيد"
            else:
                paid = min(n, u.debt)
                u.debt = amount(u.debt - paid)
                delta = amount(n - paid)
                label = "شحن رصيد"
            if paid:
                db.session.add(Money(user_id=u.id, amount=paid, transaction_type="سداد دين"))
            if delta:
                db.session.add(Money(user_id=u.id, amount=delta, transaction_type=label))
            u.balance = amount(u.balance + delta)
            detail = f"الحركة {delta:+g} ر.ي · سداد {paid:g} · الرصيد {u.balance:g} · {reason}"
        else:
            abort(400)
        audit(label, detail, u.id, token)
        if kind != "policy":
            db.session.add(Notice(user_id=u.id, title=label, message=detail))
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("تعذّر حفظ العملية أو سبق تنفيذها", "error")
            return redirect(back)
        if kind != "policy":
            try:
                m["send_web_push"](u.id, label, detail)
            except Exception:
                app.logger.warning("Notification delivery failed")
        flash("تم حفظ العملية", "success")
        return redirect(back)

    @app.get("/admin/statement/<int:uid>")
    def customer_statement(uid):
        u = customer(uid)
        dates = period()
        policy = db.session.get(AccountPolicy, uid)
        purchases = bounded(Purchase.query.filter_by(user_id=uid), Purchase.purchased_at, dates).all()
        money = bounded(Money.query.filter_by(user_id=uid), Money.created_at, dates).all()
        points = Points.query.filter_by(user_id=uid)
        if dates[0]:
            points = points.filter(Points.created_at >= datetime.fromisoformat(dates[0]))
        if dates[1]:
            points = points.filter(
                Points.created_at < datetime.fromisoformat(dates[1]) + timedelta(days=1)
            )
        rows = [
            (p.purchased_at, "شراء", f"{p.package_name} · كرت #{p.voucher_id}", -p.amount_paid, 0, 0)
            for p in purchases
        ]
        rows.extend(
            (
                t.created_at,
                "رصيد",
                t.transaction_type,
                0 if t.transaction_type == "سداد دين" else t.amount,
                (
                    -t.amount
                    if t.transaction_type == "سداد دين"
                    else t.amount if t.transaction_type == "سلفة" else 0
                ),
                0,
            )
            for t in money
        )
        rows.extend(
            (p.created_at.strftime("%Y-%m-%d %H:%M"), "نقاط", p.reason, 0, 0, p.amount) for p in points
        )
        rows.sort(reverse=True)
        kind = request.args.get("kind")
        if kind:
            rows = [r for r in rows if r[1] == kind]
        totals = [round(sum(row[i] for row in rows), 2) for i in (3, 4, 5)]
        if request.args.get("csv"):
            return export(
                f"statement-{uid}",
                ["الوقت", "الفئة", "البيان", "تغير الرصيد", "تغير الدين", "النقاط"],
                rows,
            )
        return render_template(
            "admin_statement.html",
            u=u,
            policy=policy,
            rank=rank(u.points),
            rows=rows,
            totals=totals,
            dates=dates,
            kind=kind,
            spent=sum(p.amount_paid for p in purchases),
            saved=sum((p.original_price or p.amount_paid) - p.amount_paid for p in purchases),
        )

    @app.get("/admin/logs")
    def logs():
        dates = period()
        uid = request.args.get("uid", type=int)
        kind = request.args.get("kind")
        q = bounded(AuditEvent.query, AuditEvent.created, dates)
        if uid:
            q = q.filter(AuditEvent.uid == uid)
        if kind:
            q = q.filter(AuditEvent.kind == kind)
        term = request.args.get("q", "")[:100]
        if term:
            q = q.filter(AuditEvent.detail.contains(term, autoescape=True))
        page = max(1, request.args.get("page", 1, type=int))
        q = q.order_by(AuditEvent.id.desc())
        if request.args.get("csv"):
            return export(
                "audit",
                ["المعرف", "الوقت", "المنفذ", "الزبون", "العملية", "التفاصيل"],
                ([e.id, e.created, e.actor, e.uid, e.kind, e.detail] for e in q),
            )
        events = q.offset((page - 1) * 50).limit(51).all()
        return render_template(
            "audit.html",
            events=events[:50],
            dates=dates,
            kind=kind,
            uid=uid,
            kinds=[r[0] for r in db.session.query(AuditEvent.kind).distinct()],
            page=page,
            more=len(events) > 50,
        )

    @app.route("/admin/sales_report", methods=["GET", "POST"])
    @app.get("/admin/stats")
    def sales():
        dates = period()
        q = bounded(
            db.session.query(Purchase, User).outerjoin(User, User.id == Purchase.user_id),
            Purchase.purchased_at,
            dates,
        )
        pkg = request.values.get("package", "")
        if pkg:
            q = q.filter(Purchase.package_name == pkg)
        q = q.order_by(Purchase.id.desc())
        if request.args.get("csv"):
            return export(
                "sales",
                ["الوقت", "الزبون", "رقم الكرت الداخلي", "الباقة", "الأصل", "المدفوع", "التوفير"],
                (
                    [
                        p.purchased_at,
                        u.full_name if u else p.user_id,
                        p.voucher_id,
                        p.package_name,
                        p.original_price,
                        p.amount_paid,
                        (p.original_price or p.amount_paid) - p.amount_paid,
                    ]
                    for p, u in q
                ),
            )
        groups = (
            q.order_by(None)
            .with_entities(
                Purchase.package_name,
                func.count(Purchase.id),
                func.sum(Purchase.amount_paid),
                func.sum(
                    func.coalesce(Purchase.original_price, Purchase.amount_paid) - Purchase.amount_paid
                ),
            )
            .group_by(Purchase.package_name)
            .order_by(func.sum(Purchase.amount_paid).desc())
            .all()
        )
        page = max(1, request.args.get("page", 1, type=int))
        n = sum(r[1] for r in groups)
        return render_template(
            "admin_sales_report.html",
            dates=dates,
            groups=groups,
            rows=q.offset((page - 1) * 50).limit(50).all(),
            n=n,
            page=page,
            more=n > page * 50,
            packages=[r[0] for r in db.session.query(Purchase.package_name).distinct()],
            pkg=pkg,
            revenue=sum(r[2] for r in groups),
            saved=sum(r[3] for r in groups),
        )

    @app.route("/admin/levels", methods=["GET", "POST"])
    def levels():
        if request.method == "POST":
            new = [
                [integer(f"p{i}", 0, 10000000), integer(f"d{i}", 0, 80), integer(f"b{i}", 0, 10000)]
                for i in range(4)
            ]
            if new[0][0] != 0 or any(new[i][0] <= new[i - 1][0] for i in range(1, 4)):
                flash("يجب أن تبدأ الحدود بصفر ثم تتزايد", "error")
            else:
                audit("تعديل المستويات", f"{rules()} ← {new}")
                db.session.merge(LevelRules(id=1, rules=new))
                db.session.commit()
                flash("تطبّق المستويات الجديدة على المشتريات القادمة", "success")
            return redirect("/admin/levels")
        dist = [0] * 4
        for pts, count in (
            db.session.query(User.points, func.count(User.id))
            .filter_by(role="customer")
            .group_by(User.points)
        ):
            dist[tier(pts)] += count
        return render_template("levels.html", rules=rules(), dist=dist)

    @app.route("/admin/add_offer", methods=["GET", "POST"])
    @app.get("/admin/offers")
    def admin_offers():
        if request.method == "POST":
            pid = integer("package_id", 1, 2147483647)
            pack = Package.query.get_or_404(pid)
            oid = request.form.get("offer_id", type=int)
            offer = Offer.query.get_or_404(oid) if oid else Offer()
            offer.package_id = pid
            offer.title = text("title", 100)
            offer.slogan = text("slogan", 200, False)
            offer.discount = integer("discount", 1, 95)
            start, end = period()
            db.session.add(offer)
            db.session.flush()
            rule = db.session.get(Campaign, offer.id) or Campaign(offer_id=offer.id)
            rule.start = start
            rule.end = end
            rule.minimum = integer("minimum", 0, 3)
            rule.paused = "paused" in request.form
            db.session.add(rule)
            audit(
                "تعديل عرض" if oid else "إنشاء عرض",
                f"#{offer.id} · {pack.name} · {offer.discount}% · {offer.title} · {start} — {end}",
            )
            db.session.commit()
            flash("حُفظ العرض", "success")
            return redirect("/admin/offers")
        pairs = (
            db.session.query(Offer, Campaign)
            .outerjoin(Campaign, Offer.id == Campaign.offer_id)
            .order_by(Offer.id.desc())
            .all()
        )
        return render_template("admin_offers.html", pairs=pairs, packages=Package.query.all())

    @app.post("/admin/delete_offer/<int:id>")
    def delete_offer(id):
        offer = Offer.query.get_or_404(id)
        audit("حذف عرض", f"#{id} · {offer.title}")
        Campaign.query.filter_by(offer_id=id).delete()
        db.session.delete(offer)
        db.session.commit()
        return redirect("/admin/offers")

    @app.route("/admin/packages", methods=["GET", "POST"])
    def manage_packages():
        if request.method == "POST":
            p = (
                Package.query.filter_by(id=integer("pid", 1, 2147483647))
                .with_for_update()
                .first_or_404()
            )
            name = text("name", 50)
            price = request.form.get("price", type=float)
            if (
                not price
                or not 0.1 <= price <= 100000000
                or amount(price) != price
                or Package.query.filter(Package.name == name, Package.id != p.id).first()
            ):
                flash("راجع الاسم والسعر. استخدم منزلة عشرية واحدة كحد أقصى.", "error")
                return redirect("/admin/packages")
            old = f"{p.name} · {p.price:g}"
            p.name = name
            p.price = price
            supplied = db.session.get(Supply, p.id)
            p.validity_days = (supplied and supplied.hotspot_days) or integer("days", 1, 3650)
            p.description = text("desc", 200, False)
            state = db.session.get(ProductState, p.id) or ProductState(pid=p.id)
            state.hidden = "hidden" in request.form
            db.session.add(state)
            audit("تعديل باقة", f'{old} ← {name} · {price:g} · {"مخفية" if state.hidden else "ظاهرة"}')
            db.session.commit()
            flash("حُفظت الباقة. لم تتغير سجلات البيع السابقة.", "success")
            return redirect("/admin/packages")
        rows = (
            db.session.query(Package, ProductState, Supply)
            .outerjoin(ProductState, ProductState.pid == Package.id)
            .outerjoin(Supply, Supply.package_id == Package.id)
            .order_by(Package.price)
            .all()
        )
        return render_template("manage_packages.html", rows=rows)

    @app.route("/admin/notifications", methods=["GET", "POST"])
    def admin_notifications():
        if request.method == "POST":
            title = text("title", 100)
            message = text("message", 300)
            target = request.form.get("target")
            token = text("token", 48)
            if AuditEvent.query.filter_by(token=token).first():
                return redirect(request.path)
            q = User.query.filter_by(role="customer")
            if target == "user":
                q = q.filter(User.id == integer("user_id", 1, 2147483647))
            elif target == "debt":
                q = q.filter(User.debt > 0)
            elif target == "tier":
                idx = integer("level", 0, 3)
                q = q.filter(User.points >= rules()[idx][0])
                if idx < 3:
                    q = q.filter(User.points < rules()[idx + 1][0])
            elif target != "all":
                abort(400)
            ids = [u.id for u in q]
            db.session.add_all([Notice(user_id=uid, title=title, message=message) for uid in ids])
            audit("إشعار", f"{title} · {target} · {len(ids)} مستلم", token=token)
            db.session.commit()
            if "push" in request.form:
                for uid in ids:
                    try:
                        m["send_web_push"](uid, title, message)
                    except Exception:
                        app.logger.warning("Notification delivery failed")
            flash(f"حُفظ الإشعار داخل {len(ids)} حساب", "success")
            return redirect(request.path)
        rows = (
            db.session.query(Notice, User)
            .outerjoin(User, User.id == Notice.user_id)
            .order_by(Notice.id.desc())
            .limit(60)
            .all()
        )
        return render_template(
            "admin_notifications.html",
            rows=rows,
            customers=User.query.filter_by(role="customer").order_by(User.full_name).all(),
        )

    install_reconciliation(app, db, Package, Voucher, Supply, audit, export)
    return SimpleNamespace(
        quote=quote,
        rank=rank,
        safe_points=safe_points,
        tier=tier,
        rules=rules,
        names=NAMES,
        audit=audit,
        hidden=hidden,
        paused=paused,
        ProductState=ProductState,
        Audit=AuditEvent,
    )
