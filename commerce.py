"""Delegated workspaces, distributor pricing, refunds and net sales."""

from datetime import datetime
from types import SimpleNamespace
from flask import request, session, render_template, flash, redirect, abort
from werkzeug.security import check_password_hash
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from backoffice import amount, timestamp, bounded, period, integer, text, export
import mikrotik

ROLES = {"accountant": "محاسب", "dealer": "موزع", "observer": "مراقب"}


def verify_unused(config, code):
    """Only accept a single disabled account with explicit zero usage in both directions."""
    found = []
    with mikrotik.connect(config) as api:
        for path, field, counters in [
            (mikrotik.HOT, "name", ("bytes-in", "bytes-out", "uptime")),
            (mikrotik.UM, "username", ("download-used", "upload-used", "uptime-used")),
        ]:
            for row in api.rawCmd(
                path + "/print",
                "?" + field + "=" + code,
                "=.proplist=" + ",".join([field, "disabled", "customer", *counters]),
            ):
                if str(row.get(field)) != code:
                    return False
                if path == mikrotik.UM and str(row.get("customer")) != config["customer"]:
                    return False
                found.append(
                    row.get("disabled") is True
                    and all(str(row.get(c)) in {"0", "0s", "00:00:00"} for c in counters)
                )
    return found == [True]


def install(app, db, m, office):
    User, Package, Purchase, Voucher, Money, Points, Note = [
        m[k]
        for k in (
            "User",
            "Package",
            "Purchase",
            "Voucher",
            "FinancialTransaction",
            "PointsTransaction",
            "Notification",
        )
    ]

    class TeamSeat(db.Model):
        uid = db.Column(db.Integer, db.ForeignKey("user.id"), primary_key=True)
        role = db.Column(db.String(16), nullable=False)

    class Wholesale(db.Model):
        uid = db.Column(db.Integer, db.ForeignKey("user.id"), primary_key=True)
        pid = db.Column(db.Integer, db.ForeignKey("package.id"), primary_key=True)
        price = db.Column(db.Float, nullable=False)
        percent = db.Column(db.Integer, nullable=False)

    class SaleDetail(db.Model):
        sale = db.Column(db.Integer, db.ForeignKey("purchase.id"), primary_key=True)
        reward = db.Column(db.Integer, nullable=False)
        dealer = db.Column(db.Integer, index=True)
        fee = db.Column(db.Float, default=0, nullable=False)
        paid_at = db.Column(db.String(20))

    class Reversal(db.Model):
        sale = db.Column(db.Integer, db.ForeignKey("purchase.id"), primary_key=True)
        created = db.Column(db.String(20), index=True, default=timestamp)
        total = db.Column(db.Float, nullable=False)
        reason = db.Column(db.String(140), nullable=False)

    class Expense(db.Model):
        id = db.Column(db.Integer, primary_key=True)
        created = db.Column(db.String(20), index=True, default=timestamp)
        category = db.Column(db.String(32), nullable=False)
        memo = db.Column(db.String(140))
        total = db.Column(db.Float, nullable=False)
        actor = db.Column(db.Integer, nullable=False)

    def seat(uid):
        s = db.session.get(TeamSeat, uid)
        return s.role if s else None

    def dealer_price(u, p):
        if seat(u.id) != "dealer":
            return None
        return db.session.get(Wholesale, (u.id, p.id))

    app.extensions["dealer_price"] = dealer_price
    app.jinja_env.globals.update(team_role=seat, roles=ROLES)

    def capture(sale, reward, quote):
        db.session.flush()
        db.session.add(
            SaleDetail(
                sale=sale.id,
                reward=reward,
                dealer=sale.user_id if quote.dealer else None,
                fee=amount(sale.amount_paid * quote.commission / 100),
            )
        )

    def manager():
        u = db.session.get(User, session["user_id"])
        if not check_password_hash(u.password_hash, request.form.get("password", "")):
            abort(403)

    @app.route("/admin/team", methods=["GET", "POST"])
    def team():
        if request.method == "POST":
            manager()
            uid = integer("uid", 1, 2147483647)
            u = User.query.filter_by(id=uid, role="customer").with_for_update().first_or_404()
            action = request.form.get("action")
            if action == "seat":
                role = request.form.get("role")
                if role not in (*ROLES, "none"):
                    abort(400)
                if role != "dealer":
                    Wholesale.query.filter_by(uid=uid).delete()
                if role == "none":
                    TeamSeat.query.filter_by(uid=uid).delete()
                else:
                    db.session.merge(TeamSeat(uid=uid, role=role))
                office.audit("صلاحيات الفريق", ROLES.get(role, "إزالة الصلاحيات"), u.id)
            elif action == "rate" and seat(uid) == "dealer":
                p = Package.query.filter_by(id=integer("pid", 1, 2147483647)).first_or_404()
                price = request.form.get("price", type=float)
                if not price or not 0 < price <= p.price or amount(price) != price:
                    abort(400)
                percent = integer("percent", 0, 100)
                db.session.merge(Wholesale(uid=uid, pid=p.id, price=price, percent=percent))
                office.audit("سعر جملة", f"{p.name} · {price:g} ر.ي · {percent}%", uid)
            elif action == "remove":
                pid = integer("pid", 1, 2147483647)
                Wholesale.query.filter_by(uid=uid, pid=pid).delete()
                office.audit("إلغاء سعر جملة", f"باقة #{pid}", uid)
            elif action == "settle":
                detail = (
                    SaleDetail.query.filter_by(sale=integer("sale", 1, 2147483647), dealer=uid)
                    .with_for_update()
                    .first_or_404()
                )
                if detail.paid_at or not detail.fee or db.session.get(Reversal, detail.sale):
                    abort(409)
                detail.paid_at = timestamp()
                office.audit("تأكيد صرف عمولة خارجيًا", f"بيع #{detail.sale} · {detail.fee:g} ر.ي", uid)
            else:
                abort(400)
            db.session.commit()
            flash("تم تسجيل التعديل", "success")
            return redirect("/admin/team")
        return render_template(
            "team.html",
            customers=User.query.filter_by(role="customer").order_by(User.full_name).all(),
            staff=db.session.query(TeamSeat, User).join(User, User.id == TeamSeat.uid).all(),
            packs=Package.query.order_by(Package.price).all(),
            rates=rate_rows(),
            fees=fees(),
        )

    def rate_rows(uid=None):
        q = (
            db.session.query(Wholesale, Package, User)
            .join(Package, Wholesale.pid == Package.id)
            .join(User, Wholesale.uid == User.id)
        )
        if uid:
            q = q.filter(Wholesale.uid == uid)
        return q.all()

    def fees(uid=None):
        q = (
            db.session.query(SaleDetail, Purchase, User)
            .join(Purchase, SaleDetail.sale == Purchase.id)
            .join(User, User.id == SaleDetail.dealer)
            .outerjoin(Reversal, Reversal.sale == Purchase.id)
            .filter(Reversal.sale.is_(None), SaleDetail.fee > 0)
        )
        if uid:
            q = q.filter(SaleDetail.dealer == uid)
        return q.order_by(Purchase.id.desc()).all()

    @app.route("/workspace", methods=["GET", "POST"])
    def workspace():
        uid = session.get("user_id")
        if not uid or session.get("role") != "customer" or office.paused(uid):
            abort(403)
        role = seat(uid)
        if role not in ROLES:
            abort(403)
        if request.method == "POST":
            if (
                role != "accountant"
                or not session.get("card_csrf")
                or session.get("card_csrf") != request.form.get("csrf")
            ):
                abort(403)
            return expense("/workspace")
        if role == "dealer":
            rows = fees(uid)
            return render_template(
                "dealer.html",
                rates=rate_rows(uid),
                fees=rows,
                due=sum(d.fee for d, _, _ in rows if not d.paid_at),
                paid=sum(d.fee for d, _, _ in rows if d.paid_at),
            )
        if role == "observer":
            return render_template(
                "observer.html",
                summaries=db.session.query(Package, func.count(Voucher.id))
                .outerjoin(
                    Voucher, db.and_(Package.id == Voucher.package_id, Voucher.status == "available")
                )
                .group_by(Package.id)
                .all(),
                **app.extensions["router_summary"](),
            )
        return report()

    def expense(back):
        n = request.form.get("total", type=float)
        if n is None or not 0.1 <= n <= 100000000 or amount(n) != n:
            abort(400)
        token = text("token", 48)
        if len(token) != 48:
            abort(400)
        if office.Audit.query.filter_by(token=token).first():
            return redirect(back)
        category = text("category", 32)
        memo = text("memo", 140)
        db.session.add(Expense(total=n, category=category, memo=memo, actor=session["user_id"]))
        office.audit("مصروف", f"{category} · {n:g} · {memo}", token=token)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            abort(409)
        flash("تم حفظ المصروف", "success")
        return redirect(back)

    @app.route("/admin/finance", methods=["GET", "POST"])
    def finance():
        if request.method == "POST":
            return expense("/admin/finance")
        return report()

    def report():
        dates = period()
        sales = bounded(Purchase.query, Purchase.purchased_at, dates)
        refunds = bounded(Reversal.query, Reversal.created, dates)
        expenses = bounded(Expense.query, Expense.created, dates)
        topups = bounded(
            Money.query.filter(Money.transaction_type.in_(["إيداع رصيد", "شحن رصيد", "سداد دين"])),
            Money.created_at,
            dates,
        )

        def total(q, col):
            return round(q.with_entities(func.sum(col)).scalar() or 0, 2)

        deposits = total(topups, Money.amount)
        gross = total(sales, Purchase.amount_paid)
        returns = total(refunds, Reversal.total)
        costs = total(expenses, Expense.total)
        accrued = total(sales.join(SaleDetail, SaleDetail.sale == Purchase.id), SaleDetail.fee)
        cancelled = total(refunds.join(SaleDetail, SaleDetail.sale == Reversal.sale), SaleDetail.fee)
        commissions = round(accrued - cancelled, 2)
        profit = round(gross - returns - costs - commissions, 2)
        rows = expenses.order_by(Expense.id.desc()).all()
        if request.args.get("csv"):
            return export(
                "finance",
                ["البند", "المبلغ", "البيان"],
                [
                    ["شحن وسداد خارج المبيعات", deposits, ""],
                    ["المبيعات", gross, ""],
                    ["المرتجعات", returns, ""],
                    ["صافي العمولات", commissions, ""],
                    ["المصروفات", costs, ""],
                    ["صافي الربح المسجل", profit, ""],
                    *[[e.category, e.total, e.created + " · " + e.memo] for e in rows],
                ],
            )
        return render_template(
            "finance.html",
            deposits=deposits,
            gross=gross,
            returns=returns,
            costs=costs,
            commissions=commissions,
            profit=profit,
            expenses=rows,
            dates=dates,
        )

    @app.route("/admin/refund/<int:sid>", methods=["GET", "POST"])
    def refund(sid):
        sale = Purchase.query.filter_by(id=sid).first_or_404()
        v = db.session.get(Voucher, sale.voucher_id)
        u = db.session.get(User, sale.user_id)
        d = db.session.get(SaleDetail, sid)
        reversal = db.session.get(Reversal, sid)
        if request.method == "GET":
            return render_template("refund.html", sale=sale, v=v, u=u, d=d, reversal=reversal)
        manager()
        reason = text("reason", 140)
        if not v or not u or v.status != "sold" or v.sold_to != u.id or reversal or (d and d.paid_at):
            abort(409)
        points = d.reward if d else integer("reward", 0, 100000000)
        cfg = app.extensions["router_active"]()
        code = v.mikrotik_username
        db.session.rollback()
        try:
            allowed = cfg and verify_unused(cfg, code)
        except Exception:
            allowed = False
        if not allowed:
            flash("لم يتأكد وجود كرت واحد معطّل بلا استهلاك. لم يتغير الرصيد.", "error")
            return redirect(request.path)
        sale = Purchase.query.filter_by(id=sid).populate_existing().with_for_update().one()
        d = SaleDetail.query.filter_by(sale=sid).populate_existing().with_for_update().first()
        v = Voucher.query.filter_by(id=sale.voucher_id).populate_existing().with_for_update().one()
        u = User.query.filter_by(id=sale.user_id).populate_existing().with_for_update().one()
        if (
            v.status != "sold"
            or v.sold_to != u.id
            or v.mikrotik_username != code
            or u.points < points
            or (d and d.paid_at)
            or db.session.get(Reversal, sid)
            or sale.amount_paid <= 0
        ):
            abort(409)
        u.balance = amount(u.balance + sale.amount_paid)
        u.points -= points
        v.status = "refunded"
        db.session.add(Reversal(sale=sid, reason=reason, total=sale.amount_paid))
        db.session.add(
            Money(user_id=u.id, amount=sale.amount_paid, transaction_type=f"استرجاع بيع #{sid}")
        )
        if points:
            db.session.add(Points(user_id=u.id, amount=-points, reason=f"عكس نقاط البيع #{sid}"))
        db.session.add(
            Note(
                user_id=u.id,
                title="استرجاع كرت",
                message=f"أعيد {sale.amount_paid:g} ر.ي إلى رصيدك للطلب #{sid} وعُكست {points} نقطة.",
            )
        )
        office.audit(
            "استرجاع بيع", f"#{sid} · {sale.amount_paid:g} ر.ي · عكس {points} نقطة · {reason}", u.id
        )
        db.session.commit()
        flash("أعيد المبلغ إلى رصيد الزبون وأُخرج الكرت من التداول", "success")
        return redirect(request.path)

    return SimpleNamespace(
        capture=capture,
        Wholesale=Wholesale,
        Detail=SaleDetail,
        Reversal=Reversal,
        Seat=TeamSeat,
        Expense=Expense,
    )
