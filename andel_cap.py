"""One reviewed Andel cohort only. No scheduled deletion, no counter resets."""

from datetime import datetime, timedelta, timezone
from collections import Counter
import hashlib
import hmac
import json
import re

from flask import abort, request, session, render_template, jsonify
from itsdangerous import URLSafeTimedSerializer, BadData
from werkzeug.security import check_password_hash
from sqlalchemy.exc import IntegrityError

import hotspot_expiry as exp
import mikrotik
from hotspot_review import BASE, FIELDS, date6, report

PROFILE = "Andel"
LABELS = {
    "delete": "حذف المنتهي",
    "cap": "تثبيت موعد الانتهاء",
    "keep": "ضمن السقف",
    "review": "مراجعة يدوية",
}
ACTIONS = ("delete", "cap")


def decide(row, now, active=False):
    info = report(row, now)
    result = dict(
        mask=info["mask"],
        first=info["first"],
        days=info["days"],
        end=None,
        action="review",
        reason="",
    )

    def hold(reason):
        return dict(result, reason=reason)

    if (
        row.get("profile") != PROFILE
        or not re.fullmatch(r"[0-9]{4,24}", str(row["name"]))
        or not re.fullmatch(r"\*[0-9A-Fa-f]+", str(row.get(".id", "")))
    ):
        return hold("ليس كرتًا رقميًا معروفًا")
    if {"date", "unknown"}.intersection(info["flags"]):
        return hold("تاريخ متناقض أو عدادات ناقصة")
    if not info["days"] or not float(info["days"]).is_integer() or info["days"] > 3650:
        return hold("مدة غير مؤكدة أو محسوبة بالساعات")
    days = min(30, int(info["days"]))
    start = info["first"]
    if not info["managed"]:
        if not re.fullmatch(r"[1-9][0-9]{0,3}@[^@\s]+", str(row.get("email", ""))):
            return hold("صيغة مدة غير معروفة")
        comment = str(row.get("comment", ""))
        if start and not re.fullmatch(
            r"[a-z]{3}/[0-9]{2}/20[0-9]{2}_[0-9]{2}:[0-9]{2}:[0-9]{2}", comment
        ):
            return hold("تعليق إضافي يحتاج حفظه قبل النقل")
        if not start and comment:
            return hold("تعليق بلا تاريخ مؤكد")
    if not start:
        if active or info["used"] or info["consumed"]:
            return hold("مستخدم بلا تاريخ أول دخول")
        stamp = 0
    else:
        if start.year < 2020 or not info["used"] and not info["consumed"]:
            return hold("تاريخ بلا دليل استخدام موثوق")
        end = start + timedelta(days=days)
        result["end"] = end
        result["left"] = (
            str(max(timedelta(0), end - now))
            .replace(" days, ", " يوم ")
            .replace(" day, ", " يوم ")
        )
        if end <= now:
            if active:
                return hold("له جلسة نشطة، راجعه بعد الخروج")
            return dict(result, action="delete", reason="انقضت المدة من التاريخ المسجل")
        stamp = int((end - BASE).total_seconds())
    tag = f"AS1:{days:04d}:{stamp}"
    if row.get("comment") == tag:
        return dict(result, action="keep", reason="موعد مضبوط مسبقًا")
    return dict(
        result,
        action="cap",
        target=tag,
        reason="من أول دخول" if not start else "تثبيت الموعد مع إبقاء حدود الاستخدام",
    )


def clock(api):
    (row,) = api.rawCmd("/system/clock/print", "=.proplist=date,time")
    now = date6(f"{row['date']}_{row['time']}")
    local = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(hours=3)
    if not now or abs((now - local).total_seconds()) > 300:
        raise ValueError("clock")
    return now


def snapshot(api, uid=None):
    filters = ["?profile=" + PROFILE]
    if uid:
        filters.extend(["?.id=" + uid, "?#&"])
    return [
        r
        for r in api.rawCmd(mikrotik.HOT + "/print", "=.proplist=" + FIELDS, *filters)
        if r.get("profile") == PROFILE and (not uid or r.get(".id") == uid)
    ]


def fingerprint(key, config, row, decision):
    # Never send card numbers or comments to the browser.
    stable = {
        k: v
        for k, v in row.items()
        if decision["action"] == "delete"
        or k not in ("uptime", "bytes-in", "bytes-out")
    }
    payload = json.dumps(
        [config, stable, decision["action"], decision.get("target")], sort_keys=True
    )
    return hmac.new(key.encode(), payload.encode(), hashlib.sha256).hexdigest()


def sweep_ready(api):
    rows = list(
        api.rawCmd(
            "/system/scheduler/print",
            "=.proplist=name,on-event,interval,disabled,run-count",
            "?name=" + exp.SCHEDULE,
        )
    )

    def lines(s):
        return [x.strip() for x in str(s).splitlines() if x.strip()]

    return (
        len(rows) == 1
        and rows[0].get("name") == exp.SCHEDULE
        and rows[0].get("disabled") is False
        and int(rows[0].get("run-count", 0)) > 0
        and str(rows[0].get("interval")) in ("30s", "00:00:30")
        and lines(rows[0].get("on-event")) == lines(exp.SWEEP)
    )


def install(app, db, User, connection):
    sign = URLSafeTimedSerializer(app.secret_key, salt="andel-cap-preview-v1")
    permit = URLSafeTimedSerializer(app.secret_key, salt="andel-cap-apply-v1")

    @app.route("/admin/andel-cap", methods=["GET", "POST"])
    def andel_cap():
        if not request.is_secure or session.get("role") != "admin":
            abort(403)
        actor = session["user_id"]

        def page(entries=(), err=None, plan=None):
            return render_template(
                "andel_cap.html",
                entries=entries,
                counts=Counter(e["action"] for e in entries),
                labels=LABELS,
                err=err,
                plan=plan,
            )

        if request.method == "GET":
            return page()
        action = request.form.get("action")
        if action == "approve":
            if not check_password_hash(
                db.session.get(User, actor).password_hash,
                request.form.get("password", ""),
            ):
                abort(403)
            try:
                owner, targets = sign.loads(request.form.get("plan", ""), max_age=900)
            except BadData:
                abort(409)
            if (
                owner != actor
                or request.form.get("confirm") != "Andel"
                or request.form.get("backup") != "yes"
            ):
                abort(400)
            selected = set(request.form.getlist("selected"))
            return jsonify(
                tickets=[
                    permit.dumps([actor, *t])
                    for ix, t in enumerate(targets)
                    if str(ix) in selected
                ]
            )
        config = connection()
        db.session.rollback()
        if not config:
            return (
                page(err="الربط غير متاح. تحقق من إعدادات MikroTik.")
                if action == "scan"
                else abort(409)
            )
        if action == "scan":
            try:
                with mikrotik.connect(config) as api:
                    now = clock(api)
                    rows = snapshot(api)
                    if not rows or len(rows) > 493:
                        return page(
                            err="لم نجد الكروت أو تجاوز العدد 493. راجع نطاق الفحص."
                        )
                    sessions = {
                        str(x.get("user"))
                        for x in api.rawCmd(
                            "/ip/hotspot/active/print", "=.proplist=user"
                        )
                    }
                    ready = sweep_ready(api)
                    login = ready and exp.ready(api, PROFILE)
                    entries = []
                    targets = []
                    for r in rows:
                        item = decide(r, now, str(r["name"]) in sessions)
                        if item["action"] == "cap" and (
                            not ready or not item["first"] and not login
                        ):
                            item.update(
                                action="review",
                                reason=(
                                    "يلزم مؤقت الموقع"
                                    if not ready
                                    else "يلزم إعداد أول دخول قبل نقل كرت جديد"
                                ),
                            )
                        entries.append(item)
                        if item["action"] in ACTIONS:
                            item["index"] = len(targets)
                            targets.append(
                                [r[".id"], fingerprint(app.secret_key, config, r, item)]
                            )
                    entries.sort(key=lambda e: list(LABELS).index(e["action"]))
                    return page(
                        entries, plan=sign.dumps([actor, targets]) if targets else None
                    )
            except Exception:
                return page(
                    err="تعذر الفحص. تحقق من اتصال الراوتر وصلاحيات القراءة وساعته بتوقيت اليمن."
                )
        if action != "apply":
            abort(400)
        try:
            owner, uid, digest = permit.loads(
                request.form.get("ticket", ""), max_age=1800
            )
        except BadData:
            abort(409)
        if actor != owner:
            abort(403)
        with mikrotik.connect(config) as api:
            now = clock(api)
            rows = snapshot(api, uid)
            if len(rows) != 1:
                return jsonify(status="skip")
            row = rows[0]
            item = decide(row, now)
            if (
                item["action"] not in ACTIONS
                or fingerprint(app.secret_key, config, row, item) != digest
            ):
                return jsonify(status="skip")
            remove = item["action"] == "delete"
            if remove or not item["first"]:
                if list(
                    api.rawCmd(
                        "/ip/hotspot/active/print",
                        "=.proplist=user",
                        "?user=" + str(row["name"]),
                    )
                ):
                    return jsonify(status="skip")
            if not remove and (
                not sweep_ready(api)
                or not item["first"]
                and not exp.ready(api, PROFILE)
            ):
                abort(409)
            detail = f"Andel {item['mask']} · {LABELS[item['action']]} · {item['days']} · {item['first']} → {item['end']}"
            event = app.extensions["andal_audit"](
                "سقف الثلاثين", detail + " · بانتظار التحقق", token="ac" + digest[:46]
            )
            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                return jsonify(status="skip")
            latest = snapshot(api, uid)
            if (
                len(latest) != 1
                or fingerprint(
                    app.secret_key, config, latest[0], decide(latest[0], now)
                )
                != digest
                or (
                    remove
                    and list(
                        api.rawCmd(
                            "/ip/hotspot/active/print",
                            "=.proplist=user",
                            "?user=" + str(row["name"]),
                        )
                    )
                )
            ):
                event.detail = detail + " · تغيّر الكرت قبل التنفيذ"
                event.token = None
                db.session.commit()
                return jsonify(status="skip")
            if remove:
                list(api.rawCmd(mikrotik.HOT + "/remove", "=.id=" + uid))
            else:
                list(
                    api.rawCmd(
                        mikrotik.HOT + "/set",
                        "=.id=" + uid,
                        "=comment=" + item["target"],
                    )
                )
            check = snapshot(api, uid)
            if (remove and check) or (
                not remove
                and (len(check) != 1 or check[0].get("comment") != item["target"])
            ):
                abort(409)
            event.detail = detail + " · تم التحقق"
            db.session.commit()
            return jsonify(status=item["action"])
