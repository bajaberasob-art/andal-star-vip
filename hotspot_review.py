"""Read-only profile reports and single-card, confirmed, additive adjustments."""

import hashlib
import hmac
import json
import re
from collections import Counter
from datetime import datetime, timedelta

from flask import abort, flash, redirect, render_template, request, session
from itsdangerous import URLSafeTimedSerializer, BadData
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash

import hotspot_expiry as exp
import mikrotik


class ReviewError(ValueError):
    pass


GIB = 1024**3
BASE = datetime(2000, 3, 1)
FIELDS = (
    ".id,name,profile,email,comment,disabled,uptime,limit-uptime,"
    "bytes-in,bytes-out,limit-bytes-total,limit-bytes-in,limit-bytes-out"
)
LABELS = dict(
    priority="مفعّل استنفد الوقت مع اختلاف المدة",
    time="استنفد وقت الاتصال",
    mismatch="اختلاف المدتين",
    data="استنفد البيانات",
    byte="حد بايت واحد",
    off="معطّل",
    unlimited="بلا حد اتصال",
    date="راجع تاريخ البداية",
    unknown="بيانات ناقصة",
    ended="تجاوز الموعد المسجل",
)
MONTHS = "jan feb mar apr may jun jul aug sep oct nov dec".split()


def date6(s):
    try:
        return datetime.strptime(
            str(MONTHS.index(s[:3].lower()) + 1) + s[3:], "%m/%d/%Y_%H:%M:%S"
        )
    except (ValueError, TypeError):
        return None


def seconds(value):
    if value in (None, "", 0, "0"):
        return 0
    m = re.fullmatch(
        r"(?:(\d+)w)?(?:(\d+)d)?(?:(\d+):(\d\d):(\d\d)|(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?)",
        str(value),
    )
    if not m:
        return None
    w, d, h, i, s, hh, ii, ss = [int(x or 0) for x in m.groups()]
    return ((w * 7 + d) * 24 + h + hh) * 3600 + (i + ii) * 60 + s + ss


def duration(n):
    if n is None:
        return "غير معروف"
    return f"{n//86400} يوم {n//3600%24:02}:{n//60%60:02}:{n%60:02}"


def size(n):
    return f"{n/GIB:.3f} جيجا" if n >= 1024**2 else f"{n} بايت"


def report(r, now):
    flags = []
    used = seconds(r.get("uptime"))
    cap = seconds(r.get("limit-uptime"))
    amount = int(r.get("limit-bytes-total") or 0)
    up, down = int(r.get("bytes-in") or 0), int(r.get("bytes-out") or 0)
    if (
        used is None
        or cap is None
        or r.get("disabled") not in (True, False)
        or any(r.get(k) in ("", None) for k in ("uptime", "bytes-in", "bytes-out"))
    ):
        flags.append("unknown")
    if r.get("disabled"):
        flags.append("off")
    if cap == 0:
        flags.append("unlimited")
    if cap and used is not None and used >= cap:
        flags.append("time")
    if amount == 1:
        flags.append("byte")
    if any(
        limit and count >= limit
        for count, limit in (
            (up + down, amount),
            (up, int(r.get("limit-bytes-in") or 0)),
            (down, int(r.get("limit-bytes-out") or 0)),
        )
    ):
        flags.append("data")
    comment = str(r.get("comment", ""))
    days = exp.tagged_days(comment)
    first = end = None
    managed = days is not None
    if comment.startswith("AS1:") and not managed:
        flags.append("unknown")
    if managed:
        stamp = int(comment.split(":")[2])
        if stamp and stamp < 10**10:
            end = BASE + timedelta(seconds=stamp)
            first = end - timedelta(days=days)
        elif stamp or used or not days:
            flags.append("date")
    else:
        first = date6(comment[:20])
        m = re.match(r"^([0-9]{1,4})(h?)@", str(r.get("email", "")))
        validity = int(m[1]) * (3600 if m[2] else 86400) if m else 0
        days = validity / 86400 if validity else None
        if first and validity:
            end = first + timedelta(seconds=validity)
        if cap and validity and cap != validity:
            flags.append("mismatch")
        if used and not first:
            flags.append("date")
    if r.get("disabled") is False and "time" in flags and "mismatch" in flags:
        flags.insert(0, "priority")
    if first and (first > now or (used or 0) > (now - first).total_seconds() + 60):
        flags.append("date")
    if end and now >= end:
        flags.append("ended")
    return dict(
        mask="•••" + str(r["name"])[-3:] if len(str(r["name"])) > 4 else "•••",
        flags=flags,
        cap=cap,
        used=used,
        amount=amount,
        consumed=up + down,
        calendar_left=max(0, int((end - now).total_seconds())) if end else None,
        first=first,
        end=end,
        managed=managed,
        days=days,
        remaining=max(0, cap - used) if cap and used is not None else None,
    )


def plan(r, info, kind, value):
    if "off" in info["flags"] or "unknown" in info["flags"]:
        raise ReviewError("راجع التعطيل أو البيانات الناقصة أولًا.")
    if "byte" in info["flags"] or (
        info["managed"] and ("ended" in info["flags"] or "date" in info["flags"])
    ):
        raise ReviewError("راجع حد البايت الواحد أو تاريخ الكرت قبل أي تمديد.")
    if kind == "gb":
        mb = exp.megabytes(value)
        if (
            not mb
            or info["amount"] <= 1
            or any(int(r.get(k) or 0) for k in ("limit-bytes-in", "limit-bytes-out"))
        ):
            raise ReviewError(
                "يتطلب التمديد حدًا إجماليًا أكبر من بايت واحد دون حدود منفصلة."
            )
        old = info["amount"]
        new = max(old, info["consumed"]) + mb * 1024**2
        return (
            "limit-bytes-total",
            str(new),
            f"إجمالي البيانات من {size(old)} إلى {size(new)} (+{size(mb*1024**2)})",
        )
    if not re.fullmatch(r"[0-9]{1,4}", value) or not 1 <= int(value) <= 3650:
        raise ReviewError("أدخل عدد أيام صحيحًا بين 1 و3650.")
    n = int(value)
    if kind == "uptime" and info["cap"] and not info["managed"]:
        old = info["cap"]
        new = max(old, info["used"]) + n * 86400
        return (
            "limit-uptime",
            f"{new}s",
            f"حد الاتصال من {duration(old)} إلى {duration(new)} (+{n} يوم اتصال)",
        )
    if (
        kind == "calendar"
        and info["managed"]
        and not info["cap"]
        and not {"ended", "date"}.intersection(info["flags"])
    ):
        days = info["days"] + n
        if r.get("profile") == "Andel" and days > 30:
            raise ReviewError("لا تتجاوز صلاحية Andel ثلاثين يومًا من أول دخول.")
        if days > 3650:
            raise ReviewError("تجاوز مجموع المدة 3650 يومًا.")
        end = info["end"]
        stamp = int(r["comment"].split(":")[2])
        new = f"AS1:{days:04d}:{stamp+n*86400 if stamp else 0}"
        desc = (
            f"من {end} إلى {end+timedelta(days=n)}"
            if end
            else f"{days} يومًا من أول دخول"
        )
        return "comment", new, f"إضافة {n} يوم تقويمي · {desc}"
    raise ReviewError(
        "نوع التمديد غير مناسب لهذا الكرت. راجع حد الاتصال وتاريخ الصلاحية."
    )


def install(app, db, User, active, summary):
    signer = URLSafeTimedSerializer(app.secret_key, salt="hotspot-adjust-v1")

    @app.route("/admin/hotspot-review", methods=["GET", "POST"])
    def hotspot_review():
        if not request.is_secure or session.get("role") != "admin":
            abort(403)
        catalog = summary()["catalog"].get("hotspot", [])
        form = request.form
        profile = form.get("profile", "Andel" if "Andel" in catalog else "")
        number = form.get("number", "").strip()
        rows, preview, ticket, counts = [], None, None, Counter()
        if request.method == "POST":
            config = active()
            action = form.get("action", "scan")
            if not config or profile not in catalog:
                flash("احفظ الاتصال وحدّث البروفايلات من إعدادات MikroTik.", "error")
                return redirect(request.path)
            if action not in ("scan", "preview", "apply") or (
                (number or action != "scan")
                and not re.fullmatch(r"[0-9]{1,32}", number)
            ):
                abort(400)
            if action == "apply" and not check_password_hash(
                db.session.get(User, session["user_id"]).password_hash,
                form.get("password", ""),
            ):
                abort(403)
            db.session.rollback()
            pending = None
            try:
                with mikrotik.connect(config) as api:
                    (clock,) = api.rawCmd("/system/clock/print", "=.proplist=date,time")
                    now = date6(f"{clock['date']}_{clock['time']}")
                    if not now:
                        raise ReviewError("تعذر قراءة ساعة RouterOS 6.")

                    def read():
                        filters = ["?profile=" + profile]
                        if number:
                            filters.extend(["?name=" + number, "?#&"])
                        return [
                            r
                            for r in api.rawCmd(
                                mikrotik.HOT + "/print",
                                "=.proplist=" + FIELDS,
                                *filters,
                            )
                            if str(r.get("profile")) == profile
                            and (not number or str(r["name"]) == number)
                        ]

                    records = read()
                    rows = [report(r, now) for r in records]
                    counts.update(f for row in rows for f in row["flags"])
                    if number and len(rows) != 1:
                        raise ReviewError(
                            "لم نجد كرتًا واحدًا بهذا الرقم في البروفايل."
                        )
                    if action != "scan":
                        r, info = records[0], rows[0]
                        key, target, preview = plan(
                            r, info, form.get("kind"), form.get("value", "").strip()
                        )
                        if info["managed"] and not exp.ready(api, profile):
                            raise ReviewError(
                                "تأكد من إعداد أول دخول والمؤقت قبل تعديل الكرت."
                            )
                        stable = {
                            k: v
                            for k, v in r.items()
                            if k not in ("uptime", "bytes-in", "bytes-out")
                        }
                        payload = json.dumps(
                            [session["user_id"], config, stable, key, target],
                            sort_keys=True,
                        )
                        digest = hmac.new(
                            app.secret_key.encode(), payload.encode(), hashlib.sha256
                        ).hexdigest()
                        if action == "preview":
                            ticket = signer.dumps(digest)
                        else:
                            if (
                                signer.loads(form.get("ticket", ""), max_age=180)
                                != digest
                            ):
                                abort(409)
                            # Reserve one adjustment per observed router state, including
                            # when two administrators preview different additions.
                            state = json.dumps(
                                [config["host"], config["port"], stable], sort_keys=True
                            )
                            token = (
                                "hs"
                                + hmac.new(
                                    app.secret_key.encode(),
                                    state.encode(),
                                    hashlib.sha256,
                                ).hexdigest()[:46]
                            )
                            event = app.extensions["andal_audit"](
                                "تمديد Hotspot",
                                f"{profile} · {info['mask']} · {preview} · بانتظار التحقق",
                                token=token,
                            )
                            db.session.commit()
                            pending = event.id
                            db.session.rollback()
                            (current,) = read()
                            if current != r:
                                # A new session can advance counters between the two reads.
                                # Rebuild the plan and require the exact same target.
                                if any(
                                    current.get(k) != v for k, v in stable.items()
                                ) or plan(
                                    current,
                                    report(current, now),
                                    form.get("kind"),
                                    form.get("value", "").strip(),
                                )[
                                    :2
                                ] != (
                                    key,
                                    target,
                                ):
                                    event.detail = f"{profile} · {info['mask']} · ألغي لتغير حالة الكرت"
                                    event.token = None
                                    db.session.commit()
                                    abort(409)
                            list(
                                api.rawCmd(
                                    mikrotik.HOT + "/set",
                                    "=.id=" + r[".id"],
                                    "=" + key + "=" + target,
                                )
                            )
                            (after,) = read()
                            actual = str(after.get(key))
                            if after[".id"] != r[".id"] or (
                                seconds(actual) != seconds(target)
                                if key == "limit-uptime"
                                else actual != target
                            ):
                                raise RuntimeError()
                            event.detail = (
                                f"{profile} · {info['mask']} · {preview} · تم التحقق"
                            )
                            db.session.commit()
                            flash(
                                "تم التمديد والتحقق من الراوتر دون تصفير الاستهلاك.",
                                "success",
                            )
                            return redirect(request.path)
            except (BadData, IntegrityError):
                db.session.rollback()
                abort(409)
            except Exception as exc:
                from werkzeug.exceptions import HTTPException

                if isinstance(exc, HTTPException):
                    raise
                db.session.rollback()
                preview = ticket = None
                if pending:
                    flash(
                        "تعذر تأكيد النتيجة. افحص الكرت وسجل الإدارة قبل أي محاولة أخرى.",
                        "error",
                    )
                else:
                    flash(
                        (
                            str(exc)
                            if isinstance(exc, ReviewError)
                            else "تعذر قراءة الراوتر. تأكد من الاتصال والصلاحيات."
                        ),
                        "error",
                    )
        return render_template(
            "hotspot_review.html",
            catalog=catalog,
            profile=profile,
            rows=rows,
            counts=counts,
            preview=preview,
            ticket=ticket,
            number=number,
            labels=LABELS,
            duration=duration,
            size=size,
        )
