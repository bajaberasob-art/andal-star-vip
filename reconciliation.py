"""Router snapshots compare inventory without modifying RouterOS or importing accounts."""

from collections import Counter, defaultdict
from datetime import datetime, timezone
from flask import abort, flash, redirect, render_template, request
import mikrotik
from hotspot_expiry import tagged_days

LABELS = {
    "match": "مطابق",
    "missing": "غير موجود على الراوتر",
    "extra": "على الراوتر فقط",
    "disabled": "معطّل على الراوتر",
    "used": "متاح محليًا وله استهلاك",
    "duplicate": "مكرر على الراوتر",
    "mode": "مصدر مختلف",
    "profile": "بروفايل مختلف",
    "quota": "حجم مختلف",
    "days": "مدة مختلفة",
    "unknown": "بيانات غير كافية",
    "unmapped": "باقة غير مربوطة",
    "absent": "البروفايل غير موجود",
    "owner": "مالك مختلف",
    "ambiguous": "ربط مشترك بين باقات",
}


def snapshot(cfg):
    profiles = set()
    accounts = defaultdict(list)
    with mikrotik.connect(cfg) as api:
        for mode, path, field, fields in (
            (
                "hotspot",
                mikrotik.HOT,
                "name",
                "name,profile,disabled,limit-bytes-total,comment,bytes-in,bytes-out,uptime",
            ),
            (
                "manager",
                mikrotik.UM,
                "username",
                "username,customer,actual-profile,disabled,download-used,upload-used,uptime-used",
            ),
        ):
            prefix = path + "/profile" if mode == "hotspot" else "/tool/user-manager/profile"
            for item in api.rawCmd(prefix + "/print", "=.proplist=name,owner"):
                if (
                    mode == "manager"
                    and item.get("owner") is not None
                    and str(item["owner"]) != cfg["customer"]
                ):
                    continue
                if "name" in item:
                    profiles.add((mode, str(item["name"])))
            for row in api.rawCmd(path + "/print", "=.proplist=" + fields):
                code = str(row.get(field, ""))
                if not code:
                    raise ValueError("Router row lacks account identifier")
                profile = str(row.get("profile" if mode == "hotspot" else "actual-profile", "") or "")
                used = any(
                    str(row.get(k, 0)).lower() not in {"", "0", "0s", "00:00:00", "none", "false"}
                    for k in (
                        "bytes-in",
                        "bytes-out",
                        "download-used",
                        "upload-used",
                        "uptime",
                        "uptime-used",
                    )
                )
                if mode == "hotspot" and "limit-bytes-total" in row:
                    try:
                        row["limit-bytes-total"] = int(row["limit-bytes-total"])
                    except (TypeError, ValueError):
                        row["limit-bytes-total"] = None
                accounts[code].append(
                    dict(
                        mode=mode,
                        profile=profile,
                        limit=row.get("limit-bytes-total"),
                        days=tagged_days(row.get("comment")),
                        disabled=row.get("disabled"),
                        used=used,
                        owner=row.get("customer"),
                    )
                )
    return profiles, accounts


def compare(v, cfg, rows, customer):
    if not rows:
        return "missing"
    if len(rows) > 1:
        return "duplicate"
    r = rows[0]
    if r["disabled"] in (True, "true", "yes"):
        return "disabled"
    if v.status in ("available", "held") and r["used"]:
        return "used"
    if not cfg or cfg.mode == "manual":
        return "unmapped"
    if cfg.mode != r["mode"]:
        return "mode"
    if cfg.mode == "manager" and r["owner"] is not None and str(r["owner"]) != customer:
        return "owner"
    if not r["profile"]:
        return "unknown"
    if r["profile"] != cfg.profile:
        return "profile"
    if cfg.mode == "hotspot":
        if r["limit"] is None:
            return "unknown"
        if r.get("days") is not None and r["days"] != getattr(cfg, "hotspot_days", None):
            return "days"
        if int(r["limit"]) != cfg.mb * 1024**2:
            return "quota"
    if r["disabled"] is None:
        return "unknown"
    return "match"


def install_reconciliation(app, db, Package, Voucher, Supply, audit, export):
    class InventoryScan(db.Model):
        id = db.Column(db.Integer, primary_key=True)
        created = db.Column(db.String(20), nullable=False)
        data = db.Column(db.JSON, nullable=False)

    def scan_now():
        cfg = app.extensions["router_active"]()
        if not cfg:
            flash("فعّل اتصال MikroTik أولًا", "error")
            return redirect("/admin/reconcile")
        db.session.rollback()
        try:
            profiles, remote = snapshot(cfg)
        except Exception as exc:
            audit("تعذر فحص الراوتر", type(exc).__name__)
            db.session.commit()
            flash("تعذر إكمال القراءة. النتائج السابقة محفوظة ولا تشير إلى حالة جديدة.", "error")
            return redirect("/admin/reconcile")
        settings = {s.package_id: s for s in Supply.query.all()}
        packages = {p.id: p.name for p in Package.query.all()}
        counts = Counter((c.mode, c.profile, c.mb) for c in settings.values() if c.mode != "manual")
        data = []

        def add(kind, pid, code, status, expected, actual, result, vid=None):
            data.append(
                dict(
                    kind=kind,
                    pid=pid,
                    name=packages.get(pid, "—"),
                    code=code,
                    status=status,
                    expected=expected,
                    actual=actual,
                    result=result,
                    vid=vid,
                )
            )

        def label(mode, profile, limit=None):
            title = "Hotspot" if mode == "hotspot" else "User Manager"
            size = f" · {int(limit)/1073741824:g} جيجا" if mode == "hotspot" and limit is not None else ""
            return f"{title} / {profile or '؟'}{size}"

        def expected(c):
            return label(c.mode, c.profile, c.mb * 1048576) if c and c.mode != "manual" else "يدوي"

        def actual(rows):
            return " + ".join(label(r["mode"], r["profile"], r["limit"]) for r in rows) or "—"

        for pid in packages:
            c = settings.get(pid)
            result = "unmapped"
            if c and c.mode != "manual":
                result = (
                    "absent"
                    if (c.mode, c.profile) not in profiles
                    else "ambiguous" if counts[(c.mode, c.profile, c.mb)] > 1 else "match"
                )
            add(
                "package",
                pid,
                "—",
                "—",
                expected(c),
                "موجود" if result in ("match", "ambiguous") else "—",
                result,
            )
        linked = {(c.mode, c.profile) for c in settings.values() if c.mode != "manual"}
        for mode, profile in sorted(profiles - linked):
            add("package", None, "—", "—", "—", label(mode, profile), "extra")
        evidence = defaultdict(Counter)
        for v in Voucher.query.order_by(Voucher.id):
            rows = remote.pop(v.mikrotik_username, [])
            c = settings.get(v.package_id)
            if len(rows) == 1:
                r = rows[0]
                mode, profile, limit = r["mode"], r["profile"], r["limit"]
                valid = (mode, profile) in profiles and r["disabled"] is False
                if mode == "manager":
                    valid = valid and str(r["owner"]) == cfg["customer"]
                else:
                    valid = valid and limit and limit > 0 and limit % 1048576 == 0
                if valid:
                    evidence[v.package_id][(mode, profile, limit // 1048576 if limit else 0)] += 1
            add(
                "card",
                v.package_id,
                "••••" + v.mikrotik_username[-4:],
                v.status,
                expected(c),
                actual(rows),
                compare(v, c, rows, cfg["customer"]),
                v.id,
            )
        for item in data:
            if item["kind"] != "package" or item["result"] != "unmapped":
                continue
            matches = evidence.get(item["pid"])
            if matches:
                item["suggestions"] = [
                    dict(mode=k[0], profile=k[1], mb=k[2], count=count)
                    for k, count in matches.most_common(5)
                ]
        for code, rows in remote.items():
            if code.isascii() and code.isdigit():
                add("card", None, "••••" + code[-4:], "—", "—", actual(rows), "extra")
        scan = InventoryScan(created=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"), data=data)
        db.session.add(scan)
        db.session.flush()
        old = [
            r[0]
            for r in db.session.query(InventoryScan.id).order_by(InventoryScan.id.desc()).offset(10)
        ]
        if old:
            InventoryScan.query.filter(InventoryScan.id.in_(old)).delete(synchronize_session=False)
        audit(
            "مطابقة المخزون",
            f'فحص #{scan.id} · {len(data)} سجل · {sum(r["result"]!="match" for r in data)} للمراجعة',
        )
        db.session.commit()
        return redirect("/admin/reconcile")

    app.extensions["scan_inventory"] = scan_now

    def suggestions():
        if not request.args.get("suggest"):
            return {}
        last = InventoryScan.query.order_by(InventoryScan.id.desc()).first()
        if not last or last.id != request.args.get("suggest", type=int):
            return {}
        return {row["pid"]: row["suggestions"] for row in last.data if row.get("suggestions")}

    app.extensions["suggestions"] = suggestions

    @app.route("/admin/reconcile", methods=["GET", "POST"])
    def reconcile():
        if request.method == "POST":
            return scan_now()
        history = (
            db.session.query(InventoryScan.id, InventoryScan.created)
            .order_by(InventoryScan.id.desc())
            .all()
        )
        scan = (
            db.session.get(InventoryScan, request.args.get("scan", history[0][0], type=int))
            if history
            else None
        )
        data = scan.data if scan else []
        result = request.args.get("result", "")
        kind = request.args.get("kind", "")
        pid = request.args.get("pid", type=int)
        vid = request.args.get("vid", type=int)
        if vid:
            data = [r for r in data if r["vid"] == vid]
        term = request.args.get("q", "").strip()[:80].lower()
        data = [
            r
            for r in data
            if (not kind or r["kind"] == kind)
            and (not pid or r["pid"] == pid)
            and (
                not term
                or term
                in " ".join(str(r[k]) for k in ("code", "vid", "name", "expected", "actual")).lower()
            )
        ]
        counters = Counter(r["result"] for r in data)
        if result:
            data = [
                r
                for r in data
                if (r["result"] != "match" if result == "issues" else r["result"] == result)
            ]
        data.sort(key=lambda r: r["result"] == "match")
        if request.args.get("csv"):
            return export(
                "reconciliation",
                ["النوع", "الباقة", "المعرف", "الكرت", "حالته", "المتوقع", "على الراوتر", "النتيجة"],
                (
                    [
                        r["kind"],
                        r["name"],
                        r["vid"],
                        r["code"],
                        r["status"],
                        r["expected"],
                        r["actual"],
                        LABELS[r["result"]],
                    ]
                    for r in data
                ),
            )
        page = max(1, request.args.get("page", 1, type=int))
        return render_template(
            "reconcile.html",
            history=history,
            scan=scan,
            rows=data[(page - 1) * 40 : page * 40],
            counts=counters,
            page=page,
            more=len(data) > page * 40,
            labels=LABELS,
            result=result,
            kind=kind,
            pid=pid,
            packages=Package.query.all(),
            latest=bool(scan and scan.id == history[0][0]),
        )

    @app.post("/admin/reconcile/<int:vid>")
    def hold(vid):
        scan = InventoryScan.query.order_by(InventoryScan.id.desc()).first_or_404()
        if scan.id != request.form.get("scan", type=int):
            abort(409)
        r = next((x for x in scan.data if x["vid"] == vid), None)
        v = Voucher.query.filter_by(id=vid).with_for_update().first_or_404()
        if not r or r["status"] != v.status or r["pid"] != v.package_id:
            abort(409)
        if v.status == "available" and r["result"] != "match":
            v.status = "held"
        elif v.status == "held" and r["result"] == "match":
            v.status = "available"
        else:
            abort(409)
        audit("حالة كرت", f"#{v.id} · {v.status} · فحص #{scan.id}")
        db.session.commit()
        flash("تم تحديث حالة البيع المحلية فقط", "success")
        return redirect("/admin/reconcile")
