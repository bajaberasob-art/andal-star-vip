"""Read-only probes, operational alerts, encrypted logical backups and empty-target restore."""

import gzip
import io
import json
import os
import re
import secrets
import time
import threading
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
import click
from flask import (
    abort,
    flash,
    render_template,
    request,
    redirect,
    session,
    send_file,
    got_request_exception,
)
from cryptography.fernet import Fernet
from sqlalchemy import select, text, func, create_engine, inspect
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash
import mikrotik
from database_url import database_url


def measure(cfg):
    with mikrotik.connect(cfg) as api:
        row = next(
            iter(
                api.rawCmd(
                    "/system/resource/print",
                    "=.proplist=cpu-load,free-memory,total-memory,uptime,version",
                )
            )
        )
        total = int(row["total-memory"])
        result = dict(
            cpu=int(row["cpu-load"]),
            ram=round((1 - int(row["free-memory"]) / total) * 100, 1),
            uptime=str(row["uptime"]),
            version=str(row["version"]),
            active=None,
            um=None,
        )
        try:
            result["active"] = sum(1 for _ in api.rawCmd("/ip/hotspot/active/print", "=.proplist=.id"))
        except Exception:
            pass
        try:
            result["um"] = sum(
                1
                for _ in api.rawCmd(
                    "/tool/user-manager/profile/print", "=.proplist=name", "?owner=" + cfg["customer"]
                )
            )
        except Exception:
            pass
        return result


def encryptor():
    key = os.getenv("BACKUP_KEY", "")
    if not key:
        raise ValueError("BACKUP_KEY")
    return Fernet(key.encode())


def storage(app):
    path = Path(os.getenv("BACKUP_DIR") or Path(app.instance_path) / "private_backups").resolve()
    if path.is_relative_to(Path(app.static_folder).resolve()):
        raise ValueError("BACKUP_DIR")
    return path


def archive(app, db):
    cipher = encryptor()
    folder = storage(app)
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    data = {}
    with db.engine.connect() as conn:
        if conn.dialect.name == "postgresql":
            conn = conn.execution_options(isolation_level="REPEATABLE READ")
            conn.execute(text("SET TRANSACTION READ ONLY"))
        elif conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN")
        for table in db.metadata.sorted_tables:
            data[table.name] = [dict(row) for row in conn.execute(select(table)).mappings()]
    raw = json.dumps(
        dict(version=1, tables=data), default=lambda d: d.isoformat(), ensure_ascii=False
    ).encode()
    sealed = cipher.encrypt(gzip.compress(raw, compresslevel=5))
    if gzip.decompress(cipher.decrypt(sealed)) != raw:
        raise ValueError("check")
    name = datetime.now(timezone.utc).strftime("andel-%Y%m%d-%H%M%S-") + secrets.token_hex(4) + ".enc"
    tmp = folder / (name + ".tmp")
    with open(tmp, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as f:
        f.write(sealed)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(folder / name)
    return name


def restore(metadata, source, target):
    """Refuse every populated database, including the active application database."""
    info = json.loads(gzip.decompress(encryptor().decrypt(Path(source).read_bytes())))
    if info["version"] != 1 or set(info["tables"]) != set(metadata.tables):
        raise ValueError("Schema mismatch")
    engine = create_engine(database_url(target))
    try:
        with engine.begin() as conn:
            if inspect(conn).get_table_names():
                raise ValueError("Target must be empty")
            metadata.create_all(conn)
            for table in metadata.sorted_tables:
                rows = info["tables"][table.name]
                for col in table.c:
                    if col.type.python_type is datetime:
                        for row in rows:
                            if row[col.name]:
                                row[col.name] = datetime.fromisoformat(row[col.name])
                if rows:
                    conn.execute(table.insert(), rows)
                    if conn.dialect.name == "postgresql" and table.autoincrement_column is not None:
                        col = table.autoincrement_column
                        seq = conn.scalar(
                            text("select pg_get_serial_sequence(:t,:c)"),
                            dict(t=conn.dialect.identifier_preparer.quote(table.name), c=col.name),
                        )
                        if seq:
                            conn.execute(
                                text("SELECT setval(CAST(:s AS regclass),:n,true)"),
                                dict(s=seq, n=max(r[col.name] for r in rows)),
                            )
    finally:
        engine.dispose()


def install(app, db, m, office, security):
    User, Voucher, Package, Supply, Purchase = [
        m[k] for k in ("User", "Voucher", "Package", "Supply", "Purchase")
    ]

    class HealthEvent(db.Model):
        id = db.Column(db.Integer, primary_key=True)
        moment = db.Column(db.BigInteger, index=True, default=lambda: int(time.time()))
        kind = db.Column(db.String(32), index=True)
        detail = db.Column(db.JSON, nullable=False)

    class ServiceJob(db.Model):
        key = db.Column(db.String(50), primary_key=True)
        moment = db.Column(db.BigInteger, nullable=False)

    def event(kind, **detail):
        db.session.add(HealthEvent(kind=kind, detail=detail))
        db.session.commit()

    def error(sender, exception, **kwargs):
        try:
            db.session.rollback()
            event("خطأ تطبيق", name=type(exception).__name__, endpoint=request.endpoint or "unknown")
        except Exception:
            db.session.rollback()

    got_request_exception.connect(error, app, weak=False)

    def probe():
        cfg = app.extensions["router_active"]()
        db.session.rollback()
        if not cfg:
            return False
        try:
            status = measure(cfg)
        except Exception as exc:
            event("تعذر الاتصال بالراوتر", name=type(exc).__name__)
            return False
        event("قراءة الراوتر", **status)
        return True

    def take_backup(scheduled=False):
        try:
            name = archive(app, db)
        except Exception as exc:
            event("تعذر النسخ الاحتياطي", name=type(exc).__name__)
            return False
        event("نسخة مشفرة", name=name, scheduled=scheduled)
        return True

    def claim(name, seconds):
        now = int(time.time())
        key = f"{name}-{now//seconds}"
        if db.session.get(ServiceJob, key):
            return False
        db.session.add(ServiceJob(key=key, moment=now))
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return False
        return True

    def run_due():
        if claim("monitor", 300):
            probe()
        if os.getenv("BACKUP_KEY") and claim("backup", 86400):
            if take_backup(scheduled=True):
                # Rotate only files created by our timed schedule, not manual downloads.
                folder = storage(app)
                known = (
                    HealthEvent.query.filter_by(kind="نسخة مشفرة").order_by(HealthEvent.id.desc()).all()
                )
                for old in [e for e in known if e.detail.get("scheduled")][30:]:
                    name = old.detail.get("name", "")
                    if re.fullmatch(r"andel-\d{8}-\d{6}-[0-9a-f]{8}\.enc", name):
                        (folder / name).unlink(missing_ok=True)
        cutoff = int(time.time()) - 90 * 86400
        if claim("cleanup", 86400):
            HealthEvent.query.filter(HealthEvent.moment < cutoff).delete()
            ServiceJob.query.filter(ServiceJob.moment < cutoff).delete()
            security.Attempt.query.filter(security.Attempt.moment < cutoff).delete()
            db.session.commit()

    lock = threading.Lock()
    last = [0]

    def background():
        try:
            with app.app_context():
                run_due()
        except Exception as exc:
            app.logger.warning("Maintenance job failed: %s", type(exc).__name__)
        finally:
            lock.release()

    @app.after_request
    def schedule(response):
        if (
            not app.testing
            and session.get("user_id")
            and request.endpoint != "static"
            and time.monotonic() - last[0] > 60
            and lock.acquire(False)
        ):
            last[0] = time.monotonic()
            threading.Thread(target=background, daemon=True).start()
        return response

    @app.cli.command("maintenance-tick")
    def tick():
        run_due()
        click.echo("Maintenance cycle complete")

    @app.cli.command("restore-empty")
    @click.argument("source", type=click.Path(exists=True))
    def recover(source):
        restore(db.metadata, source, os.environ["RESTORE_DATABASE_URL"])
        click.echo("Restored into empty target")

    def alerts():
        result = []
        stocks = (
            db.session.query(Package.name, func.count(Voucher.id), Supply.low)
            .outerjoin(Voucher, db.and_(Voucher.package_id == Package.id, Voucher.status == "available"))
            .outerjoin(Supply, Supply.package_id == Package.id)
            .group_by(Package.id, Supply.low)
        )
        low = [
            f"{n} ({qty})"
            for n, qty, threshold in stocks
            if qty <= (threshold if threshold is not None else 5)
        ]
        if low:
            result.append(("مخزون جاهز منخفض", "، ".join(low), "/admin/stock"))
        issues = Voucher.query.filter(Voucher.status.in_(["held", "review"])).count()
        if issues:
            result.append(("كروت تحتاج مراجعة", str(issues), "/admin/reconcile"))
        bad = security.Attempt.query.filter(
            security.Attempt.result.in_(["failed", "blocked"]),
            security.Attempt.moment >= int(time.time()) - 600,
        ).count()
        if bad >= 5:
            result.append(("محاولات دخول غير ناجحة", f"{bad} خلال ١٠ دقائق", "/admin/security"))
        now = int(time.time())
        since = datetime.fromtimestamp(now - 600, timezone.utc).strftime("%Y-%m-%d %H:%M")
        for uid, count in (
            db.session.query(Purchase.user_id, func.count(Purchase.id))
            .filter(Purchase.purchased_at >= since)
            .group_by(Purchase.user_id)
            .having(func.count(Purchase.id) >= 10)
        ):
            result.append(
                (
                    "حركة شراء متقاربة",
                    f"حساب #{uid} · {count} مشتريات خلال ١٠ دقائق",
                    f"/admin/statement/{uid}",
                )
            )
        last = (
            HealthEvent.query.filter(HealthEvent.kind.in_(["قراءة الراوتر", "تعذر الاتصال بالراوتر"]))
            .order_by(HealthEvent.id.desc())
            .first()
        )
        if last and app.extensions["router_summary"]()["connected"]:
            if last.kind != "قراءة الراوتر":
                result.append(("تعذر الاتصال بالراوتر", "راجع آخر قراءة", "/admin/maintenance"))
            else:
                info = last.detail
                if info["cpu"] >= 85 or info["ram"] >= 90:
                    result.append(
                        (
                            "استهلاك مرتفع",
                            f"CPU {info['cpu']}% · RAM {info['ram']}%",
                            "/admin/maintenance",
                        )
                    )
                if info["um"] is None:
                    result.append(
                        ("تعذر التحقق من User Manager", "راجع الصلاحيات", "/admin/maintenance")
                    )
        backup = (
            HealthEvent.query.filter(HealthEvent.kind.in_(["نسخة مشفرة", "تعذر النسخ الاحتياطي"]))
            .order_by(HealthEvent.id.desc())
            .first()
        )
        if not os.getenv("BACKUP_KEY"):
            result.append(("النسخ الاحتياطي متوقف", "يلزم إعداد BACKUP_KEY", "/admin/maintenance"))
        elif not backup or backup.kind != "نسخة مشفرة" or backup.moment < now - 36 * 3600:
            result.append(
                (
                    "راجع النسخ الاحتياطي",
                    "لا توجد نسخة ناجحة حديثة أو فشلت آخر محاولة",
                    "/admin/maintenance",
                )
            )
        return result

    app.extensions["alerts"] = alerts

    @app.route("/admin/maintenance", methods=["GET", "POST"])
    def maintenance():
        if request.method == "POST":
            action = request.form.get("action")
            if action == "probe":
                ok = probe()
                flash(
                    "اكتمل فحص الراوتر" if ok else "لم تكتمل القراءة. تحقق من الربط.",
                    "success" if ok else "error",
                )
            elif action in ("backup", "download"):
                u = db.session.get(User, session["user_id"])
                if not request.is_secure or not check_password_hash(
                    u.password_hash, request.form.get("password", "")
                ):
                    abort(403)
                if action == "download":
                    name = request.form.get("file", "")
                    if not re.fullmatch(r"andel-\d{8}-\d{6}-[0-9a-f]{8}\.enc", name):
                        abort(400)
                    path = storage(app) / name
                    if not path.is_file() or path.is_symlink():
                        abort(404)
                    office.audit("تنزيل نسخة مشفرة", name)
                    db.session.commit()
                    return send_file(path, as_attachment=True, mimetype="application/octet-stream")
                ok = take_backup()
                flash(
                    "تم حفظ نسخة مشفرة" if ok else "تعذر إنشاء النسخة. تحقق من المفتاح ومساحة التخزين.",
                    "success" if ok else "error",
                )
            else:
                abort(400)
            return redirect(request.path)
        start = time.perf_counter()
        db.session.execute(text("SELECT 1"))
        elapsed = round((time.perf_counter() - start) * 1000, 2)
        missing = set(db.metadata.tables) - set(inspect(db.engine).get_table_names())
        last = HealthEvent.query.filter_by(kind="قراءة الراوتر").order_by(HealthEvent.id.desc()).first()
        checks = HealthEvent.query.order_by(HealthEvent.id.desc()).limit(60).all()

        def fmt(ts):
            return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        files = sorted(
            (f.name for f in storage(app).glob("andel-*.enc") if not f.is_symlink()), reverse=True
        )
        return render_template(
            "maintenance.html",
            alerts=alerts(),
            elapsed=elapsed,
            missing=missing,
            last=last,
            checks=checks,
            files=files,
            fmt=fmt,
            push=bool(m["VAPID_PUBLIC_KEY"] and m["VAPID_PRIVATE_KEY"]),
            backup=bool(os.getenv("BACKUP_KEY")),
            **app.extensions["router_summary"](),
        )

    return SimpleNamespace(Event=HealthEvent, run_due=run_due, alerts=alerts, Job=ServiceJob)
