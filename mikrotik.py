"""Direct RouterOS 6 API connection for the web application."""

import ipaddress
import re
import secrets
import socket
import time
import ssl
from contextlib import contextmanager
from functools import partial
import librouteros
import hotspot_expiry as expiry

HOT = "/ip/hotspot/user"
UM = "/tool/user-manager/user"


class IssuanceError(Exception):
    """Only fixed, non-sensitive messages belong here."""


def failure_reason(exc):
    if isinstance(exc, IssuanceError):
        return str(exc)
    if isinstance(exc, ssl.SSLError):
        return "تعذر توثيق الاتصال المشفر بالراوتر"
    if isinstance(exc, TimeoutError):
        return "انتهت مهلة انتظار الراوتر"
    if isinstance(exc, OSError):
        return "تعذر الاتصال بالراوتر"
    message = str(exc).lower()
    for keys, reason in (
        (("permission", "not allowed", "not enough rights", "policy"), "رفض الراوتر الصلاحيات. راجع صلاحيات حساب الربط"),
        (("invalid user", "password", "login failure"), "راجع حساب الربط في الراوتر"),
        (("already", "duplicate"), "الرقم أو الربط موجود مسبقًا"),
        (("no such command", "unknown parameter"), "الأمر أو أحد حقوله غير مدعوم في إصدار الراوتر"),
        (("profile", "no such item", "not found"), "تعذر العثور على الحساب أو البروفايل لدى المالك"),
        (("database", "disk space"), "راجع تخزين وقاعدة User Manager"),
    ):
        if any(k in message for k in keys):
            return reason
    return "لم يؤكد الراوتر العملية. راجع سجل الراوتر قبل إعادة الإصدار"


def lookup(api, path, field, name):
    fields = ("username,customer,actual-profile,comment" if path == UM
              else "name,profile,limit-bytes-total,comment")
    return list(api.rawCmd(path + "/print", "?" + field + "=" + name,
                           "=.proplist=.id,disabled," + fields))


def issue(api, job, customer):
    number = job["username"]
    if not number.isascii() or not number.isdigit() or not 9 <= len(number) <= 16:
        raise ValueError("invalid card")
    profile = job["profile"]
    if not profile or job["mode"] not in ("hotspot", "manager"):
        raise ValueError("invalid package")
    job["stage"] = "فحص تكرار الرقم"
    if lookup(api, HOT, "name", number) or lookup(api, UM, "username", number):
        raise IssuanceError("رقم الكرت موجود مسبقًا")
    if job["mode"] == "hotspot":
        if not 1 <= job["mb"] <= 10000000:
            raise ValueError("invalid quota")
        quota = job["mb"] * 1024**2
        extra = {}
        if profile == "Andel" and (job.get("hotspot_days") or 0) > 30:
            raise IssuanceError("عدّل صلاحية باقة Andel إلى 30 يومًا أو أقل قبل الإصدار")
        if job.get("hotspot_days"):
            job["stage"] = "فحص صلاحية الأيام من أول دخول"
            if not expiry.ready(api, profile):
                raise IssuanceError("أكمل إعداد أول دخول والجدولة من مركز الكروت قبل الإصدار")
            extra["comment"] = expiry.tag(job["hotspot_days"])
        job["stage"] = "إنشاء حساب Hotspot"
        list(api(HOT + "/add", name=number, password="", profile=profile,
                 **{"limit-bytes-total": quota, **extra}))
        job["stage"] = "تأكيد حجم وبروفايل Hotspot"
        rows = lookup(api, HOT, "name", number)
        return (len(rows) == 1 and str(rows[0].get("name")) == number
                and rows[0].get("disabled") is False
                and str(rows[0].get("profile")) == profile
                and int(rows[0].get("limit-bytes-total", 0)) == quota
                and (not extra or rows[0].get("comment") == extra["comment"]))

    job["stage"] = "فحص بروفايل User Manager"
    profiles = list(api.rawCmd("/tool/user-manager/profile/print", "=.proplist=name,owner",
                               "?owner=" + customer))
    if not any(str(p.get("name")) == profile and str(p.get("owner", customer)) == customer
               for p in profiles):
        raise IssuanceError("اسم البروفايل غير موجود لدى المالك المحدد. راجع ربط الباقة")
    job["stage"] = "إنشاء حساب User Manager"
    marker = "andal-" + secrets.token_hex(10)
    result = list(api(UM + "/add", username=number, password="", customer=customer, comment=marker))
    ids = [str(row["ret"]) for row in result if row.get("ret")]
    job["stage"] = "التحقق من معرّف الحساب الجديد"
    # Never retry a write. A bare !done requires proof that this is our own account.
    if len(ids) == 1 and re.fullmatch(r"\*[0-9A-Fa-f]+", ids[0]):
        uid = ids[0]
    else:
        rows = lookup(api, UM, "username", number)
        if (len(rows) != 1 or rows[0].get("comment") != marker
                or str(rows[0].get("customer")) != customer
                or str(rows[0].get("username")) != number or not rows[0].get(".id")):
            raise IssuanceError("لم يتأكد معرّف الحساب بعد الإضافة")
        uid = str(rows[0][".id"])
    job["stage"] = "تفعيل بروفايل User Manager"
    list(api(UM + "/create-and-activate-profile", numbers=uid, customer=customer, profile=profile))
    job["stage"] = "تأكيد الحساب والبروفايل"
    rows = lookup(api, UM, "username", number)
    if (len(rows) != 1 or str(rows[0].get(".id")) != uid or str(rows[0].get("username")) != number
            or str(rows[0].get("customer")) != customer or rows[0].get("disabled") is not False):
        raise IssuanceError("لم يتأكد وجود حساب واحد مفعّل للمالك المطلوب")
    if str(rows[0].get("actual-profile", "")) != profile:
        raise IssuanceError("الحساب موجود لكن الراوتر لم يؤكد البروفايل المطلوب")
    return True


def address(host, port):
    if not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", host) or not 1 <= port <= 65535:
        raise ValueError("invalid endpoint")
    # Resolve once and dial only the checked numeric address, keeping DNS for TLS.
    rows = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    if not rows:
        raise ValueError("no IPv4 record")
    for row in rows:
        ip = ipaddress.ip_address(row[4][0])
        if not ip.is_global or ip.is_multicast or ip.is_reserved:
            raise ValueError("public IPv4 required")
    return rows[0][4][0]


@contextmanager
def connect(config):
    host, port = config["host"], config["port"]
    ip = address(host, port)
    options = {}
    if config.get("tls", True):
        context = ssl.create_default_context(cadata=config.get("ca") or None)
        options["ssl_wrapper"] = partial(context.wrap_socket, server_hostname=host)
    # Retry only opening a connection, never a card creation command.
    for attempt in range(3):
        try:
            api = librouteros.connect(
                ip,
                config["user"],
                config["password"],
                port=port,
                timeout=8,
                encoding="utf-8",
                **options,
            )
            break
        except ssl.SSLError:
            raise
        except OSError:
            if attempt == 2:
                raise
            time.sleep(0.5 * (attempt + 1))
    try:
        yield api
    finally:
        api.close()


def test_connection(config):
    with connect(config) as api:
        list(api.rawCmd("/system/identity/print", "=.proplist=name"))
    return True


def profiles(config):
    with connect(config) as api:
        result = {"hotspot": [], "manager": []}
        rows = api.rawCmd(HOT + "/profile/print", "=.proplist=name")
        result["hotspot"] = sorted({str(row["name"]) for row in rows if row.get("name")})
        try:
            rows = list(api.rawCmd("/tool/user-manager/profile/print", "=.proplist=name,owner"))
        except Exception:
            if config.get("customer"):
                raise
            return result
        owners = {str(row["owner"]) for row in rows if row.get("owner")}
        customer = config.get("customer")
        if not customer and len(owners) == 1:
            customer = config["customer"] = next(iter(owners))
        if not customer and len(owners) > 1:
            raise IssuanceError("يوجد أكثر من مالك للبروفايلات. حدد المالك في الخيارات الإضافية")
        result["manager"] = sorted({str(row["name"]) for row in rows
                                    if row.get("name") and customer and str(row.get("owner")) == customer})
        return result


def provision(config, job):
    with connect(config) as api:
        if job["mode"] == "manager" and not config.get("customer"):
            raise IssuanceError("لم يتم تحديد مالك User Manager")
        return issue(api, job, config.get("customer", ""))
