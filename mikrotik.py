"""Direct RouterOS 6 API-SSL connection for the web application."""

import ipaddress
import re
import socket
import ssl
from contextlib import contextmanager
from functools import partial
import librouteros

HOT = "/ip/hotspot/user"
UM = "/tool/user-manager/user"


def lookup(api, path, field, name):
    return list(
        api.rawCmd(
            path + "/print",
            "?" + field + "=" + name,
            "=.proplist=.id," + field + ",disabled,profile,limit-bytes-total",
        )
    )


def issue(api, job, customer):
    number = job["username"]
    if not number.isascii() or not number.isdigit() or not 9 <= len(number) <= 16:
        raise ValueError("invalid card")
    profile = job["profile"]
    if not profile or job["mode"] not in ("hotspot", "manager"):
        raise ValueError("invalid package")
    # A local Hotspot login could shadow a RADIUS login with the same number.
    if lookup(api, HOT, "name", number) or lookup(api, UM, "username", number):
        raise ValueError("duplicate")
    if job["mode"] == "hotspot":
        if not 1 <= job["mb"] <= 10000000:
            raise ValueError("invalid quota")
        quota = job["mb"] * 1024**2
        list(
            api(
                HOT + "/add",
                name=number,
                password="",
                profile=profile,
                **{"limit-bytes-total": quota}
            )
        )
        rows = lookup(api, HOT, "name", number)
        return (
            len(rows) == 1
            and not rows[0].get("disabled")
            and str(rows[0].get("profile")) == profile
            and int(rows[0].get("limit-bytes-total", 0)) == quota
        )
    result = list(api(UM + "/add", username=number, password="", customer=customer))
    uid = result[-1]["ret"]
    list(api(UM + "/create-and-activate-profile", numbers=uid, customer=customer, profile=profile))
    rows = lookup(api, UM, "username", number)
    return len(rows) == 1 and rows[0][".id"] == uid and not rows[0].get("disabled")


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
    context = ssl.create_default_context(cadata=config.get("ca") or None)
    api = librouteros.connect(
        ip,
        config["user"],
        config["password"],
        port=port,
        timeout=3,
        encoding="utf-8",
        ssl_wrapper=partial(context.wrap_socket, server_hostname=host),
    )
    try:
        yield api
    finally:
        api.close()


def profiles(config):
    with connect(config) as api:
        result = {}
        for mode, path in (
            ("hotspot", HOT + "/profile"),
            ("manager", "/tool/user-manager/profile"),
        ):
            fields = ["=.proplist=name"]
            if mode == "manager":
                fields.append("?owner=" + config["customer"])
            rows = api.rawCmd(path + "/print", *fields)
            result[mode] = sorted({str(row["name"]) for row in rows if row.get("name")})
        return result


def provision(config, job):
    with connect(config) as api:
        return issue(api, job, config["customer"])
