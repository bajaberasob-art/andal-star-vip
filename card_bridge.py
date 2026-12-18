"""Run on a trusted LAN host with RouterOS 6.48 and librouteros 4.2.2."""

import json
import os
import ssl
import time
import urllib.request
from functools import partial
from urllib.parse import urlsplit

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


def issue(api, job):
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
    customer = os.environ["UM_CUSTOMER"]
    result = list(api(UM + "/add", username=number, password="", customer=customer))
    uid = result[-1]["ret"]
    list(api(UM + "/create-and-activate-profile", numbers=uid, customer=customer, profile=profile))
    rows = lookup(api, UM, "username", number)
    return len(rows) == 1 and rows[0][".id"] == uid and not rows[0].get("disabled")


def provision(job):
    import librouteros

    host = os.environ["ROUTER_HOST"]
    tls = ssl.create_default_context(cafile=os.getenv("ROUTER_CA"))
    api = librouteros.connect(
        host,
        os.environ["ROUTER_USER"],
        os.environ["ROUTER_PASSWORD"],
        timeout=3,
        port=int(os.getenv("ROUTER_PORT", "8729")),
        encoding="utf-8",
        ssl_wrapper=partial(tls.wrap_socket, server_hostname=host),
    )
    try:
        return issue(api, job)
    finally:
        api.close()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def run():
    endpoint = os.environ["CARD_SITE"].rstrip("/") + "/api/cards/sync"
    token = os.environ["CARD_BRIDGE_TOKEN"]
    if urlsplit(endpoint).scheme != "https" or len(token) < 32:
        raise ValueError("HTTPS and a dedicated bridge token are required")
    opener = urllib.request.build_opener(NoRedirect())

    def sync(payload):
        req = urllib.request.Request(
            endpoint,
            json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + token},
        )
        with opener.open(req, timeout=6) as response:
            return json.load(response)

    report = None
    while True:
        try:
            if report:
                sync(report)
                report = None
            jobs = sync({})["jobs"]
            if not jobs:
                time.sleep(1.5)
                continue
            job = jobs[0]
            report = {"key": job["key"], "ok": False}
            try:
                report["ok"] = provision(job)
            except Exception as error:
                print("Card requires review:", type(error).__name__, flush=True)
        except Exception as error:
            print("Sync unavailable:", type(error).__name__, flush=True)
            time.sleep(4)


if __name__ == "__main__":
    run()
