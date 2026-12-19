import time
import re
import unittest
from datetime import datetime
from unittest.mock import patch

import test_cards
from app import app
from hotspot_review import report, plan, seconds, BASE, ReviewError, GIB

NOW = datetime(2026, 12, 19, 16)
ROW = dict(
    name="00123456",
    profile="VIP",
    disabled=False,
    uptime="1d12:51:36",
    email="30@bind.test",
    comment="sep/07/2026_17:11:42*3&4",
    **{
        ".id": "*A",
        "limit-uptime": "1d08:45:08",
        "bytes-in": 100,
        "bytes-out": 200,
        "limit-bytes-total": GIB,
    },
)


class Review(unittest.TestCase):
    def test_old(self):
        r = report(ROW, NOW)
        self.assertEqual(set(r["flags"]), {"mismatch", "time", "ended", "priority"})
        self.assertEqual(r["end"], datetime(2026, 10, 7, 17, 11, 42))
        self.assertEqual(r["consumed"], 300)
        self.assertEqual(
            seconds(plan(ROW, r, "uptime", "30")[1]), r["used"] + 30 * 86400
        )
        self.assertEqual(seconds("4w2d00:00:00"), 30 * 86400)
        self.assertEqual(seconds("1w2d7h9m4s"), seconds("1w2d07:09:04"))
        self.assertEqual(int(plan(ROW, r, "gb", "1.5")[1]), GIB * 5 // 2)
        with self.assertRaises(ReviewError):
            plan(ROW, r, "calendar", "30")

    def test_calendar(self):
        stamp = int((datetime(2027, 1, 1) - BASE).total_seconds())
        item = {**ROW, "comment": f"AS1:0030:{stamp}", "limit-uptime": None}
        info = report(item, NOW)
        self.assertEqual(info["first"], datetime(2026, 12, 2))
        self.assertEqual(
            plan(item, info, "calendar", "2")[1], f"AS1:0032:{stamp+172800}"
        )
        item.update(comment="AS1:0007:0", uptime="0s")
        self.assertEqual(
            plan(item, report(item, NOW), "calendar", "2")[1], "AS1:0009:0"
        )

    def test_protect(self):
        for change in (
            {"disabled": True},
            {"limit-bytes-total": 1},
            {"limit-bytes-in": 4},
            {"uptime": "?"},
        ):
            item = {**ROW, **change}
            with self.assertRaises(ReviewError):
                plan(item, report(item, NOW), "gb", "2")


class Admin(unittest.TestCase):
    url = "https://localhost/admin/hotspot-review"

    def setUp(self):
        t = test_cards.Cards()
        t.setUp()
        t.enable()
        self.admin = t.admin
        self.user = t.user
        self.item = ROW.copy()
        self.writes = []
        self.api = self.enterContext(
            patch("mikrotik.connect")
        ).return_value.__enter__.return_value
        self.api.rawCmd.side_effect = self.cmd
        self.form = dict(
            profile="VIP",
            csrf="csrf",
            number=ROW["name"],
            action="preview",
            kind="gb",
            value="1",
        )

    def cmd(self, cmd, *args):
        if cmd == "/system/clock/print":
            return [dict(date="dec/19/2026", time="16:00:00")]
        if cmd == "/ip/hotspot/user/print":
            return [self.item.copy()]
        if cmd == "/ip/hotspot/user/set":
            self.writes.append(args)
            self.item["limit-bytes-total"] = 2 * GIB
            if getattr(self, "disconnect", False):
                raise TimeoutError()
            return []
        raise AssertionError(cmd)

    def prepare(self):
        html = self.admin.post(self.url, data=self.form).get_data(as_text=True)
        self.assertIn("تأكيد التمديد", html)
        self.assertFalse(self.writes)
        self.form.update(
            ticket=re.search('name="ticket" value="([^"]+)"', html)[1],
            action="apply",
            password="site-test-pass",
        )

    def test_access(self):
        self.assertEqual(self.user.get(self.url).status_code, 403)
        self.assertEqual(self.admin.post(self.url, data={}).status_code, 400)
        html = self.admin.post(
            self.url, data=dict(profile="VIP", csrf="csrf")
        ).get_data(as_text=True)
        self.assertIn("استنفد وقت الاتصال", html)
        for secret in (ROW["name"], ROW["email"], ROW["comment"]):
            self.assertNotIn(secret, html)
        self.assertFalse(self.writes)

    def test_confirm(self):
        self.prepare()
        self.assertEqual(
            self.admin.post(
                self.url, data={**self.form, "password": "bad"}
            ).status_code,
            403,
        )
        self.assertEqual(self.admin.post(self.url, data=self.form).status_code, 302)
        self.assertEqual(self.writes, [("=.id=*A", "=limit-bytes-total=2147483648")])
        self.assertEqual(self.admin.post(self.url, data=self.form).status_code, 409)

    def test_pending(self):
        self.prepare()
        self.disconnect = True
        self.assertIn(
            "تعذر تأكيد",
            self.admin.post(self.url, data=self.form).get_data(as_text=True),
        )
        self.item = ROW.copy()
        self.assertEqual(self.admin.post(self.url, data=self.form).status_code, 409)
        self.assertEqual(len(self.writes), 1)

    def test_change(self):
        self.prepare()
        self.item["comment"] = "renewed"
        self.assertEqual(self.admin.post(self.url, data=self.form).status_code, 409)
        self.assertFalse(self.writes)

    def test_active_intersection(self):
        items = [ROW, {**ROW, "disabled": True}, {**ROW, "limit-uptime": "30d"}]
        self.assertEqual(
            sum("priority" in report(item, NOW)["flags"] for item in items), 1
        )

    def test_expired_preview(self):
        self.prepare()
        with patch(
            "itsdangerous.timed.TimestampSigner.get_timestamp",
            return_value=int(time.time()) + 200,
        ):
            self.assertEqual(self.admin.post(self.url, data=self.form).status_code, 409)
        self.assertFalse(self.writes)

    def test_one_byte(self):
        self.item["limit-bytes-total"] = 1
        self.form.update(kind="uptime", value="30")
        html = self.admin.post(self.url, data=self.form).get_data(as_text=True)
        self.assertNotIn("تأكيد التمديد", html)
        self.assertIn("حد بايت واحد", html)
        self.assertFalse(self.writes)
