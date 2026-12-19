import re
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch
import test_cards
import hotspot_expiry as exp
from hotspot_review import report
from andel_cap import decide, PROFILE
from test_hotspot_review import ROW

NOW = datetime(2026, 12, 19, 16)
CARD = {
    **ROW,
    "profile": PROFILE,
    "email": "90@bind.test",
    "comment": "dec/14/2026_16:00:00",
    "limit-uptime": "90d",
}
OLD = {**CARD, "comment": "nov/19/2026_16:00:00"}


class Rules(unittest.TestCase):
    def test_calendar(self):
        out = decide(CARD, NOW)
        self.assertEqual(out["action"], "cap")
        self.assertEqual(out["end"], NOW + timedelta(days=25))
        migrated = {**CARD, "comment": out["target"]}
        self.assertEqual(report(migrated, NOW)["first"], NOW - timedelta(days=5))
        self.assertEqual(decide(migrated, NOW)["action"], "keep")
        self.assertEqual(
            decide({**CARD, "email": "7@bind.test"}, NOW)["end"],
            NOW + timedelta(days=2),
        )
        self.assertEqual(decide(OLD, NOW)["action"], "delete")
        self.assertEqual(decide(OLD, NOW - timedelta(seconds=1))["action"], "cap")
        self.assertEqual(decide(OLD, NOW, True)["action"], "review")

    def test_hold(self):
        for change in (
            dict(comment=""),
            dict(comment="jan/01/2027_00:00:00"),
            dict(profile="Other"),
            dict(uptime="31d"),
            dict(comment=OLD["comment"] + "*123&1h"),
            dict(email=""),
            dict(uptime="0s", **{"bytes-in": 0, "bytes-out": 0}),
        ):
            self.assertEqual(decide({**OLD, **change}, NOW)["action"], "review")
        self.assertEqual(
            decide({**CARD, "disabled": True, "limit-bytes-total": 1}, NOW)["action"],
            "cap",
        )

    def test_new(self):
        row = {**CARD, "uptime": "0s", "bytes-in": 0, "bytes-out": 0, "comment": ""}
        self.assertEqual(decide(row, NOW)["target"], "AS1:0030:0")
        self.assertEqual(decide(row, NOW, True)["action"], "review")


class AdminCap(unittest.TestCase):
    url = "https://localhost/admin/andel-cap"

    def setUp(self):
        t = test_cards.Cards()
        t.setUp()
        t.enable()
        self.admin = t.admin
        self.user = t.user
        self.row = OLD.copy()
        self.writes = []
        self.sessions = []
        self.timer = True
        self.enterContext(patch("andel_cap.clock", return_value=NOW))
        api = self.enterContext(
            patch("mikrotik.connect")
        ).return_value.__enter__.return_value
        api.rawCmd.side_effect = self.cmd

    def cmd(self, path, *args):
        if path == "/ip/hotspot/user/print":
            return [self.row.copy()] if self.row else []
        if path == "/ip/hotspot/active/print":
            return self.sessions
        if path == "/system/scheduler/print":
            return (
                [
                    {
                        "name": exp.SCHEDULE,
                        "on-event": exp.SWEEP,
                        "disabled": False,
                        "interval": "30s",
                        "run-count": 1,
                    }
                ]
                if self.timer
                else []
            )
        if path == "/ip/hotspot/user/profile/print":
            return [{"name": "Andel", "on-login": exp.LOGIN}]
        self.writes.append((path, args))
        if path.endswith("/remove"):
            self.row = None
        elif path.endswith("/set"):
            self.row["comment"] = args[1].split("=", 2)[2]
        return []

    def post(self, action, **kw):
        return self.admin.post(self.url, data=dict(action=action, csrf="csrf", **kw))

    def prepare(self):
        html = self.post("scan").get_data(as_text=True)
        self.assertNotIn(CARD["name"], html)
        plan = re.search('name="plan" value="([^"]+)"', html)[1]
        body = dict(
            plan=plan,
            confirm="Andel",
            backup="yes",
            selected="0",
            password="site-test-pass",
        )
        self.assertEqual(
            self.post("approve", **{**body, "password": "bad"}).status_code, 403
        )
        self.assertEqual(
            self.post("approve", **{**body, "selected": "1"}).json["tickets"], []
        )
        ticket = self.post("approve", **body).json["tickets"][0]
        self.assertFalse(self.writes)
        return ticket

    def test_delete(self):
        ticket = self.prepare()
        self.assertEqual(self.post("apply", ticket=ticket).json["status"], "delete")
        self.assertEqual(self.post("apply", ticket=ticket).json["status"], "skip")
        self.assertEqual(self.writes, [("/ip/hotspot/user/remove", ("=.id=*A",))])

    def test_stale(self):
        ticket = self.prepare()
        self.row = CARD.copy()
        self.assertEqual(self.post("apply", ticket=ticket).json["status"], "skip")
        self.row = OLD.copy()
        self.sessions = [dict(user=CARD["name"])]
        self.assertEqual(self.post("apply", ticket=ticket).json["status"], "skip")
        self.assertFalse(self.writes)

    def test_cap(self):
        self.row = CARD.copy()
        ticket = self.prepare()
        self.assertEqual(self.post("apply", ticket=ticket).json["status"], "cap")
        self.assertEqual(self.row, {**CARD, "comment": decide(CARD, NOW)["target"]})
        self.assertEqual(len(self.writes), 1)

    def test_no_timer(self):
        self.row = CARD.copy()
        self.timer = False
        self.assertNotIn('name="plan"', self.post("scan").get_data(as_text=True))
        self.assertFalse(self.writes)
        self.assertEqual(self.user.get(self.url).status_code, 403)
        self.assertEqual(self.admin.post(self.url, data={}).status_code, 400)

    def test_counter_reset(self):
        ticket = self.prepare()
        self.row["uptime"] = "1s"
        self.assertEqual(self.post("apply", ticket=ticket).json["status"], "skip")
        self.assertFalse(self.writes)

    def test_493(self):
        cohort = [
            dict(CARD, name=str(100000 + i), **{".id": f"*{i:X}"}) for i in range(493)
        ]
        with patch("andel_cap.snapshot", return_value=cohort):
            html = self.post("scan").get_data(as_text=True)
            self.assertEqual(html.count('name="selected"'), 493)
            self.assertIn("25 يوم", html)
        with patch("andel_cap.snapshot", return_value=cohort + [OLD]):
            self.assertNotIn('name="plan"', self.post("scan").get_data(as_text=True))
        self.assertFalse(self.writes)
