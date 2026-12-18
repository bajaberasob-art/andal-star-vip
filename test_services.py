import os
import re
import tempfile
import unittest
from unittest.mock import patch, MagicMock
from pathlib import Path
import pyotp
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import create_engine, text
import test_cards
from app import app, db, User, UserDevice, Purchase, Voucher, trade, security, health
from commerce import verify_unused
from maintenance import archive, restore, measure


class Services(unittest.TestCase):
    def setUp(self):
        self.t = test_cards.Cards()
        self.t.setUp()
        self.u, self.a = self.t.user, self.t.admin
        self.base = "https://localhost"
        self.password = "site-test-pass"

    def admin(self, path, **kw):
        return self.a.post(
            self.base + "/admin/" + path, data=dict(csrf="csrf", password=self.password, **kw)
        )

    def seat(self, role):
        return self.admin("team", uid=1, role=role, action="seat")

    def distributor(self):
        self.seat("dealer")
        self.admin("team", uid=1, pid=1, action="rate", price=80, percent=10)
        self.t.manual()
        self.assertEqual(self.t.buy().status_code, 200)

    def test_admin_pages(self):
        for route in ["security", "team", "maintenance", "finance"]:
            self.assertEqual(self.u.get(self.base + "/admin/" + route).status_code, 403)
            self.assertEqual(self.a.get(self.base + "/admin/" + route).status_code, 200)
        self.assertEqual(self.a.get("/admin/security").status_code, 403)
        self.assertEqual(self.u.get("/workspace").status_code, 403)

    def test_employee_access(self):
        for role in ("accountant", "observer", "dealer"):
            self.assertEqual(self.seat(role).status_code, 302)
            self.assertEqual(self.u.get("/workspace").status_code, 200)
            self.assertEqual(self.u.get("/admin/finance").status_code, 403)
            res = self.u.post(
                "/workspace",
                data=dict(csrf="csrf", token="x" * 48, category="cost", total=20, memo="Monthly"),
            )
            self.assertEqual(res.status_code, 302 if role == "accountant" else 403)
        self.seat("none")
        self.assertEqual(self.u.get("/workspace").status_code, 403)
        with app.app_context():
            self.assertEqual(trade.Expense.query.count(), 1)

    def test_dealer_and_fee(self):
        self.distributor()
        with app.app_context():
            self.assertEqual(trade.Detail.query.one().fee, 8)
            self.assertEqual(Purchase.query.one().amount_paid, 80)
            self.assertEqual(db.session.get(User, 1).balance, 120)
        self.assertIn(b"VIP1", self.u.get("/workspace").data)
        self.assertEqual(self.a.get("/admin/team").status_code, 200)
        self.assertEqual(self.admin("team", uid=1, sale=1, action="settle").status_code, 302)
        self.assertEqual(self.admin("team", uid=1, sale=1, action="settle").status_code, 409)
        self.assertEqual(self.admin("refund/1", reason="test").status_code, 409)

    def test_net(self):
        self.distributor()
        data = dict(token="b" * 48, category="cost", total=20, memo="Monthly")
        for _ in range(2):
            self.admin("finance", **data)
        csv = self.a.get("/admin/finance?csv=1").get_data(as_text=True)
        self.assertIn("صافي الربح المسجل,52", csv)
        with app.app_context():
            self.assertEqual(trade.Expense.query.count(), 1)

    def test_refund(self):
        self.distributor()
        self.t.enable()
        self.assertEqual(self.a.get("/admin/refund/1").status_code, 200)
        with patch("commerce.verify_unused", side_effect=[False, TimeoutError(), True]):
            self.admin("refund/1", reason="test")
            self.admin("refund/1", reason="test")
            with app.app_context():
                self.assertEqual(trade.Reversal.query.count(), 0)
            self.assertEqual(self.admin("refund/1", reason="test").status_code, 302)
            self.assertEqual(self.admin("refund/1", reason="test").status_code, 409)
        with app.app_context():
            self.assertEqual(Voucher.query.one().status, "refunded")
            self.assertEqual(db.session.get(User, 1).balance, 200)
            self.assertEqual(db.session.get(User, 1).points, 0)
        self.assertNotIn(b"001234", self.u.get("/myvouchers").data)
        self.assertIn("مسترجع", self.u.get("/history").get_data(as_text=True))
        self.assertIn("صافي الربح المسجل,0", self.a.get("/admin/finance?csv=1").get_data(as_text=True))

    def test_router_refund_evidence(self):
        with patch("mikrotik.connect") as c:
            api = c.return_value.__enter__.return_value
            for disabled, consumed, expected in [
                (True, 0, True),
                (False, 0, False),
                (True, 44, False),
                (True, None, False),
            ]:
                api.rawCmd.side_effect = [
                    [
                        {
                            "name": "001234",
                            "disabled": disabled,
                            "bytes-in": consumed,
                            "bytes-out": 0,
                            "uptime": "0s",
                        }
                    ],
                    [],
                ]
                self.assertEqual(verify_unused({}, "001234"), expected)
            api.rawCmd.side_effect = [
                [],
                [
                    {
                        "username": 1234,
                        "disabled": True,
                        "customer": "admin",
                        "download-used": 0,
                        "upload-used": 0,
                        "uptime-used": "0s",
                    }
                ],
            ]
            self.assertTrue(verify_unused({"customer": "admin"}, "1234"))
            self.assertTrue(all(x.args[0].endswith("/print") for x in api.rawCmd.call_args_list))

    def enroll(self):
        page = self.admin("security", action="begin")
        key = re.search(rb'<code dir="ltr">([A-Z2-7]+)</code>', page.data).group(1).decode()
        totp = pyotp.TOTP(key)
        result = self.admin("security", action="activate", code=totp.now())
        codes = re.findall(rb"<code>([a-f0-9]{16})</code>", result.data)
        self.assertEqual(len(codes), 8)
        with app.app_context():
            f = security.Factor.query.one()
            self.assertNotIn(key, f.seed)
            self.assertNotIn(codes[0].decode(), f.codes)
        return totp, codes

    def challenge(self):
        c = app.test_client()
        c.get("/login")
        with c.session_transaction() as s:
            token = s["card_csrf"]
        response = c.post("/login", data=dict(csrf=token, phone="admin", password=self.password))
        self.assertEqual(response.location, "/login/verify")
        self.assertEqual(c.get("/admin/dashboard").status_code, 403)
        c.get("/login/verify")
        with c.session_transaction() as s:
            token = s["card_csrf"]
        return c, token

    def test_enrollment_login_recovery(self):
        totp, codes = self.enroll()
        client, token = self.challenge()
        self.assertEqual(
            client.post("/login/verify", data=dict(csrf=token, code="000")).status_code, 400
        )
        self.assertEqual(
            client.post("/login/verify", data=dict(csrf=token, code=codes[0].decode())).status_code, 302
        )
        self.assertEqual(client.get("/admin/dashboard").status_code, 200)
        client, token = self.challenge()
        self.assertEqual(
            client.post("/login/verify", data=dict(csrf=token, code=codes[0].decode())).status_code, 400
        )
        with app.app_context():
            self.assertEqual(len(security.Factor.query.one().codes), 7)

    def test_totp_cannot_replay(self):
        otp, _ = self.enroll()
        client, token = self.challenge()
        with app.app_context():
            t = security.Factor.query.one().last * 30
        self.assertEqual(
            client.post("/login/verify", data=dict(csrf=token, code=otp.at(t))).status_code, 400
        )
        self.assertEqual(
            client.post("/login/verify", data=dict(csrf=token, code=otp.at(t + 30))).status_code, 302
        )

    def test_login_throttle(self):
        c = app.test_client()
        c.get("/login")
        with c.session_transaction() as s:
            token = s["card_csrf"]
        for _ in range(6):
            c.post("/login", data=dict(csrf=token, phone="admin", password="bad"))
        self.assertEqual(
            c.post("/login", data=dict(csrf=token, phone="admin", password="bad")).status_code, 429
        )
        with app.app_context():
            self.assertEqual(security.Attempt.query.filter_by(result="failed").count(), 6)
            self.assertTrue(any("دخول" in a[0] for a in health.alerts()))

    def test_backup_round_trip(self):
        self.t.manual()
        self.t.buy()
        self.enroll()
        with tempfile.TemporaryDirectory() as directory, patch.dict(
            os.environ, BACKUP_KEY=Fernet.generate_key().decode(), BACKUP_DIR=directory
        ):
            with app.app_context():
                name = archive(app, db)
                src = Path(directory) / name
                self.assertNotIn(b"001234", src.read_bytes())
                url = "sqlite:///" + directory + "/copy.sqlite"
                restore(db.metadata, src, url)
                engine = create_engine(url)
                with engine.connect() as conn:
                    self.assertEqual(conn.scalar(text("select count(*) from purchase")), 1)
                    self.assertEqual(conn.scalar(text("select count(*) from factor")), 1)
                engine.dispose()
                with self.assertRaises(ValueError):
                    restore(db.metadata, src, url)
                with patch.dict(os.environ, BACKUP_KEY=Fernet.generate_key().decode()):
                    with self.assertRaises(InvalidToken):
                        restore(db.metadata, src, url)

    def test_monitor_and_jobs(self):
        self.t.enable()
        with tempfile.TemporaryDirectory() as d, patch.dict(
            os.environ, BACKUP_KEY=Fernet.generate_key().decode(), BACKUP_DIR=d
        ), app.app_context():
            with patch("maintenance.measure", side_effect=TimeoutError()) as attempt:
                health.run_due()
                health.run_due()
                attempt.assert_called_once()
                self.assertEqual(len(list(Path(d).glob("*.enc"))), 1)
                self.assertTrue(any("بالراوتر" in a[0] for a in health.alerts()))
        with patch("mikrotik.connect") as conn:
            api = conn.return_value.__enter__.return_value
            api.rawCmd.side_effect = [
                iter(
                    [
                        {
                            "cpu-load": 25,
                            "total-memory": 100,
                            "free-memory": 20,
                            "uptime": "1h",
                            "version": "6.48",
                        }
                    ]
                ),
                [{}, {}],
                [{}],
            ]
            r = measure({"customer": "admin"})
            self.assertEqual((r["cpu"], r["ram"], r["active"], r["um"]), (25, 80, 2, 1))

    def test_push(self):
        for p in ("/notifications", "/dashboard", "/profile"):
            html = self.u.get(p).get_data(as_text=True)
            self.assertNotIn("تم تفعيل إشعارات الهاتف", html)
            self.assertNotIn("تم ربط الهاتف بنجاح", html)
            self.assertNotIn("push-prompt-btn", html)
        sub = dict(endpoint="https://example.org/notification", keys={"auth": "unit", "p256dh": "test"})
        for _ in range(2):
            self.assertEqual(
                self.u.post(
                    "/api/save-subscription",
                    json={"subscription": sub},
                    headers={"X-CSRF-Token": "csrf"},
                ).status_code,
                200,
            )
        with app.app_context():
            self.assertEqual(UserDevice.query.count(), 1)
