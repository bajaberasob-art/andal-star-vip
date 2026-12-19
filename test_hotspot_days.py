import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch, MagicMock
import test_cards
from app import app, db, Supply, User, Voucher, Purchase, Package
import hotspot_expiry as exp
import mikrotik


class HotspotExpiry(unittest.TestCase):
    def setUp(self):
        self.t = test_cards.Cards()
        self.t.setUp()

    def config(self, gb="1", days="7"):
        return self.t.admin.post("/admin/stock/1", data=dict(mode="hotspot", profile="Andel",
                                 gb=gb, days=days, digits=12, low=5, csrf="csrf"))

    def test_day_fields(self):
        self.config()
        with app.app_context():
            cfg = db.session.get(Supply, 1)
            self.assertEqual((cfg.mb, cfg.hotspot_days), (1024, 7))
            self.assertEqual(db.session.get(Package, 1).validity_days, 7)
        html = self.t.admin.get("/admin/stock").get_data(as_text=True)
        self.assertIn('name="gb"', html)
        self.assertIn("7 يوم من أول دخول", html)
        self.assertNotIn('name="mb"', html)
        self.assertEqual(self.t.user.get("/admin/hotspot-days").status_code, 403)
        self.assertIn(b"AndalExpiryV1", self.t.admin.get("/admin/hotspot-days").data)
        self.assertEqual(self.t.admin.post("/admin/hotspot-days", data={}).status_code, 400)

    def test_input(self):
        self.assertEqual(exp.megabytes("١٫٥"), 1536)
        self.assertEqual(exp.megabytes("0.1"), 102)
        for mb in (1, 99, 333, 1024, 102400, 10000000):
            self.assertEqual(exp.megabytes(exp.gigabytes(mb)), mb)
        for gb, days in [("0", "7"), ("-1", "1"), ("NaN", "9"), ("100000", "2"),
                         ("1", "0"), ("1", "3651"), ("1", "1.5")]:
            self.config(gb, days)
        with app.app_context():
            self.assertEqual(db.session.get(Supply, 1).mode, "manager")

    def test_send(self):
        self.t.enable()
        self.config()
        api = MagicMock()
        api.rawCmd.side_effect = [[], [], [{"name":"Andel", "on-login":exp.LOGIN}],
            [{"name":exp.SCHEDULE, "disabled":False, "interval":"30s", "on-event":exp.SWEEP}]]
        def add(path, **params):
            self.assertEqual(params["limit-bytes-total"], 1073741824)
            self.assertEqual(params["comment"], "AS1:0007:0")
            self.assertNotIn("limit-uptime", params)
            api.rawCmd.side_effect = [[dict(params, disabled=False)]]
            return []
        api.side_effect = add
        with patch("mikrotik.connect") as conn:
            conn.return_value.__enter__.return_value = api
            self.t.buy()
        self.t.verify(1)
        self.assertIn("7 يوم من أول دخول", self.t.user.get("/myvouchers").get_data(as_text=True))
        self.assertEqual(exp.tagged_days("AS1:0007:88774422"), 7)
        self.assertIsNone(exp.tagged_days("legacy"))

    def test_missing_on_login(self):
        api = MagicMock()
        api.rawCmd.return_value = []
        with self.assertRaises(mikrotik.IssuanceError):
            mikrotik.issue(api, dict(username="123456789012", profile="Andel",
                          mode="hotspot", mb=1024, hotspot_days=7), "admin")
        api.assert_not_called()

    def two_customers(self):
        b = app.test_client()
        with app.app_context():
            db.session.add(User(id=3, phone="333", balance=200, password_hash="-", full_name="Two"))
            db.session.commit()
        with b.session_transaction() as s:
            s.update(user_id=3, role="customer", card_csrf="csrf")
        start = Barrier(2)
        def checkout(args):
            client, key = args
            start.wait(timeout=8)
            return client.post("/buy/1", data=dict(csrf="csrf", order=key * 48)).status_code
        with ThreadPoolExecutor(2) as pool:
            return list(pool.map(checkout, [(self.t.user, "a"), (b, "b")]))

    def test_two_buyers_last_reserve(self):
        self.t.manual()
        results = self.two_customers()
        self.assertEqual(sorted(results), [200, 302])
        with app.app_context():
            self.assertEqual(Purchase.query.count(), 1)
            self.assertEqual(sum(db.session.get(User, i).balance for i in (1, 3)), 300)
            self.assertEqual(Voucher.query.one().sold_to, Purchase.query.one().user_id)

    def test_two_buyers_prefer_new_from_manager(self):
        self.t.manual()
        self.t.enable()
        barrier = Barrier(2)
        def provision(cfg, job):
            barrier.wait(timeout=8)
            return job["mode"] == "manager"
        with patch("mikrotik.provision", side_effect=provision):
            self.assertEqual(self.two_customers(), [200, 200])
        with app.app_context():
            sold = Voucher.query.filter_by(status="sold").all()
            self.assertEqual({v.sold_to for v in sold}, {1, 3})
            self.assertEqual(len({v.mikrotik_username for v in sold}), 2)
            self.assertEqual(Voucher.query.filter_by(status="available").one().mikrotik_username, "001234")
