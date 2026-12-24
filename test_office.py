import unittest
from unittest.mock import patch, MagicMock
import test_cards
from app import (
    app,
    db,
    User,
    FinancialTransaction,
    Purchase,
    Package,
    Offer,
    PointsTransaction,
    Voucher,
    office,
    Supply,
)
from reconciliation import snapshot
from backoffice import today


class Office(unittest.TestCase):
    def setUp(self):
        self.t = test_cards.Cards()
        self.t.setUp()
        self.a = self.t.admin
        self.u = self.t.user

    def post(self, path, **data):
        return self.a.post("/admin/" + path, data={"csrf": "csrf", **data})

    def offer(self, pct=10, **data):
        return self.post(
            "add_offer", **{"package_id": 1, "title": "Savings", "discount": pct, "minimum": 0, **data}
        )

    def policy(self, pct=0, **data):
        return self.post("account/1", token="p" * 48, action="policy", discount=pct, **data)

    def test_portal_access(self):
        self.t.manual()
        self.t.buy()
        self.offer()
        for path in (
            "dashboard",
            "customers",
            "levels",
            "stock",
            "reconcile",
            "sales_report",
            "stats",
            "logs",
            "statement/1",
            "offers",
            "add_offer",
            "packages",
            "notifications",
            "export_customers",
            "add_package",
            "add_voucher",
        ):
            self.assertEqual(self.u.get("/admin/" + path).status_code, 403, path)
            self.assertEqual(self.a.get("/admin/" + path).status_code, 200, path)
        self.assertEqual(self.a.post("/admin/packages").status_code, 400)
        self.assertEqual(self.a.get("/admin/delete_offer/1").status_code, 405)
        self.assertNotEqual(self.a.get("/admin/delete_user/1").status_code, 200)
        for page in ("/profile", "/history", "/dashboard", "/myvouchers", "/buy", "/offers"):
            self.assertEqual(self.u.get(page).status_code, 200)

    def test_topup_debt_once(self):
        self.u.post("/take_salfah", data={"csrf": "csrf"})
        for i in range(2):
            self.post("topup_customer/1", token="q" * 48, amount=150)
        with app.app_context():
            u = db.session.get(User, 1)
            self.assertEqual((u.balance, u.debt), (350, 0))
            self.assertEqual(FinancialTransaction.query.count(), 3)
            self.assertEqual(office.Audit.query.filter_by(kind="شحن رصيد").count(), 1)
        r = self.a.get("/admin/statement/1?csv=1")
        self.assertIn("سداد دين", r.get_data(as_text=True))
        self.assertEqual(
            self.post(
                "account/1", token="e" * 48, action="withdraw", amount=351, reason="test"
            ).status_code,
            400,
        )
        self.assertEqual(self.post("topup_customer/1", token="f" * 48, amount="nan").status_code, 400)

    def test_change_points_and_convert(self):
        self.post("give_points", user_id=1, points=160, token="r" * 48)
        preview = self.u.post(
            "/convert_points", data=dict(csrf="csrf", points=100, action="preview")
        ).get_json()
        self.u.post(
            "/convert_points",
            data=dict(csrf="csrf", points=100, action="confirm", proof=preview["proof"]),
        )
        with app.app_context():
            u = db.session.get(User, 1)
            self.assertEqual((u.balance, u.points), (300, 60))
            self.assertEqual(sum(p.amount for p in PointsTransaction.query.all()), 60)
            self.assertEqual(FinancialTransaction.query.one().amount, 100)
        self.assertEqual(
            self.post("give_points", user_id=1, points=-61, reason="test", token="i" * 48).status_code,
            400,
        )

    def test_precedence_and_price(self):
        self.offer(20)
        self.offer(30)
        self.offer(60, start_date="2099-01-01")
        self.offer(65, end_date="2000-01-01")
        self.offer(70, paused="on")
        self.offer(80, minimum=3)
        self.policy(25)
        with app.app_context():
            u = db.session.get(User, 1)
            u.points = 500
            u.active_discount = 5
            db.session.commit()
        self.t.manual()
        self.assertIn(b"63.2", self.u.get("/buy").data)
        self.assertIn(b"63.2", self.u.get("/offers").data)
        self.assertEqual(self.t.buy().status_code, 200)
        with app.app_context():
            u = db.session.get(User, 1)
            self.assertEqual((u.balance, u.active_discount), (136.8, 0))
            self.assertEqual(Purchase.query.one().amount_paid, 63.2)
            self.assertEqual(u.points, 525)

    def test_failed_sale_keeps_discount(self):
        self.policy(40, until=today())
        with app.app_context():
            u = db.session.get(User, 1)
            u.active_discount = 5
            db.session.commit()
        self.t.buy()
        with app.app_context():
            u = db.session.get(User, 1)
            self.assertEqual(u.active_discount, 5)
            self.assertEqual(office.quote(u, db.session.get(Package, 1)).price, 57)

    def test_level_rules(self):
        d = {
            f"{field}{i}": val
            for i, row in enumerate([[0, 1, 0], [50, 15, 4], [100, 20, 5], [200, 30, 9]])
            for field, val in zip("pdb", row)
        }
        self.post("levels", **d)
        self.post("levels", **{**d, "p1": 500})
        with app.app_context():
            self.assertEqual(office.tier(80), 1)
            self.assertEqual(office.rules()[1], [50, 15, 4])
        self.t.manual()
        self.assertIn(b"99.0", self.u.get("/buy").data)

    def test_pause(self):
        self.policy(paused="on")
        self.t.manual()
        self.assertEqual(self.t.buy().status_code, 403)
        self.assertEqual(self.u.post("/take_salfah", data={"csrf": "csrf"}).status_code, 403)
        self.t.verify(0)

    def test_stale_price_and_hidden_package(self):
        self.t.manual()
        self.u.post("/buy/1", data=dict(csrf="csrf", expected="50", order="b" * 48))
        self.t.verify(0)
        self.post("packages", pid=1, price=120, name="updated", days=3, hidden="on")
        self.t.buy()
        self.t.verify(0)
        self.post("delete_package/1")
        with app.app_context():
            self.assertEqual(Package.query.count(), 2)

    def test_statements_and_reports(self):
        self.t.manual()
        self.t.buy()
        for url in ("sales_report", "statement/1", "logs"):
            r = self.a.get("/admin/" + url + "?csv=1")
            self.assertIn("VIP1", r.get_data(as_text=True))
            r = self.a.get("/admin/" + url + "?csv=1&end_date=2000-01-01")
            self.assertNotIn("VIP1", r.get_data(as_text=True))
        self.assertNotIn(
            "Test", self.a.get("/admin/export_customers?group=debt").get_data(as_text=True)
        )
        self.assertEqual(self.a.get("/admin/sales_report?start_date=2026-02-30").status_code, 400)

    def test_target_notice(self):
        self.post(
            "notifications", title="Only gold", message="News", target="tier", level=2, token="x" * 48
        )
        self.assertNotIn(b"Only gold", self.u.get("/notifications").data)
        self.post(
            "notifications",
            title="Only user",
            message="News",
            target="user",
            user_id=1,
            token="y" * 48,
        )
        self.assertIn(b"Only user", self.u.get("/notifications").data)

    def test_read_only_snapshot(self):
        with patch("mikrotik.connect") as conn:
            api = conn.return_value.__enter__.return_value
            api.rawCmd.side_effect = [
                [{"name": "VIP"}],
                [{"name": "001234", "profile": "VIP", "limit-bytes-total": 5, "disabled": False}],
                [{"name": "A", "owner": "admin"}],
                [{"username": 33333, "actual-profile": "A", "customer": "admin", "disabled": False}],
            ]
            profiles, rows = snapshot({"customer": "admin"})
            self.assertIn(("manager", "A"), profiles)
            self.assertIn("001234", rows)
            self.assertEqual(rows["33333"][0]["profile"], "A")
            self.assertTrue(all(call.args[0].endswith("/print") for call in api.rawCmd.call_args_list))
            api.assert_not_called()

    def test_reconcile(self):
        self.t.enable()
        self.t.configure("hotspot")
        self.t.manual()

        def row(**kw):
            return {
                **dict(
                    mode="hotspot",
                    profile="VIP",
                    limit=5120 * 1048576,
                    owner=None,
                    disabled=False,
                    used=False,
                ),
                **kw,
            }

        def scan(remote):
            with patch("reconciliation.snapshot", return_value=({("hotspot", "VIP")}, remote)):
                self.assertEqual(self.post("reconcile").status_code, 302)
            return self.a.get("/admin/reconcile?csv=1").get_data(as_text=True)

        output = scan({"001234": [row(limit=123)], "00055555": [row()]})
        self.assertIn("حجم مختلف", output)
        self.assertIn("على الراوتر فقط", output)
        self.assertNotIn("00055555", output)
        self.assertEqual(self.a.get("/admin/reconcile").status_code, 200)
        with app.app_context():
            v = Voucher.query.one()
            self.assertEqual(v.status, "available")
            vid = v.id
        self.post("reconcile/" + str(vid), scan=1)
        self.assertIn("مطابق", scan({"001234": [row()]}))
        self.post("reconcile/" + str(vid), scan=2)
        with app.app_context():
            self.assertEqual(Voucher.query.one().status, "available")
        self.assertIn("مكرر على الراوتر", scan({"001234": [row(), row()]}))
        self.assertIn("مصدر مختلف", scan({"001234": [row(mode="manager")]}))
        self.assertIn("متاح محليًا وله استهلاك", scan({"001234": [row(used=True)]}))
        self.assertIn("معطّل", scan({"001234": [row(disabled=True)]}))
        self.assertIn("غير موجود", scan({}))
        with patch("reconciliation.snapshot", side_effect=TimeoutError):
            self.post("reconcile")
            self.assertIn("تعذر إكمال القراءة", self.a.get("/admin/reconcile").get_data(as_text=True))

    def test_auto_scan_after_saving(self):
        with patch("mikrotik.test_connection", return_value=True), patch("mikrotik.profiles", return_value={"hotspot": ["VIP"]}), patch(
            "reconciliation.snapshot", return_value=({("hotspot", "VIP")}, {})
        ) as scan:
            self.assertEqual(self.t.settings(compare="on").location, "/admin/reconcile")
            scan.assert_called_once()
            self.assertIn("نتائج الفحص", self.a.get("/admin/reconcile").get_data(as_text=True))

    def test_deep_discount_limits_cash_equivalent_points(self):
        self.t.manual()
        self.offer(95)
        self.t.buy()
        with app.app_context():
            self.assertEqual(Purchase.query.one().amount_paid, 5)
            self.assertLess(db.session.get(User, 1).points, 5)

    def test_sold_card_cannot_be_held(self):
        self.t.manual()
        self.t.buy()
        self.t.enable()
        with patch("reconciliation.snapshot", return_value=(set(), {})):
            self.post("reconcile")
        self.assertEqual(self.post("reconcile/1", scan=1).status_code, 409)
        self.t.verify(1)
        self.assertIn(b"001234", self.a.get("/admin/stock?uid=1").data)
        self.assertNotIn(b"001234", self.a.get("/admin/stock?uid=2").data)

    def test_stale_coupon_after_issue(self):
        self.t.enable()
        with app.app_context():
            db.session.get(User, 1).active_discount = 5
            db.session.commit()

        def simulate_concurrent_change(*_):
            with app.app_context():
                db.session.get(User, 1).active_discount = 0
                db.session.commit()
            return True

        with patch("mikrotik.provision", side_effect=simulate_concurrent_change):
            self.t.buy()
        self.t.verify(0)
        with app.app_context():
            self.assertEqual(Voucher.query.one().status, "review")

    def test_legacy_profile_suggestion_requires_confirmation(self):
        self.t.enable()
        self.t.manual(2)
        old = {
            "mode": "hotspot",
            "limit": 5 * 1024**3,
            "profile": "old-5G",
            "disabled": False,
            "used": False,
            "owner": None,
        }
        with patch(
            "reconciliation.snapshot", return_value=({("hotspot", "old-5G")}, {"001234": [old]})
        ):
            self.post("reconcile")
        self.assertIn(b"old-5G", self.a.get("/admin/reconcile").data)
        self.assertIn(b'data-size="5"', self.a.get("/admin/stock?suggest=1").data)
        with app.app_context():
            self.assertIsNone(db.session.get(Supply, 2))

    def set_points(self, points):
        with app.app_context():
            db.session.get(User, 1).points = points
            db.session.commit()

    def redeem(self, n, preview=None, ack=False):
        data = dict(points=n, csrf="csrf", action="preview")
        if preview:
            data.update(action="confirm", proof=preview["proof"], accept_drop="yes" if ack else "no")
        return self.u.post("/convert_points", data=data)

    def test_partial_redeem_at_threshold(self):
        self.set_points(10055)
        data = self.redeem(3000).get_json()
        self.assertFalse(data["summary"]["drops"])
        self.assertEqual(data["summary"]["safe"], 7000)
        self.assertEqual(data["summary"]["remaining"], 7055)
        self.assertEqual(self.redeem(3000, data).get_json()["new_balance"], 3200)
        self.assertEqual(self.redeem(3000, data).status_code, 409)
        self.assertFalse(self.redeem(4000).get_json()["summary"]["drops"])
        with app.app_context():
            self.assertEqual(FinancialTransaction.query.count(), 1)
            self.assertEqual(db.session.get(User, 1).points, 7055)

    def test_redeem_multilevel_needs_explicit_ack(self):
        self.set_points(3100)
        self.offer(25, title="Gold promo", minimum=2)
        self.offer(10, title="Expired", minimum=3, end_date="2000-01-01")
        data = self.redeem(3000).get_json()
        s = data["summary"]
        self.assertEqual(
            (s["discount"], s["new_discount"], s["safe"], s["recover"]), (15, 0, 100, 2900)
        )
        self.assertEqual(s["lost"], ["Gold promo (25%)"])
        self.assertEqual(self.redeem(3000, data).status_code, 400)
        self.assertEqual(self.redeem(2000, data, True).status_code, 409)
        self.assertEqual(self.redeem(3000, data, True).get_json()["new_points"], 100)

    def test_live_discount_change(self):
        self.set_points(10000)
        before = self.redeem(3000).get_json()
        rules = [[0, 0, 0], [500, 8, 2], [5000, 11, 20], [8000, 24, 40]]
        self.post(
            "levels", **{f"{k}{i}": v for i, row in enumerate(rules) for k, v in zip("pdb", row)}
        )
        self.assertEqual(self.redeem(3000, before, True).status_code, 409)
        after = self.redeem(3000).get_json()["summary"]
        self.assertEqual((after["discount"], after["new_discount"], after["safe"]), (24, 11, 2000))
        with app.app_context():
            self.assertEqual(FinancialTransaction.query.count(), 0)
            self.assertEqual(db.session.get(User, 1).points, 10000)

    def test_invalid_redeem(self):
        self.set_points(500)
        self.assertEqual(self.u.post("/convert_points", data={"csrf": "csrf"}).status_code, 400)
        for n in ("", -100, 0, 10, 123, 1.5, "1e2", 600):
            self.assertIn(self.redeem(n).status_code, (400, 409))
        self.assertEqual(self.redeem("١٠٠").get_json()["summary"]["safe"], 0)
        self.assertEqual(self.redeem(100, {"proof": "bad"}, True).status_code, 409)
        with app.app_context():
            self.assertEqual(FinancialTransaction.query.count(), 0)
