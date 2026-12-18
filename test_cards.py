import os
import tempfile
import unittest
from unittest.mock import patch

tmp = tempfile.TemporaryDirectory()
os.environ.update(
    SECRET_KEY="unit-tests",
    DATABASE_URL="sqlite:///" + tmp.name + "/test.db",
    CARD_BRIDGE_TOKEN="x" * 40,
    UM_CUSTOMER="admin",
)
from app import app, db, User, Package, Purchase, Voucher
from card_bridge import issue, HOT, UM


class Cards(unittest.TestCase):
    def setUp(self):
        app.config.update(TESTING=True, CARD_WAIT=1)
        with app.app_context():
            db.drop_all()
            db.create_all()
            db.session.add(
                User(id=1, phone="111", balance=200, password_hash="-", full_name="Test")
            )
            for n in (1, 2):
                db.session.add(
                    Package(
                        id=n, name="VIP" + str(n), price=100, validity_days=3, description="Test"
                    )
                )
            db.session.commit()
        self.admin = app.test_client()
        self.user = app.test_client()
        for client, role in [(self.admin, "admin"), (self.user, "customer")]:
            with client.session_transaction() as s:
                s.update(user_id=1, role=role, card_csrf="csrf")
        self.configure("manager")

    def configure(self, mode):
        return self.admin.post(
            "/admin/stock/1",
            data=dict(mode=mode, profile="VIP", mb=5120, digits=12, low=5, csrf="csrf"),
        )

    def manual(self, pid=1):
        self.admin.post(
            "/admin/add_voucher", data=dict(package_id=pid, csrf="csrf", usernames="001234\n001234")
        )

    def sync(self, **data):
        return (
            app.test_client()
            .post("/api/cards/sync", json=data, headers={"Authorization": "Bearer " + "x" * 40})
            .get_json()
        )

    def buy(self):
        return self.user.post("/buy/1", data=dict(csrf="csrf", order="a" * 48))

    def verify(self, n):
        with app.app_context():
            self.assertEqual(Purchase.query.count(), n)
            self.assertEqual(Voucher.query.filter_by(status="sold").count(), n)
            self.assertEqual(db.session.get(User, 1).balance, 200 - 100 * n)

    def test_pages_and_permissions(self):
        for client, pages in [
            (self.user, ["/buy", "/offers", "/myvouchers"]),
            (self.admin, ["/admin/stock", "/admin/add_voucher", "/admin/packages"]),
        ]:
            for page in pages:
                self.assertEqual(client.get(page).status_code, 200)
        self.assertEqual(self.user.get("/buy/1").status_code, 405)
        self.assertEqual(self.user.post("/buy/1").status_code, 400)
        self.assertEqual(self.user.post("/admin/stock/1", data={"csrf": "csrf"}).status_code, 403)
        self.assertEqual(self.user.post("/api/cards/sync", json={}).status_code, 403)

    def test_manual_duplicate(self):
        self.manual()
        self.assertIn(b"001234", self.buy().data)
        self.buy()
        self.verify(1)
        self.assertIn(b"001234", self.admin.get("/admin/stock?q=111").data)

    def test_empty_other_package(self):
        self.manual(2)
        self.buy()
        self.verify(0)

    def test_router(self):
        self.sync()
        self.manual()

        def bridge(_):
            (job,) = self.sync()["jobs"]
            self.assertEqual(job["mode"], "manager")
            self.assertTrue(job["username"].isdigit())
            self.assertEqual(self.sync()["jobs"], [])
            self.sync(key=job["key"], ok=True)

        with patch("cards.time.sleep", bridge):
            result = self.buy()
        self.assertEqual(result.status_code, 200)
        self.assertNotIn(b"001234", result.data)
        self.buy()
        self.verify(1)

    def test_failed_issue(self):
        self.sync()
        self.manual()

        def fail(_):
            (job,) = self.sync()["jobs"]
            self.sync(key=job["key"], ok=False)

        with patch("cards.time.sleep", fail):
            self.assertIn(b"001234", self.buy().data)
        self.verify(1)

    def test_late(self):
        self.sync()
        self.manual()
        app.config["CARD_WAIT"] = 0.05
        jobs = []
        with patch("cards.time.sleep", lambda _: jobs.extend(self.sync()["jobs"])):
            self.assertIn(b"001234", self.buy().data)
        self.sync(key=jobs[0]["key"], ok=True)
        self.verify(1)
        with app.app_context():
            self.assertEqual(Voucher.query.filter_by(status="review").count(), 1)

    def test_batch(self):
        self.configure("hotspot")
        self.sync()
        self.admin.post("/admin/stock/1", data=dict(batch=2, csrf="csrf"))
        for _ in range(2):
            (job,) = self.sync()["jobs"]
            self.assertEqual(job["mb"], 5120)
            self.sync(key=job["key"], ok=True)
        self.assertEqual(self.sync()["jobs"], [])
        with app.app_context():
            self.assertEqual(Voucher.query.filter_by(status="available").count(), 2)

    def test_router_commands(self):
        for mode in ["hotspot", "manager"]:
            calls = []

            def api(cmd, **params):
                calls.append((cmd, params))
                return [{"ret": "*1"}]

            api.rawCmd = lambda *a: (
                []
                if not calls
                else [{".id": "*1", "profile": "VIP", "limit-bytes-total": 5120 * 1024**2}]
            )
            self.assertTrue(
                issue(api, dict(mode=mode, profile="VIP", username="123456789012", mb=5120))
            )
            self.assertEqual(calls[0][1]["password"], "")
            if mode == "manager":
                self.assertEqual(
                    calls[-1],
                    (
                        UM + "/create-and-activate-profile",
                        dict(numbers="*1", customer="admin", profile="VIP"),
                    ),
                )
            else:
                self.assertEqual(calls[0][0], HOT + "/add")
                self.assertEqual(calls[0][1]["limit-bytes-total"], 5368709120)

    def test_paused(self):
        self.sync()
        self.manual()
        self.admin.post(
            "/admin/stock/1",
            data=dict(mode="manager", profile="VIP", digits=12, low=2, paused="on", csrf="csrf"),
        )
        self.assertIn(b"001234", self.buy().data)
        self.assertEqual(self.sync()["jobs"], [])
        self.verify(1)

    def test_no_credit(self):
        self.sync()
        with app.app_context():
            db.session.get(User, 1).balance = 0
            db.session.commit()
        self.buy()
        with app.app_context():
            self.assertEqual(Voucher.query.count(), 0)
            self.assertEqual(Purchase.query.count(), 0)

    def test_invalid_bulk(self):
        self.admin.post(
            "/admin/add_voucher", data=dict(package_id=1, csrf="csrf", usernames="123\nbad")
        )
        with app.app_context():
            self.assertEqual(Voucher.query.count(), 0)

    def test_zero_quota(self):
        self.admin.post(
            "/admin/stock/1",
            data=dict(mode="hotspot", profile="VIP", mb=0, digits=12, low=2, csrf="csrf"),
        )
        from app import Supply

        with app.app_context():
            self.assertEqual(db.session.get(Supply, 1).mode, "manager")
