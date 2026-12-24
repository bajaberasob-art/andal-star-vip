import os
import tempfile
import unittest
from unittest.mock import patch

tmp = tempfile.TemporaryDirectory()
os.environ.update(
    SECRET_KEY="unit-tests",
    DATABASE_URL="sqlite:///" + tmp.name + "/test.db",
)
from app import app, db, User, Package, Purchase, Voucher
from werkzeug.security import generate_password_hash
from mikrotik import issue, HOT, UM


class Cards(unittest.TestCase):
    def setUp(self):
        app.config.update(TESTING=True, CARD_WAIT=1)
        with app.app_context():
            db.drop_all()
            db.create_all()
            db.session.add(
                User(id=1, phone="111", balance=200, password_hash="-", full_name="Test")
            )
            db.session.add(
                User(
                    id=2,
                    phone="admin",
                    role="admin",
                    password_hash=generate_password_hash(
                        "site-test-pass", method="pbkdf2:sha256:1000"
                    ),
                )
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
                s.update(user_id=2 if role == "admin" else 1, role=role, card_csrf="csrf")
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

    def settings(self, **kw):
        data = dict(
            host="router.example.org",
            port=8728,
            user="test",
            password="router-test-pass",
            customer="admin",
            action="save",
            csrf="csrf",
            admin_password="site-test-pass",
        )
        return self.admin.post("https://localhost/admin/mikrotik", data={**data, **kw})

    def enable(self):
        with patch("mikrotik.test_connection", return_value=True), patch("mikrotik.profiles", return_value={"manager": ["VIP"], "hotspot": ["VIP"]}):
            self.assertEqual(self.settings().location, "/admin/stock")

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
        self.assertEqual(self.user.post("/api/cards/sync", json={}).status_code, 404)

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
        self.enable()
        self.manual()
        with patch("mikrotik.provision", return_value=True) as provision:
            result = self.buy()
            self.assertEqual(result.status_code, 200)
            self.assertNotIn(b"001234", result.data)
            self.buy()
            provision.assert_called_once()
            cfg, job = provision.call_args.args
            self.assertEqual(cfg["password"], "router-test-pass")
            self.assertEqual(job["mode"], "manager")
            self.assertTrue(job["username"].isdigit())
        self.verify(1)

    def test_timeout(self):
        self.enable()
        self.manual()
        with patch("mikrotik.provision", side_effect=TimeoutError):
            self.assertIn(b"001234", self.buy().data)
        self.verify(1)
        with app.app_context():
            self.assertEqual(Voucher.query.filter_by(status="review").count(), 1)

    def test_failure_without_stock(self):
        self.enable()
        with patch("mikrotik.provision", return_value=False):
            self.buy()
        self.verify(0)

    def test_batch(self):
        self.configure("hotspot")
        self.enable()
        with patch("mikrotik.provision", return_value=True) as provision:
            for digit in "121":
                self.admin.post("/admin/stock/1", data=dict(batch=digit * 48, csrf="csrf"))
            self.assertEqual(provision.call_count, 2)
            self.assertEqual(provision.call_args.args[1]["mb"], 5120)
        with app.app_context():
            self.assertEqual(Voucher.query.filter_by(status="available").count(), 2)

    def test_private_settings(self):
        url = "https://localhost/admin/mikrotik"
        self.assertEqual(self.user.get(url).status_code, 403)
        self.assertEqual(self.admin.get("/admin/mikrotik").status_code, 403)
        self.assertEqual(self.admin.post(url, data={}).status_code, 400)
        with patch("mikrotik.profiles") as probe:
            self.settings(admin_password="bad")
            probe.assert_not_called()
        self.enable()
        page = self.admin.get(url)
        self.assertEqual(page.status_code, 200)
        self.assertNotIn(b"router-test-pass", page.data)
        self.assertIn(b"router.example.org", page.data)
        self.assertIn("no-store", page.headers["Cache-Control"])
        with app.app_context():
            from sqlalchemy import text

            self.assertNotIn(
                "router-test-pass",
                db.session.execute(text("select sealed from router_settings")).scalar(),
            )
        with patch("mikrotik.profiles") as probe:
            self.settings(host="different.example.org", password="")
            probe.assert_not_called()

    def test_stop(self):
        self.enable()
        self.settings(action="stop")
        self.manual()
        with patch("mikrotik.provision") as issue:
            self.buy()
            issue.assert_not_called()
        self.verify(1)

    def test_probe_only(self):
        with patch("mikrotik.test_connection", return_value=True), patch("mikrotik.profiles") as profiles:
            result = self.settings(action="test")
            profiles.assert_not_called()
            self.assertEqual(result.status_code, 200)
            self.assertNotIn(b"router-test-pass", result.data)
        with patch("mikrotik.provision") as issue:
            self.buy()
            issue.assert_not_called()

    def test_address(self):
        from mikrotik import address

        for ip in ["127.0.0.1", "192.168.1.1", "169.254.169.254", "100.64.1.1", "224.1.1.1"]:
            with self.assertRaises(ValueError):
                address(ip, 8729)

    def test_discover(self):
        import mikrotik

        with patch("mikrotik.address", return_value="8.8.8.8"), patch(
            "librouteros.connect"
        ) as connect:
            api = connect.return_value
            api.rawCmd.side_effect = [[{"name": "local"}], [{"name": "radius", "owner": "admin"}]]
            result = mikrotik.profiles(
                dict(
                    host="test.example", user="tester", password="fake", port=8729, customer="admin"
                )
            )
            self.assertEqual(result, {"manager": ["radius"], "hotspot": ["local"]})
            self.assertEqual(
                connect.call_args.kwargs["ssl_wrapper"].keywords["server_hostname"], "test.example"
            )
            api.close.assert_called_once()

    def test_router_commands(self):
        for mode in ["hotspot", "manager"]:
            calls = []

            def api(cmd, **params):
                calls.append((cmd, params))
                return [{"ret": "*1"}]

            def raw(path, *args):
                if path.endswith("/profile/print"):
                    return [{"name": "VIP", "owner": "admin"}]
                if not calls:
                    return []
                return [{".id": "*1", "name": 123456789012, "username": 123456789012,
                         "customer": "admin", "disabled": False, "actual-profile": "VIP",
                         "profile": "VIP", "limit-bytes-total": 5120 * 1024**2}]

            api.rawCmd = raw
            self.assertTrue(
                issue(
                    api, dict(mode=mode, profile="VIP", username="123456789012", mb=5120), "admin"
                )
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
        self.enable()
        self.manual()
        self.admin.post(
            "/admin/stock/1",
            data=dict(mode="manager", profile="VIP", digits=12, low=2, paused="on", csrf="csrf"),
        )
        self.assertIn(b"001234", self.buy().data)

        self.verify(1)

    def test_no_credit(self):
        self.enable()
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
