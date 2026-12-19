"""Exercise checkout with librouteros parsing RouterOS sentences, not a mocked success flag."""
import unittest
from unittest.mock import patch
from contextlib import nullcontext
from librouteros.api import Api
import test_cards
from app import app, db, User, Package, Voucher


class Router:
    def __init__(self, fail="", ret=True):
        self.fail = fail
        self.ret = ret
        self.commands = []
        self.user = None
        self.profile = ""

    def writeSentence(self, cmd, *words):
        self.commands.append(cmd)
        self.answer = [("!done", [])]
        values = dict(w[1:].split("=", 1) for w in words if w.startswith("="))
        if cmd.endswith("/profile/print"):
            if self.fail != "missing":
                self.answer.insert(0, ("!re", ["=owner=admin", "=name=1000RY"]))
        elif cmd.endswith("/user/add"):
            self.user = values
            if self.ret:
                self.answer = [("!done", ["=ret=*F"])]
        elif cmd.endswith("/create-and-activate-profile"):
            assert values == dict(customer="admin", numbers="*F", profile="1000RY")
            if self.fail == "rights":
                self.answer.insert(0, ("!trap", ["=message=not enough permissions secret-message"]))
            elif self.fail == "timeout":
                raise TimeoutError
            else:
                self.profile = "VIP" if self.fail == "mismatch" else values["profile"]
        elif self.user and cmd.endswith("/user/print"):
            row = [f'=username={self.user["username"]}', '=customer=admin', '=disabled=false',
                   '=.id=*F', '=actual-profile=' + self.profile,
                   '=comment=' + ("foreign" if self.fail == "foreign" else self.user["comment"])]
            self.answer.insert(0, ("!re", row))

    def readSentence(self):
        return self.answer.pop(0)


class ManagerCheckout(unittest.TestCase):
    def setUp(self):
        self.t = test_cards.Cards()
        self.t.setUp()
        self.t.enable()
        self.t.admin.post("/admin/stock/1", data=dict(mode="manager", profile="1000RY",
                          digits=12, low=5, csrf="csrf"))
        with app.app_context():
            db.session.get(Package, 1).price = 1000
            db.session.get(User, 1).balance = 2500
            db.session.commit()

    def checkout(self, router):
        with patch("mikrotik.connect", return_value=nullcontext(Api(router))):
            result = self.t.buy()
            self.t.buy()
        self.assertLessEqual(sum(c.endswith("/add") for c in router.commands), 1)
        self.assertLessEqual(sum(c.endswith("/create-and-activate-profile") for c in router.commands), 1)
        return result

    def check_state(self, status, balance):
        with app.app_context():
            self.assertEqual(db.session.get(User, 1).balance, balance)
            self.assertEqual(Voucher.query.one().status, status)

    def test_no_stock(self):
        router = Router()
        self.assertIn(b"1000", self.checkout(router).data)
        self.check_state("sold", 1500)
        self.assertEqual(router.user["password"], "")

    def test_empty_done(self):
        router = Router(ret=False)
        result = self.checkout(router)
        self.assertIn(router.user["username"].encode(), result.data)
        self.check_state("sold", 1500)

    def test_missing_profile(self):
        router = Router("missing")
        self.checkout(router)
        self.assertIsNone(router.user)
        self.check_state("review", 2500)

    def test_unknown_owner(self):
        router = Router("foreign", ret=False)
        self.checkout(router)
        self.assertFalse(any("activate" in c for c in router.commands))
        self.check_state("review", 2500)

    def test_rights(self):
        self.checkout(Router("rights"))
        self.check_state("review", 2500)
        page = self.t.admin.get("/admin/stock?status=review").data.decode()
        self.assertIn("تفعيل بروفايل User Manager", page)
        self.assertIn("رفض الراوتر الصلاحيات", page)
        self.assertNotIn("secret-message", page)
        customer = self.t.user.get("/buy").data.decode()
        self.assertIn("رقم المراجعة", customer)
        self.assertNotIn("رفض الراوتر", customer)

    def test_incorrect_profile(self):
        self.checkout(Router("mismatch"))
        self.check_state("review", 2500)

    def test_timeout(self):
        self.checkout(Router("timeout"))
        self.check_state("review", 2500)
