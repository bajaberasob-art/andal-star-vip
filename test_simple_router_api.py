import unittest
from unittest.mock import Mock, patch
import mikrotik

class RouterTests(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(host="router.example.com", port=8728, user="test", password="test", tls=False, customer="")
        self.api = Mock()
        self.api.rawCmd.return_value = [{"name": "simulated-router"}]
        self.addr = patch.object(mikrotik, "address", return_value="192.0.2.1")
        self.addr.start()
        self.addCleanup(self.addr.stop)

    def test_plain_connection(self):
        with patch.object(mikrotik.librouteros, "connect", return_value=self.api) as dial:
            self.assertTrue(mikrotik.test_connection(self.cfg))
            self.assertNotIn("ssl_wrapper", dial.call_args.kwargs)
            self.api.close.assert_called_once()

    def test_retry(self):
        with patch.object(mikrotik.librouteros, "connect", side_effect=[TimeoutError(), self.api]) as dial, patch.object(mikrotik.time, "sleep"):
            self.assertTrue(mikrotik.test_connection(self.cfg))
            self.assertEqual(dial.call_count, 2)

    def test_owner(self):
        self.api.rawCmd.side_effect = [[{"name":"hot"}], [{"name":"small","owner":"admin"}]]
        with patch.object(mikrotik.librouteros, "connect", return_value=self.api):
            self.assertEqual(mikrotik.profiles(self.cfg), {"hotspot":["hot"], "manager":["small"]})
            self.assertEqual(self.cfg["customer"], "admin")

    def test_ambiguous_owner(self):
        self.api.rawCmd.side_effect = [[], [{"name":"a","owner":"a"},{"name":"b","owner":"b"}]]
        with patch.object(mikrotik.librouteros, "connect", return_value=self.api):
            with self.assertRaises(mikrotik.IssuanceError):
                mikrotik.profiles(self.cfg)

    def test_no_write_replay(self):
        with patch.object(mikrotik.librouteros, "connect", return_value=self.api) as dial, patch.object(mikrotik, "issue", side_effect=TimeoutError()) as issue:
            with self.assertRaises(TimeoutError):
                mikrotik.provision(self.cfg, {"mode":"hotspot"})
            self.assertEqual(dial.call_count, 1)
            issue.assert_called_once()

if __name__ == "__main__":
    unittest.main()
