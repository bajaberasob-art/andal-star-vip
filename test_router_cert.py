import io
import ssl
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import test_cards
from router_settings import read_ca


def certificate(ca):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test CA")])
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder().issuer_name(name).subject_name(name)
            .public_key(key.public_key()).serial_number(32)
            .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))


class RouterCertificateTests(unittest.TestCase):
    def test_mobile_paste(self):
        pem = certificate(True).public_bytes(serialization.Encoding.PEM).decode()
        self.assertEqual(read_ca(pem.replace("\n", " "), None), pem)
        self.assertTrue(ssl.create_default_context(cadata=pem).get_ca_certs())

    def test_plain_api_ignores_legacy_certificate_fields(self):
        t = test_cards.Cards()
        t.setUp()
        with patch("mikrotik.test_connection", return_value=True) as connection, patch("mikrotik.profiles", return_value={"hotspot": ["VIP"], "manager": ["VIP"]}) as probe:
            response = t.settings(ca_file=(io.BytesIO(b"obsolete"), "old.crt"))
            self.assertEqual(response.location, "/admin/stock")
            self.assertFalse(connection.call_args.args[0]["tls"])
            self.assertEqual(probe.call_args.args[0]["ca"], "")
