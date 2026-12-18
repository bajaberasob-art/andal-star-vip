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

    def test_invalid_ca_never_connects(self):
        t = test_cards.Cards()
        t.setUp()
        with patch("mikrotik.profiles") as probe:
            for value in (b"invalid", b"-----BEGIN PRIVATE KEY-----",
                          certificate(False).public_bytes(serialization.Encoding.PEM)):
                t.settings(ca_file=(io.BytesIO(value), "wrong.crt"))
            probe.assert_not_called()

    def test_upload_and_diagnostics(self):
        t = test_cards.Cards()
        t.setUp()
        ca = certificate(True)
        with patch("mikrotik.profiles") as probe:
            for code in (20, 62, 10):
                error = ssl.SSLCertVerificationError("secret details")
                error.verify_code = code
                probe.side_effect = error
                response = t.settings(ca_file=(io.BytesIO(ca.public_bytes(serialization.Encoding.DER)), "ca.crt"))
                self.assertEqual(probe.call_args.args[0]["ca"], ca.public_bytes(serialization.Encoding.PEM).decode())
                self.assertIn(f"TLS {code}".encode(), response.data)
                for value in [b"secret details", b"router-test-pass", b"site-test-pass"]:
                    self.assertNotIn(value, response.data)
