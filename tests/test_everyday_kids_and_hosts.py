"""Random kids that hold two dashes, and short host names made of hex letters."""

import base64
import hashlib
import unittest

from pyjwkcage.core import _validate_kid
from pyjwkcage.netguard import audit_https_url


class KidTests(unittest.TestCase):
    def test_thumbprint_kids_pass(self):
        with_dashes = 0
        for number in range(3000):
            digest = hashlib.sha256(b"%d" % number).digest()
            kid = base64.urlsafe_b64encode(digest).decode().rstrip("=")
            with_dashes += "--" in kid
            self.assertIsNone(_validate_kid(kid), kid)
            uri = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:" + kid
            self.assertIsNone(_validate_kid(uri), uri)
        self.assertGreater(with_dashes, 0)

    def test_comment_markers_are_still_refused(self):
        for kid in ("key--comment", "a--", "key'--" + "a" * 37, "a/*b", "a*/b"):
            with self.subTest(kid=kid):
                self.assertIsNotNone(_validate_kid(kid))


class HostTests(unittest.TestCase):
    def test_hex_letter_names(self):
        for host in ("abc.de", "cafe.de", "ad.ca"):
            with self.subTest(host=host):
                self.assertIsNone(_check(host))

    def test_numeric_hosts(self):
        for host in ("0x7f.1", "127.1", "2130706433", "0x", "127.0.0x.1", "a.0x7f", "abc.1", "1.2.3.4.5"):
            with self.subTest(host=host):
                self.assertIsNotNone(_check(host))


def _check(host):
    return audit_https_url("https://" + host + "/jwks.json")


if __name__ == "__main__":
    unittest.main()
