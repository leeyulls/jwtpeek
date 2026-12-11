import unittest
from jwtpeek import inspect_jwt, scan_secrets


class TestJwtPeek(unittest.TestCase):
    def test_alg_none_warning(self):
        res = inspect_jwt("eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjMifQ.")
        self.assertTrue(any("alg=none" in w for w in res["warnings"]))
        self.assertTrue(any("missing signature" in w for w in res["warnings"]))

    def test_secret_scan(self):
        hits = scan_secrets("token=ghp_1234567890abcdefghij123456")
        self.assertIn("GITHUB_TOKEN", hits)


if __name__ == "__main__":
    unittest.main()
