import os
import unittest
from unittest.mock import patch

from session_config import session_key


class SessionKeyTests(unittest.TestCase):
    def test_missing_blank_and_legacy_defaults(self):
        for value in (None, "", "  ", "change-me-in-production",
                      "cyberguard-dev-secret-change-in-prod",
                      "change-this-to-a-secure-random-key-in-production"):
            env = {} if value is None else {"SECRET_KEY": value}
            with self.subTest(value=value), patch.dict(os.environ, env, clear=True):
                with self.assertRaisesRegex(RuntimeError, "SECRET_KEY"):
                    session_key()

    def test_configured_key_is_stable(self):
        key = "synthetic-test-value" * 3
        with patch.dict(os.environ, {"SECRET_KEY": key}):
            self.assertEqual(session_key(), key)
            self.assertEqual(session_key(), key)
