import os
import unittest
from unittest.mock import patch

from scanner import calculate_risk, get_risk_level, normalize_target, validate_public_target


class TargetValidationTests(unittest.TestCase):
    def test_normalizes_domain(self):
        self.assertEqual(normalize_target("https://example.com/path"), "example.com")

    def test_rejects_credentials(self):
        with self.assertRaises(ValueError):
            normalize_target("https://user:pass@example.com")

    def test_rejects_unsupported_scheme(self):
        with self.assertRaises(ValueError):
            normalize_target("ftp://example.com")

    def test_rejects_empty_target(self):
        with self.assertRaises(ValueError):
            normalize_target("")

    def test_blocks_loopback_by_default(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                validate_public_target("127.0.0.1")

    def test_private_target_can_be_enabled_for_lab(self):
        with patch.dict(os.environ, {"PHANTOMSCAN_ALLOW_PRIVATE_TARGETS": "1"}):
            validate_public_target("127.0.0.1")


class RiskTests(unittest.TestCase):
    def test_risk_score_is_capped(self):
        self.assertEqual(calculate_risk([21, 23, 445], ["SSL Error: invalid"], ["x"] * 20), 100)

    def test_risk_levels(self):
        self.assertEqual(get_risk_level(10), "LOW")
        self.assertEqual(get_risk_level(40), "MEDIUM")
        self.assertEqual(get_risk_level(60), "HIGH")
        self.assertEqual(get_risk_level(90), "CRITICAL")


if __name__ == "__main__":
    unittest.main()
