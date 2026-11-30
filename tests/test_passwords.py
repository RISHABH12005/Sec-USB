from __future__ import annotations

import unittest

from secusb.passwords import estimate_strength


class EstimateStrengthTests(unittest.TestCase):
    def test_empty_password(self) -> None:
        result = estimate_strength("")
        self.assertEqual(result.score, 0)
        self.assertEqual(result.label, "empty")
        self.assertEqual(result.bits, 0.0)

    def test_short_password_is_weak(self) -> None:
        for password in ("abc", "1234", "aaaa"):
            with self.subTest(password=password):
                self.assertEqual(estimate_strength(password).score, 0)
                self.assertEqual(estimate_strength(password).label, "weak")

    def test_long_passphrase_is_strong(self) -> None:
        result = estimate_strength("Correct horse battery staple 2026")
        self.assertEqual(result.score, 3)
        self.assertEqual(result.label, "strong")

    def test_repeats_score_lower_than_varied(self) -> None:
        repeated = estimate_strength("aaaaaaaa").bits
        varied = estimate_strength("axbyczdw").bits
        self.assertLess(repeated, varied)

    def test_score_and_labels_are_consistent(self) -> None:
        for password in ("", "abc", "password", "Password1!", "mN7!qZ2@wX9#", "x" * 40):
            result = estimate_strength(password)
            self.assertIn(result.score, (0, 1, 2, 3))
            self.assertGreaterEqual(result.bits, 0.0)
            self.assertTrue(result.advice)

    def test_longer_variant_never_scores_lower(self) -> None:
        base = estimate_strength("axbyczdw").bits
        longer = estimate_strength("axbyczdwaxbyczdw").bits
        self.assertGreaterEqual(longer, base)


if __name__ == "__main__":
    unittest.main()
