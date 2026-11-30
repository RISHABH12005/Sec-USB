"""Advisory password-strength estimation.

This is purely a UI aid: the app does not reject passwords by this score
because a long passphrase of common words can be weaker than a short random
one, and policy is intentionally minimal (minimum length only).
"""

from __future__ import annotations

import math
from dataclasses import dataclass

# Anything below ~40 bits is too weak for an encrypted vault the user must
# remember.  ~80+ bits is strong for a human-memorable passphrase.
WEAK_BITS = 40.0
FAIR_BITS = 60.0
GOOD_BITS = 80.0


@dataclass(frozen=True)
class PasswordStrength:
    score: int
    label: str
    advice: str
    bits: float


def estimate_strength(password: str) -> PasswordStrength:
    """Estimate how hard a password is to guess.

    Uses the Shannon-style bits of the character pool mixed with length, with
    small penalties for obvious patterns (repeats, sequences, keyboard rows).
    """
    if not password:
        return PasswordStrength(0, "empty", "Enter a passphrase.", 0.0)

    pools = 0
    if any(c.islower() for c in password):
        pools += 26
    if any(c.isupper() for c in password):
        pools += 26
    if any(c.isdigit() for c in password):
        pools += 10
    if any(not c.isalnum() for c in password):
        pools += 33

    base_bits = len(password) * math.log2(pools) if pools else 0.0

    # Small penalties for low-effort patterns so a run like "aaaaaaaaaaaa"
    # doesn't look strong just because it is long.
    penalty = 0.0
    for index in range(len(password) - 2):
        window = password[index:index + 3]
        if window[0] == window[1] == window[2]:
            penalty += 1.0
        elif (
            ord(window[1]) == ord(window[0]) + 1
            and ord(window[2]) == ord(window[0]) + 2
        ) or (
            ord(window[1]) == ord(window[0]) - 1
            and ord(window[2]) == ord(window[0]) - 2
        ):
            penalty += 1.0
    bits = max(0.0, base_bits - penalty)

    if bits < WEAK_BITS:
        score, label, advice = 0, "weak", "Use a longer, unique passphrase."
    elif bits < FAIR_BITS:
        score, label, advice = 1, "fair", "Add another word or more characters."
    elif bits < GOOD_BITS:
        score, label, advice = 2, "good", "Good; a longer passphrase is stronger."
    else:
        score, label, advice = 3, "strong", "Strong passphrase."

    return PasswordStrength(score, label, advice, bits)
