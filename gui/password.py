"""Password helpers: a realistic strength estimate and a generator."""

from __future__ import annotations

import secrets
from dataclasses import dataclass

# Lower-case letters and digits without the look-alikes l/1/i and o/0.
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
_LABELS = ("Very weak", "Weak", "Fair", "Strong", "Very strong")
# An encrypted file can be attacked offline, without rate limits, so the bar is higher
# than for a website login. Thresholds are log10 of the estimated guesses needed.
_THRESHOLDS = (6, 9, 12, 16)


@dataclass(frozen=True)
class Strength:
    score: int  # 0 (trivial to guess) .. 4 (very strong)
    label: str
    advice: str


def strength(password: str) -> Strength:
    """Estimate how guessable a password is, using zxcvbn's pattern matching."""
    from zxcvbn import zxcvbn  # imported lazily: it loads large word lists

    # zxcvbn slows down sharply on long input, and length beyond this only helps.
    result = zxcvbn(password[:72])
    feedback = result["feedback"]
    score = sum(result["guesses_log10"] >= threshold for threshold in _THRESHOLDS)
    advice = ""
    if score < 3:
        advice = feedback.get("warning") or next(iter(feedback.get("suggestions") or []), "")
        advice = advice or "Add more words or characters"
    return Strength(score, _LABELS[score], advice)


def generate() -> str:
    """A random password of four 5-character groups: about 99 bits of entropy."""
    groups = ("".join(secrets.choice(_ALPHABET) for _ in range(5)) for _ in range(4))
    return "-".join(groups)
