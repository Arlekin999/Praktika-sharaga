"""Криптостойкая генерация паролей и мнемонических фраз."""

from __future__ import annotations

import secrets
import string

from src.core.models import PasswordPolicy
from src.utils.exceptions import InvalidPolicyError

FULL_ALPHABET_SIZE = 94
_AMBIGUOUS = set("1lI0Oo|")
_LOWER = string.ascii_lowercase
_UPPER = string.ascii_uppercase
_DIGITS = string.digits
_SPECIAL = "!@#$%^&*()-_=+[]{};:,.?/"

WORDLIST = (
    "timber", "glacier", "falcon", "shield", "silver", "harbor", "canyon",
    "meadow", "orchid", "rocket", "cipher", "velvet", "summit", "lumen",
    "marble", "quartz", "saddle", "thunder", "walnut", "yonder", "zephyr",
    "amber", "breeze", "cobalt", "dagger", "ember", "frost", "granite",
    "hollow", "island", "jasper", "kestrel", "lantern", "magnet", "nectar",
)


class PasswordGenerator:
    """Генератор паролей на системном источнике случайности."""

    def __init__(self, policy: PasswordPolicy | None = None) -> None:
        self.policy = policy or PasswordPolicy()
        self._rng = secrets.SystemRandom()

    def _pool(self, chars: str) -> str:
        """Исключить визуально схожие символы при необходимости."""
        if self.policy.exclude_ambiguous:
            return "".join(c for c in chars if c not in _AMBIGUOUS)
        return chars

    def _pools(self) -> list[str]:
        pools: list[str] = []
        if self.policy.require_lowercase:
            pools.append(self._pool(_LOWER))
        if self.policy.require_uppercase:
            pools.append(self._pool(_UPPER))
        if self.policy.require_digits:
            pools.append(self._pool(_DIGITS))
        if self.policy.require_special:
            pools.append(self._pool(_SPECIAL))
        return [pool for pool in pools if pool]

    def generate(self, length: int | None = None) -> str:
        """Сгенерировать пароль заданной длины (по умолчанию 16)."""
        if length is None:
            length = max(self.policy.min_length, 16)
        if length < self.policy.min_length or length > self.policy.max_length:
            raise InvalidPolicyError(
                f"Длина {length} вне границ политики "
                f"{self.policy.min_length}..{self.policy.max_length}"
            )
        pools = self._pools()
        if not pools:
            raise InvalidPolicyError("Должен быть включен хотя бы один класс символов")
        if length < len(pools):
            raise InvalidPolicyError("Длина меньше числа обязательных классов символов")

        all_chars = "".join(pools)
        mandatory = [self._rng.choice(pool) for pool in pools]
        remaining = [
            self._rng.choice(all_chars) for _ in range(length - len(mandatory))
        ]
        combined = mandatory + remaining
        self._rng.shuffle(combined)
        return "".join(combined)

    def generate_passphrase(self, words: int = 4, separator: str = "-") -> str:
        """Сгенерировать мнемоническую фразу Diceware."""
        if words < 3 or words > 12:
            raise InvalidPolicyError("Число слов должно быть от 3 до 12")
        chosen = [self._rng.choice(WORDLIST) for _ in range(words)]
        return separator.join(chosen)
