"""Расчет энтропии Шеннона и времени подбора."""

from __future__ import annotations

import math
import string

from src.core.models import EntropyMetrics
from src.utils.exceptions import WeakPasswordError

CYRILLIC_LOWER = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"
CYRILLIC_UPPER = CYRILLIC_LOWER.upper()


class EntropyCalculator:
    """Калькулятор информационной емкости пароля."""

    GPU_RATE = 100_000_000_000.0       # 10^11 попыток/сек
    ASIC_RATE = 100_000_000_000_000.0  # 10^14 попыток/сек

    @classmethod
    def calculate_pool_size(cls, password: str) -> int:
        """Мощность фактически используемого алфавита."""
        pool = 0
        if any(c in string.ascii_lowercase for c in password):
            pool += 26
        if any(c in string.ascii_uppercase for c in password):
            pool += 26
        if any(c in string.digits for c in password):
            pool += 10
        if any(c in string.punctuation for c in password):
            pool += 32
        if any(c in CYRILLIC_LOWER for c in password):
            pool += 33
        if any(c in CYRILLIC_UPPER for c in password):
            pool += 33
        if any(c == " " for c in password):
            pool += 1
        return max(pool, 1)

    @classmethod
    def calculate_metrics(cls, password: str) -> EntropyMetrics:
        """Вычислить энтропию и время полного перебора."""
        if not isinstance(password, str) or not password:
            raise WeakPasswordError("Пароль не может быть пустым")
        pool_size = cls.calculate_pool_size(password)
        entropy_bits = len(password) * math.log2(pool_size)
        # В среднем перебирается половина пространства ключей
        combinations = 2.0 ** max(entropy_bits - 1.0, 0.0)
        return EntropyMetrics(
            length=len(password),
            pool_size=pool_size,
            entropy_bits=round(entropy_bits, 2),
            bruteforce_seconds_gpu=combinations / cls.GPU_RATE,
            bruteforce_seconds_asic=combinations / cls.ASIC_RATE,
        )

    @classmethod
    def human_time(cls, seconds: float) -> str:
        """Человекочитаемое время подбора."""
        if seconds < 1e-3:
            return f"{seconds * 1e6:.1f} мкс"
        if seconds < 1:
            return f"{seconds * 1e3:.1f} мс"
        if seconds < 3600:
            return f"{seconds:.1f} с"
        if seconds < 86400:
            return f"{seconds / 3600:.1f} ч"
        if seconds < 86400 * 365:
            return f"{seconds / 86400:.1f} сут"
        years = seconds / (86400 * 365)
        if years > 1e6:
            return f"{years:.2e} лет"
        return f"{years:.0f} лет"
