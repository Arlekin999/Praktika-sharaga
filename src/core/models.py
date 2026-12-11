"""Модели данных PassGuard: политика, метрики и результат оценки."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class PasswordStrength(str, Enum):
    """Категория надежности пароля."""

    VERY_WEAK = "Очень слабый"
    WEAK = "Слабый"
    MEDIUM = "Средний"
    STRONG = "Надежный"
    CRYPTO = "Криптостойкий"


@dataclass(frozen=True)
class PasswordPolicy:
    """Неизменяемая политика безопасности паролей."""

    min_length: int = 12
    max_length: int = 512
    require_lowercase: bool = True
    require_uppercase: bool = True
    require_digits: bool = True
    require_special: bool = True
    exclude_ambiguous: bool = False
    min_entropy_bits: float = 50.0


@dataclass(frozen=True)
class EntropyMetrics:
    """Результаты расчета энтропии и времени подбора."""

    length: int
    pool_size: int
    entropy_bits: float
    bruteforce_seconds_gpu: float
    bruteforce_seconds_asic: float


@dataclass(frozen=True)
class PatternMatch:
    """Обнаруженный в пароле шаблон."""

    kind: str
    value: str


@dataclass(frozen=True)
class EvaluationResult:
    """Итог оценки пароля."""

    score: int
    strength: PasswordStrength
    metrics: EntropyMetrics
    compromised: bool
    patterns: tuple[PatternMatch, ...] = field(default_factory=tuple)
    recommendations: tuple[str, ...] = field(default_factory=tuple)
