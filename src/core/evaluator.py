"""Комплексная оценка надежности пароля."""

from __future__ import annotations

import re

from src.core.dictionary_scanner import DictionaryScanner
from src.core.entropy import EntropyCalculator
from src.core.models import (
    EvaluationResult,
    PatternMatch,
    PasswordStrength,
)
from src.utils.validators import validate_password_input

KEYBOARD_ROWS = (
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "1234567890", "qazwsx", "wsxedc", "edcrfv",
)
YEAR_RE = re.compile(r"(19[4-9]\d|20[0-2]\d)")
REPEAT_RE = re.compile(r"(.)\1{2,}")


class PasswordEvaluator:
    """Скоринг 0..100, поиск шаблонов и рекомендации."""

    def __init__(self, scanner: DictionaryScanner | None = None) -> None:
        self.scanner = scanner or DictionaryScanner()

    def evaluate(self, password: str) -> EvaluationResult:
        """Выполнить комплексную оценку пароля."""
        password = validate_password_input(password)
        metrics = EntropyCalculator.calculate_metrics(password)
        compromised = self.scanner.check(password)
        patterns = self.detect_patterns(password)

        score = self._base_score(metrics)
        score -= self._dictionary_penalty(compromised)
        score -= self._pattern_penalty(patterns)
        score -= self._entropy_penalty(metrics)
        score = max(0, min(100, score))

        strength = self._classify(score)
        recommendations = self._recommend(metrics, compromised, patterns, strength)
        return EvaluationResult(
            score=score,
            strength=strength,
            metrics=metrics,
            compromised=compromised,
            patterns=tuple(patterns),
            recommendations=tuple(recommendations),
        )

    def detect_patterns(self, password: str) -> list[PatternMatch]:
        """Найти клавиатурные дорожки, даты и повторы."""
        found: list[PatternMatch] = []
        lowered = password.lower()

        for row in KEYBOARD_ROWS:
            for start in range(len(row) - 3):
                chunk = row[start:start + 4]
                if chunk in lowered:
                    found.append(PatternMatch("keyboard", chunk))
                    break
                if chunk[::-1] in lowered:
                    found.append(PatternMatch("keyboard", chunk[::-1]))
                    break

        for match in YEAR_RE.finditer(password):
            found.append(PatternMatch("year", match.group(0)))

        for match in REPEAT_RE.finditer(lowered):
            found.append(PatternMatch("repeat", match.group(0)))

        unique: list[PatternMatch] = []
        seen = set()
        for item in found:
            key = (item.kind, item.value)
            if key not in seen:
                seen.add(key)
                unique.append(item)
        return unique

    def _base_score(self, metrics) -> int:
        """Базовые баллы за энтропию и длину."""
        score = int(metrics.entropy_bits)
        if metrics.length >= 16:
            score += 15
        elif metrics.length >= 12:
            score += 10
        elif metrics.length >= 8:
            score += 5
        return min(score, 100)

    def _dictionary_penalty(self, compromised: bool) -> int:
        return 90 if compromised else 0

    def _pattern_penalty(self, patterns: list[PatternMatch]) -> int:
        penalty = 0
        for pattern in patterns:
            if pattern.kind == "keyboard":
                penalty += 20
            elif pattern.kind in ("year", "repeat"):
                penalty += 10
        return min(penalty, 40)

    def _entropy_penalty(self, metrics) -> int:
        if metrics.entropy_bits < 30:
            return 15
        if metrics.entropy_bits < 50:
            return 5
        return 0

    def _classify(self, score: int) -> PasswordStrength:
        if score < 20:
            return PasswordStrength.VERY_WEAK
        if score < 40:
            return PasswordStrength.WEAK
        if score < 65:
            return PasswordStrength.MEDIUM
        if score < 85:
            return PasswordStrength.STRONG
        return PasswordStrength.CRYPTO

    def _recommend(self, metrics, compromised, patterns, strength) -> list[str]:
        tips: list[str] = []
        if compromised:
            tips.append("Смените пароль: он найден в базе утечек")
        if metrics.length < 12:
            tips.append("Увеличьте длину до 12–16 символов или используйте фразу")
        if metrics.pool_size < 62:
            tips.append("Добавьте прописные буквы, цифры и спецсимволы")
        if any(p.kind == "keyboard" for p in patterns):
            tips.append("Избегайте клавиатурных последовательностей (qwerty, asdf)")
        if any(p.kind == "year" for p in patterns):
            tips.append("Не используйте годы и даты в пароле")
        if any(p.kind == "repeat" for p in patterns):
            tips.append("Уберите повторяющиеся символы (aaa, 111)")
        if not tips and strength in (PasswordStrength.STRONG, PasswordStrength.CRYPTO):
            tips.append("Пароль надежен, храните его в менеджере паролей")
        return tips
