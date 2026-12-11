"""Тесты оценщика надежности пароля."""

from __future__ import annotations

import pytest

from src.core.evaluator import PasswordEvaluator
from src.core.models import PasswordStrength
from src.utils.exceptions import WeakPasswordError


@pytest.fixture
def evaluator(scanner) -> PasswordEvaluator:
    return PasswordEvaluator(scanner)


def test_weak_password_low_score(evaluator):
    result = evaluator.evaluate("123456")
    assert result.score <= 20
    assert result.strength in (PasswordStrength.VERY_WEAK, PasswordStrength.WEAK)


def test_compromised_flag(evaluator):
    result = evaluator.evaluate("password")
    assert result.compromised is True
    assert result.score <= 20


def test_strong_password_high_score(evaluator):
    result = evaluator.evaluate("wT8$pL3!kR9#vN2@")
    assert result.score >= 85
    assert result.strength in (PasswordStrength.STRONG, PasswordStrength.CRYPTO)
    assert result.compromised is False


def test_score_bounds(evaluator):
    for value in ("a", "123456", "wT8$pL3!kR9#vN2@" * 3):
        result = evaluator.evaluate(value)
        assert 0 <= result.score <= 100


def test_keyboard_pattern_found(evaluator):
    patterns = evaluator.detect_patterns("Xqwerty12!")
    assert any(p.kind == "keyboard" for p in patterns)


def test_keyboard_pattern_at_end(evaluator):
    patterns = evaluator.detect_patterns("X12!qwerty")
    assert any(p.kind == "keyboard" for p in patterns)


def test_year_pattern_found(evaluator):
    patterns = evaluator.detect_patterns("anna1998!")
    assert any(p.kind == "year" and p.value == "1998" for p in patterns)


def test_repeat_pattern_found(evaluator):
    patterns = evaluator.detect_patterns("aaa1111!!")
    assert any(p.kind == "repeat" for p in patterns)


def test_no_patterns_for_random(evaluator):
    assert evaluator.detect_patterns("xK9#vN2@qL") == []


def test_recommendations_not_empty(evaluator):
    result = evaluator.evaluate("abc123")
    assert result.recommendations


def test_recommendation_for_compromised(evaluator):
    result = evaluator.evaluate("password")
    assert any("утечек" in tip for tip in result.recommendations)


def test_recommendation_for_short(evaluator):
    result = evaluator.evaluate("Ab1!")
    assert any("длину" in tip for tip in result.recommendations)


def test_recommendation_for_patterns(evaluator):
    result = evaluator.evaluate("qwerty1998aaa")
    tips = " ".join(result.recommendations)
    assert "клавиатурных" in tips
    assert "годы" in tips or "дат" in tips


@pytest.mark.parametrize("value", ["", None, 5])
def test_invalid_input_raises(evaluator, value):
    with pytest.raises(WeakPasswordError):
        evaluator.evaluate(value)
