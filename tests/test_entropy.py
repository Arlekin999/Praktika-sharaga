"""Тесты расчета энтропии и времени подбора."""

from __future__ import annotations

import math

import pytest

from src.core.entropy import EntropyCalculator
from src.utils.exceptions import WeakPasswordError


def test_pool_size_lowercase():
    assert EntropyCalculator.calculate_pool_size("abc") == 26


def test_pool_size_digits():
    assert EntropyCalculator.calculate_pool_size("123456") == 10


def test_pool_size_all_ascii_classes():
    assert EntropyCalculator.calculate_pool_size("aA1!") == 94


def test_pool_size_cyrillic():
    assert EntropyCalculator.calculate_pool_size("Пароль1") == 76


def test_pool_size_with_space():
    assert EntropyCalculator.calculate_pool_size("abc ") == 27


def test_entropy_formula():
    metrics = EntropyCalculator.calculate_metrics("123456")
    expected = 6 * math.log2(10)
    assert metrics.entropy_bits == pytest.approx(expected, abs=0.01)


def test_entropy_grows_with_length():
    short = EntropyCalculator.calculate_metrics("abc123")
    long = EntropyCalculator.calculate_metrics("abc123abc123abc123")
    assert long.entropy_bits > short.entropy_bits


def test_bruteforce_asic_faster_than_gpu():
    metrics = EntropyCalculator.calculate_metrics("Strong!Pass123")
    assert metrics.bruteforce_seconds_asic < metrics.bruteforce_seconds_gpu


def test_metrics_length_and_pool():
    metrics = EntropyCalculator.calculate_metrics("abcD123!")
    assert metrics.length == 8
    assert metrics.pool_size == 94


@pytest.mark.parametrize("value", ["", None, 123])
def test_empty_password_raises(value):
    with pytest.raises(WeakPasswordError):
        EntropyCalculator.calculate_metrics(value)


@pytest.mark.parametrize(
    "seconds,expected",
    [
        (0.0005, "мкс"),
        (0.5, "мс"),
        (30, " с"),
        (7200, " ч"),
        (172800, " сут"),
        (86400 * 365 * 10, "лет"),
    ],
)
def test_human_time(seconds, expected):
    assert expected.strip() in EntropyCalculator.human_time(seconds)
