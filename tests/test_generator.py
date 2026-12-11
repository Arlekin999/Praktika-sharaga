"""Тесты генератора паролей и парольных фраз."""

from __future__ import annotations

import pytest

from src.core.generator import PasswordGenerator
from src.core.models import PasswordPolicy
from src.utils.exceptions import InvalidPolicyError


def test_default_length(generator):
    assert len(generator.generate()) == 16


def test_explicit_length(generator):
    assert len(generator.generate(32)) == 32


def test_all_classes_present(generator):
    password = generator.generate(20)
    assert any(c.islower() for c in password)
    assert any(c.isupper() for c in password)
    assert any(c.isdigit() for c in password)
    assert any(not c.isalnum() for c in password)


def test_min_length_boundary(generator):
    policy = PasswordPolicy(min_length=4)
    assert len(PasswordGenerator(policy).generate(4)) == 4


def test_max_length_boundary(generator):
    policy = PasswordPolicy(max_length=512)
    assert len(PasswordGenerator(policy).generate(512)) == 512


def test_below_min_length_raises(generator):
    policy = PasswordPolicy(min_length=8)
    with pytest.raises(InvalidPolicyError):
        PasswordGenerator(policy).generate(3)


def test_above_max_length_raises(generator):
    policy = PasswordPolicy(max_length=64)
    with pytest.raises(InvalidPolicyError):
        PasswordGenerator(policy).generate(65)


def test_exclude_ambiguous():
    policy = PasswordPolicy(exclude_ambiguous=True)
    generator = PasswordGenerator(policy)
    for _ in range(100):
        assert not (set(generator.generate(64)) & set("1lI0Oo|"))


def test_single_class_policy():
    policy = PasswordPolicy(
        require_uppercase=False,
        require_digits=False,
        require_special=False,
        require_lowercase=True,
    )
    password = PasswordGenerator(policy).generate(16)
    assert password.islower()
    assert password.isalpha()


def test_passphrase_words(generator):
    phrase = generator.generate_passphrase(4, "-")
    assert len(phrase.split("-")) == 4


def test_passphrase_custom_separator(generator):
    phrase = generator.generate_passphrase(5, "_")
    assert len(phrase.split("_")) == 5


@pytest.mark.parametrize("words", [2, 13])
def test_passphrase_invalid_words(generator, words):
    with pytest.raises(InvalidPolicyError):
        generator.generate_passphrase(words)


def test_generated_passwords_are_unique(generator):
    sample = {generator.generate(16) for _ in range(50)}
    assert len(sample) == 50
