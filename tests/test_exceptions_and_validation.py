"""Тесты исключений, валидации и интеграции приложения."""

from __future__ import annotations

import dataclasses

import pytest

from src.core.models import PasswordPolicy
from src.utils.exceptions import (
    DictionaryLoadError,
    InvalidPolicyError,
    PasswordSecurityError,
    WeakPasswordError,
)
from src.utils.validators import parse_and_validate_policy, validate_password_input


def test_min_less_than_four():
    with pytest.raises(InvalidPolicyError):
        parse_and_validate_policy(min_length=3)


def test_max_greater_than_512():
    with pytest.raises(InvalidPolicyError):
        parse_and_validate_policy(max_length=513)


def test_min_greater_than_max():
    with pytest.raises(InvalidPolicyError):
        parse_and_validate_policy(min_length=20, max_length=10)


def test_no_symbol_classes():
    with pytest.raises(InvalidPolicyError):
        parse_and_validate_policy(
            require_uppercase=False,
            require_lowercase=False,
            require_digits=False,
            require_special=False,
        )


def test_negative_entropy_threshold():
    with pytest.raises(InvalidPolicyError):
        parse_and_validate_policy(min_entropy_bits=-1)


def test_valid_policy_returns_frozen_dataclass():
    policy = parse_and_validate_policy(min_length=14)
    assert isinstance(policy, PasswordPolicy)
    assert policy.min_length == 14
    with pytest.raises(dataclasses.FrozenInstanceError):
        policy.min_length = 1


def test_policy_immutable():
    policy = PasswordPolicy()
    with pytest.raises(dataclasses.FrozenInstanceError):
        policy.max_length = 1000


@pytest.mark.parametrize("value", [None, 12345, b"bytes", []])
def test_validate_wrong_type(value):
    with pytest.raises(WeakPasswordError):
        validate_password_input(value)


def test_validate_too_long():
    with pytest.raises(WeakPasswordError):
        validate_password_input("a" * 10_001)


def test_exception_hierarchy():
    for cls in (InvalidPolicyError, WeakPasswordError, DictionaryLoadError):
        assert issubclass(cls, PasswordSecurityError)


def test_exception_user_message():
    error = WeakPasswordError("Технический текст", user_message="Понятный текст")
    assert error.user_message == "Понятный текст"
    assert "Технический" in str(error)
