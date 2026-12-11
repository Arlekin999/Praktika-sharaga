"""Валидация политики и входных данных (Parse, don't validate)."""

from __future__ import annotations

from src.core.models import PasswordPolicy
from src.utils.exceptions import InvalidPolicyError, WeakPasswordError

MIN_LEN = 4
MAX_LEN = 512
MAX_PASSWORD_LENGTH = 10_000


def parse_and_validate_policy(
    min_length: int = 12,
    max_length: int = 64,
    require_uppercase: bool = True,
    require_lowercase: bool = True,
    require_digits: bool = True,
    require_special: bool = True,
    exclude_ambiguous: bool = False,
    min_entropy_bits: float = 50.0,
) -> PasswordPolicy:
    """Проверить параметры и вернуть неизменяемую политику."""
    if min_length < MIN_LEN:
        raise InvalidPolicyError(f"Минимальная длина не может быть меньше {MIN_LEN}")
    if max_length > MAX_LEN:
        raise InvalidPolicyError(f"Максимальная длина не может превышать {MAX_LEN}")
    if min_length > max_length:
        raise InvalidPolicyError("Минимальная длина не может быть больше максимальной")
    if not any([require_uppercase, require_lowercase, require_digits, require_special]):
        raise InvalidPolicyError("Должен быть включен хотя бы один класс символов")
    if min_entropy_bits < 0:
        raise InvalidPolicyError("Порог энтропии не может быть отрицательным")

    return PasswordPolicy(
        min_length=min_length,
        max_length=max_length,
        require_uppercase=require_uppercase,
        require_lowercase=require_lowercase,
        require_digits=require_digits,
        require_special=require_special,
        exclude_ambiguous=exclude_ambiguous,
        min_entropy_bits=min_entropy_bits,
    )


def validate_password_input(password: object) -> str:
    """Проверить, что пароль — непустая строка допустимой длины."""
    if not isinstance(password, str):
        raise WeakPasswordError("Пароль должен быть строкой")
    if not password:
        raise WeakPasswordError("Пароль не может быть пустым")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise WeakPasswordError("Пароль превышает допустимую длину")
    return password
