"""Доменные исключения PassGuard."""

from __future__ import annotations


class PasswordSecurityError(Exception):
    """Базовое исключение домена безопасности паролей."""

    default_user_message = "Ошибка обработки пароля"

    def __init__(self, message: str | None = None, *, user_message: str | None = None):
        self.technical_message = message or self.default_user_message
        self.user_message = user_message or message or self.default_user_message
        super().__init__(self.technical_message)


class InvalidPolicyError(PasswordSecurityError):
    """Некорректные параметры политики."""

    default_user_message = "Некорректные параметры политики"


class WeakPasswordError(PasswordSecurityError):
    """Пароль не соответствует базовым требованиям."""

    default_user_message = "Некорректный пароль"


class EntropyUnderflowError(PasswordSecurityError):
    """Невозможно вычислить энтропию."""

    default_user_message = "Не удалось вычислить энтропию"


class DictionaryLoadError(PasswordSecurityError):
    """Ошибка загрузки словаря утечек."""

    default_user_message = "Не удалось загрузить словарь"
