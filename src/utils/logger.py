"""Безопасное логирование без открытых паролей."""

from __future__ import annotations

import hashlib
import logging
import re
from pathlib import Path

MASK = "***"
_PASSWORD_KEYS = re.compile(r"(password|passwd|pwd)=(\S+)", re.IGNORECASE)


def mask_secret(value: str) -> str:
    """Вернуть усеченный SHA-256 вместо открытого значения."""
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return f"sha256:{digest[:16]}…"


class SecurityMaskingFormatter(logging.Formatter):
    """Форматтер, скрывающий значения секретов в записях журнала."""

    def format(self, record: logging.LogRecord) -> str:
        # Маскирование применяем только к тексту сообщения,
        # не затрагивая дату и уровень записи.
        original = record.msg
        if isinstance(original, str):
            record.msg = _PASSWORD_KEYS.sub(
                lambda m: f"{m.group(1)}={MASK}", original
            )
        try:
            return super().format(record)
        finally:
            record.msg = original


def build_logger(log_dir: str | Path = "logs", level: str = "INFO") -> logging.Logger:
    """Создать журналируемый объект с маскированием секретов.

    Логгер создаётся заново для каждого каталога журналов, поэтому
    разные экземпляры приложения (например, в тестах) не мешают друг другу.
    """
    directory = Path(log_dir)
    directory.mkdir(parents=True, exist_ok=True)
    target = (directory / "application.log").resolve()
    logger = logging.getLogger(f"passguard:{target}")
    if logger.handlers:
        return logger
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False
    handler = logging.FileHandler(target, encoding="utf-8", delay=True)
    handler.setLevel(getattr(logging, level.upper(), logging.INFO))
    handler.setFormatter(
        SecurityMaskingFormatter("%(asctime)s %(levelname)s %(message)s")
    )
    logger.addHandler(handler)
    return logger


def log_evaluation(logger: logging.Logger, password: str, score: int) -> None:
    """Записать факт оценки без раскрытия пароля."""
    logger.info(
        "Оценка пароля: length=%d hash=%s score=%d",
        len(password), mask_secret(password), score,
    )
