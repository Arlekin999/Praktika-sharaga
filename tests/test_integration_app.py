"""Интеграционные тесты фасада PassGuardApp."""

from __future__ import annotations

import pytest

from app import PassGuardApp, mask
from src.utils.validators import parse_and_validate_policy


@pytest.fixture
def app(tmp_path, sample_dictionary) -> PassGuardApp:
    return PassGuardApp(
        policy=parse_and_validate_policy(),
        dictionary_path=sample_dictionary,
        log_dir=tmp_path / "logs",
    )


def test_app_generate(app):
    password = app.generate_password(16)
    assert len(password) == 16


def test_app_passphrase(app):
    phrase = app.generate_passphrase(4)
    assert len(phrase.split("-")) == 4


def test_app_evaluate(app):
    result = app.evaluate_password("password")
    assert result.compromised is True


def test_app_apply_policy(app):
    policy = app.apply_policy(min_length=14)
    assert policy.min_length == 14
    assert len(app.generate_password(14)) == 14


def test_log_masking(tmp_path):
    from app import PassGuardApp

    app = PassGuardApp(
        dictionary_path=tmp_path / "leaked.txt",
        log_dir=tmp_path / "logs",
    )
    app.evaluate_password("Secret#Pass2026")
    log_file = tmp_path / "logs" / "application.log"
    content = log_file.read_text(encoding="utf-8")
    assert "Secret#Pass2026" not in content
    assert "sha256:" in content


def test_audit_file(app, tmp_path):
    source = tmp_path / "passwords.txt"
    source.write_text("123456\nwT8$pL3!kR9#vN2@\n\n", encoding="utf-8")
    rows = app.audit_file(source)
    assert len(rows) == 2
    assert rows[0][2] <= 20
    assert rows[1][2] >= 85


@pytest.mark.parametrize(
    "value,expected",
    [("ab", "**"), ("abc", "a*c"), ("abcdef", "a****f")],
)
def test_mask(value, expected):
    assert mask(value) == expected
