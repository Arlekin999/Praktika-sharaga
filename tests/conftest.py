"""Общие фикстуры тестов PassGuard."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.core.dictionary_scanner import DictionaryScanner  # noqa: E402
from src.core.generator import PasswordGenerator  # noqa: E402
from src.core.models import PasswordPolicy  # noqa: E402


@pytest.fixture
def policy() -> PasswordPolicy:
    return PasswordPolicy()


@pytest.fixture
def generator(policy: PasswordPolicy) -> PasswordGenerator:
    return PasswordGenerator(policy)


@pytest.fixture
def sample_dictionary(tmp_path) -> Path:
    path = tmp_path / "leaked.txt"
    path.write_text("password\nqwerty\nadmin\n", encoding="utf-8")
    return path


@pytest.fixture
def scanner(sample_dictionary) -> DictionaryScanner:
    return DictionaryScanner(sample_dictionary)
