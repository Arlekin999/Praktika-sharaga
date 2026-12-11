"""Тесты словарного сканера и нормализации leetspeak."""

from __future__ import annotations

import pytest

from src.core.dictionary_scanner import MINI_DICT, DictionaryScanner
from src.utils.exceptions import DictionaryLoadError, WeakPasswordError


def test_exact_match(scanner):
    assert scanner.check("password") is True


def test_case_insensitive(scanner):
    assert scanner.check("PASSWORD") is True


def test_not_found(scanner):
    assert scanner.check("xY9#random!") is False


@pytest.mark.parametrize(
    "value",
    ["p@ssw0rd", "P4ssw0rd", "passw0rd", "qwerty"],
)
def test_leetspeak_match(scanner, value):
    assert scanner.check(value) is True


def test_normalize_replaces_digits(scanner):
    assert scanner.normalize("P4ssw0rd") == "password"


def test_leetspeak_digit4_matches_admin(tmp_path):
    path = tmp_path / "leaked.txt"
    path.write_text("admin\n", encoding="utf-8")
    scanner = DictionaryScanner(path)
    assert scanner.check("4dm1n") is True


def test_dictionary_size(scanner):
    assert scanner.size == 3


def test_missing_file_uses_mini_dictionary(tmp_path):
    scanner = DictionaryScanner(tmp_path / "missing.txt")
    assert scanner.size == len(MINI_DICT)
    assert scanner.check("letmein") is True


def test_corrupted_file_raises(tmp_path):
    path = tmp_path / "bad.txt"
    path.write_bytes(b"\xff\xfe\x00broken")
    with pytest.raises(DictionaryLoadError):
        DictionaryScanner(path)


def test_reload_updates_words(sample_dictionary, tmp_path):
    scanner = DictionaryScanner(sample_dictionary)
    new_path = tmp_path / "new.txt"
    new_path.write_text("newleak123\n", encoding="utf-8")
    scanner.reload(new_path)
    assert scanner.check("newleak123") is True
    assert scanner.check("password") is False


@pytest.mark.parametrize("value", ["", None, 42])
def test_invalid_input_raises(scanner, value):
    with pytest.raises(WeakPasswordError):
        scanner.check(value)
