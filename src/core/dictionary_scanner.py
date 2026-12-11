"""Поиск пароля в локальной базе скомпрометированных паролей."""

from __future__ import annotations

from pathlib import Path

from src.utils.exceptions import DictionaryLoadError, WeakPasswordError

LEET_MAP = {
    "@": "a", "$": "s", "0": "o", "1": "i", "3": "e",
    "4": "a", "5": "s", "7": "t", "!": "i",
}

MINI_DICT = {
    "password", "123456", "12345678", "qwerty", "qwerty123", "admin",
    "letmein", "welcome", "monkey", "dragon", "iloveyou", "abc123",
    "111111", "123123", "000000", "admin123", "passw0rd", "password1",
    "zaq12wsx", "football",
}

DEFAULT_DICT = Path(__file__).resolve().parent.parent / "data" / "common_passwords.txt"


class DictionaryScanner:
    """Проверка пароля по словарю утечек с нормализацией leetspeak."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else DEFAULT_DICT
        self._words = self._read_words(self.path)

    def _read_words(self, path: Path) -> set[str]:
        """Загрузить словарь; при отсутствии файла использовать мини-словарь."""
        try:
            with open(path, encoding="utf-8") as handle:
                words = {
                    line.strip().lower()
                    for line in handle
                    if line.strip()
                }
        except FileNotFoundError:
            return set(MINI_DICT)
        except (OSError, UnicodeDecodeError) as error:
            raise DictionaryLoadError(f"Ошибка чтения словаря: {error}") from error
        return words or set(MINI_DICT)

    def reload(self, path: str | Path | None = None) -> None:
        """Перечитать словарь (обновление базы утечек)."""
        if path is not None:
            self.path = Path(path)
        self._words = self._read_words(self.path)

    def normalize(self, value: str) -> str:
        """Привести пароль к виду для сравнения (leetspeak + регистр).

        Замены выполняются за один проход по исходной строке: символы,
        полученные в результате подстановки, повторно не преобразуются
        (иначе «4»→«a» могло бы снова превратиться в «@» и т.п.).
        """
        result = value.lower()
        return "".join(LEET_MAP.get(ch, ch) for ch in result)

    def check(self, password: str) -> bool:
        """Найден ли пароль (или его leetspeak-вариант) в словаре."""
        if not isinstance(password, str):
            raise WeakPasswordError("Пароль должен быть строкой")
        if not password:
            raise WeakPasswordError("Пароль не может быть пустым")
        if password.lower() in self._words:
            return True
        return self.normalize(password) in self._words

    @property
    def size(self) -> int:
        """Количество записей в словаре."""
        return len(self._words)
