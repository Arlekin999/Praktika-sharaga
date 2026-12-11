"""Консольный интерфейс и фасад PassGuard."""

from __future__ import annotations

import sys
from pathlib import Path

from src.core.dictionary_scanner import DictionaryScanner
from src.core.entropy import EntropyCalculator
from src.core.evaluator import PasswordEvaluator
from src.core.generator import PasswordGenerator
from src.core.models import PasswordPolicy
from src.utils.exceptions import PasswordSecurityError
from src.utils.logger import build_logger, log_evaluation
from src.utils.validators import parse_and_validate_policy

VERSION = "1.0.0"


class PassGuardApp:
    """Фасад, объединяющий генератор, калькулятор, сканер и оценщик."""

    def __init__(
        self,
        policy: PasswordPolicy | None = None,
        dictionary_path: str | Path | None = None,
        log_dir: str | Path | None = None,
    ) -> None:
        self.policy = policy or PasswordPolicy()
        self.generator = PasswordGenerator(self.policy)
        self.scanner = DictionaryScanner(dictionary_path)
        self.evaluator = PasswordEvaluator(self.scanner)
        self.logger = build_logger(log_dir or "logs")

    def generate_password(self, length: int | None = None) -> str:
        return self.generator.generate(length)

    def generate_passphrase(self, words: int = 4, separator: str = "-") -> str:
        return self.generator.generate_passphrase(words, separator)

    def evaluate_password(self, password: str):
        result = self.evaluator.evaluate(password)
        log_evaluation(self.logger, password, result.score)
        return result

    def check_leaks(self, password: str) -> bool:
        return self.scanner.check(password)

    def apply_policy(self, **kwargs) -> PasswordPolicy:
        self.policy = parse_and_validate_policy(**kwargs)
        self.generator = PasswordGenerator(self.policy)
        return self.policy

    def audit_file(self, path: str | Path) -> list[tuple[int, str, int, str]]:
        """Пакетная проверка файла со списком паролей."""
        rows: list[tuple[int, str, int, str]] = []
        with open(path, encoding="utf-8") as handle:
            for number, line in enumerate(handle, start=1):
                password = line.rstrip("\n")
                if not password:
                    continue
                try:
                    result = self.evaluate_password(password)
                except PasswordSecurityError:
                    continue
                rows.append((number, mask(password), result.score, result.strength.value))
        return rows


def mask(value: str) -> str:
    """Скрыть середину пароля для вывода в отчете."""
    if len(value) <= 2:
        return "*" * len(value)
    return value[0] + "*" * (len(value) - 2) + value[-1]


def print_result(result) -> None:
    """Вывести результат оценки в консоль."""
    metrics = result.metrics
    print(f"\nОценка: {result.score}/100 — {result.strength.value}")
    print(f"Длина: {metrics.length}, алфавит N={metrics.pool_size}")
    print(f"Энтропия: {metrics.entropy_bits:.2f} бит")
    print(
        "Время подбора (GPU): "
        + EntropyCalculator.human_time(metrics.bruteforce_seconds_gpu)
    )
    print("Совпадение в базе утечек: " + ("да" if result.compromised else "нет"))
    if result.patterns:
        kinds = ", ".join(f"{p.kind}({p.value})" for p in result.patterns)
        print(f"Найденные паттерны: {kinds}")
    if result.recommendations:
        print("Рекомендации:")
        for tip in result.recommendations:
            print(f"  • {tip}")


def read_password(prompt: str) -> str:
    """Скрытый ввод пароля (с запасным вариантом для неинтерактивной консоли)."""
    try:
        import getpass

        return getpass.getpass(prompt)
    except (EOFError, OSError):
        return input(prompt)


MENU = """
=== PassGuard v{version} ===
1. Сгенерировать пароль
2. Сгенерировать фразу
3. Оценить пароль
4. Проверить по словарю
5. Настроить политику
6. Пакетный аудит
0. Выход
"""


def main() -> int:
    app = PassGuardApp()
    while True:
        print(MENU.format(version=VERSION))
        choice = input("Выберите пункт: ").strip()
        try:
            if choice == "1":
                raw = input(f"Длина пароля [{app.policy.min_length}]: ").strip()
                length = int(raw) if raw else app.policy.min_length
                print("Пароль: " + app.generate_password(length))
            elif choice == "2":
                raw = input("Слов в фразе [4]: ").strip()
                words = int(raw) if raw else 4
                print("Фраза: " + app.generate_passphrase(words))
            elif choice == "3":
                password = read_password("Введите пароль: ")
                print_result(app.evaluate_password(password))
            elif choice == "4":
                password = read_password("Введите пароль: ")
                found = app.check_leaks(password)
                print("Результат: " + ("пароль найден в базе утечек" if found else "не найден"))
            elif choice == "5":
                raw = input(f"Минимальная длина [{app.policy.min_length}]: ").strip()
                policy = app.apply_policy(
                    min_length=int(raw) if raw else app.policy.min_length,
                    max_length=app.policy.max_length,
                    require_uppercase=app.policy.require_uppercase,
                    require_lowercase=app.policy.require_lowercase,
                    require_digits=app.policy.require_digits,
                    require_special=app.policy.require_special,
                    exclude_ambiguous=app.policy.exclude_ambiguous,
                    min_entropy_bits=app.policy.min_entropy_bits,
                )
                print(f"Политика сохранена: min={policy.min_length}, max={policy.max_length}")
            elif choice == "6":
                path = input("Путь к файлу со списком паролей: ").strip()
                rows = app.audit_file(path)
                print(f"\nПроверено паролей: {len(rows)}")
                for number, masked, score, strength in rows:
                    print(f"{number:>3}. {masked:<16} {score:>3}/100 {strength}")
            elif choice == "0":
                print("До свидания!")
                return 0
            else:
                print("Неизвестный пункт меню")
        except PasswordSecurityError as error:
            print(f"Ошибка: {error.user_message}")
        except (ValueError, OSError) as error:
            print(f"Ошибка ввода: {error}")


if __name__ == "__main__":
    sys.exit(main())
