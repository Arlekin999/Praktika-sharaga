"""Графический интерфейс PassGuard (Tkinter, тёмная тема).

Запуск:
    python gui.py
"""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from app import PassGuardApp
from src.core.entropy import EntropyCalculator
from src.utils.exceptions import PasswordSecurityError
from src.utils.validators import parse_and_validate_policy

# ---------- палитра ----------
BG = "#0F172A"
PANEL = "#16213A"
PANEL_2 = "#1E2A47"
BORDER = "#2A3B60"
TEXT = "#E2E8F0"
MUTED = "#94A3B8"
ACCENT = "#3B82F6"
ACCENT_HOVER = "#2563EB"
GREEN = "#22C55E"
YELLOW = "#FACC15"
ORANGE = "#FB923C"
RED = "#EF4444"
PURPLE = "#A78BFA"

FONT = "Segoe UI"
FONT_MONO = "Consolas"

STRENGTH_COLORS = {
    "Очень слабый": RED,
    "Слабый": ORANGE,
    "Средний": YELLOW,
    "Надежный": "#4ADE80",
    "Криптостойкий": GREEN,
}


class RoundedFrame(tk.Frame):
    """Панель с фоном и рамкой (имитация скругления)."""

    def __init__(self, master, bg=PANEL, border=BORDER, **kwargs):
        super().__init__(master, bg=border, **kwargs)
        self.inner = tk.Frame(self, bg=bg)
        self.inner.pack(fill="both", expand=True, padx=1, pady=1)


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("PassGuard 1.0.0 — оценщик надежности паролей")
        self.geometry("1040x680")
        self.minsize(940, 620)
        self.configure(bg=BG)

        self.service = PassGuardApp(log_dir="logs")
        self.var_length = tk.IntVar(value=16)
        self.var_exclude = tk.BooleanVar(value=False)
        self.var_passphrase_words = tk.IntVar(value=4)
        self.var_min_length = tk.IntVar(value=self.service.policy.min_length)

        self._build_style()
        self._build_layout()
        self.show_page("generate")

    # ---------- стили ----------
    def _build_style(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(
            "TScale", background=PANEL, troughcolor=PANEL_2,
            bordercolor=PANEL_2, lightcolor=ACCENT, darkcolor=ACCENT,
        )
        style.configure("TCheckbutton", background=PANEL, foreground=TEXT, font=(FONT, 10))
        style.map("TCheckbutton", background=[("active", PANEL)])
        style.configure(
            "Treeview", background=PANEL, fieldbackground=PANEL,
            foreground=TEXT, rowheight=26, borderwidth=0, font=(FONT, 10),
        )
        style.configure(
            "Treeview.Heading", background=PANEL_2, foreground=MUTED,
            font=(FONT, 9, "bold"), borderwidth=0,
        )
        style.map("Treeview", background=[("selected", ACCENT)], foreground=[("selected", "#FFFFFF")])
        style.configure("Vertical.TScrollbar", background=PANEL_2, troughcolor=BG, borderwidth=0)

    # ---------- каркас ----------
    def _build_layout(self) -> None:
        sidebar = tk.Frame(self, bg=PANEL, width=230)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        logo = tk.Frame(sidebar, bg=PANEL)
        logo.pack(fill="x", padx=22, pady=(26, 6))
        tk.Label(logo, text="🔒", font=(FONT, 22), bg=PANEL, fg=ACCENT).pack(side="left")
        tk.Label(logo, text="PassGuard", font=(FONT, 17, "bold"), bg=PANEL, fg=TEXT).pack(side="left", padx=(8, 0))
        tk.Label(sidebar, text="v1.0.0 · локально", font=(FONT, 9), bg=PANEL, fg=MUTED).pack(anchor="w", padx=26, pady=(0, 22))

        self.nav_buttons: dict[str, tk.Button] = {}
        items = [
            ("generate", "⚡  Генерация пароля"),
            ("passphrase", "🧩  Парольная фраза"),
            ("evaluate", "🎯  Оценка пароля"),
            ("policy", "⚙  Политика"),
            ("audit", "📊  Пакетный аудит"),
        ]
        for key, label in items:
            btn = tk.Button(
                sidebar, text=label, anchor="w", relief="flat", bd=0,
                bg=PANEL, fg=TEXT, activebackground=PANEL_2, activeforeground="#FFFFFF",
                font=(FONT, 10), padx=20, pady=11, cursor="hand2",
                command=lambda k=key: self.show_page(k),
            )
            btn.pack(fill="x", padx=10, pady=2)
            self.nav_buttons[key] = btn

        tk.Frame(sidebar, bg=PANEL).pack(fill="both", expand=True)
        tk.Label(
            sidebar, text="Учебный проект · ИСП431", font=(FONT, 8),
            bg=PANEL, fg="#5B6B8C",
        ).pack(anchor="w", padx=24, pady=16)

        self.content = tk.Frame(self, bg=BG)
        self.content.pack(side="left", fill="both", expand=True)
        self.pages: dict[str, tk.Frame] = {}
        for key in ("generate", "passphrase", "evaluate", "policy", "audit"):
            page = tk.Frame(self.content, bg=BG)
            self.pages[key] = page

        self._build_generate()
        self._build_passphrase()
        self._build_evaluate()
        self._build_policy()
        self._build_audit()

    def show_page(self, key: str) -> None:
        for name, page in self.pages.items():
            page.pack_forget()
        self.pages[key].pack(fill="both", expand=True, padx=30, pady=26)
        for name, btn in self.nav_buttons.items():
            btn.configure(bg=PANEL_2 if name == key else PANEL, fg="#FFFFFF" if name == key else TEXT)

    # ---------- общие элементы ----------
    def _title(self, page, title: str, subtitle: str) -> None:
        tk.Label(page, text=title, font=(FONT, 22, "bold"), bg=BG, fg=TEXT).pack(anchor="w")
        tk.Label(page, text=subtitle, font=(FONT, 10), bg=BG, fg=MUTED).pack(anchor="w", pady=(2, 18))

    def _card(self, page, **kwargs) -> tk.Frame:
        frame = RoundedFrame(page, **kwargs)
        frame.pack(fill="both", expand=True)
        return frame.inner

    def _button(self, parent, text, command, color=ACCENT, fg="#FFFFFF", **kwargs) -> tk.Button:
        btn = tk.Button(
            parent, text=text, command=command, relief="flat", bd=0,
            bg=color, fg=fg, activebackground=ACCENT_HOVER, activeforeground=fg,
            font=(FONT, 10, "bold"), padx=18, pady=9, cursor="hand2", **kwargs,
        )
        return btn

    # ---------- страница: генерация ----------
    def _build_generate(self) -> None:
        page = self.pages["generate"]
        self._title(page, "Генерация пароля", "Криптостойкий генератор на системном источнике случайности (secrets)")

        card = self._card(page)
        body = tk.Frame(card, bg=PANEL)
        body.pack(fill="both", expand=True, padx=24, pady=20)

        row = tk.Frame(body, bg=PANEL)
        row.pack(fill="x")
        tk.Label(row, text="Длина пароля", font=(FONT, 11, "bold"), bg=PANEL, fg=TEXT).pack(side="left")
        self.lbl_length = tk.Label(row, text="16", font=(FONT_MONO, 14, "bold"), bg=PANEL, fg=ACCENT)
        self.lbl_length.pack(side="right")

        scale = ttk.Scale(
            body, from_=4, to=64, variable=self.var_length, style="TScale",
            command=lambda v: self.lbl_length.configure(text=str(int(float(v)))),
        )
        scale.pack(fill="x", pady=(10, 14))

        ttk.Checkbutton(
            body, text="Исключать неоднозначные символы (1, l, I, 0, O, o, |)",
            variable=self.var_exclude,
        ).pack(anchor="w")

        self._button(body, "⚡  Сгенерировать", self.on_generate).pack(anchor="w", pady=(18, 12))

        tk.Label(body, text="Результат", font=(FONT, 9, "bold"), bg=PANEL, fg=MUTED).pack(anchor="w")
        self.var_result = tk.StringVar(value="—")
        entry = tk.Entry(
            body, textvariable=self.var_result, font=(FONT_MONO, 16),
            bg=PANEL_2, fg=GREEN, insertbackground=GREEN, relief="flat", bd=0,
            readonlybackground=PANEL_2, justify="center",
        )
        entry.configure(state="readonly")
        entry.pack(fill="x", ipady=12, pady=(6, 10))

        self._button(body, "📋  Скопировать", self.on_copy, color=PANEL_2).pack(anchor="w")

        self.lbl_gen_info = tk.Label(body, text="", font=(FONT, 10), bg=PANEL, fg=MUTED, justify="left")
        self.lbl_gen_info.pack(anchor="w", pady=(14, 0))

    def on_generate(self) -> None:
        policy = parse_and_validate_policy(
            min_length=4,
            max_length=512,
            exclude_ambiguous=self.var_exclude.get(),
        )
        self.service.generator.policy = policy
        password = self.service.generate_password(int(self.var_length.get()))
        self.var_result.set(password)
        result = self.service.evaluate_password(password)
        m = result.metrics
        self.lbl_gen_info.configure(
            text=(
                f"Оценка: {result.score}/100 · {result.strength.value}\n"
                f"Энтропия: {m.entropy_bits:.1f} бит · алфавит N={m.pool_size}\n"
                f"Подбор на GPU: {EntropyCalculator.human_time(m.bruteforce_seconds_gpu)}"
            ),
            fg=STRENGTH_COLORS.get(result.strength.value, TEXT),
        )

    def on_copy(self) -> None:
        value = self.var_result.get()
        if value and value != "—":
            self.clipboard_clear()
            self.clipboard_append(value)
            messagebox.showinfo("PassGuard", "Пароль скопирован в буфер обмена")

    # ---------- страница: фраза ----------
    def _build_passphrase(self) -> None:
        page = self.pages["passphrase"]
        self._title(page, "Парольная фраза", "Мнемоническая фраза Diceware: легко запомнить, трудно подобрать")

        card = self._card(page)
        body = tk.Frame(card, bg=PANEL)
        body.pack(fill="both", expand=True, padx=24, pady=20)

        row = tk.Frame(body, bg=PANEL)
        row.pack(fill="x")
        tk.Label(row, text="Слов во фразе", font=(FONT, 11, "bold"), bg=PANEL, fg=TEXT).pack(side="left")
        self.lbl_words = tk.Label(row, text="4", font=(FONT_MONO, 14, "bold"), bg=PANEL, fg=ACCENT)
        self.lbl_words.pack(side="right")
        ttk.Scale(
            body, from_=3, to=8, variable=self.var_passphrase_words, style="TScale",
            command=lambda v: self.lbl_words.configure(text=str(int(float(v)))),
        ).pack(fill="x", pady=(10, 14))

        self._button(body, "🧩  Сгенерировать фразу", self.on_passphrase).pack(anchor="w", pady=(6, 14))
        self.var_phrase = tk.StringVar(value="—")
        entry = tk.Entry(
            body, textvariable=self.var_phrase, font=(FONT_MONO, 15),
            bg=PANEL_2, fg=GREEN, relief="flat", bd=0, readonlybackground=PANEL_2,
            justify="center", state="readonly",
        )
        entry.pack(fill="x", ipady=12)
        self.lbl_phrase_info = tk.Label(body, text="", font=(FONT, 10), bg=PANEL, fg=MUTED)
        self.lbl_phrase_info.pack(anchor="w", pady=(14, 0))

    def on_passphrase(self) -> None:
        phrase = self.service.generate_passphrase(int(self.var_passphrase_words.get()))
        self.var_phrase.set(phrase)
        result = self.service.evaluate_password(phrase)
        m = result.metrics
        self.lbl_phrase_info.configure(
            text=f"Энтропия: {m.entropy_bits:.1f} бит · оценка {result.score}/100",
            fg=STRENGTH_COLORS.get(result.strength.value, TEXT),
        )

    # ---------- страница: оценка ----------
    def _build_evaluate(self) -> None:
        page = self.pages["evaluate"]
        self._title(page, "Оценка пароля", "Энтропия, база утечек, паттерны, скоринг и рекомендации")

        top = self._card(page)
        body = tk.Frame(top, bg=PANEL)
        body.pack(fill="x", padx=24, pady=18)
        tk.Label(body, text="Введите пароль", font=(FONT, 9, "bold"), bg=PANEL, fg=MUTED).pack(anchor="w")
        row = tk.Frame(body, bg=PANEL)
        row.pack(fill="x", pady=(6, 0))
        self.var_password = tk.StringVar()
        entry = tk.Entry(
            row, textvariable=self.var_password, font=(FONT_MONO, 14),
            bg=PANEL_2, fg=TEXT, insertbackground=TEXT, relief="flat", bd=0,
            show="•",
        )
        entry.pack(side="left", fill="x", expand=True, ipady=10)
        self.entry_password = entry
        self.var_show = tk.BooleanVar(value=False)
        ttk.Checkbutton(row, text="Показать", variable=self.var_show, command=self.toggle_show).pack(side="left", padx=10)
        self._button(row, "Оценить", self.on_evaluate).pack(side="left")

        self.result_frame = tk.Frame(page, bg=BG)
        self.result_frame.pack(fill="both", expand=True, pady=(16, 0))

    def toggle_show(self) -> None:
        self.entry_password.configure(show="" if self.var_show.get() else "•")

    def on_evaluate(self) -> None:
        for widget in self.result_frame.winfo_children():
            widget.destroy()
        password = self.var_password.get()
        try:
            result = self.service.evaluate_password(password)
        except PasswordSecurityError as error:
            tk.Label(self.result_frame, text=f"⚠ {error.user_message}", font=(FONT, 11), bg=BG, fg=RED).pack(anchor="w")
            return

        color = STRENGTH_COLORS.get(result.strength.value, TEXT)
        header = tk.Frame(self.result_frame, bg=BG)
        header.pack(fill="x")
        tk.Label(header, text=str(result.score), font=(FONT, 40, "bold"), bg=BG, fg=color).pack(side="left")
        tk.Label(header, text="/100", font=(FONT, 14), bg=BG, fg=MUTED).pack(side="left", pady=(18, 0))
        tk.Label(header, text=f"   {result.strength.value}", font=(FONT, 16, "bold"), bg=BG, fg=color).pack(side="left", pady=(10, 0))

        bar = tk.Canvas(self.result_frame, height=10, bg=PANEL_2, highlightthickness=0)
        bar.pack(fill="x", pady=(8, 16))
        bar.update_idletasks()
        width = max(bar.winfo_width(), 200)
        bar.create_rectangle(0, 0, width * result.score / 100, 10, fill=color, width=0)

        grid = tk.Frame(self.result_frame, bg=BG)
        grid.pack(fill="x")
        metrics = [
            ("Длина", str(result.metrics.length)),
            ("Алфавит N", str(result.metrics.pool_size)),
            ("Энтропия", f"{result.metrics.entropy_bits:.1f} бит"),
            ("GPU-подбор", EntropyCalculator.human_time(result.metrics.bruteforce_seconds_gpu)),
            ("В утечках", "да" if result.compromised else "нет"),
        ]
        for index, (label, value) in enumerate(metrics):
            cell = RoundedFrame(grid)
            cell.grid(row=0, column=index, sticky="nsew", padx=3)
            inner = cell.inner
            tk.Label(inner, text=label, font=(FONT, 8), bg=PANEL, fg=MUTED).pack(anchor="w", padx=10, pady=(8, 0))
            tk.Label(inner, text=value, font=(FONT, 12, "bold"), bg=PANEL, fg=TEXT).pack(anchor="w", padx=10, pady=(0, 8))
            grid.columnconfigure(index, weight=1)

        if result.patterns:
            tk.Label(self.result_frame, text="Найденные паттерны", font=(FONT, 9, "bold"), bg=BG, fg=MUTED).pack(anchor="w", pady=(16, 4))
            tags = tk.Frame(self.result_frame, bg=BG)
            tags.pack(anchor="w")
            for pattern in result.patterns:
                tk.Label(
                    tags, text=f" {pattern.kind}: {pattern.value} ", font=(FONT_MONO, 9),
                    bg=PANEL_2, fg=ORANGE, padx=6, pady=3,
                ).pack(side="left", padx=(0, 6))

        if result.recommendations:
            tk.Label(self.result_frame, text="Рекомендации", font=(FONT, 9, "bold"), bg=BG, fg=MUTED).pack(anchor="w", pady=(16, 4))
            for tip in result.recommendations:
                tk.Label(self.result_frame, text=f"•  {tip}", font=(FONT, 10), bg=BG, fg=TEXT, justify="left", wraplength=700).pack(anchor="w")

    # ---------- страница: политика ----------
    def _build_policy(self) -> None:
        page = self.pages["policy"]
        self._title(page, "Политика безопасности", "Минимальные требования к генерируемым паролям")

        card = self._card(page)
        body = tk.Frame(card, bg=PANEL)
        body.pack(fill="both", expand=True, padx=24, pady=20)

        tk.Label(body, text="Минимальная длина", font=(FONT, 11, "bold"), bg=PANEL, fg=TEXT).pack(anchor="w")
        row = tk.Frame(body, bg=PANEL)
        row.pack(fill="x", pady=(8, 16))
        self.var_min_length.set(self.service.policy.min_length)
        spin = tk.Spinbox(
            row, from_=4, to=64, textvariable=self.var_min_length, width=6,
            font=(FONT_MONO, 12), bg=PANEL_2, fg=TEXT, relief="flat", bd=0,
            buttonbackground=PANEL_2, insertbackground=TEXT,
        )
        spin.pack(side="left")

        self._button(body, "💾  Применить политику", self.on_policy).pack(anchor="w", pady=(4, 16))
        self.lbl_policy = tk.Label(body, text="", font=(FONT, 10), bg=PANEL, fg=GREEN)
        self.lbl_policy.pack(anchor="w")

    def on_policy(self) -> None:
        try:
            policy = parse_and_validate_policy(
                min_length=int(self.var_min_length.get()),
                max_length=512,
                exclude_ambiguous=self.var_exclude.get(),
            )
        except (PasswordSecurityError, ValueError) as error:
            message = getattr(error, "user_message", str(error))
            self.lbl_policy.configure(text=f"⚠ {message}", fg=RED)
            return
        self.service.policy = policy
        self.service.generator.policy = policy
        self.var_length.set(policy.min_length)
        self.lbl_length.configure(text=str(policy.min_length))
        self.lbl_policy.configure(
            text=f"✔ Политика применена: min={policy.min_length}, max={policy.max_length}", fg=GREEN
        )

    # ---------- страница: аудит ----------
    def _build_audit(self) -> None:
        page = self.pages["audit"]
        self._title(page, "Пакетный аудит", "Проверка файла со списком паролей (по одному в строке)")

        card = self._card(page)
        body = tk.Frame(card, bg=PANEL)
        body.pack(fill="both", expand=True, padx=24, pady=18)

        top = tk.Frame(body, bg=PANEL)
        top.pack(fill="x", pady=(0, 12))
        self._button(top, "📂  Выбрать файл", self.on_audit_file, color=PANEL_2).pack(side="left")
        self.lbl_file = tk.Label(top, text="файл не выбран", font=(FONT, 10), bg=PANEL, fg=MUTED)
        self.lbl_file.pack(side="left", padx=12)

        columns = ("num", "password", "score", "strength")
        self.tree = ttk.Treeview(body, columns=columns, show="headings", style="Treeview", height=10)
        for column, title, width in (
            ("num", "№", 60), ("password", "Пароль", 260),
            ("score", "Оценка", 100), ("strength", "Категория", 180),
        ):
            self.tree.heading(column, text=title)
            self.tree.column(column, width=width, anchor="center" if column != "password" else "w")

        scroll = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(side="top", fill="both", expand=True)

        self.lbl_summary = tk.Label(body, text="", font=(FONT, 10), bg=PANEL, fg=MUTED)
        self.lbl_summary.pack(side="bottom", anchor="w", pady=(10, 0))

    def on_audit_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Файл со списком паролей", filetypes=[("Текст", "*.txt"), ("Все файлы", "*.*")]
        )
        if not path:
            return
        self.lbl_file.configure(text=Path(path).name, fg=TEXT)
        for row in self.tree.get_children():
            self.tree.delete(row)
        try:
            rows = self.service.audit_file(path)
        except (OSError, PasswordSecurityError) as error:
            messagebox.showerror("PassGuard", f"Не удалось прочитать файл: {error}")
            return
        for number, masked, score, strength in rows:
            self.tree.insert("", "end", values=(number, masked, f"{score}/100", strength))
        weak = sum(1 for row in rows if row[2] < 40)
        self.lbl_summary.configure(
            text=f"Проверено: {len(rows)} · слабых: {weak} · доля слабых: {(weak / len(rows) * 100 if rows else 0):.0f}%"
        )


def run() -> None:
    app = App()
    app.mainloop()


if __name__ == "__main__":
    run()
