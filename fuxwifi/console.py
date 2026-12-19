from __future__ import annotations

import os
import sys
from typing import Iterable, Sequence, TextIO

from .utils import display_width, truncate


class Console:
    """Small dependency-free terminal helper with colour and table support."""

    COLORS = {
        "reset": "\x1b[0m",
        "bold": "\x1b[1m",
        "dim": "\x1b[2m",
        "red": "\x1b[31m",
        "green": "\x1b[32m",
        "yellow": "\x1b[33m",
        "blue": "\x1b[34m",
        "magenta": "\x1b[35m",
        "cyan": "\x1b[36m",
        "gray": "\x1b[90m",
    }

    def __init__(
        self,
        color: bool = True,
        stream: TextIO | None = None,
        error_stream: TextIO | None = None,
        quiet: bool = False,
    ) -> None:
        self.stream = stream or sys.stdout
        self.error_stream = error_stream or sys.stderr
        env_no_color = bool(os.environ.get("NO_COLOR"))
        is_tty = bool(getattr(self.stream, "isatty", lambda: False)())
        self.color = bool(color and not env_no_color and is_tty)
        self.quiet = quiet

    def style(self, text: str, *styles: str) -> str:
        if not self.color or not styles:
            return text
        codes = "".join(self.COLORS.get(style, "") for style in styles)
        return f"{codes}{text}{self.COLORS['reset']}"

    def write(self, text: str = "", *, err: bool = False) -> None:
        if self.quiet and not err:
            return
        stream = self.error_stream if err else self.stream
        stream.write(text + "\n")
        stream.flush()

    def info(self, message: str) -> None:
        self.write(f"{self.style('[*]', 'cyan', 'bold')} {message}")

    def step(self, message: str) -> None:
        self.write(f"{self.style('[>]', 'blue', 'bold')} {message}")

    def success(self, message: str) -> None:
        self.write(f"{self.style('[+]', 'green', 'bold')} {message}")

    def warn(self, message: str) -> None:
        self.write(f"{self.style('[!]', 'yellow', 'bold')} {message}", err=True)

    def error(self, message: str) -> None:
        self.write(f"{self.style('[-]', 'red', 'bold')} {message}", err=True)

    def debug(self, message: str, verbose: bool = False) -> None:
        if verbose:
            self.write(f"{self.style('[d]', 'gray')} {message}", err=True)

    def banner(self, version: str) -> None:
        art = (
            "  ______ _   ___  __        _____ ______ \n"
            " |  ____| | | \\ \\/ /       / ____|  ____|\n"
            " | |__  | | | |\\  /       | |    | |__   \n"
            " |  __| | | | |/  \\       | |    |  __|  \n"
            " | |    | |_| / /\\ \\      | |____| |     \n"
            " |_|     \\___/_/  \\_\\      \\_____|_|     "
        )
        self.write(self.style(art, "cyan", "bold"))
        self.write(
            f"{self.style('FuxWiFi', 'bold')} {self.style('v' + version, 'green')} "
            f"{self.style('WPS auditing for rooted Android and Termux', 'gray')}"
        )
        self.write()

    def table(
        self,
        headers: Sequence[str],
        rows: Iterable[Sequence[object]],
        *,
        max_widths: Sequence[int] | None = None,
    ) -> None:
        rows_list = [["" if cell is None else str(cell) for cell in row] for row in rows]
        cols = len(headers)
        widths = [display_width(str(h)) for h in headers]
        for row in rows_list:
            for idx in range(min(cols, len(row))):
                widths[idx] = max(widths[idx], display_width(row[idx]))
        if max_widths:
            widths = [min(widths[i], max_widths[i]) for i in range(cols)]

        def fmt(values: Sequence[str]) -> str:
            cells = []
            for idx in range(cols):
                value = values[idx] if idx < len(values) else ""
                cells.append(truncate(value, widths[idx]).ljust(widths[idx]))
            return "  ".join(cells).rstrip()

        self.write(self.style(fmt([str(h) for h in headers]), "bold"))
        self.write(self.style("  ".join("-" * w for w in widths), "gray"))
        for row in rows_list:
            self.write(fmt(row))

    def confirm(self, prompt: str, default: bool = False) -> bool:
        if not getattr(self.stream, "isatty", lambda: False)():
            return default
        suffix = " [Y/n] " if default else " [y/N] "
        try:
            answer = input(prompt + suffix).strip().lower()
        except EOFError:
            return default
        if not answer:
            return default
        return answer in {"y", "yes"}
