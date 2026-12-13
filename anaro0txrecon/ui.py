"""Tiny ANSI console helper - no third-party dependencies."""
from __future__ import annotations

import os
import shutil
import sys

RESET = "\033[0m"


def sanitize(text: object) -> str:
    """Replace control characters in untrusted text (banners, titles, DNS values)."""
    return "".join(ch if ch == "\t" or ch.isprintable() else " " for ch in str(text))


def enable_windows_vt() -> None:
    """Turn on ANSI escape processing for classic Windows consoles."""
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass


class Console:
    """Colored, aligned terminal output that can be silenced or buffered."""

    def __init__(
        self,
        color: bool | None = None,
        silent: bool = False,
        verbose: bool = False,
        buffer: bool = False,
    ):
        if color is None:
            color = (
                sys.stdout.isatty()
                and os.environ.get("NO_COLOR") is None
                and os.environ.get("TERM") != "dumb"
            )
        self.color = bool(color)
        self.silent = silent
        self.verbose = verbose
        self._buffer: list[str] | None = [] if buffer else None
        self._width = shutil.get_terminal_size((100, 24)).columns

    # -- primitives ---------------------------------------------------------
    def paint(self, code: str, text: object) -> str:
        text = str(text)
        if not self.color:
            return text
        return f"\033[{code}m{text}{RESET}"

    def safe(self, text: object) -> str:
        return sanitize(text)

    def print(self, text: str = "") -> None:
        if self.silent:
            return
        if self._buffer is not None:
            self._buffer.append(text)
            return
        print(text)

    def flush(self) -> None:
        """Write any buffered lines (used for concurrent scan output)."""
        if self._buffer is None:
            return
        lines, self._buffer = self._buffer, []
        for line in lines:
            print(line)

    # -- blocks -------------------------------------------------------------
    def banner(self, version: str) -> None:
        if self.silent:
            return
        self.print()
        self.print("  " + self.paint("1;36", f"\u27e2 anaro0txrecon {version}"))
        self.print(
            "  "
            + self.paint(
                "90",
                "async recon \u00b7 dns \u00b7 subdomains \u00b7 ports \u00b7 http \u00b7 whois \u00b7 wayback",
            )
        )

    def header(self, title: str) -> None:
        self.print()
        self.print(self.paint("1;36", f"\u258c {title}"))

    def field(self, label: str, value: object) -> None:
        self.print(f"  {self.paint('90', str(label).ljust(14))} {value}")

    def bullet(self, text: object, marker: str = "\u00b7") -> None:
        self.print(f"  {self.paint('90', marker)} {text}")

    def ok(self, text: object) -> None:
        mark = self.paint("32", "\u2714")
        self.print(f"  {mark} {text}")

    def warn(self, text: object) -> None:
        self.print(f"  {self.paint('33', '!')} {text}")

    def error(self, text: object) -> None:
        if self.silent:
            return
        mark = self.paint("31", "\u2716")
        print(f"  {mark} {text}", file=sys.stderr)

    def note(self, text: object) -> None:
        self.print(f"  {self.paint('90', str(text))}")

    def status(self, code: int) -> str:
        if code and code < 300:
            return self.paint("32", str(code))
        if code and code < 400:
            return self.paint("36", str(code))
        if code and code < 500:
            return self.paint("33", str(code))
        if code:
            return self.paint("31", str(code))
        return self.paint("90", "---")

    def table(self, rows: list[list[object]], headers: list[str] | None = None, gap: int = 2) -> None:
        if not rows:
            return
        safe_rows = [[sanitize(cell) for cell in row] for row in rows]
        cols = len(safe_rows[0])
        widths = [0] * cols
        for row in safe_rows:
            for i in range(cols):
                cell = row[i] if i < len(row) else ""
                widths[i] = min(52, max(widths[i], len(cell)))
        if headers:
            cells = [self.paint("90", sanitize(h).ljust(widths[i])) for i, h in enumerate(headers[:cols])]
            self.print("  " + (" " * gap).join(cells))
        for row in safe_rows:
            cells = []
            for i in range(cols):
                cell = row[i] if i < len(row) else ""
                cells.append(cell[: widths[i]].ljust(widths[i]))
            self.print("  " + (" " * gap).join(cells))
