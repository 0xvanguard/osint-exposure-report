"""
utils/logger.py
Colored console logger for CLI output.
"""
import sys

TRESET = "\033[0m"
COLORS = {
    "info":    "\033[94m",  # Blue
    "success": "\033[92m",  # Green
    "warn":    "\033[93m",  # Yellow
    "error":   "\033[91m",  # Red
    "section": "\033[96m",  # Cyan
}


class Logger:
    def _print(self, tag: str, color: str, msg: str):
        print(f"{color}[{tag}]{TRESET} {msg}")

    def info(self, msg): self._print("*", COLORS["info"], msg)
    def success(self, msg): self._print("+", COLORS["success"], msg)
    def warn(self, msg): self._print("!", COLORS["warn"], msg)
    def error(self, msg): self._print("-", COLORS["error"], msg)
    def section(self, msg): self._print("►", COLORS["section"], msg)
