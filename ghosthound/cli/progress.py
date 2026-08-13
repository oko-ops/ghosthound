"""CLI progress reporting during analysis."""

import sys
from typing import Optional, TextIO


class ProgressReporter:
    """Prints pipeline step messages to the terminal (stderr by default)."""

    def __init__(self, enabled: bool = True, file: Optional[TextIO] = None):
        self.enabled = enabled
        self.file = file or sys.stderr

    def banner(self, title: str = "GhostHound Analysis") -> None:
        if not self.enabled:
            return
        print(f"\n{title}", file=self.file)
        print("-" * 40, file=self.file)

    def phase(self, message: str) -> None:
        if not self.enabled:
            return
        print(f"\n> {message}", file=self.file, flush=True)

    def step(self, message: str) -> None:
        if not self.enabled:
            return
        print(f"  -> {message}", file=self.file, flush=True)

    def item(self, message: str) -> None:
        if not self.enabled:
            return
        print(f"     - {message}", file=self.file, flush=True)

    def done(self, message: str = "Analysis complete") -> None:
        if not self.enabled:
            return
        print(f"\n[done] {message}\n", file=self.file, flush=True)
