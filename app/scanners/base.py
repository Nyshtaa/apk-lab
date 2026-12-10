from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

# Корінь проєкту (папка apk-lab)
ROOT = Path(__file__).resolve().parents[2]
# Папка для зовнішніх інструментів і правил
TOOLS = ROOT / "tools"


@dataclass
class ScanResult:
    """Результат роботи одного сканера."""
    name: str
    status: str  # ok / error / timeout / unavailable
    duration_s: float = 0.0
    findings_count: int = 0
    summary: dict = field(default_factory=dict)
    raw_path: str = ""
    error: str = ""


@dataclass
class Finding:
    """Одна знахідка в єдиному форматі для всіх сканерів."""
    scanner: str
    rule: str
    severity: str  # high / medium / low / info
    title: str
    location: str = ""


class Timer:
    """Вимірює, скільки секунд тривала робота."""

    def __enter__(self):
        self._start = time.perf_counter()
        self.elapsed = 0.0
        return self

    def __exit__(self, *args):
        self.elapsed = round(time.perf_counter() - self._start, 2)


def venv_exe(name: str, exe: str) -> Path:
    """Шлях до програми, встановленої у .venv (наприклад, semgrep)."""
    return ROOT / ".venv" / "Scripts" / f"{exe}.exe"


def run_cmd(cmd: list, timeout: int = 1800) -> subprocess.CompletedProcess:
    """Запускає зовнішню програму і повертає її результат."""
    return subprocess.run(
        [str(c) for c in cmd],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
