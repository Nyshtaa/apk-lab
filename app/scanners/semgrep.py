
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from .base import (
    TOOLS,
    Finding,
    ScanResult,
    Timer,
    run_cmd,
    venv_exe,
)

NAME = "semgrep"
RULES = TOOLS / "semgrep-rules"


def _jadx_jar(cfg: dict | None = None) -> Path:
    from app.config import load_config

    cfg = cfg or load_config()

    p = ((cfg or {}).get("tools") or {}).get("jadx_jar")

    return Path(p) if p else Path(
        r"D:\lib\jadx-1.5.6-all.jar"
    )


def _java() -> str | None:
    found = shutil.which("java")

    if found:
        return found

    home = os.environ.get("JAVA_HOME")

    if home:
        exe = Path(home) / "bin" / "java.exe"

        if exe.exists():
            return str(exe)

    base = Path(
        r"C:\Program Files\Eclipse Adoptium"
    )

    if base.exists():
        for d in sorted(
            base.glob("jdk-*"),
            reverse=True
        ):
            exe = d / "bin" / "java.exe"

            if exe.exists():
                return str(exe)

    return None


def available() -> tuple[bool, str]:
    sg = venv_exe("semgrep", "semgrep")

    if not sg.exists():
        return False, f"Не знайдено {sg}"

    if not _jadx_jar().exists():
        return False, f"Не знайдено jadx: {_jadx_jar()}"

    if not _java():
        return False, "Не знайдено Java (JDK 17)"

    return True, ""


def run(
    apk: Path,
    out_dir: Path,
    timeout: int = 1800
) -> ScanResult:

    ok, why = available()

    if not ok:
        return ScanResult(
            NAME,
            "unavailable",
            error=why
        )

    out_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    src_dir = out_dir / "jadx_src"
    out_file = out_dir / "semgrep.json"

    sg = venv_exe("semgrep", "semgrep")

    config = (
        str(RULES)
        if RULES.exists()
        else "p/java"
    )

    # Запобігаємо використанню старих результатів
    if out_file.exists():
        out_file.unlink()

    if src_dir.exists():
        shutil.rmtree(src_dir)

    print(
        "[Semgrep] Starting JADX decompilation",
        flush=True
    )

    try:
        with Timer() as t:

            jadx_proc = run_cmd(
                [
                    _java(),
                    "-cp",
                    str(_jadx_jar()),
                    "jadx.cli.JadxCLI",
                    "-d",
                    str(src_dir),
                    "--no-res",
                    str(apk),
                ],
                timeout,
            )

            (out_dir / "jadx.stderr.txt").write_text(
                jadx_proc.stderr or "",
                encoding="utf-8"
            )

            if (
                not src_dir.exists()
                or not any(src_dir.rglob("*.java"))
            ):
                return ScanResult(
                    NAME,
                    "error",
                    error="JADX не створив Java-файлів"
                )

            print(
                f"[Semgrep] JADX exit code: "
                f"{jadx_proc.returncode}",
                flush=True
            )

            print(
                "[Semgrep] Starting static analysis",
                flush=True
            )

            # UTF-8 для коректної роботи у Windows
            env = os.environ.copy()
            env["PYTHONUTF8"] = "1"
            env["PYTHONIOENCODING"] = "utf-8"

            proc = subprocess.run(
                [
                    str(sg),
                    "scan",
                    "--config",
                    config,
                    "--json",
                    "--output",
                    str(out_file),
                    "--metrics=off",
                    str(src_dir),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=timeout,
            )

    except subprocess.TimeoutExpired:
        return ScanResult(
            NAME,
            "timeout",
            error=f"Перевищено {timeout} с"
        )

    except OSError as exc:
        return ScanResult(
            NAME,
            "error",
            error=str(exc)
        )

    # Збереження діагностичної інформації
    (out_dir / "semgrep.stderr.txt").write_text(
        proc.stderr or "",
        encoding="utf-8"
    )

    (out_dir / "semgrep.stdout.txt").write_text(
        proc.stdout or "",
        encoding="utf-8"
    )

    (out_dir / "semgrep.exitcode.txt").write_text(
        str(proc.returncode),
        encoding="utf-8"
    )

    print(
        f"[Semgrep] Exit code: {proc.returncode}",
        flush=True
    )

    # Перевірка наявності JSON-звіту
    if (
        not out_file.exists()
        or out_file.stat().st_size == 0
    ):
        return ScanResult(
            NAME,
            "error",
            duration_s=t.elapsed,
            error=(
                "Semgrep не створив JSON-звіт. "
                f"Код завершення: {proc.returncode}. "
                + (proc.stderr or "")[-500:]
            ),
        )

    # Перевірка структури JSON
    try:
        data = json.loads(
            out_file.read_text(
                encoding="utf-8-sig"
            )
        )

        if not isinstance(data, dict):
            raise ValueError(
                "Некоректна структура JSON"
            )

        results = data.get("results")

        if not isinstance(results, list):
            raise ValueError(
                "У JSON відсутній список results"
            )

        scan_errors = data.get("errors", [])

        if not isinstance(scan_errors, list):
            raise ValueError(
                "Некоректна структура errors"
            )

    except (ValueError, OSError) as exc:
        return ScanResult(
            NAME,
            "error",
            duration_s=t.elapsed,
            error=f"Помилка читання JSON: {exc}",
            raw_path=str(out_file),
        )

    # Розмежування попереджень та критичних помилок
    warnings = []
    fatal_errors = []

    for err in scan_errors:
        if isinstance(err, dict):
            level = str(
                err.get("level", "")
            ).lower()

            if level in {"warn", "warning"}:
                warnings.append(err)
            else:
                fatal_errors.append(err)
        else:
            fatal_errors.append(err)

    # Перевірка коду завершення
    valid_exit = (
        proc.returncode == 0
        or (
            proc.returncode == 1
            and bool(results)
            and not fatal_errors
        )
    )

    # Критичні помилки блокують успішний результат
    if not valid_exit or fatal_errors:
        return ScanResult(
            NAME,
            "error",
            duration_s=t.elapsed,
            error=(
                f"Код завершення: {proc.returncode}; "
                f"Помилки: {str(fatal_errors)[:800]}"
            ),
            raw_path=str(out_file),
            summary={
                "partial_findings_count": len(results),
                "returncode": proc.returncode,
                "errors_count": len(fatal_errors),
                "warnings_count": len(warnings),
                "warnings": warnings,
                "analysis_may_be_incomplete": True,
            },
        )

    # Попередження не блокують отримання звіту
    if warnings:
        print(
            f"[Semgrep] Completed with "
            f"{len(warnings)} warning(s)",
            flush=True
        )

    if jadx_proc.returncode != 0:
        print(
            "[Semgrep] WARNING: JADX decompilation "
            "may be incomplete",
            flush=True
        )

    # Підрахунок знахідок за рівнями критичності
    by_severity: dict[str, int] = {}

    for r in results:
        sev = r.get("extra", {}).get(
            "severity",
            "UNKNOWN"
        )

        by_severity[sev] = (
            by_severity.get(sev, 0) + 1
        )

    print(
        f"[Semgrep] Findings: {len(results)}",
        flush=True
    )

    return ScanResult(
        NAME,
        "ok",
        duration_s=t.elapsed,
        findings_count=len(results),
        summary={
            "by_severity": by_severity,
            "ruleset": config,
            "returncode": proc.returncode,
            "jadx_returncode": jadx_proc.returncode,
            "errors_count": len(fatal_errors),
            "warnings_count": len(warnings),
            "warnings": warnings,
            "jadx_has_errors": (
                jadx_proc.returncode != 0
            ),
            "analysis_may_be_incomplete": (
                bool(warnings)
                or jadx_proc.returncode != 0
            ),
        },
        raw_path=str(out_file),
    )


def get_findings(raw_path: str) -> list[Finding]:
    """Перетворює JSON-звіт Semgrep у формат Finding."""

    levels = {
        "ERROR": "high",
        "WARNING": "medium",
        "INFO": "low",
    }

    data = json.loads(
        Path(raw_path).read_text(
            encoding="utf-8-sig"
        )
    )

    findings = []

    for r in data.get("results", []):
        extra = r.get("extra", {})

        path = (
            r.get("path", "")
            .split("jadx_src")[-1]
            .lstrip("\\/")
        )

        line = r.get("start", {}).get(
            "line",
            ""
        )

        findings.append(
            Finding(
                scanner=NAME,
                rule=r.get(
                    "check_id", ""
                ).split(".")[-1],
                severity=levels.get(
                    extra.get("severity", ""),
                    "info"
                ),
                title=extra.get(
                    "message", ""
                )[:120],
                location=f"{path}:{line}",
            )
        )

    return findings
