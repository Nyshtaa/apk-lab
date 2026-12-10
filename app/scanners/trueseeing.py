from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from .base import Finding, ScanResult, Timer, run_cmd

NAME = "trueseeing"
IMAGE = "ghcr.io/alterakey/trueseeing"
TIMEOUT = 900
LEVELS = {"critical": "high", "high": "high", "medium": "medium",
          "low": "low", "info": "info"}


def normalize(report: dict) -> list[Finding]:
    if not isinstance(report, dict) or not isinstance(report.get("issues"), list):
        raise ValueError("У звіті Trueseeing відсутній список issues")

    findings = []
    for issue in report["issues"]:
        instances = issue["instances"]
        if not isinstance(instances, list):
            raise ValueError("Некоректний список instances у звіті Trueseeing")
        first = instances[0] if instances else {}
        location = first.get("source") or ""
        if location and first.get("row") is not None:
            location = f"{location}:{first['row']}"
        if len(instances) > 1:
            location = f"{location} (+{len(instances) - 1})".strip()
        findings.append(Finding(
            NAME, issue["sig"], LEVELS.get(issue["severity"].lower(), "info"),
            issue["summary"], location,
        ))
    return findings


def run(apk: Path, out_dir: Path) -> tuple[ScanResult, list[Finding]]:
    docker = shutil.which("docker")
    if not docker:
        return ScanResult(NAME, "unavailable", error="Команду docker не знайдено"), []

    container = f"apklab-trueseeing-{uuid4().hex}"
    raw_path = out_dir / "trueseeing.json"
    status, error = "ok", ""
    with Timer() as timer:
        try:
            with TemporaryDirectory(prefix="trueseeing-", dir=out_dir) as folder:
                workdir = Path(folder).resolve()
                shutil.copyfile(apk, workdir / "app.apk")
                report_file = workdir / "report.json"
                process = run_cmd([
                    docker, "run", "--rm", "--name", container,
                    "--volume", f"{workdir}:/out",
                    IMAGE, "-eqc", "as;gj /out/report.json", "/out/app.apk",
                ], TIMEOUT)
                if process.returncode:
                    message = (process.stderr or process.stdout).strip()
                    raise ValueError(message[-700:] or f"Docker завершився з кодом {process.returncode}")
                if not report_file.is_file():
                    raise ValueError("Trueseeing не створив JSON-звіт")
                report = json.loads(report_file.read_text(encoding="utf-8"))
                findings = normalize(report)
                report_file.replace(raw_path)
        except subprocess.TimeoutExpired:
            try:
                run_cmd([docker, "rm", "-f", container], 10)
            except (OSError, subprocess.TimeoutExpired):
                pass
            status, error = "timeout", f"Перевищено {TIMEOUT} с"
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            status, error = "error", str(exc)

    if status != "ok":
        return ScanResult(NAME, status, duration_s=timer.elapsed, error=error), []
    return ScanResult(
        NAME, status, duration_s=timer.elapsed, findings_count=len(findings),
        summary={"count_unit": "issue_group",
                 "instances_count": sum(len(issue["instances"]) for issue in report["issues"])},
        raw_path=str(raw_path),
    ), findings
