from __future__ import annotations

import json
import os
import re
from html import unescape
from pathlib import Path

import httpx

from .base import Finding, ScanResult, Timer

NAME = "mobsf"
SEVERITY = {
    "critical": "high", "high": "high", "error": "high",
    "warning": "medium", "warn": "medium", "medium": "medium",
    "low": "low", "info": "info", "informational": "info",
}


def plain_text(value: str) -> str:
    return unescape(re.sub(r"<[^>]*>", " ", value)).strip()


def normalize(report: dict) -> list[Finding]:
    findings = []
    manifest = report.get("manifest_analysis") or {}
    code = report.get("code_analysis") or {}

    for entry in manifest.get("manifest_findings") or []:
        severity = SEVERITY.get(str(entry.get("severity", "")).lower())
        if severity is None:
            continue
        findings.append(Finding(
            NAME, "manifest:" + str(entry.get("rule") or "unknown"), severity,
            plain_text(str(entry.get("title") or entry.get("description") or "")),
            "AndroidManifest.xml",
        ))

    for rule, entry in (code.get("findings") or {}).items():
        metadata = entry.get("metadata") or {}
        severity = SEVERITY.get(str(metadata.get("severity", "")).lower())
        if severity is None:
            continue
        title = plain_text(str(metadata.get("description") or rule))
        for path, lines in (entry.get("files") or {"": ""}).items():
            if isinstance(lines, (tuple, list)):
                lines = ", ".join(map(str, lines))
            location = f"{path}:{lines}" if path and lines else path
            findings.append(Finding(NAME, "code:" + rule, severity, title, location))
    return findings


def is_android_report(payload: dict) -> bool:
    return all(isinstance(payload.get(section), dict)
               for section in ("manifest_analysis", "code_analysis"))


def api_post(client: httpx.Client, operation: str, **kwargs) -> dict:
    response = client.post(f"/api/v1/{operation}", **kwargs)
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict) or payload.get("error"):
        raise ValueError(f"MobSF повернув помилку на етапі {operation}")
    return payload


def run(apk: Path, out_dir: Path) -> tuple[ScanResult, list[Finding]]:
    api_key = os.getenv("APKLAB_MOBSF_API_KEY", "").strip()
    if not api_key:
        return ScanResult(NAME, "unavailable", error="Задайте APKLAB_MOBSF_API_KEY"), []

    base_url = os.getenv("APKLAB_MOBSF_URL", "http://127.0.0.1:8001").rstrip("/")
    with Timer() as timer:
        try:
            with httpx.Client(
                base_url=base_url,
                headers={"Authorization": api_key},
                timeout=httpx.Timeout(900, connect=10),
                trust_env=False,
            ) as client:
                with apk.open("rb") as stream:
                    upload = api_post(client, "upload", files={
                        "file": (apk.name, stream, "application/vnd.android.package-archive")
                    })
                fingerprint = upload.get("hash")
                if not isinstance(fingerprint, str) or not re.fullmatch(r"[a-fA-F0-9]{32}", fingerprint):
                    raise ValueError("MobSF не повернув коректний ідентифікатор APK")
                report = api_post(client, "scan", data={"hash": fingerprint, "re_scan": "1"})
                source = "scan"
                if not is_android_report(report):
                    source = "report_json"
                    report = api_post(client, source, data={"hash": fingerprint})

            if not is_android_report(report):
                raise ValueError("У звіті MobSF відсутні очікувані розділи Android")
            raw_path = out_dir / "mobsf.json"
            raw_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
            findings = normalize(report)
            status, error = "ok", ""
        except httpx.TimeoutException:
            status, error = "timeout", "Перевищено час очікування відповіді MobSF"
        except httpx.ConnectError:
            status, error = "unavailable", "Не вдалося підключитися до MobSF"
        except httpx.HTTPStatusError as exc:
            status, error = "error", f"MobSF: {exc.request.url.path} повернув HTTP {exc.response.status_code}"
        except (ValueError, TypeError, AttributeError, OSError, httpx.RequestError) as exc:
            status, error = "error", str(exc)

    if status != "ok":
        return ScanResult(NAME, status, duration_s=timer.elapsed, error=error), []
    return ScanResult(
        NAME, status, duration_s=timer.elapsed, findings_count=len(findings),
        summary={"mode": "static", "source": source, "sections": ["manifest_analysis", "code_analysis"]},
        raw_path=str(raw_path),
    ), findings
