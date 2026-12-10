from __future__ import annotations

from pathlib import Path

from .base import Finding


def run(apk_path: str | Path) -> dict:
    """Запускає Androguard і повертає знахідки у простому вигляді."""
    try:
        from androguard.misc import AnalyzeAPK
    except ImportError:
        return {"scanner": "androguard", "status": "error",
                "message": "Androguard не встановлено", "findings": []}

    try:
        apk, _dex, _analysis = AnalyzeAPK(str(apk_path))
    except Exception as e:
        return {"scanner": "androguard", "status": "error",
                "message": str(e), "findings": []}

    findings = []

    # Небезпечні дозволи
    dangerous = [
        "READ_SMS", "SEND_SMS", "READ_CONTACTS", "READ_CALL_LOG",
        "RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION",
        "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
    ]
    for perm in apk.get_permissions():
        short = perm.split(".")[-1]
        if short in dangerous:
            findings.append({
                "rule": "dangerous_permission",
                "severity": "medium",
                "title": f"Небезпечний дозвіл: {short}",
            })

    # Режим налагодження
    if apk.get_attribute_value("application", "debuggable") == "true":
        findings.append({
            "rule": "debuggable",
            "severity": "high",
            "title": "Застосунок у режимі налагодження (debuggable)",
        })

    # Резервне копіювання
    if apk.get_attribute_value("application", "allowBackup") == "true":
        findings.append({
            "rule": "allow_backup",
            "severity": "low",
            "title": "Дозволено резервне копіювання (allowBackup)",
        })

    # Відкриті компоненти
    for activity in apk.get_activities():
        findings.append({
            "rule": "activity_found",
            "severity": "info",
            "title": f"Екран: {activity}",
        })

    return {"scanner": "androguard", "status": "ok",
            "message": "", "findings": findings}


def get_findings(apk_path: str | Path) -> list[Finding]:
    """Запускає Androguard і повертає знахідки в єдиному форматі."""
    result = run(apk_path)
    if result["status"] != "ok":
        raise RuntimeError(result["message"])
    return [
        Finding(
            scanner="androguard",
            rule=f["rule"],
            severity=f["severity"],
            title=f["title"],
            location="AndroidManifest.xml",
        )
        for f in result["findings"]
    ]
