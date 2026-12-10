from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from androguard.core.apk import APK

# Androguard дуже балакучий, приглушуємо його логи
logging.getLogger("androguard").setLevel(logging.ERROR)
try:
    from loguru import logger as _loguru

    _loguru.remove()
except Exception:
    pass

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _app_flag(apk: APK, name: str) -> bool | None:
    """Читає булевий атрибут тега <application> (debuggable, allowBackup)."""
    try:
        app_tag = apk.get_android_manifest_xml().find("application")
        if app_tag is None:
            return None
        value = app_tag.get(ANDROID_NS + name)
        if value is None:
            return None
        return str(value).lower() in ("true", "0xffffffff", "-1")
    except Exception:
        return None


def _signatures(apk: APK) -> dict[str, Any]:
    info: dict[str, Any] = {
        "v1": False,
        "v2": False,
        "v3": False,
        "certificates": [],
    }
    try:
        info["v1"] = bool(apk.is_signed_v1())
        info["v2"] = bool(apk.is_signed_v2())
        info["v3"] = bool(apk.is_signed_v3())
    except Exception:
        pass

    try:
        for cert in apk.get_certificates():
            info["certificates"].append(
                {
                    "subject": cert.subject.human_friendly,
                    "issuer": cert.issuer.human_friendly,
                    "sha256": cert.sha256_fingerprint.replace(" ", ""),
                    "not_before": str(cert.not_valid_before),
                    "not_after": str(cert.not_valid_after),
                    "self_signed": cert.subject == cert.issuer,
                }
            )
    except Exception:
        pass
    return info


def extract_metadata(path: Path) -> dict[str, Any]:
    apk = APK(str(path))

    permissions = sorted(apk.get_permissions())

    return {
        "package": apk.get_package(),
        "app_name": apk.get_app_name(),
        "version_name": apk.get_androidversion_name(),
        "version_code": apk.get_androidversion_code(),
        "min_sdk": apk.get_min_sdk_version(),
        "target_sdk": apk.get_target_sdk_version(),
        "max_sdk": apk.get_max_sdk_version(),
        "main_activity": apk.get_main_activity(),
        "permissions": permissions,
        "permissions_count": len(permissions),
        "activities": sorted(apk.get_activities()),
        "services": sorted(apk.get_services()),
        "receivers": sorted(apk.get_receivers()),
        "providers": sorted(apk.get_providers()),
        "debuggable": _app_flag(apk, "debuggable"),
        "allow_backup": _app_flag(apk, "allowBackup"),
        "uses_cleartext_traffic": _app_flag(apk, "usesCleartextTraffic"),
        "signatures": _signatures(apk),
        "files_count": len(apk.get_files()),
        "dex_files": [f for f in apk.get_files() if f.endswith(".dex")],
        "native_libs": sorted(
            f for f in apk.get_files() if f.startswith("lib/") and f.endswith(".so")
        ),
    }
